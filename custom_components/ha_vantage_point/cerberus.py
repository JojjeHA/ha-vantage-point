"""Cerberus Core. Aggregate monitoring only, with no external requests."""

import asyncio
import json
import logging
import math
import shutil
import sqlite3
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path
from time import time

from . import cerberus_alerts
from .async_util import finish
from .automation_data import DB_NAME as AUTO_DB
from .automation_data import LIMIT as AUTO_LIMIT
from .private_storage import allocation, private_database
from .pruning import record_pruning, storage
from .security_history import DB_NAME as SECURITY_DB
from .security_history import MAX_EVENTS
from .system_monitor import DB_NAME as SYSTEM_DB
from .system_monitor import LIMIT as SYSTEM_LIMIT
from .watchdog import hooks_ready

DAY = 86400
DB_NAME = "ha_vantage_point_cerberus.db"
MODULES = ("security", "automation", "system", "cerberus")
LEVELS = ("healthy", "degraded", "warning", "critical")
DATABASES = {
    "security": (SECURITY_DB, "events", MAX_EVENTS),
    "automation": (AUTO_DB, "activity", AUTO_LIMIT),
    "system": (SYSTEM_DB, "events", SYSTEM_LIMIT),
    "cerberus": (DB_NAME, "samples", 140000),
}
SENSORS = (
    "health",
    "incidents",
    "critical",
    "healthy",
    "last_check",
    "uptime",
    "gaps",
    "dropped",
    "pending",
    "size",
    "growth",
    "free",
    "failed",
    "recoveries",
)
KEYS = tuple("cerberus_" + k for k in SENSORS)


def stamp(ts):
    return datetime.fromtimestamp(ts, UTC).isoformat() if ts is not None else None


def rank(age):
    return 3 if age >= 600 else 2 if age >= 300 else 1 if age >= 120 else 0


def health(flags):
    levels = {m: 0 for m in MODULES}
    for key, value in flags.items():
        name = key.split(".", 1)[0]
        levels[name] = max(levels[name], value)
    return dict(
        health=LEVELS[max(levels.values())],
        healthy=sum(v == 0 for v in levels.values()),
        incidents=len(flags),
        critical=sum(v == 3 for v in flags.values()),
    ), {m: LEVELS[v] for m, v in levels.items()}


def signals(runtime, beats, now):
    """Snapshot on the HA event loop. Never send live HA objects to the worker."""
    monitor = runtime.monitor
    auto = runtime.automations
    with monitor.lock:
        queues = {
            "security": monitor.pending,
            "automation": auto.activity.pending,
            "system": monitor.system_events,
            "automation_errors": monitor.auto_errors,
        }
        depth = {name: len(queue) for name, queue in queues.items()}
        load = {name: len(queue) / queue.maxlen for name, queue in queues.items()}
        # Optional warnings have their own bounded buffer. Preserve the existing
        # aggregate system queue field and report pressure from either buffer.
        depth["system"] += len(monitor.warning_events)
        load["system"] = max(
            load["system"], len(monitor.warning_events) / monitor.warning_events.maxlen
        )
        drops = dict(
            security=monitor.dropped,
            automation=auto.activity.dropped + monitor.auto_dropped,
            system=monitor.system_dropped,
        )
    flags = {}
    if not hooks_ready(monitor) or monitor.level > logging.WARNING:
        flags["security.logging"] = 3
    if len(auto.listeners) != 3 or auto.closed:
        flags["automation.listeners"] = 3
    if monitor not in logging.getLogger().handlers or monitor.level > logging.ERROR:
        flags["system.logging"] = 3
        flags["automation.logging"] = 3
    for name in ("homeassistant", "custom_components"):
        logger = logging.getLogger(name)
        if not logger.propagate or not logger.isEnabledFor(logging.ERROR):
            flags["system.logging"] = 3
    for name, bad in (
        ("security", runtime.history_failed),
        ("automation", not auto.healthy),
        ("system", runtime.system_failed),
    ):
        if bad:
            flags[name + ".write"] = 3
        if age := rank(now - beats[name]):
            flags[name + ".heartbeat"] = age
    for name, ratio in load.items():
        if ratio >= 0.5:
            tag = name.split("_")[0] + ".queue"
            flags[tag] = max(
                flags.get(tag, 0), 3 if ratio >= 0.9 else 2 if ratio >= 0.75 else 1
            )
    for name, task in (
        ("security.lookup_task", runtime.intel_task),
        ("security.alert_task", runtime.alert_task),
        ("automation.alert_task", runtime.auto_alerts.task),
        ("system.alert_task", runtime.sys_alerts.task),
    ):
        if (
            task is not None
            and task.done()
            and (task.cancelled() or task.exception() is not None)
        ):
            flags[name] = 2
    settings = runtime.delivery.settings
    if (
        settings.enabled
        or runtime.wd_alerts.opts["wd_enabled"]
        or runtime.auto_alerts.enabled
        or runtime.sys_alerts.opts["sys_enabled"]
    ):
        if settings.notify_entity:
            target = runtime.hass.states.get(settings.notify_entity)
            if target is None or target.state == "unavailable":
                flags["cerberus.notify_entity"] = 2
        elif settings.notify_action and not runtime.hass.services.has_service(
            "notify", settings.notify_action.split(".", 1)[-1]
        ):
            flags["cerberus.notify_action"] = 2
        if settings.persistent and not runtime.hass.services.has_service(
            "persistent_notification", "create"
        ):
            flags["cerberus.persistent"] = 2
        if not (
            settings.persistent or settings.notify_entity or settings.notify_action
        ):
            flags["cerberus.no_target"] = 2
    intel = runtime.intelligence.status
    if intel in (
        "auth_error",
        "storage_error",
        "unavailable",
        "provider_limit",
        "local_limit",
    ):
        flags["security.intelligence"] = 1
    for name, status in (
        ("security", runtime.alerts.status),
        ("system", runtime.sys_alerts.status),
        ("automation", runtime.auto_alerts.status),
    ):
        if status in (
            "delivery_error",
            "storage_error",
            "partial",
            "failed",
            "no_target",
        ):
            flags[name + ".delivery"] = 2
    return dict(
        flags=flags,
        depth=depth,
        drops=drops,
        failed=runtime.delivery.failed_channels,
    )


def assessment(estimate, evidence, days, minimum):
    """Return a descriptive forecast and independent operational severity."""
    if estimate is None:
        return "unknown", 0
    if evidence < 7:
        return "learning", 0
    if estimate < 7:
        return "warning", 2
    if estimate < min(days, minimum):
        return "degraded", 1
    return ("info" if estimate < days else "ok"), 0


def inspect_store(db, table, limit, now, days, module, tracker, minimum):
    where = "1"
    if module == "automation":
        where = "kind='start'"
    if module == "findings":
        where = "kind!='start'"
    count, first, last = db.execute(
        f"SELECT count(*),min(ts),max(ts) FROM {table} WHERE {where}"
    ).fetchone()
    pruning = "finding_pruning" if module == "findings" else "cerberus_pruning"
    age, cap = db.execute(f"SELECT age,cap FROM {pruning}").fetchone()
    recent = db.execute(
        f"SELECT count(*) FROM {table} WHERE {where} AND ts BETWEEN ? AND ?",
        (now - 7 * DAY, now),
    ).fetchone()[0]
    observed = max(0, (now - first) / DAY) if first is not None else None
    if first is None:
        tracker.execute("DELETE FROM evidence WHERE module=?", (module,))
        evidence = 0
    else:
        tracker.execute(
            """INSERT INTO evidence VALUES(?,?) ON CONFLICT(module) DO UPDATE SET
            since=min(since,excluded.since)""",
            (module, first),
        )
        since = tracker.execute(
            "SELECT since FROM evidence WHERE module=?", (module,)
        ).fetchone()[0]
        evidence = max(0, (now - since) / DAY)
    span = min(7, observed or 0)
    # Once the cap is binding, the retained range can be shorter than a day.
    full = count >= limit and cap > 0 and recent == count
    rate = (
        recent / span
        if recent and span and (span >= 1 or (full and evidence >= 7))
        else None
    )
    estimate = (
        min(days, limit / rate)
        if rate
        else (0 if full and evidence >= 7 and not span else None)
    )
    status, level = assessment(estimate, evidence, days, minimum)
    return dict(
        records=count,
        limit=limit,
        retention_days=days,
        minimum_days=min(days, minimum),
        oldest=stamp(first),
        newest=stamp(last),
        observed_days=round(observed, 2) if observed is not None else None,
        evidence_days=round(evidence, 2),
        forecast=status,
        capacity_level=LEVELS[level],
        per_day=round(rate, 1) if rate else None,
        estimated_days=round(estimate, 1) if estimate is not None else None,
        suggested_capacity=math.ceil(rate * days) if rate else None,
        removed_age=age,
        removed_capacity=cap,
        overdue=first is not None and first < now - days * DAY - 180,
    )


class History:
    def __init__(self, folder, options=None):
        self.options = options or {}
        self.folder = Path(folder)
        self.path = self.folder / DB_NAME
        self.last_scan = None
        self.sizes = {}
        self.report = {}
        self.previous = {}
        self.session = True
        self.reviews = {}
        self.batch = []

    def remove(self):
        for suffix in ("", "-wal", "-shm", "-journal"):
            Path(str(self.path) + suffix).unlink(missing_ok=True)

    def scan(self, db, now):
        db.execute(
            "CREATE TABLE IF NOT EXISTS evidence(module TEXT PRIMARY KEY,since REAL)"
        )

        def inspect(reader, module, table, default):
            days, rows = storage(self.options, module, default)
            return inspect_store(
                reader,
                table,
                rows,
                now,
                days,
                module,
                db,
                int(self.options.get("minimum_history_days", 14)),
            )

        report = {}
        sizes = {}
        for name, (filename, table, limit) in DATABASES.items():
            path = self.folder / filename
            try:
                sizes[name] = path.stat().st_size
                if name == "cerberus":
                    report[name] = inspect(db, name, table, limit)
                    report[name].update(allocation(db))
                    sizes[name] = (
                        db.execute("PRAGMA page_count").fetchone()[0]
                        * db.execute("PRAGMA page_size").fetchone()[0]
                    )
                else:
                    with closing(
                        sqlite3.connect(
                            path.resolve().as_uri() + "?mode=ro", uri=True, timeout=0.25
                        )
                    ) as reader:
                        report[name] = inspect(reader, name, table, limit)
                        report[name].update(allocation(reader))
                        if name == "automation":
                            report[name]["findings"] = inspect(
                                reader, "findings", table, None
                            )
                            report[name]["daily_rows"] = reader.execute(
                                "SELECT count(*) FROM daily"
                            ).fetchone()[0]
                report[name]["bytes"] = sizes[name]
            except (OSError, sqlite3.Error, ValueError, OverflowError, TypeError):
                report[name] = {"unavailable": True}
        self.report = report
        self.sizes = sizes
        self.last_scan = now

    def write(self, now, data, stop=False, ready=False):
        private_database(self.path)
        with closing(sqlite3.connect(self.path, timeout=1)) as db, db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS samples(ts REAL PRIMARY KEY,flags TEXT,kind TEXT,gap REAL,covered REAL,dropped INTEGER,failed INTEGER,recovered INTEGER,size INTEGER)"
            )

            last = db.execute(
                "SELECT ts,flags,kind FROM samples ORDER BY ts DESC LIMIT 1"
            ).fetchone()
            days, limit = storage(self.options, "cerberus")
            expired = db.execute(
                "DELETE FROM samples WHERE ts<?", (now - days * DAY,)
            ).rowcount
            capped = db.execute(
                "DELETE FROM samples WHERE ts IN (SELECT ts FROM samples ORDER BY ts DESC LIMIT -1 OFFSET ?)",
                (limit - 1,),
            ).rowcount
            record_pruning(db, expired, capped)
            if (
                self.last_scan is None
                or not 0 <= now - self.last_scan < 900
                or any("unavailable" in r for r in self.report.values())
            ):
                self.scan(db, now)
            flags = data["flags"].copy()
            for name, report in self.report.items():
                if report.get("unavailable"):
                    flags[name + ".read"] = 2
                    continue
                for suffix, item in [
                    ("", report),
                    (".findings", report.get("findings")),
                ]:
                    if not item:
                        continue
                    if item["overdue"]:
                        flags[name + suffix + ".retention"] = 2
                    level = LEVELS.index(item["capacity_level"])
                    if level:
                        flags[name + suffix + ".capacity"] = level
            free = shutil.disk_usage(self.folder).free
            if free < 1024**3:
                flags["cerberus.disk"] = 3 if free < 256 * 1024**2 else 2
            counters = {**data["drops"], "failed": data["failed"]}
            delta = {
                k: max(0, v - self.previous.get(k, 0)) for k, v in counters.items()
            }
            failed = delta.pop("failed")
            for name, value in delta.items():
                if value:
                    flags[name + ".loss"] = 3
            if failed:
                flags["cerberus.notification"] = 2
            elapsed = max(0, now - last[0]) if last else 0
            old = json.loads(last[1]) if last else {}
            gap = elapsed if elapsed > 120 else 0
            if last and elapsed > 120 and last[2] != "stop":
                flags["cerberus.gap"] = 2
            covered = (
                elapsed
                if last
                and not gap
                and last[2] != "stop"
                and 3 not in old.values()
                and 3 not in flags.values()
                else 0
            )
            kind = "stop" if stop else "start" if self.session else "tick"
            recovered = len(old.keys() - flags.keys())
            size = sum(self.sizes.values()) if len(self.sizes) == 4 else None
            db.execute(
                "INSERT OR REPLACE INTO samples VALUES(?,?,?,?,?,?,?,?,?)",
                (
                    now,
                    json.dumps(flags),
                    kind,
                    gap,
                    covered,
                    sum(delta.values()),
                    failed,
                    recovered,
                    size,
                ),
            )
            start = db.execute("SELECT min(ts) FROM samples").fetchone()[0]
            cutoff = now - DAY
            gaps, seconds, lost, errors, recoveries = db.execute(
                """SELECT sum(gap>0),sum(min(covered,ts-?)),sum(dropped),sum(failed),sum(recovered) FROM samples WHERE ts>? AND ts<=?""",
                (cutoff, cutoff, now),
            ).fetchone()
            span = min(DAY, now - start)
            values, _ = health(flags)
            values.update(
                last_check=datetime.fromtimestamp(now, UTC),
                gaps=gaps,
                uptime=round(min(100, 100 * seconds / span), 2) if span >= 60 else None,
                dropped=lost,
                failed=errors,
                recoveries=recoveries,
                pending=sum(data["depth"].values()),
                size=round(size / 1e6, 3) if size is not None else None,
                free=round(free / 1e9, 2),
            )
            for days in (1, 7):
                target = now - days * DAY
                old_size = db.execute(
                    "SELECT size FROM samples WHERE ts BETWEEN ? AND ? ORDER BY ts DESC LIMIT 1",
                    (target - 900, target),
                ).fetchone()
                values["growth" if days == 1 else "growth_week"] = (
                    round((size - old_size[0]) / 1e6, 3)
                    if size is not None and old_size and old_size[0] is not None
                    else None
                )
            reviews, batch = cerberus_alerts.update(
                db, flags, now, self.options, ready and not stop
            )
        self.reviews = reviews
        self.batch = batch
        self.session = False
        self.previous = counters
        return values, flags, self.report


class Cerberus:
    """Independent observer. No acquisition of the normal persistence lock."""

    def __init__(self, runtime, options=None):
        self.runtime = runtime
        self.history = History(runtime.hass.config.path(".storage"), options)
        self.lock = asyncio.Lock()
        self.beats = dict.fromkeys(MODULES, time())
        self.success = set()
        self.flags = {}
        self.values = {}
        self.report = {}
        self.depth = {}
        self.pressure = set()
        self.started = False
        self.closed = False
        self.storage_sent = False
        self.storage_next = 0
        self.ready_at = time() + 60 * (options or {}).get("wd_delay", 5)
        self.reviews = {}

    async def review(self, msg):
        async with self.lock:
            if self.closed:
                raise ValueError
            await finish(self._review(msg))

    async def _review(self, msg):
        code = msg["code"]
        self.reviews[code] = await self.runtime.hass.async_add_executor_job(
            cerberus_alerts.change,
            self.history.path,
            code,
            msg["token"],
            msg["action"],
            msg["hours"],
            time(),
        )

    async def check(self, _event=None, *, stop=False):
        if self.closed or (not stop and self.lock.locked()):
            return
        async with self.lock:
            await finish(self._check(stop))

    async def _check(self, stop):
        if self.closed:
            return
        self.closed = stop
        self.started = True
        now = time()
        ready = False
        alerts = self.runtime.wd_alerts
        try:
            data = signals(self.runtime, self.beats, now)
            # Ignore a single busy sample. Dropped records are evaluated separately.
            pressure = {key for key in data["flags"] if key.endswith(".queue")}
            for key in pressure - self.pressure:
                del data["flags"][key]
            self.pressure = pressure
            if stop:
                # Listeners are intentionally detached before unload.
                data["flags"] = self.flags.copy()
            ready = (
                not stop
                and now >= self.ready_at
                and not alerts.blocked()
                and (alerts.task is None or alerts.task.done())
            )
            values, flags, report = await self.runtime.hass.async_add_executor_job(
                self.history.write, now, data, stop, ready
            )
        except Exception:
            if "cerberus.storage" not in self.flags:
                logging.getLogger(__name__).warning(
                    "Cerberus could not complete its local check. Retrying next cycle"
                )
            self.flags["cerberus.storage"] = 3
            # A failed write cannot reserve a notification on disk.
            if (
                ready
                and self.runtime.active
                and not self.storage_sent
                and now >= self.storage_next
            ):
                self.storage_sent = True
                self.storage_next = now + alerts.opts["wd_cooldown"] * 60
                alerts.task = self.runtime.hass.async_create_background_task(
                    alerts.dispatch([("cerberus.storage", 3)]),
                    "Cerberus storage failure",
                )
            return
        self.values = values
        self.flags = flags
        self.report = report
        self.depth = data["depth"]
        self.beat("cerberus", now)
        self.reviews = dict(self.history.reviews)
        if ready and self.storage_sent:
            self.storage_sent = False
            if alerts.opts["wd_recovery"]:
                self.history.batch.append(("cerberus.storage", 0))
        if self.history.batch and self.runtime.active:
            alerts.task = self.runtime.hass.async_create_background_task(
                alerts.dispatch(self.history.batch), "Cerberus notifications"
            )

    def beat(self, name, now):
        self.beats[name] = now
        self.success.add(name)

    def snapshot(self):
        flags = self.flags.copy()
        now = time()
        for name, ts in self.beats.items():
            flags.pop(name + ".heartbeat", None)
            if severity := rank(now - ts):
                flags[name + ".heartbeat"] = severity
        values, modules = health(flags)
        return values, modules, flags

    def read(self, key):
        if key in ("health", "healthy", "critical", "incidents"):
            return self.snapshot()[0][key] if self.started else None
        return self.values.get(key)

    def attributes(self, key):
        if key == "health":
            _, modules, flags = self.snapshot()
            return dict(
                modules=modules,
                ip_intelligence=self.runtime.intelligence.status,
                checks={k: LEVELS[v] for k, v in flags.items()},
            )
        if key == "size":
            return {"databases": self.report}
        if key == "growth":
            return {"growth_7d_mb": self.values.get("growth_week")}
        if key == "pending":
            return {"queues": self.depth}
        if key == "last_check":
            return {
                "last_success_utc": {
                    k: stamp(v) if k in self.success else None
                    for k, v in self.beats.items()
                }
            }
        return None
