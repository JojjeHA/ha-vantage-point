"""Local system history and config entry state observations."""

import logging
import re
import sqlite3
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

from . import system_alerts as alerts
from .private_storage import private_database
from .pruning import record_pruning, storage
from .system_classification import CATEGORIES, classify, routine_warning

DB_NAME = "ha_vantage_point_system.sqlite"
LIMIT = 50000
ISSUES = ("reauth", "setup_error", "migration_error", "failed_unload", "setup_retry")
DOMAIN_RE = re.compile(r"[a-z][a-z0-9_]{0,62}")
VIEWS = ("overview", "incidents", "integrations", "timeline", "records", "sysMuted")
LOG_KINDS = ("warning", "error", "critical")
WARNINGS_OPTION = "sys_warnings"


def valid_group(key):
    parts = key.split(":")
    if len(parts) != 3:
        return False
    source, kind, category = parts
    prefix, _, domain = source.partition(".")
    return (
        prefix in ("core", "ha", "custom")
        and bool(DOMAIN_RE.fullmatch(domain))
        and kind in LOG_KINDS
        and category in CATEGORIES
    )


def warnings_enabled(options):
    return (options or {}).get(WARNINGS_OPTION) is True


def iso(ts):
    return datetime.fromtimestamp(ts, UTC).isoformat()


def event(ts, kind, source, detail):
    return (uuid4().hex, ts, kind, source, detail)


def log_event(record):
    """Keep only a coarse source and a fixed class, never format a message."""
    parts = record.name.split(".", 3)
    if parts[0] == "custom_components":
        prefix, domain = "custom.", parts[1]
    elif parts[1] == "components":
        prefix, domain = "ha.", parts[2] if len(parts) > 2 else ""
    else:
        prefix, domain = "core.", parts[1]
    source = prefix + (domain if DOMAIN_RE.fullmatch(domain) else "other")
    return event(
        record.created,
        "critical"
        if record.levelno >= logging.CRITICAL
        else "error"
        if record.levelno >= logging.ERROR
        else "warning",
        source,
        classify(record),
    )


def sample(manager):
    """Aggregate enabled entries by domain without passing entry data to workers."""
    entries = manager.async_entries()
    if not isinstance(entries, (list, tuple)):
        return None
    flows = manager.flow.async_progress()
    auth = {
        f["context"].get("entry_id")
        for f in flows
        if f.get("context", {}).get("source") == "reauth"
    }
    states = {}
    for entry in entries:
        if (
            entry.disabled_by is not None
            or entry.source == "ignore"
            or not DOMAIN_RE.fullmatch(entry.domain)
        ):
            continue
        state = "reauth" if entry.entry_id in auth else entry.state.value
        states.setdefault(entry.domain, []).append(state)
    return {
        name: next(
            (s for s in ISSUES if s in values),
            "loaded" if all(s == "loaded" for s in values) else "pending",
        )
        for name, values in states.items()
    }


class SystemHistory:
    def __init__(self, path, options=None, started=0):
        self.options = options
        self.opts = alerts.settings(options or {})
        self.ready_at = started + 60 * self.opts["sys_delay"] if started else 0
        self.path = Path(path)

    def remove(self):
        for suffix in ("", "-journal", "-wal", "-shm"):
            Path(str(self.path) + suffix).unlink(missing_ok=True)

    def sync(self, batch, states, now, query=None, notify=False):
        private_database(self.path)
        with closing(sqlite3.connect(self.path, timeout=2)) as db, db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS events(id TEXT PRIMARY KEY, ts REAL, kind TEXT, source TEXT, detail TEXT)"
            )
            db.execute("CREATE INDEX IF NOT EXISTS by_time ON events(ts)")
            db.execute(
                "CREATE TABLE IF NOT EXISTS issues(source TEXT PRIMARY KEY, state TEXT)"
            )
            db.execute("CREATE TABLE IF NOT EXISTS known(key TEXT PRIMARY KEY)")
            alerts.prepare(db, now)
            db.execute(
                "INSERT OR IGNORE INTO outages SELECT source,?,0 FROM issues", (now,)
            )
            for _, stamp, kind, version, _ in batch:
                if kind == "session":
                    old = db.execute(
                        "SELECT source FROM events WHERE kind='session' ORDER BY ts DESC LIMIT 1"
                    ).fetchone()
                    if old and old[0] != version:
                        db.execute(
                            "INSERT INTO events VALUES(?,?,?,?,?)",
                            event(stamp, "version", version, "versionChanged"),
                        )
            db.executemany("INSERT OR IGNORE INTO events VALUES(?,?,?,?,?)", batch)
            previous = dict(db.execute("SELECT source,state FROM issues"))
            if states is not None:
                for name in previous.keys() | states.keys():
                    state = states.get(name)
                    if state == previous.get(name) or state == "pending":
                        continue
                    if state in ISSUES:
                        db.execute(
                            "INSERT OR REPLACE INTO issues VALUES(?,?)", (name, state)
                        )
                    elif name in previous:
                        db.execute("DELETE FROM issues WHERE source=?", (name,))
                        state = "recovered" if state == "loaded" else "untracked"
                    else:
                        continue
                    alerts.track(db, name, state, now, self.opts)
                    db.execute(
                        "INSERT INTO events VALUES(?,?,?,?,?)",
                        event(now, "state", name, state),
                    )
            days, limit = storage(self.options, "system", LIMIT)
            age = db.execute("DELETE FROM events WHERE ts<?", (now - days * 86400,))
            excess = max(
                0, db.execute("SELECT count(*) FROM events").fetchone()[0] - limit
            )
            # A warning burst must not evict error/health observations that fit
            # within the previous row budget. Age pruning still applies to all.
            removed = 0
            if excess:
                removed = db.execute(
                    "DELETE FROM events WHERE rowid IN (SELECT rowid FROM events WHERE kind='warning' ORDER BY ts,rowid LIMIT ?)",
                    (excess,),
                ).rowcount
                if removed < excess:
                    removed += db.execute(
                        "DELETE FROM events WHERE rowid IN (SELECT rowid FROM events ORDER BY ts,rowid LIMIT ?)",
                        (excess - removed,),
                    ).rowcount
            record_pruning(db, age.rowcount, removed)
            alerts.collect(db, batch, now, self.opts, self.ready_at)
            db.execute("DELETE FROM muted WHERE expires<=?", (now,))
            if query is None:
                if notify:
                    return alerts.reserve(db, now, self.opts, self.ready_at, states)
                return None
            group_review = alerts.review(db, query, now)
            result = self.report(db, states or {}, now, query)
            if group_review is not None:
                result["group_review"] = group_review
            return result

    def report(self, db, states, now, q):
        days = q["days"]
        since = now - days * 86400
        step = 3600 if days == 1 else 86400
        buckets = {
            x: {"time_utc": iso(x * step), "failures": 0, "bans": 0, "warnings": 0}
            for x in range(int(since // step), int(now // step) + 1)
        }
        groups = {}
        totals = {
            "error": 0,
            "critical": 0,
            "warning": 0,
            "attention": sum(s in ISSUES for s in states.values()),
        }
        review_counts = {
            kind: {"acknowledged": 0, "unreviewed": 0} for kind in LOG_KINDS
        }
        search = q.get("search", "").strip().lower()
        view = q["view"]
        compact = q.get("compact", False) and view != "overview"
        if not compact or view == "incidents":
            for name, kind, detail, count, first, last, acknowledged in db.execute(
                """SELECT e.source,e.kind,e.detail,count(*),min(e.ts),max(e.ts),count(r.id)
                   FROM events e LEFT JOIN reviews r ON e.id=r.id
                   WHERE e.ts BETWEEN ? AND ? AND e.kind IN ('warning','error','critical')
                   GROUP BY e.source,e.kind,e.detail ORDER BY max(e.ts) DESC,max(e.rowid) DESC""",
                (since, now),
            ):
                key = f"{name}:{kind}:{detail}"
                groups[key] = dict(
                    source=name,
                    key=key,
                    kind=kind,
                    detail=detail,
                    count=count,
                    acknowledged=acknowledged,
                    unreviewed=count - acknowledged,
                    first=iso(first),
                    last=iso(last),
                )
                totals[kind] += count
                review_counts[kind]["acknowledged"] += acknowledged
                review_counts[kind]["unreviewed"] += count - acknowledged
        if not compact:
            for bucket, kind, count in db.execute(
                """SELECT CAST(ts/? AS INTEGER),kind,count(*) FROM events
                   WHERE ts BETWEEN ? AND ? AND kind IN ('warning','error','critical')
                   GROUP BY 1,2""",
                (step, since, now),
            ):
                buckets[bucket][
                    {"critical": "bans", "error": "failures", "warning": "warnings"}[
                        kind
                    ]
                ] = count
        earlier = set()
        if view in ("overview", "incidents"):
            earlier = {
                f"{name}:{kind}:{detail}"
                for name, kind, detail in db.execute(
                    "SELECT DISTINCT source,kind,detail FROM events WHERE ts<? AND kind IN ('warning','error','critical')",
                    (since,),
                )
            }
        muted = (
            dict(db.execute("SELECT domain,expires FROM muted"))
            if view in ("sysMuted", "integrations")
            else {}
        )
        outages = (
            dict(db.execute("SELECT domain,since FROM outages"))
            if view == "integrations"
            else {}
        )
        recoveries = (
            dict(
                db.execute(
                    "SELECT source,count(*) FROM events WHERE kind='state' AND detail='recovered' AND ts BETWEEN ? AND ? GROUP BY source",
                    (since, now),
                )
            )
            if view == "integrations"
            else {}
        )
        review = None
        if (key := q.get("mark")) is not None:
            desired = q.get("known")
            if view == "incidents" and type(desired) is bool and valid_group(key):
                if desired:
                    # Check all retained observations, independent of the current
                    # period/filter/page. Repeated clicks are idempotent.
                    db.execute(
                        """INSERT OR IGNORE INTO known SELECT ? WHERE EXISTS(
                           SELECT 1 FROM events WHERE source=? AND kind=? AND detail=?)""",
                        (key, *key.split(":")),
                    )
                else:
                    db.execute("DELETE FROM known WHERE key=?", (key,))
                saved = (
                    db.execute("SELECT 1 FROM known WHERE key=?", (key,)).fetchone()
                    is not None
                )
                review = {"key": key, "known": saved, "saved": saved == desired}
            else:
                review = {"key": key, "known": False, "saved": False}
        known = (
            {r[0] for r in db.execute("SELECT key FROM known")}
            if view in ("overview", "incidents")
            else set()
        )
        totals["groups"] = sum(r["kind"] != "warning" for r in groups.values())
        for key, row in groups.items():
            row["fresh"] = key not in earlier
            row["known"] = key in known
        # Only groups observed in the selected period count toward this metric.
        # A retained Known label with no recent observations remains discoverable
        # under Known, but does not inflate the overview.
        known_groups = sum(
            r["known"] for r in groups.values() if r["kind"] != "warning"
        )
        review_counts["groups"] = {
            "known": known_groups,
            "unknown": totals["groups"] - known_groups,
        }
        status = q.get("filter", "all")
        if view in ("records", "timeline"):
            clauses = ["e.ts BETWEEN ? AND ?"]
            params = [since, now]
            if view == "records":
                clauses.append("e.kind IN ('warning','error','critical')")
                if search:
                    clauses.append(
                        "instr(lower(e.source || ':' || e.kind || ':' || e.detail),?)>0"
                    )
                    params.append(search)
                if status in LOG_KINDS:
                    clauses.append("e.kind=?")
                    params.append(status)
                elif status not in ("all", "open", "handled"):
                    clauses.append("0")
                # Independent review and severity filters. Preserve the legacy
                # open/handled filter aliases for previous panel clients.
                record_review = q.get("record_review", "all")
                if status in ("open", "handled"):
                    record_review = status
                if record_review in ("open", "handled"):
                    clauses.append(
                        ("NOT " if record_review == "open" else "")
                        + "EXISTS (SELECT 1 FROM reviews r WHERE r.id=e.id)"
                    )
            else:
                clauses.append("e.kind NOT IN ('warning','error','critical')")
                if search:
                    clauses.append("instr(lower(e.source || ' ' || e.detail),?)>0")
                    params.append(search)
            where = " AND ".join(clauses)
            total = db.execute(
                "SELECT count(*) FROM events e WHERE " + where, params
            ).fetchone()[0]
            page = min(q.get("page", 0), max(0, (total - 1) // 25))
            selected = db.execute(
                "SELECT e.id,e.ts,e.source,e.kind,e.detail,EXISTS (SELECT 1 FROM reviews r WHERE r.id=e.id),"
                "EXISTS (SELECT 1 FROM known k WHERE k.key=e.source || ':' || e.kind || ':' || e.detail) "
                "FROM events e WHERE "
                + where
                + " ORDER BY e.ts DESC,e.rowid DESC LIMIT 25 OFFSET ?",
                [*params, page * 25],
            )
            items = [
                dict(
                    time=iso(ts),
                    source=name,
                    kind=kind,
                    detail=detail,
                    **(
                        dict(id=uid, handled=bool(handled), known=bool(is_known))
                        if view == "records"
                        else {}
                    ),
                )
                for uid, ts, name, kind, detail, handled, is_known in selected
            ]
        elif view == "sysMuted":
            rows = [
                dict(source=name, expires=iso(end) if end else None)
                for name, end in sorted(muted.items())
                if search in name
            ]
        elif view == "integrations":
            rows = [
                dict(
                    source=name,
                    detail=s,
                    since=iso(outages[name]) if name in outages else None,
                    seconds=max(0, int(now - outages[name]))
                    if name in outages
                    else None,
                    recoveries=recoveries.get(name, 0),
                    muted=name in muted,
                )
                for name, s in sorted(
                    states.items(), key=lambda x: (x[1] not in ISSUES, x[0])
                )
                if search in name
                and (
                    status == "all"
                    or s == status
                    or (status == "attention" and s in ISSUES)
                )
            ]
        else:
            if view == "incidents" and status == "known":
                for key in sorted(known - groups.keys()):
                    if not valid_group(key):
                        continue
                    name, kind, detail = key.split(":")
                    groups[key] = dict(
                        source=name,
                        key=key,
                        kind=kind,
                        detail=detail,
                        count=0,
                        acknowledged=0,
                        unreviewed=0,
                        known=True,
                    )
            rows = [
                r
                for k, r in groups.items()
                if search in k.lower()
                and (
                    status == "all"
                    or status == r["kind"]
                    or (status == "errorGroups" and r["kind"] in ("error", "critical"))
                    or (status == "known" and r["known"])
                    or (status == "unknownGroup" and not r["known"])
                    or (status == "newGroup" and r.get("fresh"))
                    or (status == "repeatGroup" and r["count"] > 1)
                )
            ]
            if view == "overview":
                rows = sorted(
                    (r for r in rows if r["kind"] != "warning"),
                    key=lambda r: -r["count"],
                )[:5]
        if view not in ("records", "timeline"):
            total = len(rows)
            page = min(q.get("page", 0), max(0, (total - 1) // 25))
            items = rows[page * 25 : page * 25 + 25]
        return dict(
            view=view,
            generated_at=iso(now),
            summary=(
                {"attention": totals["attention"]}
                if compact and view != "incidents"
                else totals
            ),
            **(
                {"review_counts": review_counts}
                if view in ("overview", "incidents")
                else {}
            ),
            trend=dict(
                bucket_seconds=step, buckets=[] if compact else list(buckets.values())
            ),
            items=items,
            total=total,
            page=page,
            page_size=25,
            live=bool(states),
            warnings_enabled=warnings_enabled(self.options),
            **({"review": review} if review is not None else {}),
            ready_at=iso(self.ready_at) if now < self.ready_at else None,
        )


def is_error(record: logging.LogRecord) -> bool:
    return record.levelno >= logging.ERROR and record.name.startswith(
        ("homeassistant.", "custom_components.")
    )


def is_warning(record: logging.LogRecord) -> bool:
    return (
        logging.WARNING <= record.levelno < logging.ERROR
        and record.name.startswith(("homeassistant.", "custom_components."))
        and not routine_warning(record)
    )
