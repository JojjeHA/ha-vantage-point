"""Local system history and config entry state observations."""

import logging
import re
import sqlite3
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

from . import system_alerts as alerts
from .pruning import record_pruning, storage

DB_NAME = "ha_vantage_point_system.sqlite"
LIMIT = 50000
ISSUES = ("reauth", "setup_error", "migration_error", "failed_unload", "setup_retry")
DOMAIN_RE = re.compile(r"[a-z][a-z0-9_]{0,62}")
VIEWS = ("overview", "incidents", "integrations", "timeline", "records", "sysMuted")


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
    category = "other"
    if isinstance(record.exc_info, tuple) and len(record.exc_info) >= 2:
        exc = record.exc_info[1]
        if isinstance(exc, TimeoutError):
            category = "timeout"
        elif isinstance(exc, ConnectionError):
            category = "connection"
        elif isinstance(exc, PermissionError):
            category = "permission"
        elif isinstance(exc, OSError):
            category = "osError"
        elif isinstance(exc, (TypeError, ValueError, KeyError)):
            category = "invalidData"
    if category == "other" and type(record.msg) is str:
        # Only examine bounded template text and primitive interpolation arguments.
        text = record.msg[:1024].lower()
        if type(record.args) is tuple:
            text += (
                " "
                + " ".join(
                    str(x)[:128]
                    for x in record.args[:4]
                    if type(x) is str or (type(x) is int and 100 <= x <= 599)
                ).lower()
            )
        for label, pattern in (
            ("rateLimit", r"\b429\b|too many requests|rate.limit|quota exceeded"),
            (
                "authentication",
                r"\b(?:401|403)\b|forbidden|unauthori[sz]ed|authentication failed|invalid (?:token|credentials)|reauth|expired token",
            ),
            ("timeout", r"timeout|timed out|time out"),
            (
                "connection",
                r"connect(?:ion|ing)? (?:failed|refused|reset|error)|cannot connect|unable to connect|network is unreachable|name resolution|dns error|failed to connect",
            ),
            ("apiFailure", r"api error|bad gateway|service unavailable|\b50[0234]\b"),
        ):
            if re.search(pattern, text):
                category = label
                break
    return event(
        record.created,
        "critical" if record.levelno >= logging.CRITICAL else "error",
        source,
        category,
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
            cap = db.execute(
                "DELETE FROM events WHERE rowid IN (SELECT rowid FROM events ORDER BY ts DESC,rowid DESC LIMIT -1 OFFSET ?)",
                (limit,),
            )
            record_pruning(db, age.rowcount, cap.rowcount)
            alerts.collect(db, batch, now, self.opts, self.ready_at)
            db.execute("DELETE FROM muted WHERE expires<=?", (now,))
            if query is None:
                if notify:
                    return alerts.reserve(db, now, self.opts, self.ready_at, states)
                return None
            alerts.review(db, query, now)
            return self.report(db, states or {}, now, query)

    def report(self, db, states, now, q):
        days = q["days"]
        since = now - days * 86400
        step = 3600 if days == 1 else 86400
        buckets = {
            x: {"time_utc": iso(x * step), "failures": 0, "bans": 0}
            for x in range(int(since // step), int(now // step) + 1)
        }
        groups = {}
        totals = {
            "error": 0,
            "critical": 0,
            "attention": sum(s in ISSUES for s in states.values()),
        }
        earlier = {
            f"{name}:{kind}:{detail}"
            for name, kind, detail in db.execute(
                "SELECT DISTINCT source,kind,detail FROM events WHERE ts<? AND kind IN ('error','critical')",
                (since,),
            )
        }
        muted = dict(db.execute("SELECT domain,expires FROM muted"))
        outages = dict(db.execute("SELECT domain,since FROM outages"))
        recoveries = dict(
            db.execute(
                "SELECT source,count(*) FROM events WHERE kind='state' AND detail='recovered' AND ts BETWEEN ? AND ? GROUP BY source",
                (since, now),
            )
        )
        reviewed = {r[0] for r in db.execute("SELECT id FROM reviews")}
        records = []
        timeline = []
        search = q.get("search", "").strip().lower()
        view = q["view"]
        for uid, ts, kind, name, detail in db.execute(
            "SELECT id,ts,kind,source,detail FROM events WHERE ts BETWEEN ? AND ? ORDER BY ts DESC,rowid DESC",
            (since, now),
        ):
            if kind not in ("error", "critical"):
                if view == "timeline" and search in (name + " " + detail).lower():
                    timeline.append((ts, name, detail, kind))
                continue
            key = f"{name}:{kind}:{detail}"
            if view == "records" and search in key.lower():
                flag = q.get("filter", "all")
                if (
                    flag == "all"
                    or flag == kind
                    or (flag == "handled" and uid in reviewed)
                    or (flag == "open" and uid not in reviewed)
                ):
                    records.append((uid, ts, name, kind, detail))
            if key not in groups:
                groups[key] = dict(
                    source=name,
                    key=key,
                    kind=kind,
                    detail=detail,
                    last=iso(ts),
                    count=0,
                )
            group = groups[key]
            group["count"] += 1
            group["first_ts"] = ts
            totals[kind] += 1
            buckets[int(ts // step)]["bans" if kind == "critical" else "failures"] += 1
        if key := q.get("mark"):
            if q.get("known"):
                if key in groups:
                    db.execute("INSERT OR IGNORE INTO known VALUES(?)", (key,))
            else:
                db.execute("DELETE FROM known WHERE key=?", (key,))
        known = {r[0] for r in db.execute("SELECT key FROM known")}
        totals["groups"] = len(groups)
        for key, row in groups.items():
            row["fresh"] = key not in earlier
            row["known"] = key in known
            first = row.pop("first_ts")
            row["first"] = iso(first)
        status = q.get("filter", "all")
        if view == "records":
            rows = records
        elif view == "sysMuted":
            rows = [
                dict(source=name, expires=iso(end) if end else None)
                for name, end in sorted(muted.items())
                if search in name
            ]
        elif view == "timeline":
            rows = [
                dict(time=iso(ts), source=name, detail=detail, kind=kind)
                for ts, name, detail, kind in timeline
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
                    name, kind, detail = key.split(":")
                    groups[key] = dict(
                        source=name,
                        key=key,
                        kind=kind,
                        detail=detail,
                        count=0,
                        known=True,
                    )
            rows = [
                r
                for k, r in groups.items()
                if search in k
                and (
                    status == "all"
                    or status == r["kind"]
                    or (status == "known" and r["known"])
                    or (status == "unknownGroup" and not r["known"])
                    or (status == "newGroup" and r.get("fresh"))
                    or (status == "repeatGroup" and r["count"] > 1)
                )
            ]
            if view == "overview":
                rows = sorted(rows, key=lambda r: -r["count"])[:5]
        page = min(q.get("page", 0), max(0, (len(rows) - 1) // 25))
        items = rows[page * 25 : page * 25 + 25]
        if view == "records":
            items = [
                dict(
                    id=uid,
                    time=iso(ts),
                    source=name,
                    kind=kind,
                    detail=detail,
                    handled=uid in reviewed,
                )
                for uid, ts, name, kind, detail in items
            ]
        return dict(
            view=view,
            generated_at=iso(now),
            summary=totals,
            trend=dict(bucket_seconds=step, buckets=list(buckets.values())),
            items=items,
            total=len(rows),
            page=page,
            page_size=25,
            live=bool(states),
            ready_at=iso(self.ready_at) if now < self.ready_at else None,
        )


def is_error(record: logging.LogRecord) -> bool:
    return record.levelno >= logging.ERROR and record.name.startswith(
        ("homeassistant.", "custom_components.")
    )
