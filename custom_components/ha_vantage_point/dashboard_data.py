"""Read-only, bounded dashboard queries over the local security database."""

import json
from datetime import UTC, datetime

from .ip_intelligence import profile_view
from .pruning import MAX_PAGE, PAGE_SIZE

VIEWS = ("overview", "events", "sources", "alerts", "profile")
SCOPES = ("all", "external", "local", "unknown")
KINDS = ("all", "auth_failure", "ban", "probe")
SEVERITIES = ("all", "medium", "high", "critical")
SORTS = ("failures", "recent")


def _utc(value):
    return datetime.fromtimestamp(value, UTC).isoformat()


def _where(start, now, scope="all", kind="all", search="", ip=None):
    clauses = ["e.ts BETWEEN ? AND ?"]
    params = [start, now]
    if scope != "all":
        clauses.append("e.scope=?")
        params.append(scope)
    if kind == "probe":
        clauses.append("e.kind='auth_failure' AND e.suspected_probe=1")
    elif kind != "all":
        clauses.append("e.kind=?")
        params.append(kind)
    if ip is not None:
        clauses.append("e.ip=?")
        params.append(ip)
    if search:
        # Literal substring, not a SQL expression or LIKE pattern.
        clauses.append("""(
            instr(lower(e.ip), lower(?)) > 0 OR
            instr(lower(COALESCE(e.path,'')), lower(?)) > 0 OR
            instr(lower(COALESCE(e.client,'')), lower(?)) > 0 OR
            instr(lower(COALESCE(p.profile,'')), lower(?)) > 0
        )""")
        params.extend([search] * 4)
    return " AND ".join(clauses), params


_JOIN = " FROM events AS e LEFT JOIN ip_profiles AS p ON e.ip=p.ip "


def _summary(db, where, params):
    return dict(
        db.execute(
            """SELECT COUNT(*) AS events,
            COUNT(CASE WHEN e.kind='auth_failure' THEN 1 END) AS failures,
            COUNT(DISTINCT CASE WHEN e.kind='auth_failure' AND e.scope='external' THEN e.ip END) AS external_sources,
            COUNT(DISTINCT e.ip) AS sources,
            COUNT(CASE WHEN e.kind='ban' THEN 1 END) AS bans,
            COUNT(CASE WHEN e.kind='auth_failure' AND e.suspected_probe=1 THEN 1 END) AS probes"""
            + _JOIN
            + " WHERE "
            + where,
            params,
        ).fetchone()
    )


def _event_rows(db, where, params, limit, offset=0):
    rows = db.execute(
        """SELECT e.ts, e.ip, e.scope, e.kind, e.path, e.client, e.suspected_probe"""
        + _JOIN
        + " WHERE "
        + where
        + " ORDER BY e.ts DESC, e.id DESC LIMIT ? OFFSET ?",
        [*params, limit, offset],
    )
    result = []
    for row in rows:
        event = dict(row)
        event["time_utc"] = _utc(event.pop("ts"))
        event["suspected_probe"] = bool(event["suspected_probe"])
        result.append(event)
    return result


def _source_rows(db, where, params, now, limit, offset=0, sort="failures"):
    order = (
        "last_seen DESC, failures DESC, e.ip"
        if sort == "recent"
        else "failures DESC, last_seen DESC, e.ip"
    )
    rows = db.execute(
        """SELECT e.ip, e.scope, COUNT(*) AS events,
           COUNT(CASE WHEN e.kind='auth_failure' THEN 1 END) AS failures,
           COUNT(CASE WHEN e.kind='ban' THEN 1 END) AS bans,
           COUNT(CASE WHEN e.kind='auth_failure' AND e.suspected_probe=1 THEN 1 END) AS probes,
           MIN(e.ts) AS first_seen, MAX(e.ts) AS last_seen, p.checked_at, p.profile"""
        + _JOIN
        + " WHERE "
        + where
        + " GROUP BY e.ip, e.scope ORDER BY "
        + order
        + " LIMIT ? OFFSET ?",
        [*params, limit, offset],
    )
    result = []
    for row in rows:
        item = dict(row)
        item["first_seen"] = _utc(item["first_seen"])
        item["last_seen"] = _utc(item["last_seen"])
        item["intelligence"] = profile_view(
            item["ip"], item.pop("checked_at"), item.pop("profile"), now
        )
        result.append(item)
    return result


def _trend(db, start, now, days):
    step = 3600 if days == 1 else 86400 if days <= 30 else 7 * 86400
    origin = int(start // step) * step
    length = int((now - origin) // step) + 1
    buckets = [
        {"time_utc": _utc(origin + i * step), "failures": 0, "bans": 0}
        for i in range(length)
    ]
    for row in db.execute(
        """SELECT CAST((ts-?)/? AS INTEGER) AS bucket,
            COUNT(CASE WHEN kind='auth_failure' THEN 1 END) AS failures,
            COUNT(CASE WHEN kind='ban' THEN 1 END) AS bans
            FROM events WHERE ts BETWEEN ? AND ? GROUP BY bucket""",
        (origin, step, start, now),
    ):
        index = row["bucket"]
        if 0 <= index < length:
            buckets[index].update(failures=row["failures"], bans=row["bans"])
    return {"bucket_seconds": step, "buckets": buckets}


def _alerts(db, start, now, severity, page):
    where = "ts BETWEEN ? AND ?"
    params = [start, now]
    if severity != "all":
        where += " AND json_valid(payload) AND json_extract(payload,'$.severity')=?"
        params.append(severity)
    total = db.execute(
        "SELECT COUNT(*) FROM alert_log WHERE " + where, params
    ).fetchone()[0]
    page = min(page, max(0, (total - 1) // PAGE_SIZE))
    rows = db.execute(
        "SELECT payload, outcome, channels FROM alert_log WHERE "
        + where
        + " ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?",
        [*params, PAGE_SIZE, page * PAGE_SIZE],
    )
    items = []
    for row in rows:
        try:
            item = json.loads(row["payload"])
            if not isinstance(item, dict):
                continue
            item["outcome"] = row["outcome"]
            item["channels"] = json.loads(row["channels"]) if row["channels"] else None
            items.append(item)
        except (ValueError, TypeError):
            continue
    return {"items": items, "total": total, "page": page, "page_size": PAGE_SIZE}


def query_dashboard(
    db,
    *,
    days,
    view,
    page=0,
    scope="all",
    kind="all",
    search="",
    severity="all",
    sort="failures",
    ip=None,
    now,
):
    """Return one bounded page. Overview and profile ignore table-only filters."""
    if (
        type(days) is not int
        or not 1 <= days <= 90
        or view not in VIEWS
        or type(page) is not int
        or not 0 <= page <= MAX_PAGE
        or scope not in SCOPES
        or kind not in KINDS
        or severity not in SEVERITIES
        or sort not in SORTS
        or not isinstance(search, str)
        or len(search) > 128
    ):
        raise ValueError("Invalid dashboard query")
    start = now - days * 86400
    result = {"view": view, "days": days, "generated_at": _utc(now)}
    if view == "alerts":
        return {**result, **_alerts(db, start, now, severity, page)}
    if view == "profile":
        if not ip:
            raise ValueError("IP address required")
        where, params = _where(start, now, ip=ip)
        sources = _source_rows(db, where, params, now, 1)
        if not sources:
            return {**result, "source": None, "events": [], "paths": [], "clients": []}
        paths = [
            dict(row)
            for row in db.execute(
                "SELECT e.path AS value, COUNT(*) AS count"
                + _JOIN
                + " WHERE "
                + where
                + " AND e.path IS NOT NULL GROUP BY e.path ORDER BY count DESC,e.path LIMIT 12",
                params,
            )
        ]
        clients = [
            dict(row)
            for row in db.execute(
                "SELECT e.client AS value, COUNT(*) AS count"
                + _JOIN
                + " WHERE "
                + where
                + " AND e.client IS NOT NULL GROUP BY e.client ORDER BY count DESC,e.client LIMIT 12",
                params,
            )
        ]
        return {
            **result,
            "source": sources[0],
            "events": _event_rows(db, where, params, 10),
            "paths": paths,
            "clients": clients,
        }
    if view == "overview":
        where, params = _where(start, now)
        return {
            **result,
            "summary": _summary(db, where, params),
            "trend": _trend(db, start, now, days),
            "events": _event_rows(db, where, params, 6),
            "sources": _source_rows(db, where, params, now, 6),
        }
    where, params = _where(start, now, scope, kind, search.strip())
    summary = _summary(db, where, params)
    total = summary["events"] if view == "events" else summary["sources"]
    page = min(page, max(0, (total - 1) // PAGE_SIZE))
    items = (
        _event_rows(db, where, params, PAGE_SIZE, page * PAGE_SIZE)
        if view == "events"
        else _source_rows(db, where, params, now, PAGE_SIZE, page * PAGE_SIZE, sort)
    )
    return {
        **result,
        "items": items,
        "total": total,
        "page": page,
        "page_size": PAGE_SIZE,
    }
