"""Read-only, bounded administrator views over Cerberus Core."""

import json
import sqlite3
from contextlib import closing
from itertools import groupby
from time import time

from .cerberus import DAY, LEVELS, stamp

VIEWS = ("overview", "modules", "incidents", "storage", "timeline", "diagnostics")
PAGE = 25


def episodes(rows):
    """Scan newest first. A missing flag at the next check ends an episode."""
    pending = {}
    newer = None
    for ts, raw in rows:
        flags = json.loads(raw)
        for key in sorted(pending.keys() - flags.keys()):
            yield pending.pop(key)
        for key, level in flags.items():
            item = pending.setdefault(
                key, dict(check=key, last=stamp(ts), cleared=stamp(newer), peak=0)
            )
            item["first"] = ts
            item["peak"] = max(item["peak"], level)
        newer = ts
    yield from pending.values()


def history(path, view, days, page, now):
    start = now - days * DAY
    with closing(
        sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=1)
    ) as db:
        if view == "incidents":
            # Ignore repeated samples with identical flags, keeping both edges.
            rows = db.execute(
                """WITH windowed AS (
              SELECT ts,flags,lag(flags) OVER w AS prev,lead(flags) OVER w AS following
              FROM samples WHERE ts BETWEEN ? AND ? WINDOW w AS (ORDER BY ts))
              SELECT ts,flags FROM windowed WHERE flags IS NOT prev OR flags IS NOT following ORDER BY ts DESC""",
                (start, now),
            )
            items = []
            total = 0
            for item in episodes(rows):
                if total // PAGE == page:
                    items.append(
                        {
                            **item,
                            "first": stamp(item["first"]),
                            "peak": LEVELS[item["peak"]],
                        }
                    )
                total += 1
            return dict(items=items, total=total, page=page, page_size=PAGE)
        step = 3600 if days == 1 else DAY
        rows = db.execute(
            """SELECT ts,flags,gap,dropped,failed,kind FROM samples
            WHERE ts BETWEEN ? AND ? ORDER BY ts DESC""",
            (start, now),
        )
        items = []
        for bucket, group in groupby(rows, lambda row: int(row[0] // step)):
            peak = count = gaps = dropped = failed = starts = 0
            for _, raw, gap, loss, errors, kind in group:
                peak = max(peak, max(json.loads(raw).values(), default=0))
                count += 1
                gaps += gap > 0
                dropped += loss
                failed += errors
                starts += kind == "start"
            items.append(
                dict(
                    time=stamp(bucket * step),
                    peak=LEVELS[peak],
                    samples=count,
                    gaps=gaps,
                    dropped=dropped,
                    failed=failed,
                    starts=starts,
                )
            )
        return dict(items=items, step=step)


async def dashboard(hass, watch, msg):
    now = time()
    view = msg["view"]
    data = dict(view=view, generated_at=stamp(now))
    if view in ("timeline", "incidents"):
        try:
            data.update(
                await hass.async_add_executor_job(
                    history, watch.history.path, view, msg["days"], msg["page"], now
                )
            )
        except (
            sqlite3.Error,
            OSError,
            ValueError,
            TypeError,
            IndexError,
            AttributeError,
        ):
            data.update(history_unavailable=True, items=[])
    status, modules, flags = watch.snapshot()
    values = dict(watch.values)
    checked = values.pop("last_check", None)
    data.update(
        status={
            **values,
            **status,
            "health": status["health"] if watch.started else "unknown",
        },
        last_check=checked.isoformat() if checked else None,
        modules=modules if watch.started else dict.fromkeys(modules, "unknown"),
        checks={key: LEVELS[value] for key, value in flags.items()},
        beats=watch.attributes("last_check")["last_success_utc"],
    )
    if view == "overview":
        alerts = watch.runtime.wd_alerts
        data["notification_status"] = alerts.blocked() or alerts.status
        if not alerts.blocked() and now < watch.ready_at:
            data["ready_at"] = stamp(watch.ready_at)
    if view == "incidents":
        data["reviews"] = {
            k: dict(
                token=v.get("id"), ack=bool(v.get("ack")), since=stamp(v.get("since"))
            )
            for k, v in watch.reviews.items()
            if k in flags and v.get("id")
        }
        data["muted"] = {
            k: dict(token=v["mute_id"], until=stamp(v["until"]))
            for k, v in watch.reviews.items()
            if v.get("until", 0) > now
        }
    if view in ("modules", "diagnostics"):
        runtime = watch.runtime
        data["writers"] = (
            {
                "security": not runtime.history_failed,
                "automation": runtime.automations.healthy,
                "system": not runtime.system_failed,
                "cerberus": "cerberus.storage" not in flags,
            }
            if checked
            else dict.fromkeys(modules, None)
        )
        if "cerberus.storage" in flags:
            data["writers"]["cerberus"] = False
    if view == "storage":
        data["databases"] = watch.report
    if view == "diagnostics":
        data.update(
            queues=watch.depth, ip_intelligence=watch.runtime.intelligence.status
        )
    return data
