"""Read-only live probes and disposable incident simulations."""

import sqlite3
from contextlib import closing

from . import cerberus_alerts as alerts
from .cerberus import DATABASES, LEVELS, assessment, health, rank

ACTIONS = (
    "warning",
    "critical",
    "ack",
    "reopen",
    "mute",
    "resume",
    "expire",
    "recover",
)


def simulate(actions):
    """Replay a bounded scenario in memory using the production review logic."""
    key = "system.write"
    now = 100000
    flags = {}
    opts = {**alerts.DEFAULTS, "wd_enabled": True}
    log = []
    row = {}
    with closing(sqlite3.connect(":memory:")) as db:
        for action in actions:
            now += 1
            if action in ("warning", "critical"):
                flags[key] = LEVELS.index(action)
            elif action == "recover":
                flags.clear()
            elif action == "expire":
                now += 3600
            elif action in ("ack", "reopen", "mute", "resume"):
                token = row.get("mute_id" if action == "resume" else "id")
                if not token:
                    raise ValueError
                alerts.change_in_db(db, key, token, action, 1, now)
            else:
                raise ValueError
            states, batch = alerts.update(db, flags, now, opts, True)
            row = states.get(key, {})
            log.append(
                dict(
                    action=action,
                    health=health(flags)[0]["health"],
                    ack=bool(row.get("ack")),
                    muted=bool(row.get("until")),
                    notice=("recovered" if batch[0][1] == 0 else LEVELS[batch[0][1]])
                    if batch
                    else None,
                )
            )
    return log


def probes(folder):
    results = {}
    for module, (filename, table, _) in DATABASES.items():
        try:
            uri = (folder / filename).resolve().as_uri() + "?mode=ro"
            with closing(sqlite3.connect(uri, uri=True, timeout=0.25)) as db:
                db.execute("PRAGMA query_only=ON")
                db.execute(
                    f"SELECT ts FROM {table} ORDER BY ts DESC LIMIT 1"
                ).fetchone()
                if module == "automation":
                    db.execute("SELECT n FROM daily LIMIT 1").fetchone()
                if module == "cerberus":
                    db.execute("SELECT code FROM wd_review LIMIT 1").fetchone()
            results[module] = True
        except (OSError, sqlite3.Error):
            results[module] = False
    results["heartbeat"] = [rank(n) for n in (119, 120, 300, 600)] == [0, 1, 2, 3]
    results["capacity"] = [assessment(n, 7, 90, 14)[1] for n in (25, 10, 5)] == [
        0,
        1,
        2,
    ]
    try:
        log = simulate(
            ["warning", "ack", "reopen", "mute", "critical", "resume", "recover"]
        )
        results["review"] = (
            log[1]["ack"]
            and not log[2]["ack"]
            and log[4]["muted"]
            and not log[5]["muted"]
        )
        results["routing"] = [r["notice"] for r in log] == [
            "warning",
            None,
            None,
            None,
            None,
            "critical",
            "recovered",
        ]
    except (sqlite3.Error, ValueError, KeyError, IndexError):
        results["review"] = results["routing"] = False
    return results
