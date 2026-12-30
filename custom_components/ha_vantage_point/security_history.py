"""Bounded local SQLite history. All methods run in an executor, not the HA loop."""

import os
import sqlite3
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path
from time import time

RETENTION_DAYS = 90
MAX_EVENTS = 50_000
QUEUE_LIMIT = 2048
REPORT_LIMIT = 200
DB_NAME = "ha_vantage_point_security.db"


def _utc(value):
    return datetime.fromtimestamp(value, UTC).isoformat()


class SecurityHistory:
    def __init__(self, path, *, max_events=MAX_EVENTS, retention_days=RETENTION_DAYS):
        self.path = Path(path)
        self.max_events = max_events
        self.retention_days = retention_days

    def _connect(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        try:
            fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            pass
        else:
            os.close(fd)
        db = sqlite3.connect(self.path, timeout=5)
        db.row_factory = sqlite3.Row
        return db

    @staticmethod
    def _schema(db):
        # FULL auto-vacuum returns freed pages to the filesystem on commit.
        db.execute("PRAGMA auto_vacuum = FULL")
        db.execute("""
            CREATE TABLE IF NOT EXISTS events (
                id TEXT PRIMARY KEY,
                ts REAL NOT NULL,
                kind TEXT NOT NULL,
                ip TEXT NOT NULL,
                scope TEXT NOT NULL,
                path TEXT,
                client TEXT,
                suspected_probe INTEGER NOT NULL
            )
        """)
        db.execute("CREATE INDEX IF NOT EXISTS events_ts ON events(ts)")
        db.execute("CREATE INDEX IF NOT EXISTS events_ip_ts ON events(ip, ts)")

    def write(self, records, now=None):
        """Atomically append, expire and cap records; return fresh statistics."""
        now = time() if now is None else now
        with closing(self._connect()) as db, db:
            self._schema(db)
            db.executemany(
                """
                INSERT OR IGNORE INTO events
                (id, ts, kind, ip, scope, path, client, suspected_probe)
                VALUES (:id, :ts, :kind, :ip, :scope, :path, :client, :suspected_probe)
                """,
                records,
            )
            db.execute(
                "DELETE FROM events WHERE ts < ?", (now - self.retention_days * 86400,)
            )
            db.execute(
                """DELETE FROM events WHERE id IN (
                    SELECT id FROM events ORDER BY ts DESC, id DESC LIMIT -1 OFFSET ?
                )""",
                (self.max_events,),
            )
            return self._stats(db, now)

    @staticmethod
    def _stats(db, now):
        failures, external, probes = db.execute(
            """SELECT COUNT(*),
                      COUNT(DISTINCT CASE WHEN scope='external' THEN ip END),
                      COALESCE(SUM(suspected_probe),0)
               FROM events WHERE kind='auth_failure' AND ts >= ? AND ts <= ?""",
            (now - 86400, now),
        ).fetchone()
        repeated = db.execute(
            """SELECT COUNT(*) FROM (
                   SELECT ip FROM events WHERE kind='auth_failure'
                   AND ts >= ? AND ts <= ? GROUP BY ip HAVING COUNT(*) >= 5
               )""",
            (now - 600, now),
        ).fetchone()[0]
        return {
            "security_failures_24h": failures,
            "security_external_sources_24h": external,
            "security_probes_24h": probes,
            "security_repeat_sources_10m": repeated,
        }

    def report(self, days=7, limit=50, ip=None, now=None):
        """Return bounded event details, source groups and UTC daily statistics."""
        now = time() if now is None else now
        if not 1 <= days <= RETENTION_DAYS or not 1 <= limit <= REPORT_LIMIT:
            raise ValueError("Invalid history range")
        where = "ts >= ? AND ts <= ?"
        params = [now - days * 86400, now]
        if ip is not None:
            where += " AND ip = ?"
            params.append(ip)
        with closing(self._connect()) as db:
            totals = dict(
                db.execute(
                    f"""SELECT COUNT(*) AS events, COUNT(DISTINCT ip) AS sources,
                    COUNT(CASE WHEN kind='auth_failure' THEN 1 END) AS failures,
                    COUNT(CASE WHEN kind='ban' THEN 1 END) AS bans
                    FROM events WHERE {where}""",
                    params,
                ).fetchone()
            )
            events = []
            for row in db.execute(
                f"""SELECT ts, kind, ip, scope, path, client, suspected_probe
                   FROM events WHERE {where} ORDER BY ts DESC, id DESC LIMIT ?""",
                [*params, limit],
            ):
                item = dict(row)
                item["time_utc"] = _utc(item.pop("ts"))
                item["suspected_probe"] = bool(item["suspected_probe"])
                events.append(item)
            sources = []
            for row in db.execute(
                f"""SELECT ip, scope, COUNT(*) AS events,
                       COUNT(CASE WHEN kind='auth_failure' THEN 1 END) AS failures,
                       COUNT(CASE WHEN kind='ban' THEN 1 END) AS bans,
                       MIN(ts) AS first_seen, MAX(ts) AS last_seen
                   FROM events WHERE {where} GROUP BY ip, scope
                   ORDER BY failures DESC, last_seen DESC, ip LIMIT ?""",
                [*params, limit],
            ):
                item = dict(row)
                item["first_seen"] = _utc(item["first_seen"])
                item["last_seen"] = _utc(item["last_seen"])
                sources.append(item)
            daily = [
                dict(row)
                for row in db.execute(
                    f"""SELECT date(ts, 'unixepoch') AS day_utc,
                        COUNT(CASE WHEN kind='auth_failure' THEN 1 END) AS failures,
                        COUNT(CASE WHEN kind='ban' THEN 1 END) AS bans
                        FROM events WHERE {where} GROUP BY day_utc ORDER BY day_utc""",
                    params,
                )
            ]
        return {
            "days": days,
            "limit": limit,
            "filter_ip": ip,
            "totals": totals,
            "events": events,
            "sources": sources,
            "daily": daily,
            "events_truncated": totals["events"] > len(events),
            "sources_truncated": totals["sources"] > len(sources),
        }

    def remove(self):
        """Delete the history and any SQLite sidecars after closing all writers."""
        for suffix in ("", "-journal", "-wal", "-shm"):
            Path(str(self.path) + suffix).unlink(missing_ok=True)
