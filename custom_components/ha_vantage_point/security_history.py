"""Bounded local SQLite history. All methods run in an executor, not the HA loop."""

import json
import os
import sqlite3
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path
from time import time

from .dashboard_data import query_dashboard
from .ip_intelligence import (
    CACHE_SECONDS,
    LOOKBACK_SECONDS,
    MAX_CACHE,
    profile_view,
    utc_day,
)
from .pruning import record_pruning
from .security_alerts import MAX_ALERTS, assess, decide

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
        db.execute("""
            CREATE TABLE IF NOT EXISTS ip_profiles (
                ip TEXT PRIMARY KEY,
                checked_at REAL NOT NULL,
                profile TEXT NOT NULL
            )
        """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS intel_budget (
                id INTEGER PRIMARY KEY CHECK(id=1),
                day INTEGER NOT NULL,
                used INTEGER NOT NULL,
                pause_until REAL NOT NULL
            )
        """)
        db.execute("INSERT OR IGNORE INTO intel_budget VALUES (1, 0, 0, 0)")
        db.execute("""
            CREATE TABLE IF NOT EXISTS alert_state (
                id INTEGER PRIMARY KEY CHECK(id=1),
                policy TEXT NOT NULL,
                active_id TEXT,
                last_attempt REAL,
                last_rank INTEGER NOT NULL,
                pending TEXT,
                pending_at REAL NOT NULL,
                pending_id TEXT
            )
        """)
        db.execute(
            "INSERT OR IGNORE INTO alert_state VALUES (1, '', NULL, NULL, 0, NULL, 0, NULL)"
        )
        db.execute("""
            CREATE TABLE IF NOT EXISTS alert_log (
                id TEXT PRIMARY KEY,
                ts REAL NOT NULL,
                payload TEXT NOT NULL,
                outcome TEXT NOT NULL,
                channels TEXT
            )
        """)
        db.execute("CREATE INDEX IF NOT EXISTS alert_log_ts ON alert_log(ts)")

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
            age = db.execute(
                "DELETE FROM events WHERE ts < ?", (now - self.retention_days * 86400,)
            )
            cap = db.execute(
                """DELETE FROM events WHERE id IN (
                    SELECT id FROM events ORDER BY ts DESC, id DESC LIMIT -1 OFFSET ?
                )""",
                (self.max_events,),
            )
            record_pruning(db, age.rowcount, cap.rowcount)
            self._prune_profiles(db, now)
            self._prune_alerts(db, now)
            return self._stats(db, now)

    def _prune_profiles(self, db, now):
        """Keep only profiles with retained observations, within the row and age caps."""
        db.execute(
            """DELETE FROM ip_profiles WHERE checked_at < ? OR NOT EXISTS (
                   SELECT 1 FROM events WHERE events.ip = ip_profiles.ip
               )""",
            (now - self.retention_days * 86400,),
        )
        db.execute(
            """DELETE FROM ip_profiles WHERE ip IN (
                   SELECT ip FROM ip_profiles ORDER BY checked_at DESC, ip LIMIT -1 OFFSET ?
               )""",
            (MAX_CACHE,),
        )

    @staticmethod
    def _intel_snapshot(db, now):
        day, used, pause_until = db.execute(
            "SELECT day, used, pause_until FROM intel_budget WHERE id=1"
        ).fetchone()
        return {
            "requests_today": used if day == utc_day(now) else 0,
            "pause_until": pause_until,
            "cached_profiles": db.execute(
                "SELECT COUNT(*) FROM ip_profiles"
            ).fetchone()[0],
        }

    def intel_snapshot(self, now):
        with closing(self._connect()) as db:
            return self._intel_snapshot(db, now)

    def intel_candidates(self, now, limit):
        """Recent external sources with no profile or a stale profile and new activity."""
        with closing(self._connect()) as db:
            return [
                row[0]
                for row in db.execute(
                    """SELECT e.ip FROM events AS e LEFT JOIN ip_profiles AS p ON e.ip=p.ip
                       WHERE e.scope='external' AND e.ts BETWEEN ? AND ?
                       GROUP BY e.ip
                       HAVING p.checked_at IS NULL
                           OR (p.checked_at<=? AND MAX(e.ts)>p.checked_at)
                       ORDER BY MAX(e.ts) DESC, e.ip LIMIT ?""",
                    (now - LOOKBACK_SECONDS, now, now - CACHE_SECONDS, limit),
                )
            ]

    def intel_reserve(self, now, daily_limit):
        """Consume budget before a network call; failed requests count as well."""
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            stats = self._intel_snapshot(db, now)
            if stats["pause_until"] > now:
                return dict(stats, reason="provider_limit")
            if stats["requests_today"] >= daily_limit:
                return dict(stats, reason="local_limit")
            db.execute(
                "UPDATE intel_budget SET day=?, used=? WHERE id=1",
                (utc_day(now), stats["requests_today"] + 1),
            )
            return dict(self._intel_snapshot(db, now), reason="reserved")

    def intel_pause(self, until):
        with closing(self._connect()) as db, db:
            db.execute(
                "UPDATE intel_budget SET pause_until=MAX(pause_until, ?) WHERE id=1",
                (until,),
            )

    def intel_save(self, ip, now, profile, pause_until=0):
        with closing(self._connect()) as db, db:
            db.execute(
                """INSERT INTO ip_profiles (ip, checked_at, profile) VALUES (?, ?, ?)
                   ON CONFLICT(ip) DO UPDATE SET checked_at=excluded.checked_at, profile=excluded.profile""",
                (ip, now, json.dumps(profile, ensure_ascii=True)),
            )
            if pause_until:
                db.execute(
                    "UPDATE intel_budget SET pause_until=MAX(pause_until, ?) WHERE id=1",
                    (pause_until,),
                )
            self._prune_profiles(db, now)

    def _prune_alerts(self, db, now):
        db.execute(
            "DELETE FROM alert_log WHERE ts < ?", (now - self.retention_days * 86400,)
        )
        db.execute(
            """DELETE FROM alert_log WHERE id IN (
                SELECT id FROM alert_log ORDER BY ts DESC, id DESC LIMIT -1 OFFSET ?
            )""",
            (MAX_ALERTS,),
        )

    def alert_evaluate(self, settings, quiet, now):
        """Read recent evidence and atomically reserve a grouped alert if due."""
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            rows = db.execute(
                """SELECT e.ip, e.scope,
                   COUNT(CASE WHEN e.kind='auth_failure' THEN 1 END) AS failures_15m,
                   COUNT(CASE WHEN e.kind='auth_failure' AND e.ts>=? THEN 1 END) AS failures_10m,
                   COUNT(CASE WHEN e.kind='auth_failure' AND e.ts>=? THEN 1 END) AS failures_5m,
                   COUNT(CASE WHEN e.kind='auth_failure' AND e.suspected_probe=1 THEN 1 END) AS probes_15m,
                   COUNT(CASE WHEN e.kind='ban' THEN 1 END) AS bans_15m,
                   p.checked_at, p.profile
                   FROM events AS e LEFT JOIN ip_profiles AS p ON e.ip=p.ip
                   WHERE e.ts BETWEEN ? AND ? GROUP BY e.ip, e.scope""",
                (now - 600, now - 300, now - 900, now),
            )
            assessment = assess(rows, settings, now)
            state = dict(db.execute("SELECT * FROM alert_state WHERE id=1").fetchone())
            if state["pending"] is not None:
                try:
                    state["pending"] = json.loads(state["pending"])
                except (ValueError, TypeError):
                    state.update(pending=None, pending_at=0, pending_id=None)
            state, status, alert = decide(state, assessment, settings, quiet, now)
            state["pending"] = (
                json.dumps(state["pending"]) if state["pending"] is not None else None
            )
            db.execute(
                """UPDATE alert_state SET policy=:policy, active_id=:active_id,
                    last_attempt=:last_attempt, last_rank=:last_rank, pending=:pending,
                    pending_at=:pending_at, pending_id=:pending_id WHERE id=1""",
                state,
            )
            if alert:
                db.execute(
                    "INSERT INTO alert_log (id, ts, payload, outcome) VALUES (?, ?, ?, 'reserved')",
                    (alert["id"], now, json.dumps(alert)),
                )
            self._prune_alerts(db, now)
            count = db.execute(
                "SELECT COUNT(*) FROM alert_log WHERE ts BETWEEN ? AND ?",
                (now - 86400, now),
            ).fetchone()[0]
            last = db.execute(
                "SELECT outcome FROM alert_log ORDER BY ts DESC, id DESC LIMIT 1"
            ).fetchone()
            return {
                "assessment": assessment,
                "status": status,
                "alert": alert,
                "attempts_24h": count,
                "last_outcome": last[0] if last else None,
            }

    def alert_finish(self, alert_id, outcome, channels):
        with closing(self._connect()) as db, db:
            db.execute(
                "UPDATE alert_log SET outcome=?, channels=? WHERE id=?",
                (outcome, json.dumps(channels), alert_id),
            )

    @staticmethod
    def _alert_report(db, days, limit, now):
        result = []
        for row in db.execute(
            """SELECT payload, outcome, channels FROM alert_log WHERE ts BETWEEN ? AND ?
               ORDER BY ts DESC, id DESC LIMIT ?""",
            (now - days * 86400, now, limit),
        ):
            try:
                entry = json.loads(row["payload"])
                entry["outcome"] = row["outcome"]
                entry["channels"] = (
                    json.loads(row["channels"]) if row["channels"] else None
                )
                result.append(entry)
            except (ValueError, TypeError):
                continue
        return result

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
                cached = db.execute(
                    "SELECT checked_at, profile FROM ip_profiles WHERE ip=?",
                    (item["ip"],),
                ).fetchone()
                item["intelligence"] = profile_view(
                    item["ip"],
                    cached[0] if cached else None,
                    cached[1] if cached else None,
                    now,
                )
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
            alerts = self._alert_report(db, days, limit, now)
        return {
            "alert_history": alerts,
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

    def dashboard(self, query, now=None):
        """Read a bounded dashboard view using one consistent database transaction."""
        now = time() if now is None else now
        with closing(self._connect()) as db, db:
            db.execute("BEGIN")
            return query_dashboard(db, now=now, **query)

    def remove(self):
        """Delete the history and any SQLite sidecars after closing all writers."""
        for suffix in ("", "-journal", "-wal", "-shm"):
            Path(str(self.path) + suffix).unlink(missing_ok=True)
