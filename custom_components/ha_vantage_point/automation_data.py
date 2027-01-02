"""Bounded local automation observations. No raw action data, traces or log messages."""

import re
import sqlite3
from collections import OrderedDict, deque
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

from . import automation_totals as totals
from .private_storage import private_database
from .pruning import storage

DB_NAME = "ha_vantage_point_automations.db"
DAY = 86400
LIMIT = 100000
QUEUE = 4096
VIEWS = ("activity", "inventory", "findings", "inactivity", "exceptions")
TYPES = ("all", "error", "burst", "conflict")
ID = re.compile(r"automation\.[a-z0-9_]{1,250}")
TARGET = re.compile(
    r"(light|switch|fan|input_boolean|automation|cover|humidifier|siren|media_player)\.[a-z0-9_]{1,250}"
)
COMMANDS = {
    "turn_on": "on",
    "turn_off": "off",
    "open_cover": "open",
    "close_cover": "close",
}
OPPOSITE = {"on": "off", "off": "on", "open": "close", "close": "open"}


def utc(ts):
    return datetime.fromtimestamp(ts, UTC).isoformat() if ts is not None else None


def error_entity(record):
    """Match only the outer automation execution error, not every nested action."""
    if not (
        record.name == "homeassistant.components.automation"
        or record.name.startswith("homeassistant.components.automation.")
    ) or not isinstance(record.msg, str):
        return None
    if not isinstance(record.args, tuple) or not record.args:
        return None
    if not record.msg.startswith(
        ("Error while executing automation %s", "While executing automation %s")
    ):
        return None
    entity = record.args[0]
    return entity if isinstance(entity, str) and ID.fullmatch(entity) else None


def bounded(mapping, key, value):
    mapping[key] = value
    mapping.move_to_end(key)
    if len(mapping) > QUEUE:
        mapping.popitem(last=False)


class Activity:
    """All mutations run on HA's event loop."""

    def __init__(self, options):
        def setting(key, default, low, high):
            v = options.get(key, default)
            return v if type(v) is int and low <= v <= high else default

        self.threshold = setting("automation_burst", 10, 3, 100)
        self.window = setting("automation_conflict", 30, 1, 300)
        self.excluded = set(options.get("automation_excluded", []) or [])
        self.pending = deque(maxlen=QUEUE)
        self.dropped = 0
        self.contexts = OrderedDict()
        self.targets = OrderedDict()
        self.recent = OrderedDict()
        self.resets = set()
        self.rules = {}

    def setting_for(self, entity, feature, ts, default):
        rule = self.rules.get((entity, feature))
        if rule and (rule[1] is None or rule[1] > ts):
            return rule[0]
        return default

    def add(self, ts, entity, kind, other=None, target=None, detail=None):
        if len(self.pending) == QUEUE:
            self.dropped += 1
        self.pending.append((uuid4().hex, ts, entity, kind, other, target, detail))

    def forget(self, entity):
        self.recent.pop(entity, None)
        for cache in (self.contexts, self.targets):
            for key, value in list(cache.items()):
                if value[0] == entity:
                    del cache[key]

    def start(self, entity, context, ts):
        if (
            not isinstance(entity, str)
            or not ID.fullmatch(entity)
            or entity in self.excluded
        ):
            return
        self.add(ts, entity, "start")
        self.resets.add(entity)
        if context:
            bounded(self.contexts, context, (entity, ts))
        threshold = self.setting_for(entity, "burst", ts, self.threshold)
        if not threshold:
            return
        times, last = self.recent.get(entity, (deque(maxlen=threshold), None))
        if times.maxlen != threshold:
            times, last = deque(maxlen=threshold), None
        times.append(ts)
        if (
            len(times) == threshold
            and ts - times[0] <= 60
            and (last is None or ts - last >= 60)
        ):
            self.add(ts, entity, "burst", detail=str(threshold))
            last = ts
        bounded(self.recent, entity, (times, last))

    def command(self, context, domain, service, targets, ts):
        if context not in self.contexts or service not in COMMANDS:
            return
        entity, started = self.contexts[context]
        if not 0 <= ts - started <= 3600:
            return
        if isinstance(targets, str):
            targets = [targets]
        if not isinstance(targets, (list, tuple)):
            return
        action = COMMANDS[service]
        for target in targets[:100]:
            if not isinstance(target, str) or not TARGET.fullmatch(target):
                continue
            if domain not in ("homeassistant", target.partition(".")[0]):
                continue
            prev = self.targets.get(target)
            if prev:
                owner, prior, stamp = prev
                if (
                    owner != entity
                    and OPPOSITE[prior] == action
                    and self.setting_for(entity, "conflict", ts, self.window) > 0
                    and self.setting_for(owner, "conflict", stamp, self.window) > 0
                    and self.setting_for(owner, "conflict", ts, self.window) > 0
                    and 0
                    <= ts - stamp
                    <= self.setting_for(entity, "conflict", ts, self.window)
                ):
                    self.add(
                        ts,
                        entity,
                        "conflict",
                        owner,
                        target,
                        f"{prior} → {action} · {ts - stamp:.1f} s",
                    )
            bounded(self.targets, target, (entity, action, ts))


MUTED = """EXISTS (SELECT 1 FROM rules r WHERE r.feature=activity.kind
                        AND r.value=0 AND (r.expires IS NULL OR r.expires>?)
                        AND (r.entity=activity.entity OR
                            (activity.kind='conflict' AND r.entity=activity.other)))"""


def review_counts(db, start, now):
    """Classify retained details once; count distinct participants in SQLite."""
    result = {
        key: {
            status: {"count": 0, "automations": 0}
            for status in ("open", "ignored", "handled")
        }
        for key in ("errors", "bursts", "conflicts")
    }
    # Keep memory proportional to the grouped results, not the number of conflict
    # pairs. Most installations have no active suppressions or acknowledgements.
    muted = db.execute(
        "SELECT 1 FROM rules WHERE value=0 AND (expires IS NULL OR expires>?) LIMIT 1",
        (now,),
    ).fetchone()
    ack = db.execute("SELECT 1 FROM acknowledged LIMIT 1").fetchone()
    cases, params = [], []
    if muted:
        cases.append(f"WHEN {MUTED} THEN 'ignored'")
        params.append(now)
    if ack:
        cases.append("WHEN id IN (SELECT id FROM acknowledged) THEN 'handled'")
    status = "CASE " + " ".join(cases) + " ELSE 'open' END" if cases else "'open'"
    rows = db.execute(
        f"""WITH classified AS MATERIALIZED (
                SELECT kind,entity,other,{status} AS status
                FROM activity WHERE kind!='start' AND ts BETWEEN ? AND ?
            ), counts AS (
                SELECT kind,status,count(*) AS n FROM classified GROUP BY 1,2
            ), participants AS (
                SELECT kind,status,entity FROM classified
                UNION SELECT kind,status,other FROM classified
                WHERE kind='conflict' AND other IS NOT NULL AND other!=''
            ), unique_counts AS (
                SELECT kind,status,count(*) AS n FROM participants GROUP BY 1,2
            )
            SELECT counts.kind,counts.status,counts.n,unique_counts.n
            FROM counts JOIN unique_counts USING(kind,status)""",
        [*params, start, now],
    )
    for kind, entity_status, count, entities in rows:
        result[kind + "s"][entity_status] = {"count": count, "automations": entities}
    return result


class AutomationHistory:
    def __init__(self, path, options=None):
        self.options = options
        self.path = Path(path)
        self.previous = None
        self.previous_enabled = set()
        self.notice_kinds = set()
        self.notice_excluded = set()

    def write(self, rows, enabled, resets, now):
        private_database(self.path)
        elapsed = now - self.previous if self.previous is not None else 0
        if not 0 <= elapsed <= 120:
            elapsed = 0
        with closing(sqlite3.connect(self.path, timeout=3)) as db, db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS activity(id TEXT PRIMARY KEY, ts REAL, entity TEXT, kind TEXT, other TEXT, target TEXT, detail TEXT)"
            )
            db.execute("CREATE INDEX IF NOT EXISTS act_time ON activity(ts)")
            db.execute(
                "CREATE TABLE IF NOT EXISTS coverage(entity TEXT PRIMARY KEY, seconds REAL, last_start REAL, touched REAL)"
            )
            db.execute(
                "CREATE TABLE IF NOT EXISTS limits(id INTEGER PRIMARY KEY, trimmed REAL)"
            )
            db.execute(
                """CREATE TABLE IF NOT EXISTS rules(entity TEXT, feature TEXT, value INTEGER, expires REAL, PRIMARY KEY(entity,feature))"""
            )
            db.execute("DELETE FROM rules WHERE expires<=?", (now,))
            db.execute("CREATE TABLE IF NOT EXISTS acknowledged(id TEXT PRIMARY KEY)")
            db.execute("""CREATE TRIGGER IF NOT EXISTS drop_ack AFTER DELETE ON activity
                BEGIN DELETE FROM acknowledged WHERE id=OLD.id; END""")
            db.execute(
                "CREATE TABLE IF NOT EXISTS notices(id TEXT PRIMARY KEY, entity TEXT, kind TEXT, ts REAL)"
            )
            db.execute(
                "CREATE TABLE IF NOT EXISTS delivery(id INTEGER PRIMARY KEY, last REAL)"
            )
            db.execute("""CREATE TRIGGER IF NOT EXISTS forget_notice AFTER DELETE ON activity
                BEGIN DELETE FROM notices WHERE id=OLD.id; END""")
            db.execute("""CREATE TRIGGER IF NOT EXISTS cancel_notice AFTER INSERT ON acknowledged
                BEGIN DELETE FROM notices WHERE id=NEW.id; END""")
            totals.prepare(db)
            if self.notice_kinds:
                db.executemany(
                    """INSERT OR IGNORE INTO notices SELECT ?,?,?,?
                        WHERE NOT EXISTS (SELECT 1 FROM activity WHERE id=?)""",
                    [
                        (r[0], r[2], r[3], r[1], r[0])
                        for r in rows
                        if r[3] in self.notice_kinds
                    ],
                )
                db.execute("DELETE FROM notices WHERE ts<?", (now - DAY,))
                db.executemany(
                    "DELETE FROM notices WHERE kind=?",
                    [
                        (k,)
                        for k in {"error", "burst", "conflict", "idle30", "idle90"}
                        - self.notice_kinds
                    ],
                )
            else:
                db.execute("DELETE FROM notices")
            db.executemany("INSERT OR IGNORE INTO activity VALUES(?,?,?,?,?,?,?)", rows)
            totals.prune(db, self.options, now, LIMIT)
            last = {r[2]: r[1] for r in rows if r[3] == "start"}
            old = {
                key: secs
                for key, secs in db.execute("SELECT entity,seconds FROM coverage")
            }
            for key in (self.previous_enabled | resets) - enabled:
                if old.get(key):
                    db.execute("UPDATE coverage SET seconds=0 WHERE entity=?", (key,))
            for key in enabled | last.keys():
                value = 0
                if (
                    key in enabled
                    and key in old
                    and key not in resets
                    and key not in last
                ):
                    value = old[key] + (elapsed if key in self.previous_enabled else 0)
                for days in (30, 90):
                    kind = f"idle{days}"
                    if (
                        kind in self.notice_kinds
                        and old.get(key, 0) < days * DAY <= value
                    ):
                        db.execute(
                            """INSERT INTO notices SELECT ?,?,?,? WHERE NOT EXISTS
                            (SELECT 1 FROM rules WHERE entity=? AND feature='inactivity')""",
                            (uuid4().hex, key, kind, now, key),
                        )
                db.execute(
                    """INSERT INTO coverage VALUES(?,?,?,?) ON CONFLICT(entity)
                  DO UPDATE SET seconds=excluded.seconds,last_start=COALESCE(excluded.last_start,coverage.last_start),touched=excluded.touched""",
                    (key, value, last.get(key), now),
                )
            db.execute("DELETE FROM coverage WHERE touched<?", (now - 90 * DAY,))
            if self.notice_kinds:
                db.execute("""DELETE FROM notices WHERE kind IN ('idle30','idle90') AND NOT EXISTS
                  (SELECT 1 FROM coverage c WHERE c.entity=notices.entity AND c.seconds>=CASE notices.kind WHEN 'idle30' THEN 2592000 ELSE 7776000 END)""")
            active = {
                (k, f): (v, e) for k, f, v, e in db.execute("SELECT * FROM rules")
            }
        self.previous = now
        self.previous_enabled = enabled
        return active

    def reserve_digest(self, now, cooldown):
        """Reserve once before sending. No replay of historical dashboard rows."""
        with closing(sqlite3.connect(self.path, timeout=3)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            last = db.execute("SELECT last FROM delivery WHERE id=1").fetchone()
            if last and 0 <= now - last[0] < cooldown * 60:
                return None
            batch = {}
            for key, kind, other, count in db.execute(
                """SELECT n.entity,n.kind,a.other,count(*) FROM notices n
                LEFT JOIN activity a ON a.id=n.id WHERE n.ts>=? GROUP BY n.entity,n.kind,a.other""",
                (now - DAY,),
            ):
                if (
                    kind not in self.notice_kinds
                    or key in self.notice_excluded
                    or other in self.notice_excluded
                ):
                    continue
                batch[kind] = batch.get(kind, 0) + count
            db.execute("DELETE FROM notices")
            if batch:
                db.execute("INSERT OR REPLACE INTO delivery VALUES(1,?)", (now,))
            return batch or None

    def change_rule(self, entity, feature, value, duration, now):
        bounds = {
            "burst": (3, 100),
            "conflict": (1, 300),
            "error": (0, 0),
            "inactivity": (0, 0),
        }
        if (
            not ID.fullmatch(entity)
            or feature not in bounds
            or duration not in (0, 1, 7, 30)
        ):
            raise ValueError("Invalid rule")
        low, high = bounds[feature]
        if type(value) is not int or (
            value not in (-1, 0) and not low <= value <= high
        ):
            raise ValueError("Invalid limit")
        expires = now + duration * DAY if duration else None
        with closing(sqlite3.connect(self.path, timeout=3)) as db, db:
            if value == -1:
                db.execute(
                    "DELETE FROM rules WHERE entity=? AND feature=?", (entity, feature)
                )
            else:
                db.execute(
                    "INSERT OR REPLACE INTO rules VALUES(?,?,?,?)",
                    (entity, feature, value, expires),
                )
            if value == 0:
                if feature == "inactivity":
                    db.execute(
                        "DELETE FROM notices WHERE entity=? AND kind IN ('idle30','idle90')",
                        (entity,),
                    )
                else:
                    db.execute(
                        "DELETE FROM notices WHERE entity=? AND kind=?",
                        (entity, feature),
                    )
                    if feature == "conflict":
                        db.execute(
                            "DELETE FROM notices WHERE id IN (SELECT id FROM activity WHERE other=?)",
                            (entity,),
                        )
        return value, expires

    def manage(self, action, key):
        """Called only under the monitor lock after a successful flush."""
        with closing(sqlite3.connect(self.path, timeout=3)) as db, db:
            if action == "clear" and ID.fullmatch(key):
                db.execute("DELETE FROM daily WHERE entity=? OR peer=?", (key, key))
                count = db.execute(
                    "DELETE FROM activity WHERE entity=? OR other=?", (key, key)
                ).rowcount
                db.execute("DELETE FROM notices WHERE entity=?", (key,))
                db.execute("DELETE FROM coverage WHERE entity=?", (key,))
                return count
            if action == "delete":
                totals.forget_finding(db, key)
                # Existing delete triggers also drop acknowledgements and unsent notices.
                return db.execute(
                    "DELETE FROM activity WHERE id=? AND kind IN ('error','burst','conflict')",
                    (key,),
                ).rowcount
            if action == "ack":
                return db.execute(
                    """INSERT OR IGNORE INTO acknowledged
                       SELECT id FROM activity WHERE id=? AND kind!='start'""",
                    (key,),
                ).rowcount
            if action == "reopen":
                return db.execute(
                    "DELETE FROM acknowledged WHERE id=?", (key,)
                ).rowcount
            raise ValueError("Invalid history operation")

    def report(self, inventory, query, now):
        days = query["days"]
        view = query["view"]
        term = query.get("search", "").strip().casefold()
        kind = query.get("kind", "all")
        if view not in VIEWS or days not in (1, 7, 30, 90, 365) or kind not in TYPES:
            raise ValueError("Invalid automation view")
        start = (int(now // DAY) - 364) * DAY if days == 365 else now - days * DAY
        step = 3600 if days == 1 else 86400 if days <= 30 else 7 * DAY
        origin = int(start // step) * step
        buckets = [
            {"time_utc": utc(i), "starts": 0, "errors": 0}
            for i in range(origin, int(now) + 1, step)
        ]
        with closing(sqlite3.connect(self.path, timeout=3)) as db, db:
            db.row_factory = sqlite3.Row
            db.execute("BEGIN")
            rules = {}
            for key, feature, value, end in db.execute(
                "SELECT * FROM rules WHERE expires IS NULL OR expires>? ORDER BY entity,feature",
                (now,),
            ):
                rules.setdefault(key, {})[feature] = dict(
                    value=value, expires=utc(end) if end else None
                )
            coverage = {r["entity"]: r for r in db.execute("SELECT * FROM coverage")}
            compact = query.get("compact", False) and view not in (
                "activity",
                "inventory",
            )
            counts, peers = (
                ({}, set())
                if compact
                else totals.statistics(
                    db,
                    start,
                    now,
                    origin,
                    step,
                    buckets,
                    days == 365,
                    include_peers=view == "activity",
                )
            )
            trimmed = db.execute(
                "SELECT trimmed FROM limits WHERE trimmed>=?", (start,)
            ).fetchone()
            if view == "findings":
                trimmed = (
                    days > storage(self.options, "findings")[0]
                    or db.execute(
                        "SELECT trimmed FROM limits WHERE id=2 AND trimmed>=?", (start,)
                    ).fetchone()
                )
            elif days == 365:
                trimmed = False
            elif days > min(
                storage(self.options, k)[0] for k in ("automation", "findings")
            ):
                trimmed = True
            items = []
            for key, (name, state) in inventory.items():
                c = coverage.get(key)
                stats = counts.get(key)
                observed = int(c["seconds"] // DAY) if c and state == "on" else 0
                items.append(
                    dict(
                        entity=key,
                        name=name,
                        state=state,
                        observed=observed,
                        idle_enabled="inactivity" not in rules.get(key, {}),
                        last=utc(c["last_start"]) if c else None,
                        **{
                            k: stats[k] if stats else 0
                            for k in ("starts", "errors", "bursts", "conflicts")
                        },
                    )
                )
            summary = {
                k: sum(r[k] for r in counts.values())
                for k in ("starts", "errors", "bursts", "conflicts")
            }
            if compact:
                summary.clear()
            if view == "activity":
                summary["review_counts"] = review_counts(db, start, now)
                # Totals count events. The subtitle counts distinct participants
                # across the entire period, including historical entity IDs.
                unique = {
                    k: sum(r[k] > 0 for r in counts.values())
                    for k in ("starts", "errors", "bursts")
                }
                participants = {key for key, r in counts.items() if r["conflicts"]}
                participants.update(peers)
                summary["unique_automations"] = {
                    **unique,
                    "conflicts": len(participants),
                }
            summary.update(
                total=len(items),
                enabled=sum(r["state"] == "on" for r in items),
                idle30=sum(r["idle_enabled"] and r["observed"] >= 30 for r in items),
                idle90=sum(r["idle_enabled"] and r["observed"] >= 90 for r in items),
            )
            page = query.get("page", 0)
            if view == "exceptions":
                items = [
                    dict(entity=k, name=inventory.get(k, (k,))[0], feature=f, **rule)
                    for k, features in rules.items()
                    for f, rule in features.items()
                    if term in (k + " " + inventory.get(k, ("",))[0]).casefold()
                ]
                total = len(items)
                page = min(page, max(0, (total - 1) // 25))
                items = items[page * 25 : page * 25 + 25]
            elif view == "findings":
                clauses = ["ts BETWEEN ? AND ?", "kind!='start'"]
                params = [start, now]
                status = query.get("review", "all")
                if status in ("open", "ignored"):
                    # Resolve active suppressions before grouping and paging. A custom
                    # threshold is still monitored. Either side can mute a conflict.
                    clauses.append(("NOT " if status == "open" else "") + MUTED)
                    params.append(now)
                if status in ("open", "handled"):
                    clauses.append(
                        "id "
                        + ("NOT " if status == "open" else "")
                        + "IN (SELECT id FROM acknowledged)"
                    )
                if kind != "all":
                    clauses.append("kind=?")
                    params.append(kind)
                if term:
                    db.create_function(
                        "matches",
                        1,
                        lambda key: int(
                            bool(key)
                            and term
                            in (key + " " + inventory.get(key, ("",))[0]).casefold()
                        ),
                    )
                    clauses.append(
                        "(matches(entity) OR matches(other) OR matches(target))"
                    )
                where = " AND ".join(clauses)
                handled = "id IN (SELECT id FROM acknowledged)"
                direction = "CASE WHEN kind='conflict' THEN substr(detail,1,instr(detail,'·')-1) ELSE detail END"
                base = f"SELECT *,rowid AS seq,{handled} AS handled FROM activity WHERE {where}"
                if query.get("grouped", False):
                    # Aggregate without ranking every finding twice. Only look up the
                    # newest full record (including its original detail) for visible groups.
                    group_sql = f"""SELECT entity,kind,other,target,{handled} AS handled,
                        {direction} AS direction,count(*) AS occurrences,min(ts) AS first_ts,
                        max(ts) AS latest,count(*) OVER () AS total_groups
                        FROM activity WHERE {where} GROUP BY 1,2,3,4,5,6
                        ORDER BY latest DESC,entity,kind,other,target,handled,direction"""
                    groups = db.execute(
                        group_sql + " LIMIT 25 OFFSET ?", [*params, page * 25]
                    ).fetchall()
                    if not groups and page:
                        total = db.execute(
                            f"SELECT count(*) FROM (SELECT 1 FROM activity WHERE {where} "
                            f"GROUP BY entity,kind,other,target,{handled},{direction})",
                            params,
                        ).fetchone()[0]
                        page = max(0, (total - 1) // 25)
                        groups = db.execute(
                            group_sql + " LIMIT 25 OFFSET ?", [*params, page * 25]
                        ).fetchall()
                    total = groups[0]["total_groups"] if groups else 0
                    rows = []
                    for group in groups:
                        row = db.execute(
                            f"""SELECT *,rowid AS seq,{handled} AS handled FROM activity
                                WHERE {where} AND ts=? AND entity IS ? AND kind IS ?
                                AND other IS ? AND target IS ? AND ({handled}) IS ?
                                AND ({direction}) IS ?
                                ORDER BY rowid DESC LIMIT 1""",
                            [
                                *params,
                                *[
                                    group[k]
                                    for k in (
                                        "latest",
                                        "entity",
                                        "kind",
                                        "other",
                                        "target",
                                        "handled",
                                        "direction",
                                    )
                                ],
                            ],
                        ).fetchone()
                        rows.append(
                            dict(
                                row,
                                occurrences=group["occurrences"],
                                first_ts=group["first_ts"],
                            )
                        )
                else:
                    total = db.execute(
                        f"SELECT count(*) FROM activity WHERE {where}", params
                    ).fetchone()[0]
                    page = min(page, max(0, (total - 1) // 25))
                    rows = db.execute(
                        base + " ORDER BY ts DESC,seq DESC LIMIT 25 OFFSET ?",
                        [*params, page * 25],
                    )
                items = []
                for row in rows:
                    r = dict(row)
                    r.pop("seq")
                    r.pop("position", None)
                    r["first"] = utc(r.pop("first_ts", r["ts"]))
                    r["time"] = utc(r.pop("ts"))
                    for key in ("entity", "other"):
                        r[key + "_name"] = inventory.get(r[key], (r[key],))[0]
                    items.append(r)
            else:
                items = [
                    r
                    for r in items
                    if term in (r["name"] + " " + r["entity"]).casefold()
                ]
                if view == "inactivity":
                    items = [
                        r
                        for r in items
                        if r["idle_enabled"] and r["observed"] >= query.get("idle", 30)
                    ]
                if view == "activity":
                    items = [r for r in items if r["starts"]]
                order = (
                    "observed" if view == "inactivity" else query.get("order", "starts")
                )
                items.sort(
                    key=lambda r: (
                        -r[order] if order != "name" else 0,
                        r["name"].casefold(),
                        r["entity"],
                    )
                )
                total = len(items)
                page = min(page, max(0, (total - 1) // 25))
                items = (
                    items[page * 25 : page * 25 + 25]
                    if view != "activity"
                    else items[:6]
                )
        return dict(
            view=view,
            rules={
                key: rules[key]
                for r in items
                for key in (r["entity"], r.get("other"))
                if key in rules
            },
            generated_at=utc(now),
            summary=summary,
            items=items,
            page=page,
            page_size=25,
            total=total,
            trimmed=bool(trimmed),
            trend={"bucket_seconds": step, "buckets": [] if compact else buckets},
        )

    def remove(self):
        for suffix in ("", "-journal", "-wal", "-shm"):
            Path(str(self.path) + suffix).unlink(missing_ok=True)
