"""Transactional UTC rollups for automation history."""

from .pruning import record_pruning, storage

DAY = 86400


def prepare(db):
    """Backfill before pruning, atomically with the first update."""
    if not db.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='daily'"
    ).fetchone():
        db.execute("""CREATE TABLE daily(day INTEGER,entity TEXT,kind TEXT,peer TEXT,n INTEGER,
            PRIMARY KEY(day,entity,kind,peer)) WITHOUT ROWID""")
        db.execute("""INSERT INTO daily
            SELECT CAST(ts/86400 AS INTEGER),entity,kind,coalesce(other,''),count(*)
            FROM activity GROUP BY 1,2,3,4""")
    db.execute("""CREATE TRIGGER IF NOT EXISTS count_activity AFTER INSERT ON activity
        BEGIN INSERT INTO daily VALUES(CAST(NEW.ts/86400 AS INTEGER),NEW.entity,NEW.kind,coalesce(NEW.other,''),1)
        ON CONFLICT(day,entity,kind,peer) DO UPDATE SET n=n+1; END""")
    db.execute(
        "CREATE INDEX IF NOT EXISTS starts_time ON activity(ts) WHERE kind='start'"
    )
    db.execute(
        "CREATE INDEX IF NOT EXISTS findings_time ON activity(ts) WHERE kind!='start'"
    )


def forget_finding(db, key):
    db.execute(
        """UPDATE daily SET n=n-1 WHERE (day,entity,kind,peer)=(
        SELECT CAST(ts/86400 AS INTEGER),entity,kind,coalesce(other,'')
        FROM activity WHERE id=? AND kind!='start')""",
        (key,),
    )
    db.execute("DELETE FROM daily WHERE n=0")


def prune(db, options, now, limit):
    db.execute("DELETE FROM daily WHERE day<?", (int(now // DAY) - 364,))
    for module, condition, idx in (
        ("automation", "kind='start'", 1),
        ("findings", "kind!='start'", 2),
    ):
        days, rows = storage(options, module, limit if idx == 1 else None)
        age = db.execute(
            f"DELETE FROM activity WHERE {condition} AND ts<?", (now - days * DAY,)
        ).rowcount
        cutoff = db.execute(
            f"SELECT ts,rowid FROM activity WHERE {condition} ORDER BY ts DESC,rowid DESC LIMIT 1 OFFSET ?",
            (rows,),
        ).fetchone()
        cap = 0
        if cutoff:
            cap = db.execute(
                f"DELETE FROM activity WHERE {condition} AND (ts,rowid)<=(?,?)", cutoff
            ).rowcount
            db.execute("INSERT OR REPLACE INTO limits VALUES(?,?)", (idx, cutoff[0]))
        if idx == 1:
            record_pruning(db, age, cap)
        else:
            db.execute(
                "CREATE TABLE IF NOT EXISTS finding_pruning(id INTEGER PRIMARY KEY,age INTEGER,cap INTEGER)"
            )
            db.execute("INSERT OR IGNORE INTO finding_pruning VALUES(1,0,0)")
            if age or cap:
                db.execute("UPDATE finding_pruning SET age=age+?,cap=cap+?", (age, cap))


def statistics(db, start, now, origin, step, buckets, annual, *, include_peers=True):
    """Use complete UTC dates once. Use raw detail for the rolling partial dates."""
    first = int(start // DAY)
    last = int(now // DAY)
    if annual:
        lo, hi = first, last + 1
    else:
        lo, hi = first + int(start % DAY != 0 or step < DAY), last
    sql = """SELECT day*86400 AS ts, entity,kind,peer,n FROM daily WHERE day>=? AND day<?"""
    params = [lo, hi]
    if not annual:
        # Disjoint ranges let SQLite use the time index even on large histories.
        for left, right, op in [(start, lo * DAY, "<"), (hi * DAY, now, "<=")]:
            sql += f""" UNION ALL SELECT ts,entity,kind,other,1 FROM activity
                WHERE ts>=? AND ts{op}?"""
            params.extend((left, right))
    counts = {}
    peers = set()
    keys = {
        "start": "starts",
        "error": "errors",
        "burst": "bursts",
        "conflict": "conflicts",
    }
    for bucket, entity, kind, n in db.execute(
        f"""SELECT CAST((ts-?)/? AS INTEGER),entity,kind,sum(n)
        FROM ({sql}) GROUP BY 1,2,3""",
        [origin, step, *params],
    ):
        if entity not in counts:
            counts[entity] = dict.fromkeys(keys.values(), 0)
        counts[entity][keys[kind]] += n
        if kind in ("start", "error"):
            buckets[bucket][keys[kind]] += n
    if include_peers:
        peers = {
            row[0]
            for row in db.execute(
                f"SELECT DISTINCT peer FROM ({sql}) WHERE kind='conflict' AND peer IS NOT NULL AND peer!=''",
                params,
            )
        }
    return counts, peers
