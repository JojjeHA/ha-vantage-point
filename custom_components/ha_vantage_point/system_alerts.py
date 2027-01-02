"""Local System Monitor review state and opt-in notification summaries."""

from collections import defaultdict, deque

DEFAULTS = {
    "sys_enabled": False,
    "sys_issues": True,
    "sys_recovery": True,
    "sys_errors": True,
    "sys_count": 5,
    "sys_window": 10,
    "sys_delay": 5,
    "sys_cooldown": 30,
}
BOUNDS = {
    "sys_count": (1, 500),
    "sys_window": (1, 1440),
    "sys_delay": (0, 60),
    "sys_cooldown": (1, 1440),
}


def settings(options):
    result = DEFAULTS.copy()
    for k in result:
        v = options.get(k)
        if k in BOUNDS:
            low, high = BOUNDS[k]
            if type(v) is int and low <= v <= high:
                result[k] = v
        elif type(v) is bool:
            result[k] = v
    return result


def domain(source):
    return source.split(".", 1)[1] if source.startswith(("ha.", "custom.")) else source


def prepare(db, now):
    for sql in (
        "CREATE TABLE IF NOT EXISTS muted(domain TEXT PRIMARY KEY, expires REAL)",
        "CREATE TABLE IF NOT EXISTS reviews(id TEXT PRIMARY KEY)",
        "CREATE TABLE IF NOT EXISTS outages(domain TEXT PRIMARY KEY, since REAL, reported INTEGER)",
        "CREATE TABLE IF NOT EXISTS resolved(domain TEXT PRIMARY KEY, ts REAL)",
        "CREATE TABLE IF NOT EXISTS eligible(id TEXT PRIMARY KEY)",
        "CREATE TABLE IF NOT EXISTS delivery(last REAL)",
    ):
        db.execute(sql)

    db.execute("DELETE FROM resolved WHERE ts<?", (now - 86400,))


def review(db, q, now):
    if op := q.get("operation"):
        key = q["key"]
        if op in ("mute", "restore"):
            if op == "restore":
                db.execute("DELETE FROM muted WHERE domain=?", (key,))
            else:
                days = q["duration"]
                db.execute(
                    "INSERT OR REPLACE INTO muted VALUES(?,?)",
                    (key, now + days * 86400 if days else None),
                )
                db.execute("DELETE FROM resolved WHERE domain=?", (key,))
                db.execute("UPDATE outages SET reported=0 WHERE domain=?", (key,))
                db.execute(
                    "DELETE FROM eligible WHERE id IN (SELECT id FROM events WHERE source IN (?,?))",
                    ("ha." + key, "custom." + key),
                )
        elif op == "ack_group":
            # The dashboard validates the exact group key and period. Update
            # every matching retained occurrence, not just the visible page.
            # Both changes run in the same history transaction.
            scope = "source=? AND kind=? AND detail=? AND ts BETWEEN ? AND ?"
            params = (*key.split(":"), now - q["days"] * 86400, now)
            acknowledged = db.execute(
                "INSERT OR IGNORE INTO reviews SELECT id FROM events WHERE " + scope,
                params,
            ).rowcount
            db.execute(
                "DELETE FROM eligible WHERE id IN (SELECT id FROM events WHERE "
                + scope
                + ")",
                params,
            )
            return {"key": key, "acknowledged": acknowledged, "saved": True}
        elif op == "ack":
            db.execute(
                "INSERT OR IGNORE INTO reviews SELECT id FROM events WHERE id=? AND kind IN ('warning','error','critical')",
                (key,),
            )
            db.execute("DELETE FROM eligible WHERE id=?", (key,))
        else:
            db.execute("DELETE FROM reviews WHERE id=?", (key,))
            if op == "delete":
                db.execute(
                    "DELETE FROM events WHERE id=? AND kind IN ('warning','error','critical')",
                    (key,),
                )
                db.execute("DELETE FROM eligible WHERE id=?", (key,))


def track(db, name, state, now, opts):
    if state in ("recovered", "untracked"):
        if state == "recovered" and opts["sys_enabled"] and opts["sys_recovery"]:
            db.execute(
                "INSERT OR REPLACE INTO resolved SELECT domain,? FROM outages WHERE domain=? AND reported=1",
                (now, name),
            )
        db.execute("DELETE FROM outages WHERE domain=?", (name,))
    else:
        db.execute("DELETE FROM resolved WHERE domain=?", (name,))
        db.execute("INSERT OR IGNORE INTO outages VALUES(?,?,0)", (name, now))


def collect(db, batch, now, opts, ready_at):
    # Eligibility is separate from history. Muted or startup logs cannot trigger later.
    db.execute("DELETE FROM reviews WHERE id NOT IN (SELECT id FROM events)")
    if not opts["sys_enabled"] or not opts["sys_issues"]:
        db.execute("DELETE FROM resolved")
        db.execute("UPDATE outages SET reported=0 WHERE reported=1")
    if not opts["sys_enabled"] or not opts["sys_errors"]:
        db.execute("DELETE FROM eligible")
        return
    muted = dict(db.execute("SELECT domain,expires FROM muted"))
    db.executemany(
        "INSERT OR IGNORE INTO eligible SELECT id FROM events WHERE id=? "
        "AND NOT EXISTS (SELECT 1 FROM reviews WHERE reviews.id=events.id)",
        [
            (key,)
            for key, ts, kind, source, _ in batch
            if kind in ("error", "critical")
            and ts >= ready_at
            and (
                domain(source) not in muted
                or (muted[domain(source)] is not None and ts >= muted[domain(source)])
            )
            and source != "custom.ha_vantage_point"
        ],
    )
    db.execute(
        "DELETE FROM eligible WHERE id NOT IN (SELECT id FROM events WHERE ts>=?)",
        (now - 86400,),
    )


def reserve(db, now, opts, ready_at, states):
    """Reserve one bounded digest in the history transaction, once per cooldown."""
    if not opts["sys_enabled"] or now < ready_at:
        return None
    last = db.execute("SELECT last FROM delivery").fetchone()
    if last and 0 <= now - last[0] < 60 * opts["sys_cooldown"]:
        return None
    muted = dict(db.execute("SELECT domain,expires FROM muted"))
    problems = []
    if opts["sys_issues"] and states is not None:
        for name, state in db.execute(
            "SELECT domain,state FROM outages JOIN issues ON domain=source WHERE reported=0 ORDER BY domain"
        ):
            if states.get(name) == state and name not in muted:
                problems.append((name, state))
    recovered = [
        name
        for (name,) in db.execute("SELECT domain FROM resolved ORDER BY domain")
        if name not in muted
        and opts["sys_recovery"]
        and states
        and states.get(name) == "loaded"
    ]
    db.execute("DELETE FROM resolved")
    errors = {}
    if opts["sys_errors"]:
        windows = defaultdict(deque)
        for ts, source, kind in db.execute(
            "SELECT ts,source,kind FROM eligible JOIN events USING(id) WHERE ts<=? AND kind IN ('error','critical') ORDER BY ts",
            (now,),
        ):
            if domain(source) in muted:
                continue
            window = windows[source]
            while window and ts - window[0] > opts["sys_window"] * 60:
                window.popleft()
            window.append(ts)
            if kind == "critical" or len(window) >= opts["sys_count"]:
                errors[source] = max(errors.get(source, 0), len(window))
    if not (problems or recovered or errors):
        return None
    db.executemany(
        "UPDATE outages SET reported=1 WHERE domain=?",
        [(name,) for name, _ in problems],
    )
    if errors:
        db.execute("CREATE TEMP TABLE consumed(source TEXT PRIMARY KEY)")
        db.executemany(
            "INSERT INTO consumed VALUES(?)", [(source,) for source in errors]
        )
        db.execute(
            "DELETE FROM eligible WHERE id IN (SELECT id FROM events WHERE source IN (SELECT source FROM consumed))"
        )
    db.execute("DELETE FROM delivery")
    db.execute("INSERT INTO delivery VALUES(?)", (now,))
    return problems, recovered, errors


class SystemAlerts:
    def __init__(self, options, delivery, clock):
        self.opts = settings(options)
        self.delivery = delivery
        self.clock = clock
        self.task = None
        self.status = "ready"

    def blocked(self):
        s = self.delivery.settings
        if not self.opts["sys_enabled"]:
            return "disabled"
        if not (s.persistent or s.notify_entity or s.notify_action):
            return "no_target"
        if s.is_quiet(self.clock()):
            return "quiet"
        return None

    async def dispatch(self, digest):
        try:
            self.status = await self.send(digest)
        except Exception:
            self.status = "failed"

    async def send(self, digest=None, severity="medium"):
        if blocked := self.blocked():
            return blocked
        lang = self.delivery.settings.language
        sv = (self.delivery.hass.config.language if lang == "auto" else lang) == "sv"
        title = "HA Vantage Point · System Monitor"
        text = (
            "Testnotis från System Monitor."
            if sv
            else "Test notification from System Monitor."
        )
        if digest:
            problems, recovered, errors = digest
            severity = "high" if problems or errors else "medium"
            lines = []
            for label, values in [
                (
                    "Kräver åtgärd" if sv else "Needs attention",
                    [f"{name} ({state})" for name, state in problems],
                ),
                (
                    "Felgräns eller kritiskt fel"
                    if sv
                    else "Threshold or critical error",
                    [f"{source} (×{count})" for source, count in errors.items()],
                ),
                ("Inläst igen" if sv else "Loaded again", recovered),
            ]:
                if values:
                    lines.append(
                        label
                        + ": "
                        + ", ".join(values[:4])
                        + (f" (+{len(values) - 4})" if len(values) > 4 else "")
                    )
            text = "\n".join(lines)
        result = await self.delivery._send(
            title,
            text,
            severity,
            True,
            test=digest is None,
            notification_id="ha_vantage_point_system_monitor",
        )
        if not result:
            return "no_target"
        if all(result.values()):
            return "accepted" if "notify" in result else "persistent_only"
        return "partial" if any(result.values()) else "failed"
