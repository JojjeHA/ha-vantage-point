"""Per-check review state and opt-in Cerberus notification summaries."""

import json
import sqlite3
from contextlib import closing
from uuid import uuid4

DEFAULTS = {
    "wd_enabled": False,
    "wd_degraded": False,
    "wd_recovery": True,
    "wd_delay": 5,
    "wd_cooldown": 30,
}
BOUNDS = {"wd_delay": (0, 60), "wd_cooldown": (1, 1440)}
MODULES = {
    "automation": "Automation Monitor",
    "security": "Checkpoint Charlie",
    "system": "System Monitor",
    "cerberus": "Cerberus",
}


CHECKS = {
    "write": ("History write failed", "Kunde inte skriva historik"),
    "read": ("History read failed", "Kunde inte läsa historik"),
    "storage": ("Local check failed", "Lokal kontroll misslyckades"),
    "heartbeat": ("Delayed check", "Försenad kontroll"),
    "queue": ("Queue pressure", "Köbelastning"),
    "loss": ("Dropped records", "Förlorade poster"),
    "disk": ("Low disk space", "Litet ledigt diskutrymme"),
    "capacity": ("History capacity", "Historikkapacitet"),
    "findings.capacity": ("Findings capacity", "Kapacitet för automationsfynd"),
    "findings.retention": ("Findings cleanup", "Rensning av automationsfynd"),
    "retention": ("Overdue cleanup", "Försenad rensning"),
    "logging": ("Logging", "Loggning"),
    "gap": ("Monitoring gap", "Övervakningsavbrott"),
    "intelligence": ("IP Intelligence", "IP Intelligence"),
    "listeners": ("Event listeners", "Händelselyssnare"),
    "notify_entity": ("Notification entity", "Notisentitet"),
    "notify_action": ("Notification action", "Notisåtgärd"),
    "no_target": ("Missing destination", "Mottagare saknas"),
    "persistent": ("Persistent notifications", "Beständiga notiser"),
    "alert_task": ("Notification task", "Notisprocess"),
    "lookup_task": ("IP lookup task", "IP-uppslag"),
    "delivery": ("Notification delivery", "Notisleverans"),
}


def save(db, key, state):
    db.execute("INSERT OR REPLACE INTO wd_review VALUES(?,?)", (key, json.dumps(state)))


def update(db, flags, now, opts, ready):
    """Persist review state and reserve each transition before external delivery."""
    db.execute("CREATE TABLE IF NOT EXISTS wd_review(code TEXT PRIMARY KEY,state TEXT)")
    states = {
        key: json.loads(raw)
        for key, raw in db.execute("SELECT code,state FROM wd_review")
    }
    batch = []
    minimum = 1 if opts.get("wd_degraded") else 2
    for key in sorted(flags.keys() | states.keys()):
        row = states.setdefault(key, {})
        before = row.copy()
        level = flags.get(key, 0)
        if row.get("until", 0) <= now:
            row.pop("until", None)
            row.pop("mute_id", None)
        if not opts.get("wd_enabled"):
            row.pop("sent", None)
            row.pop("last", None)
            row.pop("last_level", None)
        if level:
            if "id" not in row:
                row.update(id=uuid4().hex, since=now)
            elif level > row.get("level", 0):
                # Prevent a stale browser from acknowledging a higher severity.
                row["id"] = uuid4().hex
            if level > row.get("ack", 3):
                row.pop("ack", None)
            row["level"] = level
        else:
            if row.get("ack") or row.get("until") or not opts.get("wd_recovery", True):
                row.pop("sent", None)
            for field in ("id", "level", "since", "ack"):
                row.pop(field, None)
        # A failed notification must never start a notification loop.
        if (
            ready
            and opts.get("wd_enabled")
            and key != "cerberus.notification"
            and not row.get("until")
            and not row.get("ack")
        ):
            sent = row.get("sent", 0)
            if (
                level >= minimum
                and level > sent
                and (
                    sent
                    or now >= row.get("last", 0)
                    or level > row.get("last_level", 3)
                )
            ):
                batch.append((key, level))
                row.update(
                    sent=level,
                    last_level=level,
                    last=now + opts.get("wd_cooldown", 30) * 60,
                )
            elif not level and sent:
                batch.append((key, 0))
                row.pop("sent")
        if (
            not level
            and not row.get("sent")
            and not row.get("until")
            and row.get("last", 0) <= now
        ):
            db.execute("DELETE FROM wd_review WHERE code=?", (key,))
            del states[key]
        elif row != before:
            save(db, key, row)
    return states, batch


def change(path, code, token, action, hours, now):
    """Reject actions from stale tabs, including when a check has recurred."""
    with (
        closing(
            sqlite3.connect(path.resolve().as_uri() + "?mode=rw", uri=True, timeout=2)
        ) as db,
        db,
    ):
        db.execute("BEGIN IMMEDIATE")
        return change_in_db(db, code, token, action, hours, now)


def change_in_db(db, code, token, action, hours, now):
    stored = db.execute("SELECT state FROM wd_review WHERE code=?", (code,)).fetchone()
    if not stored:
        raise ValueError
    row = json.loads(stored[0])
    if action == "resume" and row.get("mute_id") == token:
        row.pop("until", None)
        row.pop("mute_id")
    elif row.get("id") != token:
        raise ValueError
    elif action == "ack":
        row["ack"] = row["level"]
    elif action == "reopen":
        row.pop("ack", None)
    elif action == "mute" and hours in (1, 24, 168):
        row.update(until=now + hours * 3600, mute_id=uuid4().hex)
    else:
        raise ValueError
    save(db, code, row)
    return row


class CerberusAlerts:
    def __init__(self, options, delivery, local_time):
        self.opts = {k: options.get(k, v) for k, v in DEFAULTS.items()}
        self.delivery = delivery
        self.local_time = local_time
        self.task = None
        self.status = "ready"

    def blocked(self):
        s = self.delivery.settings
        if not self.opts["wd_enabled"]:
            return "disabled"
        if not (s.persistent or s.notify_entity or s.notify_action):
            return "no_target"
        if s.is_quiet(self.local_time()):
            return "quiet"
        return None

    async def dispatch(self, batch):
        self.status = await self.send(batch)

    async def send(self, batch=None, severity="medium"):
        if blocked := self.blocked():
            return blocked
        language = self.delivery.settings.language
        if language == "auto":
            language = getattr(self.delivery.hass.config, "language", "en")
        sv = language == "sv"
        if batch is None:
            text = (
                "Testnotis från Cerberus." if sv else "Test notification from Cerberus."
            )
        else:
            labels = (
                ("Återställd", "Nedsatt", "Varning", "Kritisk")
                if sv
                else ("Recovered", "Degraded", "Warning", "Critical")
            )
            severity = "high" if any(v >= 2 for _, v in batch) else "medium"
            lines = []
            for key, level in sorted(batch, key=lambda x: -x[1])[:8]:
                module, _, check = key.partition(".")
                check = CHECKS.get(check, (check, check))[int(sv)]
                lines.append(
                    f"{labels[level]} · {MODULES.get(module, module)} · {check}"
                )
            if len(batch) > 8:
                lines.append(f"+{len(batch) - 8}")
            lines.append(
                "Öppna Cerberus → Incidenter." if sv else "Open Cerberus → Incidents."
            )
            text = "\n".join(lines)
        result = await self.delivery._send(
            "HA Vantage Point · Cerberus",
            text,
            severity,
            True,
            test=batch is None,
            notification_id="ha_vantage_point_cerberus",
        )
        if not result:
            return "no_target"
        if all(result.values()):
            return "accepted" if "notify" in result else "persistent_only"
        return "partial" if any(result.values()) else "failed"
