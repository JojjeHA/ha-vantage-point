"""Opt-in aggregate Automation Monitor delivery, independent of security incidents."""

import logging
import sqlite3
from time import time

_LOGGER = logging.getLogger(__name__)
AUTO_DEFAULTS = {
    "auto_notify_enabled": False,
    "auto_notify_error": True,
    "auto_notify_burst": True,
    "auto_notify_conflict": True,
    "auto_notify_idle30": False,
    "auto_notify_idle90": False,
    "auto_notify_minutes": 30,
}
LABELS = {
    "error": ("Execution errors", "Körfel"),
    "burst": ("Possible loops", "Möjliga loopar"),
    "conflict": ("Possible conflicts", "Möjliga konflikter"),
    "idle30": ("Inactive for 30 days", "Inaktiva i 30 dagar"),
    "idle90": ("Inactive for 90 days", "Inaktiva i 90 dagar"),
}


class AutomationAlerts:
    def __init__(self, options, monitor, delivery, local_time):
        self.monitor = monitor
        self.delivery = delivery
        self.local_time = local_time
        self.enabled = options.get("auto_notify_enabled") is True
        minutes = options.get("auto_notify_minutes", 30)
        self.minutes = minutes if type(minutes) is int and 5 <= minutes <= 1440 else 30
        if self.enabled:
            monitor.history.notice_kinds = {
                k
                for k in LABELS
                if options.get("auto_notify_" + k, AUTO_DEFAULTS["auto_notify_" + k])
                is True
            }
        monitor.history.notice_excluded = monitor.activity.excluded
        self.task = None
        self.status = "ready" if self.enabled else "disabled"

    def schedule(self):
        if self.enabled and (self.task is None or self.task.done()):
            self.task = self.monitor.hass.async_create_background_task(
                self.run(), "HA Vantage Point automation notifications"
            )

    def blocked(self):
        s = self.delivery.settings
        if not self.enabled:
            return "disabled"
        if not (s.persistent or s.notify_entity or s.notify_action):
            return "no_target"
        if s.is_quiet(self.local_time()):
            return "quiet"
        return None

    async def run(self):
        if blocked := self.blocked():
            self.status = blocked
            return
        monitor = self.monitor
        try:
            async with monitor.lock:
                if monitor.closed or not monitor.healthy:
                    self.status = "storage_error"
                    return
                if blocked := self.blocked():
                    self.status = blocked
                    return
                counts = await monitor.hass.async_add_executor_job(
                    monitor.history.reserve_digest, time(), self.minutes
                )
            if counts:
                self.status = await self.send(counts)
            elif self.status in ("quiet", "storage_error"):
                self.status = "ready"
        except (sqlite3.Error, OSError):
            self.status = "storage_error"
            _LOGGER.warning("Automation notification queue unavailable")

    async def send(self, counts=None, severity="medium"):
        if blocked := self.blocked():
            return blocked
        language = self.delivery.settings.language
        if language == "auto":
            language = getattr(self.monitor.hass.config, "language", "en")
        sv = language == "sv"
        test = counts is None
        title = "HA Vantage Point · Automation Monitor"
        if test:
            text = (
                "Testnotis från Automation Monitor."
                if sv
                else "Test notification from Automation Monitor."
            )
        else:
            severity = "high" if counts.get("error") else "medium"
            lines = [
                f"{label[int(sv)]}: {counts[key]}"
                for key, label in LABELS.items()
                if counts.get(key)
            ]
            lines.append(
                "Se Avvikelser och Inaktivitet i HA."
                if sv
                else "See Findings and Inactivity in HA."
            )
            text = "\n".join(lines)
        result = await self.delivery._send(
            title,
            text,
            severity,
            True,
            test=test,
            notification_id="ha_vantage_point_automation_monitor",
        )
        if not result:
            return "no_target"
        if all(result.values()):
            return "accepted" if "notify" in result else "persistent_only"
        return "partial" if any(result.values()) else "failed"
