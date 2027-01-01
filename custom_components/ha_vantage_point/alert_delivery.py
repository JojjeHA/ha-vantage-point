"""HA notification adapter. All messages and events contain only aggregate evidence."""

import asyncio
import logging

from homeassistant.const import STATE_UNAVAILABLE

from .notification_sounds import LEVELS as TEST_LEVELS
from .notification_sounds import SoundSettings
from .security_alerts import ALERT_EVENT

_LOGGER = logging.getLogger(__name__)
NOTIFICATION_ID = "ha_vantage_point_checkpoint_charlie"
LEVELS = {
    "en": {
        "normal": "Normal",
        "low": "Low",
        "medium": "Medium",
        "high": "High",
        "critical": "Critical",
    },
    "sv": {
        "normal": "Normal",
        "low": "Låg",
        "medium": "Måttlig",
        "high": "Hög",
        "critical": "Kritisk",
    },
}
REASONS = {
    "authentication_failures": (
        "Authentication failures in 15 min",
        "Autentiseringsfel på 15 min",
    ),
    "repeated_sources": (
        "Sources exceeding the per-IP threshold in 10 min",
        "Källor över IP-gränsen på 10 min",
    ),
    "suspected_probes": (
        "Suspected probe paths in 15 min",
        "Misstänkta sonderingar på 15 min",
    ),
    "reputation_sources": (
        "Sources with fresh elevated AbuseIPDB scores",
        "Källor med färsk förhöjd AbuseIPDB-poäng",
    ),
    "repeated_reputation": (
        "Repeated sources with elevated reputation scores",
        "Upprepade källor med förhöjd missbrukspoäng",
    ),
    "observed_bans": (
        "Observed IP bans in 15 min",
        "Observerade IP-blockeringar på 15 min",
    ),
    "distributed_attempts": (
        "Distinct external sources in 15 min",
        "Unika externa källor på 15 min",
    ),
    "authentication_burst": (
        "Authentication failures in 5 min",
        "Autentiseringsfel på 5 min",
    ),
    "combined_burst_distribution": (
        "Combined burst and distributed activity",
        "Kombinerad anhopning och spridda försök",
    ),
}


def format_notice(alert, language):
    sv = language == "sv"
    levels = LEVELS["sv" if sv else "en"]
    title = f"Checkpoint Charlie – {levels[alert['severity']]}"
    lines = []
    if alert["deferred"]:
        lines.append(
            "Fördröjd säkerhetssammanfattning." if sv else "Deferred security summary."
        )
    for reason in alert["reasons"]:
        label = REASONS[reason["code"]][int(sv)]
        if reason["code"] == "combined_burst_distribution":
            lines.append(label)
        else:
            lines.append(f"{label}: {reason['value']}")
    if alert["deferred"]:
        lines.append(
            ("Aktuell risk: " if sv else "Current risk: ")
            + levels[alert["current_severity"]]
        )
    lines.append(
        "Indikationer, inte bekräftat intrång. Se säkerhetshistoriken i HA."
        if sv
        else "Indicators, not a confirmed intrusion. See security history in HA."
    )
    return title, "\n".join(lines)


class AlertDelivery:
    def __init__(self, hass, settings, sounds=None):
        self.sounds = sounds or SoundSettings()
        self.failed_channels = 0
        self.hass = hass
        self.settings = settings

    async def _call(self, domain, service, data, target=None):
        if not self.hass.services.has_service(domain, service):
            return False
        try:
            async with asyncio.timeout(10):
                await self.hass.services.async_call(
                    domain, service, data, blocking=True, target=target
                )
            return True
        except Exception:
            # Never include payloads or details of downstream notifier exceptions.
            _LOGGER.warning("HA Vantage Point notification action failed")
            return False

    async def async_deliver(self, alert):
        settings = self.settings
        language = settings.language
        if language == "auto":
            language = getattr(self.hass.config, "language", "en")
        title, message = format_notice(alert, language)
        channels = {"event": True}
        # Deliberately omit IP addresses, profiles, paths and other identifiers.
        self.hass.bus.async_fire(
            ALERT_EVENT,
            {
                "id": alert["id"],
                "incident_id": alert["incident_id"],
                "severity": alert["severity"],
                "current_severity": alert["current_severity"],
                "deferred": alert["deferred"],
                "observed_at": alert["observed_at"],
                "reasons": alert["reasons"],
                "counts": alert["counts"],
                "thresholds": alert["thresholds"],
                "title": title,
                "message": message,
            },
        )
        channels.update(
            await self._send(title, message, alert["severity"], alert["deferred"])
        )
        return channels

    async def async_preview(self, sounds, severity, local_time):
        """Use only the configured action, never a caller-provided destination."""
        settings = self.settings
        if settings.is_quiet(local_time):
            return "quiet"
        if not settings.enabled:
            return "disabled"
        if (
            not settings.notify_action
            or sounds.mode != "ios"
            or severity not in TEST_LEVELS
        ):
            return "no_target"
        lang = settings.language
        if lang == "auto":
            lang = getattr(self.hass.config, "language", "en")
        sv = lang == "sv"
        level = LEVELS["sv" if sv else "en"][severity]
        filename = sounds.names[TEST_LEVELS.index(severity)] or "default"
        title = "Checkpoint Charlie – " + ("Ljudtest" if sv else "Sound preview")
        message = (
            "Testnotis" if sv else "Test notification"
        ) + f" · {level} · {filename}"
        ok = await self._call(
            "notify",
            settings.notify_action.split(".", 1)[1],
            {"title": title, "message": message, "data": sounds.payload(severity)},
        )
        return "accepted" if ok else "failed"

    async def async_test(self, severity, local_time):
        """Use saved destinations without touching the event bus, cooldown or history."""
        settings = self.settings
        if severity not in TEST_LEVELS:
            raise ValueError("Invalid test level")
        if settings.is_quiet(local_time):
            return "quiet"
        if not settings.enabled:
            return "disabled"
        language = settings.language
        if language == "auto":
            language = getattr(self.hass.config, "language", "en")
        sv = language == "sv"
        level = LEVELS["sv" if sv else "en"][severity]
        title = "Checkpoint Charlie – " + ("Testnotis" if sv else "Test notification")
        message = (
            f"Simulerad risknivå: {level}. Detta är ett test av HA Vantage Point."
            if sv
            else f"Simulated risk level: {level}. This is a HA Vantage Point test."
        )
        channels = await self._send(title, message, severity, False, test=True)
        if not channels:
            return "no_target"
        if all(channels.values()):
            return "accepted" if "notify" in channels else "persistent_only"
        return "partial" if any(channels.values()) else "failed"

    async def _send(
        self,
        title,
        message,
        severity,
        deferred,
        *,
        test=False,
        notification_id=NOTIFICATION_ID,
    ):
        settings = self.settings
        channels = {}
        if settings.persistent:
            channels["persistent"] = await self._call(
                "persistent_notification",
                "create",
                {
                    "title": title,
                    "message": message,
                    "notification_id": notification_id + ("_test" if test else ""),
                },
            )
        if settings.notify_entity:
            target_state = self.hass.states.get(settings.notify_entity)
            if target_state is None or target_state.state == STATE_UNAVAILABLE:
                channels["notify"] = False
            else:
                # All notify entities support message; title support varies by entity.
                data = {"message": f"{title}\n{message}"}
                channels["notify"] = await self._call(
                    "notify",
                    "send_message",
                    data,
                    target={"entity_id": settings.notify_entity},
                )
        elif settings.notify_action:
            extra = self.sounds.payload(severity, deferred)
            notice = {"title": title, "message": message}
            if extra:
                notice["data"] = extra
            channels["notify"] = await self._call(
                "notify",
                settings.notify_action.split(".", 1)[1],
                notice,
            )
        if not test:
            self.failed_channels += sum(not success for success in channels.values())
        return channels
