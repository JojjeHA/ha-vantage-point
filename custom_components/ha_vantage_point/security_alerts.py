"""Explainable rolling risk assessment and privacy-preserving alert dispatch."""

import hashlib
import json
import re
import sqlite3
from dataclasses import dataclass
from datetime import time as clock_time
from ipaddress import ip_network
from time import time
from uuid import uuid4

from .checkpoint_charlie import normalized_address
from .ip_intelligence import CACHE_SECONDS, utc_string

RISK_LEVELS = ("normal", "low", "medium", "high", "critical")
ALERT_STATUS = (
    "disabled",
    "ready",
    "quiet_hours",
    "cooldown",
    "dispatching",
    "delivery_error",
    "storage_error",
)
ALERT_EVENT = "ha_vantage_point_security_alert"
PENDING_MAX_AGE = 86400
MAX_ALERTS = 5000
DEFAULTS = {
    "alerts_enabled": False,
    "alerts_min_severity": "medium",
    "alerts_cooldown_minutes": 30,
    "alerts_quiet_enabled": True,
    "alerts_quiet_start": "22:00:00",
    "alerts_quiet_end": "07:30:00",
    "alerts_critical_bypass": False,
    "alerts_persistent": True,
    "alerts_notify_action": "",
    "alerts_notify_entity": "",
    "alerts_language": "auto",
    "alerts_repeat_threshold": 5,
    "alerts_distributed_threshold": 10,
    "alerts_burst_threshold": 30,
    "alerts_reputation_threshold": 75,
    "alerts_trusted_sources": "",
}
RANGES = {
    "alerts_cooldown_minutes": (1, 1440),
    "alerts_repeat_threshold": (2, 1000),
    "alerts_distributed_threshold": (2, 1000),
    "alerts_burst_threshold": (2, 50000),
    "alerts_reputation_threshold": (1, 100),
}


def rank(severity):
    return RISK_LEVELS.index(severity)


def trusted_networks(value):
    """Validate exact addresses and strict CIDRs; never alter HA access controls."""
    if not isinstance(value, str) or len(value) > 16000:
        raise ValueError("Invalid trusted sources")
    tokens = value.replace(",", " ").split()
    if len(tokens) > 100:
        raise ValueError("Too many trusted sources")
    networks = []
    for token in tokens:
        if "/" in token:
            net = ip_network(token, strict=True)
            mapped = getattr(net.network_address, "ipv4_mapped", None)
            if mapped is not None and net.prefixlen >= 96:
                net = ip_network((mapped, net.prefixlen - 96))
        else:
            addr = normalized_address(token)
            net = ip_network(f"{addr}/{addr.max_prefixlen}")
        if net.prefixlen == 0:
            raise ValueError("Cannot trust all addresses")
        if getattr(net.network_address, "scope_id", None):
            raise ValueError("Scoped address is not supported")
        if net not in networks:
            networks.append(net)
    return tuple(networks)


def valid_notify(value, *, entity=False):
    if not isinstance(value, str):
        return False
    if not value:
        return True
    if not re.fullmatch(r"notify\.[a-z0-9_]{1,200}", value):
        return False
    return entity or value not in (
        "notify.send_message",
        "notify.persistent_notification",
    )


def valid_time(value):
    if not isinstance(value, str) or not re.fullmatch(
        r"[0-9]{2}:[0-9]{2}(?::[0-9]{2})?", value
    ):
        raise ValueError("Invalid quiet-hours time")
    return clock_time.fromisoformat(value).isoformat()


def within_quiet_hours(start, end, current):
    """Local wall-clock quiet hours; equal start and end means no quiet window."""
    a, b = clock_time.fromisoformat(start), clock_time.fromisoformat(end)
    current = current.replace(tzinfo=None)
    if a == b:
        return False
    return a <= current < b if a < b else current >= a or current < b


@dataclass(frozen=True)
class AlertSettings:
    enabled: bool
    min_severity: str
    cooldown_minutes: int
    quiet_enabled: bool
    quiet_start: str
    quiet_end: str
    critical_bypass: bool
    persistent: bool
    notify_action: str
    notify_entity: str
    language: str
    repeat_threshold: int
    distributed_threshold: int
    burst_threshold: int
    reputation_threshold: int
    trusted: tuple
    policy_id: str

    @classmethod
    def from_options(cls, options):
        values = {key: options.get(key, default) for key, default in DEFAULTS.items()}
        for key, default in DEFAULTS.items():
            if type(values[key]) is not type(default):
                values[key] = default
        for key, (low, high) in RANGES.items():
            if not low <= values[key] <= high:
                values[key] = DEFAULTS[key]
        if values["alerts_min_severity"] not in RISK_LEVELS[2:]:
            values["alerts_min_severity"] = DEFAULTS["alerts_min_severity"]
        if values["alerts_language"] not in ("auto", "en", "sv"):
            values["alerts_language"] = "auto"
        try:
            values["alerts_quiet_start"] = valid_time(values["alerts_quiet_start"])
            values["alerts_quiet_end"] = valid_time(values["alerts_quiet_end"])
        except ValueError:
            values["alerts_quiet_start"] = DEFAULTS["alerts_quiet_start"]
            values["alerts_quiet_end"] = DEFAULTS["alerts_quiet_end"]
        for key, entity in (
            ("alerts_notify_action", False),
            ("alerts_notify_entity", True),
        ):
            if not valid_notify(values[key], entity=entity):
                values[key] = ""
        if values["alerts_notify_action"] and values["alerts_notify_entity"]:
            values["alerts_notify_action"] = ""
            values["alerts_notify_entity"] = ""
        try:
            networks = trusted_networks(values["alerts_trusted_sources"])
        except ValueError:
            networks = ()  # Fail safely: a malformed exception never suppresses risk.
        values["alerts_trusted_sources"] = " ".join(sorted(str(n) for n in networks))
        policy = hashlib.sha256(json.dumps(values, sort_keys=True).encode()).hexdigest()
        fields = {
            k.removeprefix("alerts_"): v
            for k, v in values.items()
            if k != "alerts_trusted_sources"
        }
        return cls(**fields, trusted=networks, policy_id=policy)

    def is_quiet(self, current):
        return self.quiet_enabled and within_quiet_hours(
            self.quiet_start, self.quiet_end, current
        )

    def is_trusted(self, ip):
        if not self.trusted:
            return False
        try:
            addr = normalized_address(ip)
        except (ValueError, TypeError):
            return False
        return any(addr in net for net in self.trusted)


def assess(rows, settings, now):
    """Use only recent locally observed failures and bans; reputation is context."""
    counts = dict.fromkeys(
        (
            "failures_15m",
            "external_sources_15m",
            "repeated_sources_10m",
            "failures_5m",
            "probes_15m",
            "bans_15m",
            "reputation_sources_15m",
            "repeated_reputation_sources",
            "ignored_events_15m",
        ),
        0,
    )
    for row in rows:
        failures = row["failures_15m"]
        if settings.is_trusted(row["ip"]):
            counts["ignored_events_15m"] += failures + row["bans_15m"]
            continue
        repeated = row["failures_10m"] >= settings.repeat_threshold
        counts["failures_15m"] += failures
        counts["failures_5m"] += row["failures_5m"]
        counts["probes_15m"] += row["probes_15m"]
        counts["bans_15m"] += row["bans_15m"]
        counts["external_sources_15m"] += int(
            failures > 0 and row["scope"] == "external"
        )
        counts["repeated_sources_10m"] += int(repeated)
        checked = row["checked_at"]
        if (
            failures
            and row["scope"] == "external"
            and checked is not None
            and 0 <= now - checked < CACHE_SECONDS
        ):
            try:
                profile = json.loads(row["profile"])
            except (ValueError, TypeError):
                profile = {}
            score = (
                profile.get("abuse_confidence_score")
                if isinstance(profile, dict)
                else None
            )
            if type(score) is int and settings.reputation_threshold <= score <= 100:
                counts["reputation_sources_15m"] += 1
                counts["repeated_reputation_sources"] += int(repeated)
    severity = "normal"
    reasons = []

    def indicator(code, count, level, threshold=1):
        nonlocal severity
        if count >= threshold:
            reasons.append({"code": code, "value": count, "threshold": threshold})
            if rank(level) > rank(severity):
                severity = level

    indicator("authentication_failures", counts["failures_15m"], "low")
    indicator("repeated_sources", counts["repeated_sources_10m"], "medium")
    indicator("suspected_probes", counts["probes_15m"], "medium")
    indicator("reputation_sources", counts["reputation_sources_15m"], "medium")
    indicator("repeated_reputation", counts["repeated_reputation_sources"], "high")
    indicator("observed_bans", counts["bans_15m"], "high")
    indicator(
        "distributed_attempts",
        counts["external_sources_15m"],
        "high",
        settings.distributed_threshold,
    )
    indicator(
        "authentication_burst", counts["failures_5m"], "high", settings.burst_threshold
    )
    if (
        counts["external_sources_15m"] >= settings.distributed_threshold
        and counts["failures_5m"] >= settings.burst_threshold
    ):
        indicator("combined_burst_distribution", 1, "critical")
    return {
        "severity": severity,
        "reasons": reasons,
        "counts": counts,
        "thresholds": {
            "repeat_per_ip_10m": settings.repeat_threshold,
            "external_sources_15m": settings.distributed_threshold,
            "failures_5m": settings.burst_threshold,
            "abuse_confidence_score": settings.reputation_threshold,
        },
        "observed_at": utc_string(now),
    }


def decide(state, assessment, settings, quiet, now):
    """Group alerts, retain a quiet-hours summary, and reserve before sending."""
    state = dict(state)
    if state["policy"] != settings.policy_id or not settings.enabled:
        state.update(
            policy=settings.policy_id,
            active_id=None,
            pending=None,
            pending_at=0,
            pending_id=None,
        )
    if (
        state["pending"] is not None
        and not 0 <= now - state["pending_at"] <= PENDING_MAX_AGE
    ):
        state.update(pending=None, pending_at=0, pending_id=None)
    if not settings.enabled:
        return state, "disabled", None

    eligible = rank(assessment["severity"]) >= rank(settings.min_severity)
    if eligible:
        state["active_id"] = state["active_id"] or uuid4().hex
    else:
        state["active_id"] = None

    def blocked(alert):
        return quiet and not (
            settings.critical_bypass and alert["severity"] == "critical"
        )

    # Store only one peak summary; it can be delivered even if the risk resolves.
    if eligible and blocked(assessment):
        if state["pending"] is None or rank(assessment["severity"]) >= rank(
            state["pending"]["severity"]
        ):
            state["pending"] = assessment
            state["pending_at"] = state["pending_at"] or now
            state["pending_id"] = state["active_id"]
    pending = state["pending"]
    if not eligible and pending is None:
        return state, "ready", None

    deferred = pending is not None and (
        not eligible or rank(pending["severity"]) >= rank(assessment["severity"])
    )
    chosen = pending if deferred else assessment
    incident_id = state["pending_id"] if deferred else state["active_id"]
    if blocked(chosen):
        return state, "quiet_hours", None
    if (
        state["last_attempt"] is not None
        and now - state["last_attempt"] < settings.cooldown_minutes * 60
        and rank(chosen["severity"]) <= state["last_rank"]
    ):
        return state, "cooldown", None
    alert = {
        **chosen,
        "id": uuid4().hex,
        "incident_id": incident_id,
        "attempted_at": utc_string(now),
        "deferred": deferred,
        "current_severity": assessment["severity"],
    }
    state.update(
        last_attempt=now,
        last_rank=rank(chosen["severity"]),
        pending=None,
        pending_at=0,
        pending_id=None,
    )
    return state, "dispatching", alert


class AlertWorker:
    """Evaluate independently of network lookups; injected callbacks keep I/O testable."""

    def __init__(self, history, executor, settings, deliver, local_time, *, clock=time):
        self.history = history
        self.executor = executor
        self.settings = settings
        self.deliver = deliver
        self.local_time = local_time
        self.clock = clock
        self.closed = False
        self.assessment = None
        self.attempts = None
        self.status = "ready" if settings.enabled else "disabled"
        self.last_outcome = None

    def snapshot(self):
        return {
            "enabled": self.settings.enabled,
            "risk_level": self.assessment["severity"] if self.assessment else None,
            "reason_count": len(self.assessment["reasons"])
            if self.assessment
            else None,
            "attempts_24h": self.attempts,
            "status": self.status,
            "last_outcome": self.last_outcome,
            "assessment": self.assessment,
        }

    async def async_run(self):
        if self.closed:
            return
        try:
            now = self.clock()
            result = await self.executor(
                self.history.alert_evaluate,
                self.settings,
                self.settings.is_quiet(self.local_time()),
                now,
            )
            self.assessment = result["assessment"]
            self.attempts = result["attempts_24h"]
            self.last_outcome = result["last_outcome"]
            self.status = result["status"]
            alert = result["alert"]
            if alert and not self.closed:
                try:
                    channels = await self.deliver(alert)
                except Exception:
                    # An unexpected downstream notifier failure must not stop monitoring.
                    channels = {"delivery": False}
                outcome = (
                    "dispatched"
                    if channels and all(channels.values())
                    else "partial"
                    if any(channels.values())
                    else "failed"
                )
                await self.executor(
                    self.history.alert_finish, alert["id"], outcome, channels
                )
                self.last_outcome = outcome
                self.status = "ready" if outcome == "dispatched" else "delivery_error"
            elif (
                self.settings.enabled
                and self.status in ("ready", "cooldown")
                and self.last_outcome in ("partial", "failed", "reserved")
            ):
                self.status = "delivery_error"
        except (OSError, sqlite3.Error):
            self.assessment = None
            self.attempts = None
            self.status = "storage_error"

    def stop(self):
        self.closed = True
