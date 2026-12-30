"""Opt-in IP reputation, with a bounded background worker and no reporting."""

import json
import re
import sqlite3
from datetime import UTC, datetime
from time import time

from .checkpoint_charlie import normalized_address, source_scope

CACHE_SECONDS = 86400
LOOKBACK_SECONDS = 86400
MAX_CACHE = 5000
DEFAULT_DAILY_LIMIT = 100
MAX_DAILY_LIMIT = 1000
MAX_PER_CYCLE = 5
REPORT_AGE_DAYS = 90

INTEL_STATUS = (
    "disabled",
    "ready",
    "checking",
    "local_limit",
    "provider_limit",
    "auth_error",
    "unavailable",
    "storage_error",
)


def public_ip(value):
    """Return a canonical public address; never submit private or special IPs."""
    if not isinstance(value, str):
        return None
    try:
        addr = normalized_address(value)
    except (ValueError, TypeError):
        return None
    return str(addr) if source_scope(addr) == "external" else None


def valid_key(value):
    return (
        isinstance(value, str)
        and 1 <= len(value) <= 256
        and value.isascii()
        and all(33 <= ord(c) <= 126 for c in value)
    )


def utc_string(timestamp):
    return datetime.fromtimestamp(timestamp, UTC).isoformat()


def utc_day(timestamp):
    return int(timestamp // 86400)


def next_utc_day(timestamp):
    return (utc_day(timestamp) + 1) * 86400


def _text(value, limit):
    if not isinstance(value, str):
        return None
    # Provider strings are untrusted presentation data, not HTML or commands.
    clean = "".join(c for c in value if c.isprintable() and c not in "<>")
    return clean[:limit].strip() or None


def _integer(value, maximum=2_147_483_647):
    return value if type(value) is int and 0 <= value <= maximum else None


def _boolean(value):
    return value if type(value) is bool else None


def _date(value):
    if not isinstance(value, str) or len(value) > 64:
        return None
    try:
        dt = datetime.fromisoformat(value)
        if dt.tzinfo is None:
            return None
        return dt.astimezone(UTC).isoformat()
    except (ValueError, OverflowError):
        return None


def _hostname(value):
    if not isinstance(value, str) or len(value) > 253:
        return None
    if not re.fullmatch(r"[a-zA-Z0-9._-]+", value):
        return None
    return value.lower()


def normalize_profile(payload, expected_ip):
    """Validate the returned IP and whitelist a bounded subset of API fields."""
    if not isinstance(payload, dict) or not isinstance(payload.get("data"), dict):
        raise ValueError("Invalid provider response")
    data = payload["data"]
    if (
        public_ip(data.get("ipAddress")) != expected_ip
        or data.get("isPublic") is not True
    ):
        raise ValueError("Invalid provider address")
    score = _integer(data.get("abuseConfidenceScore"), 100)
    if score is None:
        raise ValueError("Invalid provider score")
    country = data.get("countryCode")
    country = (
        country.upper()
        if isinstance(country, str) and re.fullmatch(r"[A-Za-z]{2}", country)
        else None
    )
    hosts = data.get("hostnames")
    return {
        "provider": "AbuseIPDB",
        "report_age_days": REPORT_AGE_DAYS,
        "abuse_confidence_score": score,
        "country_code": country,
        "isp": _text(data.get("isp"), 200),
        "usage_type": _text(data.get("usageType"), 100),
        "domain": _hostname(data.get("domain")),
        "hostnames": [h for item in hosts[:8] if (h := _hostname(item)) is not None]
        if isinstance(hosts, list)
        else [],
        "is_tor": _boolean(data.get("isTor")),
        "is_whitelisted": _boolean(data.get("isWhitelisted")),
        "total_reports": _integer(data.get("totalReports")),
        "distinct_reporters": _integer(data.get("numDistinctUsers")),
        "last_reported_at": _date(data.get("lastReportedAt")),
    }


def profile_view(ip, checked_at=None, serialized=None, now=None):
    """Describe reputation freshness separately from local observations."""
    if public_ip(ip) is None:
        return {"status": "not_eligible"}
    now = time() if now is None else now
    if checked_at is None or serialized is None:
        return {"status": "not_checked"}
    try:
        profile = json.loads(serialized)
        if not isinstance(profile, dict):
            raise ValueError("Invalid stored profile")
    except (ValueError, TypeError):
        return {"status": "not_checked"}
    return {
        "status": "fresh" if 0 <= now - checked_at < CACHE_SECONDS else "stale",
        "checked_at": utc_string(checked_at),
        "profile": profile,
    }


def _header_int(headers, field):
    try:
        return int(headers.get(field, ""))
    except (ValueError, TypeError):
        return None


def provider_pause(headers, now, rate_limited=False):
    """Respect provider reset or Retry-After with a conservative bounded fallback."""
    remaining = _header_int(headers, "X-RateLimit-Remaining")
    if not rate_limited and remaining != 0:
        return 0
    retry = _header_int(headers, "Retry-After")
    reset = _header_int(headers, "X-RateLimit-Reset")
    candidates = [now + min(retry, 172800)] if retry is not None and retry > 0 else []
    if reset is not None and reset > now:
        candidates.append(min(reset, int(now + 172800)))
    return min(now + 172800, max(candidates, default=next_utc_day(now)))


class ProviderError(Exception):
    """Only fixed error categories, never credentials, IP or response body."""

    def __init__(self, status, pause_until=0):
        super().__init__(status)
        self.status = status
        self.pause_until = pause_until


class Intelligence:
    """Run sequential, bounded lookups using injected I/O; no HA or logging calls."""

    def __init__(
        self,
        history,
        executor,
        lookup=None,
        *,
        daily_limit=DEFAULT_DAILY_LIMIT,
        clock=time,
    ):
        self.history = history
        self.executor = executor
        self.lookup = lookup
        self.daily_limit = daily_limit
        self.clock = clock
        self.enabled = lookup is not None
        self.closed = False
        self.status = "ready" if self.enabled else "disabled"
        self.used = None
        self.cache_count = None
        self.retry_at = 0
        self.auth_failed = False

    def snapshot(self):
        return {
            "enabled": self.enabled,
            "status": self.status,
            "requests_today": self.used,
            "daily_limit": self.daily_limit,
            "cached_profiles": self.cache_count,
        }

    def _apply(self, stats):
        self.used = stats["requests_today"]
        self.cache_count = stats["cached_profiles"]

    async def async_run(self):
        if self.closed:
            return
        try:
            now = self.clock()
            stats = await self.executor(self.history.intel_snapshot, now)
            self._apply(stats)
            if not self.enabled or self.closed:
                self.status = "disabled" if not self.enabled else self.status
                return
            if self.auth_failed:
                self.status = "auth_error"
                return
            if stats["pause_until"] > now:
                self.status = "provider_limit"
                return
            if self.used >= self.daily_limit:
                self.status = "local_limit"
                return
            if now < self.retry_at:
                self.status = "unavailable"
                return
            self.status = "ready"
            candidates = await self.executor(
                self.history.intel_candidates, now, MAX_PER_CYCLE
            )
            for candidate in candidates:
                if self.closed:
                    return
                ip = public_ip(candidate)
                if ip is None:
                    continue
                now = self.clock()
                reservation = await self.executor(
                    self.history.intel_reserve, now, self.daily_limit
                )
                self._apply(reservation)
                if reservation["reason"] != "reserved":
                    self.status = reservation["reason"]
                    return
                if self.closed:
                    return
                self.status = "checking"
                try:
                    profile, pause = await self.lookup(ip)
                except ProviderError as err:
                    self.status = err.status
                    if err.status == "auth_error":
                        self.auth_failed = True
                    elif err.status == "provider_limit":
                        await self.executor(self.history.intel_pause, err.pause_until)
                    else:
                        self.retry_at = self.clock() + 300
                    return
                checked_at = self.clock()
                await self.executor(
                    self.history.intel_save, ip, checked_at, profile, pause
                )
                if pause > checked_at:
                    self.status = "provider_limit"
                    self._apply(
                        await self.executor(self.history.intel_snapshot, checked_at)
                    )
                    return
                self.status = "ready"
            stats = await self.executor(self.history.intel_snapshot, self.clock())
            self._apply(stats)
            if self.used >= self.daily_limit:
                self.status = "local_limit"
        except (OSError, sqlite3.Error):
            self.status = "storage_error"
            self.cache_count = None
            self.used = None

    def stop(self):
        self.closed = True
