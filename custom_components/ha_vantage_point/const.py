"""Shared identifiers."""

DOMAIN = "ha_vantage_point"
NAME = "HA Vantage Point"
VERSION = "0.1.0b1"
COUNTERS = ("local_auth", "external_auth", "unknown_auth", "bans", "runs", "errors")

SECURITY_SENSORS = (
    "security_failures_24h",
    "security_external_sources_24h",
    "security_probes_24h",
    "security_repeat_sources_10m",
    "security_history_status",
    "security_history_dropped",
)

INTEL_ENABLED = "ip_intelligence_enabled"
INTEL_API_KEY = "abuseipdb_api_key"
INTEL_DAILY_LIMIT = "ip_intelligence_daily_limit"
INTEL_SENSORS = (
    "intelligence_status",
    "intelligence_requests_today",
    "intelligence_cached_profiles",
)

ALERT_SENSORS = (
    "alerts_risk_level",
    "alerts_reason_count",
    "alerts_attempts_24h",
    "alerts_status",
)
