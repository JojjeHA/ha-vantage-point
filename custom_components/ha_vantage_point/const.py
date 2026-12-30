"""Shared identifiers."""

DOMAIN = "ha_vantage_point"
NAME = "HA Vantage Point"
COUNTERS = ("local_auth", "external_auth", "unknown_auth", "bans", "runs", "errors")

SECURITY_SENSORS = (
    "security_failures_24h",
    "security_external_sources_24h",
    "security_probes_24h",
    "security_repeat_sources_10m",
    "security_history_status",
    "security_history_dropped",
)
