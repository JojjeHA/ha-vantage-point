"""Recognize HA HTTP security log records without retaining their content."""

import re
from ipaddress import ip_address, ip_network

LOGGER = "homeassistant.components.http.ban"
AUTH = re.compile(
    r"Login attempt or request with invalid authentication from [^\s()]+ "
    r"\(([a-fA-F0-9:.]+)\)\."
)
BAN = re.compile(r"Banned IP ([a-fA-F0-9:.]+) for too many login attempts")
LOCAL = tuple(
    ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")
)


def classify(message: str) -> str | None:
    """Return only a counter key. Unknown covers special and proxy addresses."""
    match = AUTH.match(message) or BAN.match(message)
    if not match:
        return None
    try:
        addr = ip_address(match[1])
    except ValueError:
        return None
    if match.re is BAN:
        return "bans"
    addr = getattr(addr, "ipv4_mapped", None) or addr
    if any(addr in network for network in LOCAL):
        return "local_auth"
    if addr.is_global and not addr.is_multicast and not addr.is_reserved:
        return "external_auth"
    return "unknown_auth"
