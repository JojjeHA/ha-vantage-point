"""Parse only the HTTP security warnings observed by Home Assistant."""

import re
from ipaddress import ip_address, ip_network
from urllib.parse import unquote

LOGGER = "homeassistant.components.http.ban"
AUTH = re.compile(
    r"Login attempt or request with invalid authentication from [^\s()]+ "
    r"\(([a-fA-F0-9:.]+)\)\."
)
BAN = re.compile(r"Banned IP ([a-fA-F0-9:.]+) for too many login attempts\b")
DETAIL = re.compile(r" Requested URL: '([^'\r\n]*)'\. \(([^\r\n]*)\)\Z")
LOCAL = tuple(
    ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")
)
SAFE_PATHS = frozenset(
    {
        "/",
        "/api",
        "/api/",
        "/api/config",
        "/api/states",
        "/api/services",
        "/api/events",
        "/api/websocket",
        "/api/history/period",
        "/api/error_log",
        "/auth/token",
        "/auth/authorize",
        "/auth/login_flow",
        "/manifest.json",
    }
)
SAFE_PREFIXES = (
    "/api/states/",
    "/api/services/",
    "/api/events/",
    "/api/history/period/",
    "/api/webhook/",
    "/auth/login_flow/",
    "/api/camera_proxy/",
    "/api/hassio/",
)


def normalized_address(value):
    """Normalize IPv4-mapped IPv6 to group the same network address."""
    addr = ip_address(value)
    if getattr(addr, "scope_id", None):
        raise ValueError("Scoped address is not supported")
    return getattr(addr, "ipv4_mapped", None) or addr


def source_scope(addr):
    if any(addr in network for network in LOCAL):
        return "local"
    if addr.is_global and not addr.is_multicast and not addr.is_reserved:
        return "external"
    return "unknown"


def sanitized_path(value):
    """Return a fixed route label only, never attacker-controlled URL text."""
    path = unquote(value.split("?", 1)[0].split("#", 1)[0]).lower()
    parts = path.split("/")
    if any(
        part in {".env", ".git", "wp-admin", "wp-login.php", "phpmyadmin"}
        for part in parts
    ):
        return "probe: known non-HA route", True
    if ".." in parts:
        return "probe: traversal-like path", True
    if path in SAFE_PATHS:
        return path, False
    for prefix in SAFE_PREFIXES:
        if path.startswith(prefix):
            return prefix + "[redacted]", False
    if path.startswith("/api/"):
        return "/api/[redacted]", False
    if path.startswith("/auth/"):
        return "/auth/[redacted]", False
    return "[redacted]", False


def client_family(value):
    """Coarse, unverified user-agent family. Never retain the raw string."""
    lower = value.lower()
    for needle, label in (
        ("home assistant", "Home Assistant"),
        ("homeassistant", "Home Assistant"),
        ("edg/", "Edge"),
        ("opr/", "Opera"),
        ("chrome/", "Chrome"),
        ("crios/", "Chrome"),
        ("firefox/", "Firefox"),
        ("fxios/", "Firefox"),
        ("safari/", "Safari"),
        ("curl/", "curl"),
        ("python-requests/", "Python requests"),
        ("aiohttp/", "aiohttp"),
    ):
        if needle in lower:
            return label
    return "Unknown"


def parse(message):
    """Return a minimal security record with no original log text."""
    match = AUTH.match(message) or BAN.match(message)
    if not match:
        return None
    try:
        addr = normalized_address(match[1])
    except ValueError:
        return None
    scope = source_scope(addr)
    if match.re is BAN:
        return {
            "kind": "ban",
            "ip": str(addr),
            "scope": scope,
            "path": None,
            "client": None,
            "suspected_probe": False,
        }
    detail = DETAIL.fullmatch(message[match.end() :])
    path, probe = sanitized_path(detail[1]) if detail else (None, False)
    return {
        "kind": "auth_failure",
        "ip": str(addr),
        "scope": scope,
        "path": path,
        "client": client_family(detail[2]) if detail else None,
        "suspected_probe": probe,
    }


def classify(message):
    """Return the existing aggregate counter key."""
    if (event := parse(message)) is None:
        return None
    return "bans" if event["kind"] == "ban" else f"{event['scope']}_auth"
