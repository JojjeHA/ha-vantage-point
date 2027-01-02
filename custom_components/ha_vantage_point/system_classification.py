"""Conservative, bounded classification of live log records.

Only fixed categories leave this module; message text, arguments, exceptions and
tracebacks are never persisted or formatted.
"""

import re
import socket
import ssl
from itertools import islice

# Specific cues precede broad ones. Categories are estimates, not diagnoses.
PATTERNS = tuple(
    (label, re.compile(pattern, re.I))
    for label, pattern in (
        (
            "deprecation",
            r"\bdeprecated\b|\bdeprecation\b|will (?:be removed|stop working) in (?:ha core|home assistant)",
        ),
        (
            "compatibility",
            r"unexpected keyword argument|(?:cannot|could not) import name|unsupported (?:protocol|version)|incompatible (?:version|library|dependency)",
        ),
        ("rateLimit", r"\b429\b|too many requests|rate.limit|quota exceeded"),
        (
            "authentication",
            r"\b(?:401|403)\b|forbidden|unauthori[sz]ed|authentication failed|invalid (?:token|credentials)|reauth|expired token",
        ),
        ("permission", r"permission denied|access denied|operation not permitted"),
        (
            "dnsFailure",
            r"name resolution|dns (?:error|failure|lookup failed)|getaddrinfo failed|name or service not known|temporary failure in name resolution",
        ),
        (
            "tlsFailure",
            r"certificate verify failed|certificate verification failed|ssl(?:error| error)|tls (?:error|handshake failed)|certificate has expired",
        ),
        (
            "deviceUnavailable",
            r"device\b[^\n]{0,160}\b(?:became|is) unavailable|watchdog timeout|device (?:not responding|offline|unreachable)",
        ),
        (
            "dataUnavailable",
            r"no station provides\b[^\n]{0,100}\bdata|missing data|no (?:data|measurements) available|no data (?:received|returned)",
        ),
        ("timeout", r"timeout|timed out|time out"),
        (
            "connection",
            r"connect(?:ion|ing)? (?:failed|refused|reset|error)|cannot connect|unable to connect|(?:network|host) (?:is )?unreachable|failed to connect|no updates (?:from|received).{0,180}reconnect|connection (?:lost|closed)",
        ),
        ("apiFailure", r"api error|bad gateway|service unavailable|\b50[0234]\b"),
        (
            "configuration",
            r"invalid configuration|configuration error|invalid config(?: entry)?|configuration (?:is )?missing",
        ),
        (
            "dependency",
            r"no module named|dependency (?:missing|not found|failed)|unable to install (?:package|requirement)",
        ),
        (
            "setupFailure",
            r"(?:error|failed|failure) (?:during|while|to) set(?:ting)? up|setup (?:failed|failure|error)|unavailable during setup",
        ),
        (
            "updateFailure",
            r"error (?:while )?(?:fetching|updating) (?:data|.+? data)|update (?:failed|failure)|data update coordinator unavailable",
        ),
        (
            "serviceFailure",
            r"failed to (?:call|execute) (?:the )?service|error (?:calling|executing) (?:the )?service",
        ),
        (
            "databaseFailure",
            r"database is locked|database disk image is malformed|sqlite(?:3)?\.(?:operationalerror|databaseerror)|database (?:write|read) failed",
        ),
        ("blockingCall", r"detected blocking call"),
    )
)

CATEGORIES = frozenset(label for label, _ in PATTERNS) | {
    "other",
    "osError",
    "invalidData",
}


def _primitive_text(values):
    """Do not invoke arbitrary __str__, formatters or property access."""
    return " ".join(
        x[:256] if type(x) is str else str(x)
        for x in values
        if type(x) is str or (type(x) is int and 100 <= x <= 599)
    )


def classify(record):
    text = record.msg[:1024] if type(record.msg) is str else ""
    if type(record.args) is tuple:
        text += " " + _primitive_text(record.args[:8])
    elif type(record.args) is dict:
        text += " " + _primitive_text(islice(record.args.values(), 8))
    # A specific built-in exception is more reliable than an arbitrary number
    # in an argument. For generic exceptions, use bounded primitive arguments.
    fallback = "other"
    if isinstance(record.exc_info, tuple) and len(record.exc_info) >= 2:
        exc = record.exc_info[1]
        visited = set()
        for _ in range(3):
            if not isinstance(exc, BaseException) or id(exc) in visited:
                break
            visited.add(id(exc))
            if isinstance(exc, socket.gaierror):
                return "dnsFailure"
            if isinstance(exc, ssl.SSLError):
                return "tlsFailure"
            if isinstance(exc, TimeoutError):
                return "timeout"
            if isinstance(exc, ConnectionError):
                return "connection"
            if isinstance(exc, PermissionError):
                return "permission"
            if fallback == "other":
                if isinstance(exc, OSError):
                    fallback = "osError"
                elif isinstance(exc, (TypeError, ValueError, KeyError)):
                    fallback = "invalidData"
            # BaseException's args and links bypass user-defined overrides.
            args = BaseException.args.__get__(exc)
            if type(args) is tuple:
                text += " " + _primitive_text(args[:4])
            cause = BaseException.__cause__.__get__(exc)
            exc = cause if cause is not None else BaseException.__context__.__get__(exc)
    for category, pattern in PATTERNS:
        if pattern.search(text):
            return category
    return fallback


def routine_warning(record):
    """HA's standard loader notice is informational, not an actual malfunction."""
    return (
        record.name == "homeassistant.loader"
        and type(record.msg) is str
        and record.msg.startswith("We found a custom integration ")
        and "has not been tested by Home Assistant" in record.msg[:1024]
    )
