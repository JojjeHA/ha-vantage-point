"""Register the local HA panel and its server-enforced admin websocket endpoint."""

import sqlite3
from pathlib import Path

import voluptuous as vol
from homeassistant.components import frontend, websocket_api
from homeassistant.components.http import StaticPathConfig
from homeassistant.exceptions import HomeAssistantError

from . import cerberus_dashboard, cerberus_tests, diagnostics
from .async_util import finish
from .automation_data import ID
from .automation_data import TYPES as AUTO_TYPES
from .automation_data import VIEWS as AUTO_VIEWS
from .checkpoint_charlie import normalized_address
from .const import DOMAIN
from .dashboard_data import KINDS, MAX_PAGE, SCOPES, SEVERITIES, SORTS, VIEWS
from .notification_sounds import LEVELS
from .system_monitor import DOMAIN_RE, ISSUES, valid_group
from .system_monitor import VIEWS as SYS_VIEWS

PANEL_PATH = "ha-vantage-point"
ASSET_PATH = "/ha_vantage_point_assets"
ELEMENT_NAME = "ha-vantage-point-panel"
WS_COMMAND = f"{DOMAIN}/security_dashboard"


def _valid_ip(value):
    try:
        return str(normalized_address(value))
    except ValueError as err:
        raise vol.Invalid("Invalid IP address") from err


@websocket_api.websocket_command(
    {
        vol.Required("type"): WS_COMMAND,
        vol.Optional("view", default="overview"): vol.In(VIEWS),
        vol.Optional("days", default=7): vol.All(int, vol.Range(min=1, max=90)),
        vol.Optional("page", default=0): vol.All(int, vol.Range(min=0, max=MAX_PAGE)),
        vol.Optional("scope", default="all"): vol.In(SCOPES),
        vol.Optional("kind", default="all"): vol.In(KINDS),
        vol.Optional("search", default=""): vol.All(str, vol.Length(max=128)),
        vol.Optional("severity", default="all"): vol.In(SEVERITIES),
        vol.Optional("sort", default="failures"): vol.In(SORTS),
        vol.Optional("ip"): vol.All(str, _valid_ip),
    }
)
@websocket_api.require_admin
@websocket_api.async_response
async def websocket_dashboard(hass, connection, msg):
    """No history, source details or settings are returned to non-admin clients."""
    runtime = hass.data.get(DOMAIN)
    if runtime is None:
        connection.send_error(msg["id"], "not_loaded", "HA Vantage Point is not loaded")
        return
    if msg["view"] == "profile" and not msg.get("ip"):
        connection.send_error(msg["id"], "invalid_format", "IP address required")
        return
    query = {key: value for key, value in msg.items() if key not in ("id", "type")}
    try:
        async with runtime.report_slots:
            if not runtime.active:
                raise HomeAssistantError("Not loaded")
            result = await runtime.async_dashboard(query)
    except HomeAssistantError:
        connection.send_error(
            msg["id"], "unavailable", "Security history is unavailable"
        )
        return
    except ValueError:
        connection.send_error(msg["id"], "invalid_format", "Invalid dashboard query")
        return
    connection.send_result(msg["id"], result)


@websocket_api.websocket_command(
    {
        vol.Required("type"): f"{DOMAIN}/test_notification",
        vol.Required("severity"): vol.In(LEVELS),
        vol.Optional("automation"): bool,
        vol.Optional("system"): bool,
        vol.Optional("cerberus"): bool,
    }
)
@websocket_api.require_admin
@websocket_api.async_response
async def websocket_test_notification(hass, connection, msg):
    """Only administrators can trigger tests, using existing destinations."""
    runtime = hass.data.get(DOMAIN)
    if runtime is None:
        connection.send_error(msg["id"], "not_loaded", "HA Vantage Point is not loaded")
        return
    if msg.get("cerberus"):
        if msg.get("system") or msg.get("automation") or msg["severity"] == "critical":
            connection.send_error(msg["id"], "invalid_level", "Invalid Cerberus test")
            return
        result = await runtime.async_test_notification(msg["severity"], cerberus=True)
    elif msg.get("system"):
        if msg.get("automation") or msg["severity"] == "critical":
            connection.send_error(msg["id"], "invalid_level", "Invalid system test")
            return
        result = await runtime.async_test_notification(msg["severity"], system=True)
    elif msg.get("automation"):
        if msg["severity"] == "critical":
            connection.send_error(
                msg["id"], "invalid_level", "No critical automation tests"
            )
            return
        result = await runtime.async_test_notification(msg["severity"], automation=True)
    else:
        result = await runtime.async_test_notification(msg["severity"])
    connection.send_result(msg["id"], {"result": result})


@websocket_api.websocket_command(
    {
        vol.Required("type"): f"{DOMAIN}/automation_dashboard",
        vol.Optional("view", default="activity"): vol.In(AUTO_VIEWS),
        vol.Optional("days", default=7): vol.In((1, 7, 30, 90, 365)),
        vol.Optional("kind", default="all"): vol.In(AUTO_TYPES),
        vol.Optional("grouped", default=False): bool,
        vol.Optional("compact", default=False): bool,
        vol.Optional("review", default="all"): vol.In(
            ("all", "open", "handled", "ignored")
        ),
        vol.Optional("order", default="starts"): vol.In(
            ("starts", "name", "errors", "bursts", "conflicts")
        ),
        vol.Optional("page", default=0): vol.All(int, vol.Range(min=0, max=MAX_PAGE)),
        vol.Optional("idle", default=30): vol.In((30, 90)),
        vol.Optional("search", default=""): vol.All(str, vol.Length(max=128)),
    }
)
@websocket_api.require_admin
@websocket_api.async_response
async def websocket_automations(hass, connection, msg):
    runtime = hass.data.get(DOMAIN)
    if runtime is None:
        connection.send_error(msg["id"], "not_loaded", "HA Vantage Point is not loaded")
        return
    try:
        async with runtime.report_slots:
            if not runtime.active:
                raise HomeAssistantError("Not loaded")
            result = await runtime.automations.flush(msg)
        result["notification_status"] = (
            runtime.auto_alerts.blocked() or runtime.auto_alerts.status
        )
    except HomeAssistantError:
        connection.send_error(
            msg["id"], "unavailable", "Automation history unavailable"
        )
        return
    connection.send_result(msg["id"], result)


@websocket_api.websocket_command(
    {
        vol.Required("type"): f"{DOMAIN}/automation_review",
        vol.Required("action"): vol.In(("ack", "reopen", "clear", "delete")),
        vol.Required("key"): vol.All(str, vol.Length(min=1, max=261)),
        vol.Optional("confirm"): str,
    }
)
@websocket_api.require_admin
@websocket_api.async_response
async def websocket_review(hass, connection, msg):
    runtime = hass.data.get(DOMAIN)
    if runtime is None:
        connection.send_error(msg["id"], "not_loaded", "HA Vantage Point is not loaded")
        return
    action, key = msg["action"], msg["key"]
    if action == "clear":
        valid = ID.fullmatch(key) and msg.get("confirm") == key
    else:
        valid = len(key) == 32 and all(c in "0123456789abcdef" for c in key)
        if action == "delete":
            valid = valid and msg.get("confirm") == key
    if not valid:
        connection.send_error(
            msg["id"], "invalid_target", "Invalid target or confirmation"
        )
        return
    try:
        result = await runtime.automations.flush(operation=(action, key))
    except HomeAssistantError:
        connection.send_error(
            msg["id"], "unavailable", "Automation history unavailable"
        )
        return
    connection.send_result(msg["id"], result)


@websocket_api.websocket_command(
    {
        vol.Required("type"): f"{DOMAIN}/automation_rule",
        vol.Required("entity"): vol.All(
            str, vol.Match(r"^automation\.[a-z0-9_]{1,250}\Z")
        ),
        vol.Required("feature"): vol.In(("burst", "error", "conflict", "inactivity")),
        vol.Required("value"): vol.All(int, vol.Range(min=-1, max=300)),
        vol.Required("duration"): vol.All(int, vol.In((0, 1, 7, 30))),
    }
)
@websocket_api.require_admin
@websocket_api.async_response
async def websocket_rule(hass, connection, msg):
    runtime = hass.data.get(DOMAIN)
    if runtime is None:
        connection.send_error(msg["id"], "not_loaded", "HA Vantage Point is not loaded")
        return
    try:
        result = await runtime.automations.flush(
            operation=(
                "rule",
                msg["entity"],
                msg["feature"],
                msg["value"],
                msg["duration"],
            )
        )
    except HomeAssistantError:
        connection.send_error(
            msg["id"], "invalid_rule", "Could not save monitoring exception"
        )
        return
    connection.send_result(msg["id"], result)


@websocket_api.websocket_command(
    {
        vol.Required("type"): f"{DOMAIN}/system_dashboard",
        vol.Optional("compact", default=False): bool,
        vol.Optional("view", default="overview"): vol.In(SYS_VIEWS),
        vol.Optional("days", default=7): vol.In((1, 7, 30, 90)),
        vol.Optional("search", default=""): vol.All(str, vol.Length(max=128)),
        vol.Optional("page", default=0): vol.All(int, vol.Range(min=0, max=MAX_PAGE)),
        vol.Optional("filter", default="all"): vol.In(
            (
                "all",
                "open",
                "handled",
                "unknownGroup",
                "known",
                "newGroup",
                "repeatGroup",
                "errorGroups",
                "warning",
                "critical",
                "error",
                "attention",
                "pending",
                "loaded",
                *ISSUES,
            )
        ),
        vol.Optional("record_review", default="all"): vol.In(
            ("all", "open", "handled")
        ),
        vol.Optional("mark"): vol.All(str, vol.Length(min=1, max=110)),
        vol.Optional("known"): bool,
        vol.Optional("operation"): vol.In(
            ("ack", "ack_group", "reopen", "delete", "mute", "restore")
        ),
        vol.Optional("key"): vol.All(str, vol.Length(min=1, max=110)),
        vol.Optional("duration"): vol.In((0, 1, 7, 30)),
        vol.Optional("confirm"): str,
    }
)
@websocket_api.require_admin
@websocket_api.async_response
async def websocket_system(hass, connection, msg):
    runtime = hass.data.get(DOMAIN)
    if runtime is None:
        connection.send_error(msg["id"], "not_loaded", "Not loaded")
        return
    if op := msg.get("operation"):
        key = msg.get("key", "")
        if op in ("mute", "restore"):
            valid = (
                msg["view"] in ("integrations", "sysMuted")
                and DOMAIN_RE.fullmatch(key)
                and (op != "mute" or "duration" in msg)
            )
        elif op == "ack_group":
            valid = (
                msg["view"] == "incidents"
                and valid_group(key)
                and msg.get("confirm") == key
            )
        else:
            valid = (
                msg["view"] == "records"
                and len(key) == 32
                and all(c in "0123456789abcdef" for c in key)
                and (op != "delete" or msg.get("confirm") == key)
            )
        if not valid or "mark" in msg:
            connection.send_error(msg["id"], "invalid_format", "Invalid operation")
            return
    if ("mark" in msg) != ("known" in msg) or (
        "mark" in msg and (msg["view"] != "incidents" or not valid_group(msg["mark"]))
    ):
        connection.send_error(msg["id"], "invalid_format", "Invalid review")
        return
    try:
        async with runtime.report_slots:
            if not runtime.active:
                raise HomeAssistantError("Not loaded")
            result = await runtime.async_system(msg)
    except HomeAssistantError:
        connection.send_error(msg["id"], "unavailable", "System history unavailable")
        return
    connection.send_result(msg["id"], result)


@websocket_api.websocket_command(
    {
        vol.Required("type"): f"{DOMAIN}/cerberus_dashboard",
        vol.Optional("view", default="overview"): vol.In(cerberus_dashboard.VIEWS),
        vol.Optional("days", default=7): vol.In((1, 7, 30, 90)),
        vol.Optional("page", default=0): vol.All(int, vol.Range(min=0, max=1000000)),
    }
)
@websocket_api.require_admin
@websocket_api.async_response
async def websocket_cerberus(hass, connection, msg):
    runtime = hass.data.get(DOMAIN)
    if runtime is None:
        connection.send_error(msg["id"], "not_loaded", "HA Vantage Point is not loaded")
        return
    async with runtime.report_slots:
        if not runtime.active:
            connection.send_error(
                msg["id"], "not_loaded", "HA Vantage Point is not loaded"
            )
            return
        result = await finish(cerberus_dashboard.dashboard(hass, runtime.cerberus, msg))
    connection.send_result(msg["id"], result)


@websocket_api.websocket_command(
    {
        vol.Required("type"): f"{DOMAIN}/cerberus_review",
        vol.Required("action"): vol.In(("ack", "reopen", "mute", "resume")),
        vol.Required("code"): vol.All(str, vol.Length(min=1, max=80)),
        vol.Required("token"): vol.All(str, vol.Match(r"^[0-9a-f]{32}$")),
        vol.Optional("hours", default=24): vol.In((1, 24, 168)),
    }
)
@websocket_api.require_admin
@websocket_api.async_response
async def websocket_cerberus_review(hass, connection, msg):
    runtime = hass.data.get(DOMAIN)
    if runtime is None:
        connection.send_error(msg["id"], "not_loaded", "HA Vantage Point is not loaded")
        return
    try:
        await runtime.cerberus.review(msg)
    except (ValueError, OSError, sqlite3.Error):
        connection.send_error(msg["id"], "unavailable", "Refresh incident state")
        return
    connection.send_result(msg["id"], {"changed": True})


@websocket_api.websocket_command(
    {
        vol.Required("type"): f"{DOMAIN}/cerberus_tools",
        vol.Required("tool"): vol.In(("test", "simulate", "export")),
        vol.Optional("steps", default=list): vol.All(
            [vol.In(cerberus_tests.ACTIONS)], vol.Length(max=24)
        ),
    }
)
@websocket_api.require_admin
@websocket_api.async_response
async def websocket_cerberus_tools(hass, connection, msg):
    runtime = hass.data.get(DOMAIN)
    if runtime is None:
        connection.send_error(msg["id"], "not_loaded", "HA Vantage Point is not loaded")
        return
    watch = runtime.cerberus
    try:
        if msg["tool"] == "export":
            result = diagnostics.snapshot(watch)
        elif msg["tool"] == "test":
            result = await hass.async_add_executor_job(
                cerberus_tests.probes, watch.history.folder
            )
        else:
            result = await hass.async_add_executor_job(
                cerberus_tests.simulate, msg["steps"]
            )
    except (OSError, ValueError, sqlite3.Error):
        connection.send_error(msg["id"], "unavailable", "Cerberus tool unavailable")
        return
    connection.send_result(msg["id"], result)


async def async_setup_dashboard(hass):
    """Expose only bundled static frontend assets; no data is served statically."""
    root = Path(__file__).parent
    await hass.http.async_register_static_paths(
        [
            StaticPathConfig(
                f"{ASSET_PATH}/panel.js", str(root / "frontend" / "panel.js"), False
            ),
            StaticPathConfig(
                f"{ASSET_PATH}/panel.css", str(root / "frontend" / "panel.css"), False
            ),
            StaticPathConfig(
                f"{ASSET_PATH}/icon.png", str(root / "brand" / "icon.png"), False
            ),
        ]
    )
    websocket_api.async_register_command(hass, websocket_dashboard)
    websocket_api.async_register_command(hass, websocket_system)
    websocket_api.async_register_command(hass, websocket_cerberus)
    websocket_api.async_register_command(hass, websocket_cerberus_tools)
    websocket_api.async_register_command(hass, websocket_cerberus_review)
    websocket_api.async_register_command(hass, websocket_automations)
    websocket_api.async_register_command(hass, websocket_review)
    websocket_api.async_register_command(hass, websocket_rule)
    websocket_api.async_register_command(hass, websocket_test_notification)


def register_panel(hass):
    frontend.async_register_built_in_panel(
        hass,
        component_name="custom",
        sidebar_title="HA Vantage Point",
        sidebar_icon="mdi:radar",
        frontend_url_path=PANEL_PATH,
        require_admin=True,
        config={
            "_panel_custom": {
                "name": ELEMENT_NAME,
                "module_url": f"{ASSET_PATH}/panel.js?v=system-review1",
                "embed_iframe": False,
                "trust_external": False,
            }
        },
    )


def remove_panel(hass):
    frontend.async_remove_panel(hass, PANEL_PATH, warn_if_unknown=False)
