"""Local monitoring for Home Assistant."""

import logging
from datetime import timedelta

import voluptuous as vol
from homeassistant.const import EVENT_HOMEASSISTANT_STOP, Platform
from homeassistant.core import SupportsResponse
from homeassistant.exceptions import HomeAssistantError, Unauthorized
from homeassistant.helpers.event import async_track_time_interval
from homeassistant.helpers.service import async_register_admin_service
from homeassistant.helpers.storage import Store

from .automation_data import DB_NAME as AUTO_DB
from .automation_data import AutomationHistory
from .cerberus import History as CerberusHistory
from .checkpoint_charlie import normalized_address
from .const import DOMAIN
from .dashboard import async_setup_dashboard, register_panel, remove_panel
from .runtime import Runtime
from .security_history import DB_NAME, REPORT_LIMIT, RETENTION_DAYS, SecurityHistory
from .system_monitor import DB_NAME as SYSTEM_DB
from .system_monitor import SystemHistory

PLATFORMS = [Platform.SENSOR]
HISTORY_ACTION = "security_history"


def _valid_ip(value):
    try:
        return str(normalized_address(value))
    except ValueError as err:
        raise vol.Invalid("Invalid IP address") from err


async def async_setup(hass, config):
    """Register the admin-only history action at integration setup."""

    async def history(call):
        # Do not expose details to unauthenticated/system service contexts.
        if not call.context.user_id:
            raise Unauthorized(context=call.context)
        runtime = hass.data.get(DOMAIN)
        if runtime is None:
            raise HomeAssistantError("HA Vantage Point is not loaded")
        return await runtime.async_report(
            call.data["days"], call.data["limit"], call.data.get("ip")
        )

    async_register_admin_service(
        hass,
        DOMAIN,
        HISTORY_ACTION,
        history,
        schema=vol.Schema(
            {
                vol.Optional("days", default=7): vol.All(
                    vol.Coerce(int), vol.Range(min=1, max=RETENTION_DAYS)
                ),
                vol.Optional("limit", default=50): vol.All(
                    vol.Coerce(int), vol.Range(min=1, max=REPORT_LIMIT)
                ),
                vol.Optional("ip"): vol.All(str, _valid_ip),
            }
        ),
        supports_response=SupportsResponse.ONLY,
    )
    await async_setup_dashboard(hass)
    return True


async def async_setup_entry(hass, entry):
    """Load storage and start observation once the sensor platform is ready."""
    runtime = await Runtime.async_create(hass, entry.options)
    entry.runtime_data = runtime
    await runtime.async_persist(schedule_lookup=False)
    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)
    hass.data[DOMAIN] = runtime
    monitor = runtime.monitor
    root = logging.getLogger()
    root.addHandler(monitor)
    entry.async_on_unload(lambda: root.removeHandler(monitor))
    entry.async_on_unload(monitor.close)
    runtime.automations.subscribe()
    entry.async_on_unload(runtime.automations.stop)
    entry.async_on_unload(
        async_track_time_interval(hass, runtime.async_persist, timedelta(minutes=1))
    )
    entry.async_on_unload(
        hass.bus.async_listen_once(EVENT_HOMEASSISTANT_STOP, runtime.async_stop)
    )
    await runtime.cerberus.check()
    entry.async_on_unload(
        async_track_time_interval(hass, runtime.cerberus.check, timedelta(minutes=1))
    )
    register_panel(hass)
    runtime._schedule_intelligence()
    runtime._schedule_alerts()
    return True


async def async_unload_entry(hass, entry):
    """Stop ingestion and flush the local databases on reload."""
    if not await hass.config_entries.async_unload_platforms(entry, PLATFORMS):
        return False
    runtime = entry.runtime_data
    hass.data.pop(DOMAIN, None)
    remove_panel(hass)
    root = logging.getLogger()
    root.removeHandler(runtime.monitor)
    await runtime.async_close()
    return True


async def async_remove_entry(hass, entry):
    """Delete local counters and history when the integration is removed."""
    await Store(hass, 1, DOMAIN).async_remove()
    await hass.async_add_executor_job(
        CerberusHistory(hass.config.path(".storage")).remove
    )
    history = SecurityHistory(hass.config.path(".storage", DB_NAME))
    await hass.async_add_executor_job(history.remove)
    activity = AutomationHistory(hass.config.path(".storage", AUTO_DB))
    await hass.async_add_executor_job(activity.remove)
    await hass.async_add_executor_job(
        SystemHistory(hass.config.path(".storage", SYSTEM_DB)).remove
    )
