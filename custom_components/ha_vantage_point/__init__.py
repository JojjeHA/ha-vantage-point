"""Local aggregate monitoring for Home Assistant."""

import logging
from datetime import timedelta

from homeassistant.const import EVENT_HOMEASSISTANT_STOP, Platform
from homeassistant.helpers.event import async_track_time_interval
from homeassistant.helpers.storage import Store

from .automation_monitor import subscribe
from .const import DOMAIN
from .monitor import Monitor

PLATFORMS = [Platform.SENSOR]


async def async_setup_entry(hass, entry):
    """Load counters and start observation once the sensor platform is ready."""
    store = Store(hass, 1, DOMAIN)
    monitor = Monitor(await store.async_load())
    entry.runtime_data = monitor
    saved = monitor.snapshot()

    async def persist(_event):
        nonlocal saved
        data = monitor.snapshot()
        if data != saved:
            await store.async_save(data)
            saved = data

    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)
    root = logging.getLogger()
    root.addHandler(monitor)
    entry.async_on_unload(lambda: root.removeHandler(monitor))
    entry.async_on_unload(monitor.close)
    entry.async_on_unload(subscribe(hass, monitor))
    entry.async_on_unload(
        async_track_time_interval(hass, persist, timedelta(minutes=1))
    )
    entry.async_on_unload(hass.bus.async_listen_once(EVENT_HOMEASSISTANT_STOP, persist))
    return True


async def async_unload_entry(hass, entry):
    """Flush counters on reload."""
    if not await hass.config_entries.async_unload_platforms(entry, PLATFORMS):
        return False
    await Store(hass, 1, DOMAIN).async_save(entry.runtime_data.snapshot())
    return True


async def async_remove_entry(hass, entry):
    """Delete local counters when the integration is removed."""
    await Store(hass, 1, DOMAIN).async_remove()
