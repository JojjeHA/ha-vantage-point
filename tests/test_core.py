"""Exercise the actual HA event bus, Store, sensors and lifecycle with a platform stub."""

import asyncio
import logging
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

from homeassistant.core import HomeAssistant
from homeassistant.helpers.storage import Store

from custom_components import ha_vantage_point as integration
from custom_components.ha_vantage_point import config_flow, sensor
from custom_components.ha_vantage_point.checkpoint_charlie import LOGGER
from custom_components.ha_vantage_point.const import DOMAIN


def test_core(tmp_path):
    asyncio.run(lifecycle(tmp_path))


async def lifecycle(tmp_path):
    hass = HomeAssistant(str(tmp_path))
    hass.config_entries = Mock()
    hass.config_entries.async_forward_entry_setups = AsyncMock()
    hass.config_entries.async_unload_platforms = AsyncMock(return_value=True)
    assert config_flow.VantagePointConfigFlow.VERSION == 1
    for cycle in range(2):
        cleanup = []
        entry = SimpleNamespace(entry_id="test", async_on_unload=cleanup.append)
        assert await integration.async_setup_entry(hass, entry)
        entities = []
        await sensor.async_setup_entry(hass, entry, entities.extend)
        assert len(entities) == 7
        assert entities[-1].native_value == 1
        hass.bus.async_fire("automation_triggered", {"entity_id": "automation.demo"})
        logging.getLogger(LOGGER).warning(
            "Banned IP 192.0.2.1 for too many login attempts"
        )
        await hass.async_block_till_done()
        assert entities[3].native_value == entities[4].native_value == cycle + 1
        assert await integration.async_unload_entry(hass, entry)
        for unsubscribe in cleanup:
            unsubscribe()
        assert entities[-1].native_value == 0
    await integration.async_remove_entry(hass, entry)
    assert await Store(hass, 1, DOMAIN).async_load() is None
