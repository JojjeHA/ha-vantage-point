"""Exercise the HA event bus, Store, secured service and lifecycle with a platform stub."""

import asyncio
import logging
import sqlite3
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

import pytest
from homeassistant.core import Context, HomeAssistant
from homeassistant.exceptions import HomeAssistantError, Unauthorized
from homeassistant.helpers.storage import Store

from custom_components import ha_vantage_point as integration
from custom_components.ha_vantage_point import config_flow, sensor
from custom_components.ha_vantage_point.checkpoint_charlie import LOGGER
from custom_components.ha_vantage_point.const import DOMAIN
from custom_components.ha_vantage_point.security_history import DB_NAME


def test_core(tmp_path):
    asyncio.run(lifecycle(tmp_path))


async def lifecycle(tmp_path):
    hass = HomeAssistant(str(tmp_path))
    hass.config_entries = Mock()
    hass.config_entries.async_forward_entry_setups = AsyncMock()
    hass.config_entries.async_unload_platforms = AsyncMock(return_value=True)
    hass.auth = Mock()
    hass.auth.async_get_user = AsyncMock(
        side_effect=lambda user_id: SimpleNamespace(is_admin=user_id == "admin")
    )
    assert config_flow.VantagePointConfigFlow.VERSION == 1
    assert await integration.async_setup(hass, {})

    async def report(user_id="admin", data=None):
        return await hass.services.async_call(
            DOMAIN,
            integration.HISTORY_ACTION,
            data or {},
            blocking=True,
            return_response=True,
            context=Context(user_id=user_id),
        )

    with pytest.raises(HomeAssistantError):
        await report()
    for cycle in range(2):
        cleanup = []
        entry = SimpleNamespace(entry_id="test", async_on_unload=cleanup.append)
        assert await integration.async_setup_entry(hass, entry)
        entities = []
        await sensor.async_setup_entry(hass, entry, entities.extend)
        assert len(entities) == 13
        by_key = {entity.translation_key: entity for entity in entities}
        assert by_key["watchdog"].native_value == 1
        assert by_key["security_history_status"].native_value == 1
        hass.bus.async_fire("automation_triggered", {"entity_id": "automation.demo"})
        logging.getLogger(LOGGER).warning(
            "Banned IP 192.0.2.1 for too many login attempts"
        )
        logging.getLogger(LOGGER).warning(
            "Login attempt or request with invalid authentication from client "
            "(8.8.8.8). Requested URL: '/api/config?token=SECRET'. (curl/1)"
        )
        await hass.async_block_till_done()
        assert by_key["bans"].native_value == by_key["runs"].native_value == cycle + 1
        assert by_key["external_auth"].native_value == cycle + 1
        with pytest.raises(Unauthorized):
            await report("not-admin")
        with pytest.raises(Unauthorized):
            await report(None)
        data = await report(data={"ip": "8.8.8.8"})
        assert data["totals"]["events"] == cycle + 1
        assert data["events"][0]["path"] == "/api/config"
        assert "SECRET" not in repr(data)
        assert by_key["security_failures_24h"].native_value == cycle + 1 + cycle

        if cycle == 0:
            runtime = entry.runtime_data
            logging.getLogger(LOGGER).warning(
                "Login attempt or request with invalid authentication from client (10.0.0.2)."
            )
            with patch.object(
                runtime.history, "write", side_effect=sqlite3.OperationalError
            ):
                with pytest.raises(HomeAssistantError):
                    await report()
                assert by_key["security_history_status"].native_value == 0
            assert (await report(data={"ip": "10.0.0.2"}))["totals"]["events"] == 1
            assert by_key["security_history_status"].native_value == 1

        assert await integration.async_unload_entry(hass, entry)
        for unsubscribe in cleanup:
            unsubscribe()
        assert by_key["watchdog"].native_value == 0
        with pytest.raises(HomeAssistantError):
            await report()
    await integration.async_remove_entry(hass, entry)
    assert await Store(hass, 1, DOMAIN).async_load() is None
    assert not Path(hass.config.path(".storage", DB_NAME)).exists()
