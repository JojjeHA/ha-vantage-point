"""Serialize persistence and keep SQLite work off the Home Assistant event loop."""

import asyncio
import logging
import sqlite3

from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers.storage import Store

from .const import DOMAIN
from .monitor import Monitor
from .security_history import DB_NAME, SecurityHistory

_LOGGER = logging.getLogger(__name__)


class Runtime:
    def __init__(self, hass, store, saved):
        self.hass = hass
        self.store = store
        self.monitor = Monitor(saved)
        self.saved = self.monitor.snapshot()
        self.history = SecurityHistory(hass.config.path(".storage", DB_NAME))
        self.lock = asyncio.Lock()
        self.active = True
        self.history_failed = False

    @classmethod
    async def async_create(cls, hass):
        store = Store(hass, 1, DOMAIN, atomic_writes=True)
        return cls(hass, store, await store.async_load())

    async def _flush_history(self):
        batch = self.monitor.take_pending()
        try:
            stats = await self.hass.async_add_executor_job(self.history.write, batch)
        except (OSError, sqlite3.Error):
            self.monitor.restore_pending(batch)
            self.monitor.set_history_stats(None)
            if not self.history_failed:
                _LOGGER.error("Checkpoint Charlie history write failed; will retry")
            self.history_failed = True
            return False
        except asyncio.CancelledError:
            # SQLite may already have committed; stable record IDs prevent duplicates.
            self.monitor.restore_pending(batch)
            raise
        self.monitor.set_history_stats(stats)
        if self.history_failed:
            _LOGGER.info("Checkpoint Charlie history storage recovered")
        self.history_failed = False
        return True

    async def _persist(self):
        await self._flush_history()
        data = self.monitor.snapshot()
        if data != self.saved:
            await self.store.async_save(data)
            self.saved = data

    async def async_persist(self, _event=None):
        async with self.lock:
            if self.active:
                await self._persist()

    async def async_report(self, days, limit, ip):
        async with self.lock:
            if not self.active:
                raise HomeAssistantError("HA Vantage Point is not loaded")
            if not await self._flush_history():
                raise HomeAssistantError("Checkpoint Charlie history is unavailable")
            try:
                result = await self.hass.async_add_executor_job(
                    self.history.report, days, limit, ip
                )
            except (OSError, sqlite3.Error) as err:
                self.monitor.set_history_stats(None)
                raise HomeAssistantError(
                    "Checkpoint Charlie history is unavailable"
                ) from err
            result["dropped_since_start"] = self.monitor.history_value(
                "security_history_dropped"
            )
            return result

    async def async_close(self):
        async with self.lock:
            self.active = False
            await self._persist()
