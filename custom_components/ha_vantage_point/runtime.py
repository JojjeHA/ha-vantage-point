"""Serialize persistence and keep SQLite work off the Home Assistant event loop."""

import asyncio
import logging
import sqlite3
from time import time

from homeassistant.const import __version__
from homeassistant.core import CoreState
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.helpers.storage import Store
from homeassistant.util import dt as dt_util

from .abuseipdb import AbuseIPDB
from .alert_delivery import AlertDelivery
from .async_util import finish
from .automation_alerts import AutomationAlerts
from .automation_monitor import AutomationMonitor
from .cerberus import Cerberus
from .cerberus_alerts import CerberusAlerts
from .const import DOMAIN, INTEL_API_KEY, INTEL_DAILY_LIMIT, INTEL_ENABLED
from .ip_intelligence import (
    DEFAULT_DAILY_LIMIT,
    MAX_DAILY_LIMIT,
    Intelligence,
    valid_key,
)
from .monitor import Monitor
from .notification_sounds import SoundSettings
from .pruning import storage
from .security_alerts import AlertSettings, AlertWorker
from .security_history import DB_NAME, SecurityHistory
from .system_alerts import SystemAlerts
from .system_monitor import DB_NAME as SYSTEM_DB
from .system_monitor import SystemHistory, event, sample, warnings_enabled
from .watchdog import hooks_ready

_LOGGER = logging.getLogger(__name__)


class Runtime:
    def __init__(self, hass, store, saved, options):
        self.hass = hass
        self.store = store
        self.monitor = Monitor(saved, warnings=warnings_enabled(options))
        self.cerberus = Cerberus(self, options)
        self.automations = AutomationMonitor(hass, self.monitor, options)
        self.system = SystemHistory(
            hass.config.path(".storage", SYSTEM_DB), options, time()
        )
        self.system_failed = False
        self.saved = self.monitor.snapshot()
        days, limit = storage(options, "security")
        self.history = SecurityHistory(
            hass.config.path(".storage", DB_NAME), retention_days=days, max_events=limit
        )
        self.lock = asyncio.Lock()
        self.report_slots = asyncio.Semaphore(2)
        self.active = True
        self.close_task = None
        self.history_failed = False
        key = options.get(INTEL_API_KEY)
        enabled = options.get(INTEL_ENABLED) is True and valid_key(key)
        limit = options.get(INTEL_DAILY_LIMIT, DEFAULT_DAILY_LIMIT)
        if type(limit) is not int or not 1 <= limit <= MAX_DAILY_LIMIT:
            limit = DEFAULT_DAILY_LIMIT
        client = AbuseIPDB(async_get_clientsession(hass), key) if enabled else None
        self.intelligence = Intelligence(
            self.history,
            hass.async_add_executor_job,
            client.async_check if client else None,
            daily_limit=limit,
        )
        self.intel_task = None
        settings = AlertSettings.from_options(options)
        self.delivery = AlertDelivery(
            hass, settings, SoundSettings.from_options(options)
        )
        self.wd_alerts = CerberusAlerts(
            options, self.delivery, lambda: dt_util.now().time()
        )
        self.sys_alerts = SystemAlerts(
            options, self.delivery, lambda: dt_util.now().time()
        )
        self.test_busy = False
        self.next_test = 0
        self.alerts = AlertWorker(
            self.history,
            hass.async_add_executor_job,
            settings,
            self.delivery.async_deliver,
            lambda: dt_util.now().time(),
        )
        self.alert_task = None
        self.auto_alerts = AutomationAlerts(
            options, self.automations, self.delivery, lambda: dt_util.now().time()
        )

    @classmethod
    async def async_create(cls, hass, options):
        store = Store(hass, 1, DOMAIN, atomic_writes=True)
        runtime = cls(hass, store, await store.async_load(), options)
        phase = (
            "startup"
            if hass.state in (CoreState.not_running, CoreState.starting)
            else "attached"
        )
        runtime.monitor.system_events.append(
            event(time(), "session", __version__, phase)
        )
        return runtime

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

    async def _flush_system(self, query=None, periodic=False):
        batch = self.monitor.system_batch()
        try:
            states = (
                sample(self.hass.config_entries) if self.hass.config_entries else None
            )
            result = await self.hass.async_add_executor_job(
                self.system.sync,
                batch,
                states,
                time(),
                query,
                periodic
                and not self.sys_alerts.blocked()
                and (self.sys_alerts.task is None or self.sys_alerts.task.done()),
            )
        except asyncio.CancelledError:
            self.monitor.system_batch(batch)
            raise
        except Exception as err:
            self.monitor.system_batch(batch)
            if not self.system_failed:
                _LOGGER.error("System Monitor update failed, will retry")
            self.system_failed = True
            if query is not None:
                raise HomeAssistantError("System history unavailable") from err
            return None
        self.system_failed = False
        if result is not None and query is None:
            self.sys_alerts.task = self.hass.async_create_background_task(
                self.sys_alerts.dispatch(result), "System Monitor alerts"
            )
            return None
        if result is not None:
            result["notification_status"] = (
                self.sys_alerts.blocked() or self.sys_alerts.status
            )
            result["dropped"] = self.monitor.system_dropped
            result["status"] = {
                "logging_ok": self.monitor in logging.getLogger().handlers,
                "history_ok": True,
            }
        return result

    async def async_system(self, query):
        async with self.lock:
            if not self.active:
                raise HomeAssistantError("Not loaded")
            return await finish(self._flush_system(query))

    async def _persist(self, periodic=False):
        history_ok = await self._flush_history()
        if history_ok:
            self.cerberus.beat("security", time())
        await self.automations.flush(close=not self.active)
        if self.automations.healthy:
            self.cerberus.beat("automation", time())
        await self._flush_system(periodic=periodic)
        if not self.system_failed:
            self.cerberus.beat("system", time())
        await self._save_counters()
        return history_ok

    async def _save_counters(self):
        data = self.monitor.snapshot()
        if data != self.saved:
            await self.store.async_save(data)
            self.saved = data

    def _schedule_intelligence(self):
        if self.intel_task is not None and not self.intel_task.done():
            return
        self.intel_task = self.hass.async_create_background_task(
            self.intelligence.async_run(), "HA Vantage Point IP intelligence"
        )

    def _schedule_alerts(self):
        if self.alert_task is not None and not self.alert_task.done():
            return
        self.alert_task = self.hass.async_create_background_task(
            self.alerts.async_run(), "HA Vantage Point security alerts"
        )

    async def async_persist(self, _event=None, *, schedule_lookup=True):
        async with self.lock:
            if self.active:
                history_ok = await finish(self._persist(periodic=schedule_lookup))
                if schedule_lookup:
                    self.auto_alerts.schedule()
                if history_ok:
                    if schedule_lookup:
                        self._schedule_intelligence()
                        self._schedule_alerts()
                else:
                    if self.intelligence.enabled:
                        self.intelligence.status = "storage_error"
                    self.alerts.status = "storage_error"
                    self.alerts.assessment = None
                    self.alerts.attempts = None

    async def async_report(self, days, limit, ip):
        async with self.lock:
            if not self.active:
                raise HomeAssistantError("HA Vantage Point is not loaded")
            if not await finish(self._flush_history()):
                raise HomeAssistantError("Checkpoint Charlie history is unavailable")
            try:
                result = await finish(
                    self.hass.async_add_executor_job(
                        self.history.report, days, limit, ip
                    )
                )
            except (OSError, sqlite3.Error) as err:
                self.monitor.set_history_stats(None)
                raise HomeAssistantError(
                    "Checkpoint Charlie history is unavailable"
                ) from err
            result["dropped_since_start"] = self.monitor.history_value(
                "security_history_dropped"
            )
            result["ip_intelligence"] = self.intelligence.snapshot()
            result["security_alerts"] = self.alerts.snapshot()
            return result

    async def async_test_notification(
        self, severity, *, preview=None, automation=False, system=False, cerberus=False
    ):
        if not self.active:
            return "unavailable"
        now = asyncio.get_running_loop().time()
        if self.test_busy or now < self.next_test:
            return "wait"
        self.test_busy = True
        self.next_test = now + 5
        try:
            if cerberus:
                return await self.wd_alerts.send(severity=severity)
            if system:
                return await self.sys_alerts.send(severity=severity)
            if automation:
                return await self.auto_alerts.send(severity=severity)
            if preview is not None:
                return await self.delivery.async_preview(
                    preview, severity, self.alerts.local_time()
                )
            return await self.delivery.async_test(severity, self.alerts.local_time())
        finally:
            self.test_busy = False

    async def async_dashboard(self, query):
        """Return the read-only dashboard snapshot; no alerts or lookups are triggered."""
        async with self.lock:
            if not self.active:
                raise HomeAssistantError("HA Vantage Point is not loaded")
            if not await finish(self._flush_history()):
                raise HomeAssistantError("Checkpoint Charlie history is unavailable")
            try:
                result = await finish(
                    self.hass.async_add_executor_job(self.history.dashboard, query)
                )
            except (OSError, sqlite3.Error) as err:
                self.monitor.set_history_stats(None)
                raise HomeAssistantError(
                    "Checkpoint Charlie history is unavailable"
                ) from err
            result["status"] = {
                "history_ok": bool(
                    self.monitor.history_value("security_history_status")
                ),
                "logging_ok": hooks_ready(self.monitor),
                "dropped": self.monitor.history_value("security_history_dropped"),
                "intelligence": self.intelligence.snapshot(),
                "alerts": self.alerts.snapshot(),
            }
            return result

    async def async_close(self):
        """Share one close operation across stop, unload and cancelled callers."""
        if self.close_task is None:
            self.close_task = asyncio.create_task(
                self._close(), name="HA Vantage Point shutdown"
            )
        await finish(self.close_task)

    async def _close(self):
        async with self.lock:
            self.active = False
            logging.getLogger().removeHandler(self.monitor)
            self.automations.stop()
            self.intelligence.stop()
            self.alerts.stop()
            for task in (
                self.intel_task,
                self.alert_task,
                self.auto_alerts.task,
                self.sys_alerts.task,
                self.wd_alerts.task,
            ):
                if task is not None:
                    try:
                        await asyncio.shield(task)
                    except asyncio.CancelledError:
                        if not task.cancelled():
                            raise
                    except Exception:
                        # Do not log worker payloads, destinations or credentials.
                        _LOGGER.warning("Monitoring worker failed before shutdown")
            try:
                # A failure in one module must not prevent the others from flushing.
                for operation in (
                    self._flush_history,
                    lambda: self.automations.flush(close=True),
                    self._flush_system,
                    self._save_counters,
                ):
                    try:
                        await operation()
                    except (Exception, asyncio.CancelledError):
                        # The shared close task is shielded from its callers. An
                        # individual cancelled writer must not skip the rest.
                        _LOGGER.warning("Monitoring final persistence failed")
            finally:
                if self.cerberus.started:
                    await self.cerberus.check(stop=True)

    async def async_stop(self, _event):
        await self.async_close()
