"""HA adapter for passive, per-automation observations."""

import asyncio
import logging
import sqlite3
from time import time

from homeassistant.core import callback
from homeassistant.exceptions import HomeAssistantError

from .automation_data import DB_NAME, QUEUE, Activity, AutomationHistory

_LOGGER = logging.getLogger(__name__)


class AutomationMonitor:
    def __init__(self, hass, monitor, options):
        self.hass = hass
        self.monitor = monitor
        self.activity = Activity(options)
        self.history = AutomationHistory(hass.config.path(".storage", DB_NAME), options)
        self.lock = asyncio.Lock()
        self.healthy = True
        self.closed = False
        self.listeners = []

    @callback
    def subscribe(self):
        for name, handler in (
            ("automation_triggered", self.started),
            ("call_service", self.command),
            ("state_changed", self.changed),
        ):
            self.listeners.append(self.hass.bus.async_listen(name, handler))

    @callback
    def stop(self):
        while self.listeners:
            self.listeners.pop()()

    @callback
    def started(self, event):
        self.monitor.increment("runs")
        self.activity.start(
            event.data.get("entity_id"), event.context.id, event.time_fired.timestamp()
        )

    @callback
    def changed(self, event):
        key = event.data.get("entity_id", "")
        if not key.startswith("automation."):
            return
        state = event.data.get("new_state")
        if state is None or state.state != "on":
            self.activity.resets.add(key)

    @callback
    def command(self, event):
        if event.context.id not in self.activity.contexts:
            return
        d = event.data
        data = d.get("service_data") or {}
        self.activity.command(
            event.context.id,
            d.get("domain"),
            d.get("service"),
            data.get("entity_id"),
            event.time_fired.timestamp(),
        )

    def inventory(self):
        return {
            s.entity_id: (
                str(s.attributes.get("friendly_name") or s.entity_id)[:256],
                s.state,
            )
            for s in self.hass.states.async_all("automation")
            if s.entity_id not in self.activity.excluded
        }

    async def flush(self, query=None, *, close=False, operation=None):
        async with self.lock:
            if self.closed:
                if query is not None or operation is not None:
                    raise HomeAssistantError("Automation monitor unloaded")
                return
            self.closed = close
            activity = self.activity
            errors, dropped = self.monitor.take_automation_errors()
            activity.dropped += dropped
            for ts, key in errors:
                if key not in activity.excluded and activity.setting_for(
                    key, "error", ts, 1
                ):
                    activity.add(ts, key, "error")
            inventory = self.inventory()
            enabled = {k for k, (_, state) in inventory.items() if state == "on"}
            rows = list(activity.pending)
            activity.pending.clear()
            resets = activity.resets
            resets.update(inventory.keys() - enabled)
            resets.update(activity.excluded)
            activity.resets = set()
            now = time()
            try:
                activity.rules = await self.hass.async_add_executor_job(
                    self.history.write, rows, enabled, resets, now
                )
                self.healthy = True
            except (OSError, sqlite3.Error) as err:
                activity.dropped += max(0, len(rows) + len(activity.pending) - QUEUE)
                capacity = QUEUE - len(activity.pending)
                if capacity:
                    activity.pending.extendleft(reversed(rows[-capacity:]))
                activity.resets.update(resets)
                if self.healthy:
                    _LOGGER.error("Automation history write failed")
                self.healthy = False
                if query is not None or operation is not None:
                    raise HomeAssistantError("Automation history unavailable") from err
                return
            if query is not None or operation is not None:
                try:
                    if operation is not None:
                        if operation[0] == "rule":
                            _, key, feature, value, duration = operation
                            if key not in inventory and value != -1:
                                raise HomeAssistantError("Unknown automation")
                            rule = await self.hass.async_add_executor_job(
                                self.history.change_rule,
                                key,
                                feature,
                                value,
                                duration,
                                now,
                            )
                            if value == -1:
                                activity.rules.pop((key, feature), None)
                            else:
                                activity.rules[key, feature] = rule
                            if feature == "burst":
                                activity.recent.pop(key, None)
                            return {"changed": 1}
                        action, key = operation
                        if action == "clear":
                            activity.forget(key)
                        count = await self.hass.async_add_executor_job(
                            self.history.manage, action, key
                        )
                        return {"changed": count}
                    result = await self.hass.async_add_executor_job(
                        self.history.report, inventory, query, now
                    )
                except (OSError, sqlite3.Error, ValueError) as err:
                    raise HomeAssistantError("Automation history unavailable") from err
                result.update(
                    dropped=activity.dropped,
                    threshold=activity.threshold,
                    window=activity.window,
                    excluded=len(activity.excluded),
                )
                return result
