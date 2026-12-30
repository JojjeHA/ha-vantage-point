"""Expose aggregate counters and privacy-preserving security statistics."""

from datetime import timedelta

from homeassistant.components.sensor import SensorEntity, SensorStateClass
from homeassistant.helpers.device_registry import DeviceInfo
from homeassistant.helpers.entity import EntityCategory

from .const import COUNTERS, DOMAIN, NAME, SECURITY_SENSORS
from .watchdog import hooks_ready

SCAN_INTERVAL = timedelta(seconds=15)


async def async_setup_entry(hass, entry, async_add_entities):
    async_add_entities(
        VantageSensor(entry, key) for key in (*COUNTERS, "watchdog", *SECURITY_SENSORS)
    )


class VantageSensor(SensorEntity):
    _attr_has_entity_name = True

    def __init__(self, entry, key):
        self.monitor = entry.runtime_data.monitor
        self._attr_translation_key = key
        self._attr_unique_id = f"{entry.entry_id}_{key}"
        self._attr_device_info = DeviceInfo(
            identifiers={(DOMAIN, entry.entry_id)}, name=NAME, manufacturer="JojjeHA"
        )
        if key in ("watchdog", "security_history_status", "security_history_dropped"):
            self._attr_entity_category = EntityCategory.DIAGNOSTIC
        elif key in COUNTERS:
            self._attr_state_class = SensorStateClass.TOTAL_INCREASING
        else:
            self._attr_state_class = SensorStateClass.MEASUREMENT

    @property
    def native_value(self):
        if self.translation_key == "watchdog":
            return int(hooks_ready(self.monitor))
        if self.translation_key in SECURITY_SENSORS:
            return self.monitor.history_value(self.translation_key)
        return self.monitor.snapshot()[self.translation_key]

    async def async_update(self):
        """Values are read from memory by native_value."""
