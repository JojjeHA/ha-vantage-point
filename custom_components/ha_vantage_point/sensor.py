"""Expose aggregate counters and privacy-preserving security statistics."""

from datetime import timedelta

from homeassistant.components.sensor import (
    SensorDeviceClass,
    SensorEntity,
    SensorStateClass,
)
from homeassistant.helpers.device_registry import DeviceInfo
from homeassistant.helpers.entity import EntityCategory

from .cerberus import KEYS, LEVELS
from .const import (
    ALERT_SENSORS,
    COUNTERS,
    DOMAIN,
    INTEL_SENSORS,
    NAME,
    SECURITY_SENSORS,
)
from .ip_intelligence import INTEL_STATUS
from .security_alerts import ALERT_STATUS, RISK_LEVELS
from .watchdog import hooks_ready

SCAN_INTERVAL = timedelta(seconds=15)


async def async_setup_entry(hass, entry, async_add_entities):
    async_add_entities(
        VantageSensor(entry, key)
        for key in (
            *COUNTERS,
            "watchdog",
            *SECURITY_SENSORS,
            *INTEL_SENSORS,
            *ALERT_SENSORS,
            *KEYS,
        )
    )


class VantageSensor(SensorEntity):
    _attr_has_entity_name = True

    def __init__(self, entry, key):
        self.monitor = entry.runtime_data.monitor
        self.intelligence = entry.runtime_data.intelligence
        self.alerts = entry.runtime_data.alerts
        self._attr_translation_key = key
        self._attr_unique_id = f"{entry.entry_id}_{key}"
        self._attr_device_info = DeviceInfo(
            identifiers={(DOMAIN, entry.entry_id)}, name=NAME, manufacturer="JojjeHA"
        )
        if key in KEYS:
            self.guard = entry.runtime_data.cerberus
            if key == "cerberus_health":
                self._attr_device_class = SensorDeviceClass.ENUM
                self._attr_options = list(LEVELS)
            else:
                self._attr_entity_category = EntityCategory.DIAGNOSTIC
                if key == "cerberus_last_check":
                    self._attr_device_class = SensorDeviceClass.TIMESTAMP
                else:
                    self._attr_state_class = SensorStateClass.MEASUREMENT
                    self._attr_native_unit_of_measurement = {
                        "cerberus_size": "MB",
                        "cerberus_growth": "MB",
                        "cerberus_free": "GB",
                        "cerberus_uptime": "%",
                    }.get(key)
        elif key in ALERT_SENSORS:
            if key in ("alerts_risk_level", "alerts_status"):
                self._attr_device_class = SensorDeviceClass.ENUM
                self._attr_options = list(
                    RISK_LEVELS if key == "alerts_risk_level" else ALERT_STATUS
                )
            if key != "alerts_risk_level":
                self._attr_entity_category = EntityCategory.DIAGNOSTIC
        elif key in INTEL_SENSORS:
            self._attr_entity_category = EntityCategory.DIAGNOSTIC
            if key == "intelligence_status":
                self._attr_device_class = SensorDeviceClass.ENUM
                self._attr_options = list(INTEL_STATUS)
        elif key in ("watchdog", "security_history_status", "security_history_dropped"):
            self._attr_entity_category = EntityCategory.DIAGNOSTIC
        elif key in COUNTERS:
            self._attr_state_class = SensorStateClass.TOTAL_INCREASING
        else:
            self._attr_state_class = SensorStateClass.MEASUREMENT

    @property
    def native_value(self):
        if self.translation_key in KEYS:
            return self.guard.read(self.translation_key.removeprefix("cerberus_"))
        if self.translation_key == "watchdog":
            return int(hooks_ready(self.monitor))
        if self.translation_key in ALERT_SENSORS:
            return self.alerts.snapshot()[self.translation_key.removeprefix("alerts_")]
        if self.translation_key in INTEL_SENSORS:
            return self.intelligence.snapshot()[
                self.translation_key.removeprefix("intelligence_")
            ]
        if self.translation_key in SECURITY_SENSORS:
            return self.monitor.history_value(self.translation_key)
        return self.monitor.snapshot()[self.translation_key]

    @property
    def extra_state_attributes(self):
        if self.translation_key in KEYS:
            return self.guard.attributes(self.translation_key.removeprefix("cerberus_"))
        return None

    async def async_update(self):
        """Values are read from memory by native_value."""
