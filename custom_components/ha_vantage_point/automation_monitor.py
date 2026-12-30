"""Count observed automation starts, including manual runs."""

from homeassistant.core import callback


def subscribe(hass, monitor):
    @callback
    def started(event):
        monitor.increment("runs")

    return hass.bus.async_listen("automation_triggered", started)
