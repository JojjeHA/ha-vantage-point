# Watchdog

[← HA Vantage Point](../README.md)

The **Watchdog logging hooks** diagnostic checks whether the integration’s handler is attached to the root logger, HTTP ban warnings are enabled and the relevant loggers propagate to the root.

| Value | Meaning |
| --- | --- |
| 1 | The logging checks passed. Filters, changes to message formats and upstream proxies can still affect coverage. |
| 0 | Check log levels, filters and integration loading. Refresh after reloading the integration. |

If this diagnostic is active but no events appear, check **Checkpoint Charlie → Overview → Monitoring status**. History storage and dropped records have separate diagnostics. A stopped Home Assistant instance requires external monitoring.

Checkpoint Charlie relies on the format and visibility of warnings from `homeassistant.components.http.ban`. Private IPv4 ranges and IPv6 unique local addresses count as local. Public unicast addresses count as external. Loopback and other special addresses may be unclassified. Proxies can hide the original source. Filters or changes to logging can cause missed records. An authentication failure alone does not establish an intrusion. Ban counts track observed messages, not the current blocklist.

[Checkpoint Charlie](CHECKPOINT_CHARLIE.md)
