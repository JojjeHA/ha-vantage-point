# Watchdog · Cerberus Core

[← HA Vantage Point](../README.md)

Cerberus starts automatically with HA Vantage Point. Open **Settings → Devices & services → HA Vantage Point → Devices** and select the device. Look for **Cerberus health** and expand **Diagnostic**. The first stage provides sensors. The dedicated dashboard, Watchdog alerts, manual diagnostics and automatic recovery are planned separately.

## Check the result

- **Cerberus health** exposes the four module states under `modules` and active check codes under `checks`. The worst check determines the overall status. A disabled optional IP service is shown separately and does not lower health.
- **Active incidents** counts failing checks. **Critical incidents** counts the critical subset. A shared logging failure can affect several modules.
- **Healthy modules** has a maximum of four. **Last successful check** shows the last completed Cerberus sample. Its attributes show each module's successful processing timestamp in UTC. A check can succeed while detecting a problem.
- **Estimated monitoring uptime last 24h** measures sampled coverage. The first minute has insufficient history. Until 24 hours have elapsed, the calculation uses available history. Intervals spanning a stop, a gap longer than two minutes or a critical check at either endpoint contribute no covered time. **Monitoring gaps last 24h** counts intervals over two minutes, including planned downtime.
- **Pending records** shows queue depth by buffer. **Dropped records last 24h** counts lost buffer entries. A single event can enter multiple buffers.
- **Total database size** exposes the four storage reports. **Database growth last 24h** includes seven-day growth as an attribute. **Free disk space** measures the filesystem holding the configuration directory.
- **Failed notification channels last 24h** counts unsuccessful automatic channel calls across the three other modules. Tests are excluded. **Cleared checks last 24h** counts flags that disappeared between samples. A cleared flag does not imply a repair was performed.

## Reading the checks

Cerberus has a separate one-minute schedule. It does not need new security events, errors or automation starts to see successful processing. Sensor values refresh from memory every 15 seconds. File operations run in an executor.

| Check | Behavior |
| --- | --- |
| Heartbeat | Degraded at 2 minutes, warning at 5 and critical at 10 since the last successful cycle. |
| Logging and listeners | A missing root handler, unavailable HTTP warnings or missing automation subscriptions can indicate lost coverage. Registrations alone cannot prove end-to-end delivery. |
| Queues | After two consecutive busy samples, thresholds are 50%, 75% and 90%. New losses raise a critical flag immediately at the next sample. |
| Storage | Failed writes are critical. Failed reads, overdue pruning and free space below 1 GiB raise warnings. Below 256 MiB is critical. |
| Retention | A forecast below 90 days degrades health. This is a capacity advisory and can occur during normal operation. |
| Optional services | Existing provider status and background task failures are checked locally. Configured notification destinations are checked while alerts are enabled. A successful Home Assistant call cannot confirm phone delivery. |

If a flag appears after startup, check again after two cycles. Investigate persistent flags in **Settings → System → Logs**. Do not remove the integration to troubleshoot, as removal deletes its local history.

## Storage reports

Every 15 minutes Cerberus checks the main SQLite files for security, automation, system and its own history. It retries an unavailable report on the next cycle. Size excludes temporary journals, backups and Recorder. MB and GB use decimal units. Growth is a signed change in file size and may remain unknown until a comparison sample is available after 24 hours or seven days.

Reports include counts, row limits, earliest and latest retained timestamps, age of the oldest record in days, estimated records per day, expected retained days and suggested capacity for 90 days. Forecasts use up to seven days of retained events after at least one day of history. Empty or sparse data, manual deletions and downtime limit accuracy. Pruning counters include automatic age and row-cap removals since this update. No storage limit is changed automatically.

Cerberus retains up to 90 days or 140,000 samples. It cannot run during a complete Home Assistant outage. After monitoring resumes it can estimate missing time from the previous sample. An outage, clock change or delayed scheduler can produce similar gaps. See [Privacy](PRIVACY.md).

## Existing logging diagnostic

The **Watchdog logging hooks** diagnostic checks whether the integration’s handler is attached to the root logger, HTTP ban warnings are enabled and the relevant loggers propagate to the root.

| Value | Meaning |
| --- | --- |
| 1 | The logging checks passed. Filters, changes to message formats and upstream proxies can still affect coverage. |
| 0 | Check log levels, filters and integration loading. Refresh after reloading the integration. |

If this diagnostic is active but no events appear, check **Checkpoint Charlie → Overview → Monitoring status**. History storage and dropped records have separate diagnostics. A stopped Home Assistant instance requires external monitoring.

Checkpoint Charlie relies on the format and visibility of warnings from `homeassistant.components.http.ban`. Private IPv4 ranges and IPv6 unique local addresses count as local. Public unicast addresses count as external. Loopback and other special addresses may be unclassified. Proxies can hide the original source. Filters or changes to logging can cause missed records. An authentication failure alone does not establish an intrusion. Ban counts track observed messages, not the current blocklist.

[Checkpoint Charlie](CHECKPOINT_CHARLIE.md)
