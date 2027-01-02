# Watchdog · Cerberus

[← HA Vantage Point](../README.md)

Cerberus starts automatically with HA Vantage Point. Open **Settings → Devices & services → HA Vantage Point → Devices** and select the device. Look for **Cerberus health** and expand **Diagnostic**. The device sensors and panel share the same monitoring data.

## Administrator dashboard

Open **HA Vantage Point → Cerberus**. The panel refreshes every minute while visible. Use the refresh button to request the latest available results. Opening a view never initiates a write, recovery action or notification.

| Tab | What to look for |
| --- | --- |
| Overview | Check overall health, healthy modules, active incidents, estimated monitoring uptime and total database size. Select a metric to open its related view. |
| Modules | Compare each module’s last successful processing time with its health, active checks and reported history write failures. |
| Incidents | Compare current checks with recorded episodes. Consecutive samples of the same check form one episode even if severity changes. Each row shows peak severity, first and last observations within the period and the first subsequent check without the flag. |
| Storage | Compare starts and findings independently. The file sizes below include both in the automation database. Use the horizontal scroll area for additional columns on narrow screens. |
| Timeline | Read peak severity from left to right. Grey indicates missing samples. The newest intervals appear first in the table. The 24-hour view uses UTC hours and longer views use UTC dates. |
| Diagnostics | Review queue depth, reported write failures, dropped records, gaps, cleared checks, failed notification channels and IP Intelligence status. |

**Incidents** and **Timeline** support 24 hours, 7, 30 and 90 days. The selected period and retained samples limit what is visible. The first and last intervals may be partial. A check can begin before the selected period. A gap can hide state changes. A missing recovery record alone does not establish that a problem is still active. Use the live list for current status. Historical capacity incidents from older versions may remain after the health policy changes.

### Reviewing incidents

In **Incidents → Active incidents**, choose **Acknowledge** to silence that occurrence, including its recovery. **Reopen** restores eligibility without resending the same reserved notice. A higher severity clears acknowledgement. A new occurrence after recovery has a new identifier. Refresh stale tabs before acting. Controls require an administrator and a successfully recorded check.

**Mute** suppresses notifications for that check for 1 hour, 24 hours or 7 days, including recurrences and escalations. Use **Muted checks → Resume notifications** to end a mute early. These actions persist across reloads. They leave monitoring, sensor states and the historical timeline intact. They cannot recall a notification already in progress.

## Cerberus notifications

1. Save a destination, quiet hours and language in **Configure → Security alerts**. Security delivery can remain off.
2. Open **Configure → Cerberus notifications**. Enable delivery. By default, warnings and critical incidents use High. Optional degraded notices and recovery messages use Medium. Mixed summaries use the highest applicable sound. Cerberus never requests critical audio or bypasses quiet hours.
3. Save and open **Cerberus → Overview**. Choose Medium or High and press **Send test notification**. Confirm to reach every saved destination. Listen on the receiving phone. Quiet hours also block tests. The startup delay applies only to automatic notices.

Automatic delivery is off by default. Checks run about once per minute. A five-minute startup delay and a 30-minute per-check recurrence interval are configurable. New checks are grouped into one message per cycle. A higher severity can trigger another message. A continuing incident does not repeat every interval. Only still-active problems qualify after quiet hours, startup delay or cooldown. Short-lived events may be visible only in history. Optional recovery messages follow a reserved alert and describe a cleared check. They do not perform a repair.

Delivery is reserved before dispatch. Failed or interrupted calls are not automatically retried, and a recovery can arrive even if the original notice was missed. Cerberus notification-channel failures remain visible without recursively notifying. If its own history write fails, Cerberus uses in-memory suppression until recovery or restart. Home Assistant must be running to send alerts. An external monitor is needed for complete outages.

## Self-tests and export

Open **Cerberus → Diagnostics** as an administrator.

- **Run self-tests** checks read access to each of the four local databases, heartbeat and capacity thresholds, incident review, and notification decisions. A failed database probe can indicate an unavailable file or a temporary lock. Refresh and retry. A pass verifies the tested reads and logic only. Use **Overview → Send test notification** separately for real delivery.
- **Simulate incident** starts an isolated warning. Try **Acknowledge → Reopen → Mute → Critical → Advance 1 hour → Recover**. Simulated notices show the decisions made with delivery and recovery enabled, outside quiet hours. A one-hour mute also blocks escalation until expiry. The test uses an in-memory database, sends no messages and leaves real health, history and settings unchanged. End the simulation to restart after 24 steps. Changing modules clears the session.
- **Download diagnostics (.json)** saves a local snapshot. It includes the integration and Core versions, UTC generation time, module health, check codes, queue depths, aggregate review counts, storage limits and metrics. It excludes credentials, addresses, notification destinations, entity IDs, raw logs and review tokens. Review it before sharing. The same summary is available through the Home Assistant configuration entry diagnostics interface.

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
| Retention | After seven days of evidence, projected history below the configured minimum degrades health. Below seven days it raises a warning. |
| Optional services | Existing provider status and background task failures are checked locally. Configured notification destinations are checked while alerts are enabled. A successful Home Assistant call cannot confirm phone delivery. |

If a flag appears after startup, check again after two cycles. Investigate persistent flags in **Settings → System → Logs**. Do not remove the integration to troubleshoot, as removal deletes its local history.

## Storage reports

Every 15 minutes Cerberus checks the main SQLite files for security, automation, system and its own history. It retries an unavailable report on the next cycle. Size excludes temporary journals, backups and Recorder. MB and GB use decimal units. Growth is a signed change in file size and may remain unknown until a comparison sample is available after 24 hours or seven days.

Reports include counts, row limits, earliest and latest retained timestamps, age of the oldest record in days, estimated records per day, expected retained days and suggested capacity for the selected duration. Forecasts use up to seven days of retained events after at least one day of history. Empty or sparse data, manual deletions and downtime limit accuracy. Pruning counters include automatic age and row-cap removals since this update. No storage limit is changed automatically.

### Storage & retention

Open **Settings → Devices & services → HA Vantage Point → Configure → Storage & retention**. Back up before lowering limits. Each detail store deletes its oldest records when either limit is reached. Raising a limit cannot restore deleted records. These options leave Recorder unchanged.

| Store | Default days | Default rows |
| --- | ---: | ---: |
| Checkpoint Charlie | 90 | 50,000 |
| Automation starts | 90 | 100,000 |
| Automation findings | 90 | 50,000 |
| System Monitor | 90 | 50,000 |
| Cerberus | 90 | 140,000 |

Each store accepts 7–90 days. Automation starts accepts 10,000–2,000,000 rows; the other stores accept 10,000–500,000 rows. Existing settings and defaults are unchanged. The minimum desired history defaults to 14 days and is capped at each store's selected duration. At 4,005 starts per day, 100,000 rows cover about 25 days. A 500,000-row cap gives room for 90 days at that rate. [Automation daily totals](AUTOMATION_MONITOR.md#daily-totals-and-detail) follow their own fixed 365-day policy.

Inspect **Cerberus total database size → databases**. The automation entry describes starts, with findings under its own nested key. The file size includes both and the daily totals. The Database files table shows file size, allocated pages in use (including indexes and SQLite overhead), and reusable pages on the SQLite freelist. An unchanged file size after pruning is normal; SQLite can reuse those pages. These are sampled figures rather than logical payload sizes. Older automation pruning counters include both event types until upgrade. Empty stores report an unknown forecast. Cerberus tracks elapsed time since the earliest observed record across restarts and pruning. A scan of an empty store resets that clock. This is elapsed history, not a guarantee of continuous coverage.

| Forecast | Effect on health |
| --- | --- |
| Unknown or learning during the first seven days | No incident |
| Meets selected duration | Healthy |
| At least the minimum but below the selected duration | Informational only |
| At least seven days but below the minimum | Degraded |
| Below seven days after learning | Warning |

Write failures and data loss still raise critical incidents immediately on detection. To reproduce the synthetic test, run `python tests/benchmark_storage.py` from the repository root. It uses 241 automation IDs in a temporary directory, verifies five chart periods and checks that removing 400,000 starts preserves the finding and annual counts. See [Development](DEVELOPMENT.md#performance-tests) for larger synthetic scenarios.

By default, Cerberus retains up to 90 days or 140,000 samples. It cannot run during a complete Home Assistant outage. After monitoring resumes it can estimate missing time from the previous sample. An outage, clock change or delayed scheduler can produce similar gaps. See [Privacy](PRIVACY.md).

## Existing logging diagnostic

The **Watchdog logging hooks** diagnostic checks whether the integration’s handler is attached to the root logger, HTTP ban warnings are enabled and the relevant loggers propagate to the root.

| Value | Meaning |
| --- | --- |
| 1 | The logging checks passed. Filters, changes to message formats and upstream proxies can still affect coverage. |
| 0 | Check log levels, filters and integration loading. Refresh after reloading the integration. |

If this diagnostic is active but no events appear, check **Checkpoint Charlie → Overview → Monitoring status**. History storage and dropped records have separate diagnostics. A stopped Home Assistant instance requires external monitoring.

Checkpoint Charlie relies on the format and visibility of warnings from `homeassistant.components.http.ban`. Private IPv4 ranges and IPv6 unique local addresses count as local. Public unicast addresses count as external. Loopback and other special addresses may be unclassified. Proxies can hide the original source. Filters or changes to logging can cause missed records. An authentication failure alone does not establish an intrusion. Ban counts track observed messages, not the current blocklist.

[Checkpoint Charlie](CHECKPOINT_CHARLIE.md)
