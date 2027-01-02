# System Monitor

[← HA Vantage Point](../README.md)

Open **HA Vantage Point → System Monitor** as an administrator. This module starts automatically and requires no API key. Warning capture is optional and off by default. It observes Home Assistant logs and integration states. It leaves integrations and logging levels unchanged. [System notifications](#system-notifications) are optional and off by default.

## Overview

Select 24 hours, 7, 30 or 90 days. **Warnings**, **Errors** and **Critical** count separate log levels, including acknowledged occurrences. Each card also shows its unreviewed and acknowledged counts for the selected period. Select a severity card to jump directly to its unreviewed occurrences; change **Review** to **All** to inspect the full history. The Warnings card indicates when new warning capture is off; it still displays retained warning history. The chart shows warnings as a distinct series when enabled or present in the selected period. **Error groups** counts distinct error and critical combinations of source, severity and category; warnings do not inflate it. Its subtitle shows known and unmarked error groups with occurrences in the selected period; known labels without any observations in the period are not counted. **Needs attention now** counts currently affected integration domains, regardless of the period. Chart buckets use UTC. Tables use the dashboard clock.

**System errors logged** remains a cumulative sensor for both levels. It may include records from before this dashboard was installed. Monitoring has no backfill. One failure can produce multiple log entries. Warnings do not increment the cumulative error sensor.

## Incidents

Search for a domain such as `volvo`. Sources beginning with `ha.` refer to built-in components, `custom.` to custom integrations and `core.` to other Home Assistant loggers. ERROR and CRITICAL records reaching the logging hook under `homeassistant.` and `custom_components.` are included. Optional WARNING capture is described below. Categories use recognized exception types and bounded text and primitive arguments; categories include unavailable data or devices, network and DNS failures, TLS, compatibility, deprecation, setup, data updates, configuration, services, database and blocking I/O. These are hints, not confirmed causes. Unrecognized and older records retain their original category. Different underlying causes can share a group.

- **First seen in period** means there is no earlier occurrence in retained history. First and last timestamps describe the selected period.
- **Repeated** shows groups with at least two records in the period.
- **Mark as known** labels the group across periods. Select **Unmarked** to focus on other groups. Counts continue. A Known label does not acknowledge individual records or silence future notifications. A green **Known** label and a confirmed save message show the saved state; the **Known** filter works across periods, even if observations have aged out. Use **Remove known label** to unmark. Labels apply to the exact source, level and category; a newly recognized category is intentionally a different group, not automatically marked known. Previously stored categories and labels are not rewritten.
- The count column shows total, unreviewed and acknowledged occurrences. **Acknowledge all in period** asks for confirmation, then acknowledges every retained occurrence of that exact source, level and category in the selected period, not just the visible page. The confirmation reports how many newly received acknowledgements. Records outside the selected period and other groups remain unchanged. Future occurrences must be reviewed again even when the group is Known. History and the Known label are unaffected; acknowledged rows no longer contribute to pending error thresholds.
- Open **Settings → System → Logs** and compare the source and time to investigate. The panel stores no original messages or traces.

## Optional warning capture

Open **Settings → Devices & services → HA Vantage Point → Configure → System monitoring** and enable **Record warnings (WARNING)**. It starts collecting new warnings after the options reload. Existing warning history remains visible when you turn collection off. Routine Home Assistant loader notices about untested custom integrations are excluded. Other warnings (including deprecations, connection issues and blocking I/O) are recorded if the configured loggers deliver them. Authentication/IP-ban logging remains handled by Checkpoint Charlie.

Use the **Warnings** card on Overview to jump to unreviewed warnings, or the Warnings filter under **Incidents** and **Occurrences**. Warnings can be marked known, acknowledged, reopened or deleted. Warnings never qualify for System Monitor's error threshold or critical-log notifications. Integration status monitoring and Cerberus queue/write/drop checks still operate independently. No logging levels or integrations are modified.

## Occurrences

Select **Occurrences** beside an incident group to filter by its source, level and category. Clear the search to review all records in the period.

- **Review** filters **All**, **Unreviewed** or **Acknowledged**, independently of the severity filter and search. An occurrence can be both Known and Unreviewed: Known is the group label, acknowledgement is the individual review state.
- **Acknowledge** marks a single record as reviewed (not necessarily resolved) and removes it from the Unreviewed filter and pending error threshold calculations. **Reopen** restores its review state without replaying notifications. Neither changes the historical totals or chart; only deleting an occurrence or pruning history changes those totals.
- **Delete occurrence** requires typing `DELETE` (Swedish `RADERA`). It permanently removes one observation from this dashboard and updates historical totals. The cumulative sensor, original Home Assistant log, known labels and integration state history remain unchanged.
- Marking a group as known is a label only. Use **Mute notifications** for a notification exception.

## Integrations

The current view groups enabled config entries by domain. Disabled and ignored entries and integrations with no config entries are outside this view. The highest priority observed state wins, in this order.

1. An active reauthentication flow linked to an entry.
2. Setup error, migration error, failed unload or setup retry.
3. Not fully loaded, including transient states.
4. Loaded when all tracked entries in the domain are loaded.

The first two categories count toward **Needs attention now**. Use **Settings → Devices & services** to check individual accounts. A loaded entry can still have connectivity problems.

**Current issue duration** starts at the first observed problem and spans changes between problem states. **Recoveries in period** counts observed returns to loaded for that domain. Gaps, restarts and sampling can affect these estimates. For an issue already open at upgrade, timing begins at the first sample after upgrade.

## Exceptions

Under **Integrations** choose 24 hours, 7 days, 30 days or permanent, then select **Mute notifications**. This affects the entire domain, including multiple accounts and matching built-in or custom log sources. History, counters and current status remain visible. Review active rules under **Exceptions** or use **Resume notifications**. Muted errors are discarded from notification calculations. An unresolved integration problem can trigger a notice after the mute ends.

## System notifications

1. Open **Settings → Devices & services → HA Vantage Point → Configure → Security alerts**. Set a mobile destination and/or enable persistent notifications. Security delivery itself may remain off.
2. Open **Configure → System notifications** and enable the desired checks. Save your changes.
3. In **System Monitor → Overview** select Medium or High and send a test. It uses saved destinations, even during startup delay. Quiet hours block tests. Check the receiving phone and Home Assistant notification panel.

| Default | Behavior |
| --- | --- |
| 5 errors in 10 minutes | Rolling window per source, across categories. One CRITICAL log qualifies immediately for the next eligible summary. |
| 5 minute startup delay | After start or reload, record errors silently. During this interval new log events do not qualify for later notices. A persistent integration issue can still qualify after the delay. |
| 30 minutes between summaries | Shared across System Monitor checks. A qualifying source begins a new count after a summary. |
| Integration issues | Report ongoing setup failures, retries, migration and unload problems, and linked reauthentication flows once per episode. |
| Recovery | Report a return to loaded after an issue was included in a notification attempt. Log silence alone never triggers recovery. |

Checks run about once per minute. Quiet hours defer automatic summaries. Pending log and recovery observations expire after 24 hours or earlier if the underlying log entry is removed. Issues that clear before reporting may never generate a notification. To prevent feedback, the integration's own log source is excluded from error notifications.

Summaries include source names and may appear on lock screens. Errors and integration issues use High, recovery alone uses Medium. The module shares language, sound settings and quiet hours with security alerts. It never uses critical iOS delivery or quiet-hours bypass. A persistent summary replaces the previous system summary. Attempts are reserved before delivery to avoid duplicates. Failed deliveries are not automatically retried.

## Timeline

The monitor samples states about once per minute and on dashboard queries. Short-lived changes may be missed. **Loaded again** appears after an observed problem when all tracked entries for the domain are loaded. Removing the last tracked entry produces **No longer tracked**. A quiet log alone never proves recovery.

A session records the Core version at monitor setup. **Core startup observed** means setup occurred during startup. **Monitor started** also covers integration reloads. A version change compares consecutive retained sessions. Times mark observations, not the exact start or end of an outage.

## Storage

By default, local SQLite history is limited to 90 days and 50,000 observations across all event types. All observations expire by age. When the shared system row limit is reached, the oldest warnings are pruned first, then the oldest remaining observations; optional warning bursts cannot displace errors and status history that otherwise fit. Warning intake uses its own bounded buffer, separate from errors and status/session events. Unresolved status and known labels persist separately. A bounded queue protects memory during error bursts. A warning indicates dropped records or missing inventory. A crash may lose buffered events. Removing the integration removes this database. See [Privacy](PRIVACY.md) and [Watchdog](WATCHDOG.md).
