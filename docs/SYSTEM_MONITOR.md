# System Monitor

[← HA Vantage Point](../README.md)

Open **HA Vantage Point → System Monitor** as an administrator. This module starts automatically and requires no API key. It observes Home Assistant logs and integration states. It leaves integrations and logging levels unchanged. [System notifications](#system-notifications) are optional and off by default.

## Overview

Select 24 hours, 7, 30 or 90 days. Select a metric to inspect the matching records. **Errors** and **Critical** count separate log levels. **Error groups** counts distinct combinations of source, severity and category. **Needs attention now** counts currently affected integration domains, regardless of the period. Chart buckets use UTC. Tables use the dashboard clock.

**System errors logged** remains a cumulative sensor for both levels. It may include records from before this dashboard was installed. Monitoring has no backfill. One failure can produce multiple log entries.

## Incidents

Search for a domain such as `volvo`. Sources beginning with `ha.` refer to built-in components, `custom.` to custom integrations and `core.` to other Home Assistant loggers. Only ERROR and CRITICAL records reaching the logging hook under `homeassistant.` and `custom_components.` are included. Categories use recognized exception types first. Otherwise, a bounded part of the message template and basic arguments can suggest timeouts, connection issues, authentication or permission failures, rate limits and API errors. These hints can be wrong. Unrecognized and older records retain their original category. Different underlying causes can share a group.

- **First seen in period** means there is no earlier occurrence in retained history. First and last timestamps describe the selected period.
- **Repeated** shows groups with at least two records in the period.
- **Mark as known** labels the group across periods. Select **Unmarked** to focus on other groups. Counts continue. Select **Known** to remove a label, even if its group has aged out.
- Open **Settings → System → Logs** and compare the source and time to investigate. The panel stores no original messages or traces.

## Occurrences

Select **Occurrences** beside an incident group to filter by its source, level and category. Clear the search to review all records in the period.

- **Acknowledge** removes a single record from the **Open** filter and from pending threshold calculations. **Reopen** restores its review state without replaying notifications.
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

By default, local SQLite history is limited to 90 days and 50,000 observations across all event types. Oldest observations expire first. Unresolved status and known labels persist separately. A bounded queue protects memory during error bursts. A warning indicates dropped records or missing inventory. A crash may lose buffered events. Removing the integration removes this database. See [Privacy](PRIVACY.md) and [Watchdog](WATCHDOG.md).
