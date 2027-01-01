# System Monitor

[← HA Vantage Point](../README.md)

Open **HA Vantage Point → System Monitor** as an administrator. This module starts automatically and requires no API key. It observes Home Assistant logs and integration states. It does not restart integrations, change logging levels or send notifications.

## Overview

Select 24 hours, 7, 30 or 90 days. Select a metric to inspect the matching records. **Errors** and **Critical** count separate log levels. **Error groups** counts distinct combinations of source, severity and category. **Needs attention now** counts currently affected integration domains, regardless of the period. Chart buckets use UTC. Tables use the dashboard clock.

**System errors logged** remains a cumulative sensor for both levels. It may include records from before this dashboard was installed. Monitoring has no backfill. One failure can produce multiple log entries.

## Incidents

Search for a domain such as `volvo`. Sources beginning with `ha.` refer to built-in components, `custom.` to custom integrations and `core.` to other Home Assistant loggers. Only ERROR and CRITICAL records reaching the logging hook under `homeassistant.` and `custom_components.` are included. Categories are derived from exception types. Messages without a recognized exception appear as **Unclassified**. Different underlying causes can share a group.

- **First seen in period** means there is no earlier occurrence in retained history. First and last timestamps describe the selected period.
- **Repeated** shows groups with at least two records in the period.
- **Mark as known** labels the group across periods. Select **Unmarked** to focus on other groups. Counts continue. Select **Known** to remove a label, even if its group has aged out.
- Open **Settings → System → Logs** and compare the source and time to investigate. The panel stores no original messages or traces.

## Integrations

The current view groups enabled config entries by domain. Disabled and ignored entries and integrations with no config entries are outside this view. The highest priority observed state wins, in this order.

1. An active reauthentication flow linked to an entry.
2. Setup error, migration error, failed unload or setup retry.
3. Not fully loaded, including transient states.
4. Loaded when all tracked entries in the domain are loaded.

The first two categories count toward **Needs attention now**. Use **Settings → Devices & services** to check individual accounts. A loaded entry can still have connectivity problems.

## Timeline

The monitor samples states about once per minute and on dashboard queries. Short-lived changes may be missed. **Loaded again** appears after an observed problem when all tracked entries for the domain are loaded. Removing the last tracked entry produces **No longer tracked**. A quiet log alone never proves recovery.

A session records the Core version at monitor setup. **Core startup observed** means setup occurred during startup. **Monitor started** also covers integration reloads. A version change compares consecutive retained sessions. Times mark observations, not the exact start or end of an outage.

## Storage

Local SQLite history is limited to 90 days and 50,000 observations across all event types. Oldest observations expire first. Unresolved status and known labels persist separately. A bounded queue protects memory during error bursts. A warning indicates dropped records or missing inventory. A crash may lose buffered events. Removing the integration removes this database. See [Privacy](PRIVACY.md) and [Watchdog](WATCHDOG.md).
