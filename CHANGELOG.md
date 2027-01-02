# Changelog

## 0.1.0b1

First public beta of HA Vantage Point for Home Assistant Core 2026.3.0 or later.

### Four local monitoring modules

- **[Checkpoint Charlie](docs/CHECKPOINT_CHARLIE.md):** observed rejected HTTP authentication requests and IP bans, security history, local risk indicators, optional read-only AbuseIPDB lookups and opt-in security notifications.
- **[Automation Monitor](docs/AUTOMATION_MONITOR.md):** starts, recognized execution errors, possible loops, conflicting commands and enabled-time inactivity. Investigate grouped or individual findings, navigate to automations, acknowledge, reopen, delete and configure per-check or expiring exceptions. Overview shows open, ignored and acknowledged counts separately. Optional finding summaries.
- **[System Monitor](docs/SYSTEM_MONITOR.md):** local integration health, grouped and individual error observations, known labels, notification mutes, observed recoveries, issue durations and a Core version timeline. Optional issue, error and recovery summaries. Opt-in warnings with separate counters and filters, routine startup notice exclusion, expanded privacy-preserving classification and verified Known labels. Review counts separate unreviewed and acknowledged occurrences from historical totals, with severity/review filters, one-click unreviewed navigation and confirmed bulk acknowledgement of exact groups in the selected period.
- **[Cerberus](docs/WATCHDOG.md):** independent local heartbeat, storage coverage and capacity, queue pressure, notification delivery indicators and health checks, with six administrator views, incident review, temporary mutes and optional incident/recovery summaries. Read-only self-tests, an isolated incident simulator and aggregate JSON diagnostics.
- The integration provides 34 sensors. Setup and the panel support English and Swedish. The four notification modules are independently opt-in and share destinations, quiet hours and compatible mobile sound settings.

### Retention, reliability and scale

- Separate, configurable local history stores; automation starts and findings have independent caps. Retain 365 UTC days of daily automation totals; annual chart labels include years.
- Automation start cap may be set up to 2,000,000 (default 100,000), with unchanged defaults and age limits. Other stores accept up to 500,000 records. Cerberus distinguishes capacity forecasts from actual incidents and waits seven days for forecast evidence.
- Drain dispatched persistence on cancellation, prevent duplicate notice replay, isolate failed background workers during shutdown, and attempt final persistence and stop-marker bookkeeping.
- Optimize grouped findings, SQL-paginated system records/timeline, compact dashboard table queries and concurrent report admission. Page bounds match configurable capacities.
- Tighten local database file permissions, show allocated and reusable SQLite pages separately, and include integration and Core versions in the redacted diagnostic export.

### Installation and limitations

- Install through a HACS custom repository or copy the complete integration folder. See the [installation guide](docs/INSTALLATION.md).
- Existing development users should back up and update in place. Removing the config entry deletes the local databases. Neither upgrading nor raising limits restores already pruned records.
- Monitoring begins when loaded. Coverage depends on available events and log formats. An observed start does not confirm success. Indicators require investigation. Independent outage detection requires an external monitor.
- External IP lookups and all four notification modules are off by default. See [privacy and retention](docs/PRIVACY.md).
