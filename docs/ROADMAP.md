# Development roadmap

The four modules share a local runtime. Aggregate sensors and the first Checkpoint Charlie history foundation are implemented. The remaining items describe future work.

## Checkpoint Charlie

- Implemented: bounded local SQLite history, 90-day retention, 50,000-record cap, admin-only query action and fixed, redacted route labels. Configurable retention and row limits remain planned.
- Implemented: source grouping, first/last observations within the query window, sanitized paths, unverified client families and UTC daily totals. Optional reputation enrichment is now implemented; the graphical panel remains planned.
- Implemented: opt-in AbuseIPDB checks for public addresses only, with a personal key, 24-hour cache, persistent UTC request budget, provider quota handling and independent local monitoring. No automatic abuse reporting or blocking. Optional ASN and more granular geography require a separate provider and are not implemented.
- Implemented: five-level explainable risk, trusted-source exceptions, configurable thresholds and delivery, persistent grouping/cooldown and deferred quiet-hours summary. Optional critical-risk quiet-hours bypass is explicit; mobile OS critical sounds are not requested. Charts, redacted export and graphical settings remain planned.
- Investigate reliable signals for successful logins and account changes before committing to coverage.

## Automation Monitor

Add per-automation history, execution errors, durations, skipped runs, conflicting actions and loop detection. Flag inactivity after 30 or 90 observed days and account for disabled rules and monitoring gaps. Support expected schedules, thresholds and exemptions. Never disable automations automatically.

## System Monitor

Group repeated errors, identify new incidents, track recovery and reauthentication issues, and correlate restart and version timelines. Support filters for known errors.

## Watchdog and shared UI

Add checks for storage, ingestion, retention, dropped events and external provider availability. Provide an administrator panel, separate module settings, localized notifications and sanitized automation events. Independent outage detection requires an external monitor.
