# Development roadmap

The four modules share a local runtime. The first build contains aggregate sensors. The items below describe future work.

## Checkpoint Charlie

- Add bounded local SQLite history with daily cleanup, a configurable size limit and 90 days of retention by default. Restrict event details to administrators. Strip sensitive path segments, query strings and credentials before storage.
- Group failures by source and time window. Show first and last observations, sanitized paths and unverified client hints. Keep local observations separate from third-party reputation.
- Offer opt-in AbuseIPDB lookups for public addresses only, with a personal key, a 24-hour cache, quota handling and local fallback. No automatic abuse reporting or blocking.
- Add explainable severity, trusted-source exceptions, charts, redacted export and configurable alerts. Start with five failures per address in ten minutes, ten sources in fifteen minutes and thirty failures in five minutes. Group alerts, respect quiet hours and require explicit opt-in for critical delivery.
- Investigate reliable signals for successful logins and account changes before committing to coverage.

## Automation Monitor

Add per-automation history, execution errors, durations, skipped runs, conflicting actions and loop detection. Flag inactivity after 30 or 90 observed days and account for disabled rules and monitoring gaps. Support expected schedules, thresholds and exemptions. Never disable automations automatically.

## System Monitor

Group repeated errors, identify new incidents, track recovery and reauthentication issues, and correlate restart and version timelines. Support filters for known errors.

## Watchdog and shared UI

Add checks for storage, ingestion, retention, dropped events and external provider availability. Provide an administrator panel, separate module settings, localized notifications and sanitized automation events. Independent outage detection requires an external monitor.
