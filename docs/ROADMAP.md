# Development roadmap

The four modules share a local runtime. All four modules have administrator dashboards.

## Checkpoint Charlie

- Implemented: bounded local SQLite history, configurable retention and row limits, admin-only query action and fixed, redacted route labels.
- Implemented: source grouping, first/last observations within the query window, sanitized paths, unverified client families and UTC daily totals. Implemented: optional reputation and graphical security panel with overview, event and IP-source views, time range, search, filters, charts and detailed IP profiles.
- Implemented: opt-in AbuseIPDB checks for public addresses only, with a personal key, 24-hour cache, persistent UTC request budget, provider quota handling and independent local monitoring. No automatic abuse reporting or blocking. Optional ASN and more granular geography require a separate provider and are not implemented.
- Implemented: five-level explainable risk, trusted-source exceptions, configurable thresholds and delivery, persistent grouping/cooldown and deferred quiet-hours summary. Optional critical-risk quiet-hours bypass is explicit; Companion App sounds, Android channels, opt-in iOS critical volume and an administrator test button are available. The panel displays risk indicators and alert history. Redacted export and dashboard-based editing of settings remain planned.
- Investigate reliable signals for successful logins and account changes before committing to coverage.

## Automation Monitor

Implemented: per-automation starts, recognized execution error logs, UTC charts with 365 days of totals, inventory search, threshold-based possible loops, opposing command detection, exclusions and enabled-time inactivity at 30/90 days. The admin panel is shared with Checkpoint Charlie. Administrators can review grouped findings, set expiring exceptions and enable aggregate notifications for new findings and inactivity thresholds.

Planned: trace-based outcomes and durations, skipped runs, expected schedules, richer conflict detection and baseline anomalies. Never disable automations automatically.

## System Monitor

Implemented: error groups, first observations, known labels, config entry state sampling, reauthentication, observed recovery and a Core session and version timeline. The dashboard also supports per-occurrence review and deletion, observed issue durations, recovery counts, opt-in notifications, per-domain mutes and text-based classification hints.

## Watchdog and shared UI

Implemented: local heartbeat, storage, retention estimates, queue checks, notification destination checks, passive IP Intelligence status and estimated coverage. The Cerberus dashboard includes current and historical incidents. Administrators can acknowledge incidents, mute checks temporarily and enable incident and recovery notifications. Self-tests and diagnostic export are available under Diagnostics. Bounded recovery remains planned. Independent outage detection requires an external monitor.
