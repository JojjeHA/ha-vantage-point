# Changelog

## Unreleased

- Security Alerts: five-level local risk, configurable thresholds, exact IP/CIDR exceptions, optional grouped notifications, persistent cooldown, quiet-hours summaries, explicitly enabled critical-risk bypass and a sanitized automation event.
- Four new sensors, bounded alert delivery history, separate configuration menu and alert tests.

- IP Intelligence: optional read-only AbuseIPDB integration, admin-only source profiles, 24-hour cache, persistent daily quota, rate-limit backoff, private-address filtering and three diagnostic sensors.
- Add options flow, masked key input, provider and lifecycle tests.

- Checkpoint Charlie: bounded SQLite history, safe request labels, admin-only history action, source grouping, UTC daily summaries, rolling security counters and history storage diagnostics.
- Add tests for retention, queue overflow, redaction, reload, database failure recovery and admin access.

## 0.1.0b1

First development build. Adds local aggregate counters, a logging hook check, English and Swedish setup, bundled icons and automated validation. No external API or blocking.
