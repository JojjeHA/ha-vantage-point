# Changelog

## Unreleased

- Add opt-in Automation Monitor summaries, quiet hours, persistent delivery intervals and separate Medium/High tests.
- Respect the Home Assistant clock format and use singular labels for one search result in English and Swedish.

- Add per-check exceptions and individual thresholds with optional expiration, quick ignore, grouped findings, an Exceptions view and typed history deletion confirmation.

- Link automation names and trace history, display seconds, allow administrators to acknowledge and reopen findings and clear one automation's history with confirmation.
- Show a single focus ring in both dashboard search fields.

- Add Automation Monitor with searchable activity, logged errors, possible loops and conflicting commands, inactivity, thresholds and exclusions. Store observations locally and restrict dashboard access to administrators.
- Explain notification playback on receiving phones in setup, test confirmation and README. Add frontend refresh instructions.

- Add editable iOS sound dropdowns, a separate Android channel form, and confirmed iOS sound previews before saving. Keep the existing dashboard test for saved settings.

- Add configurable sounds by severity, Android channels, optional iOS critical volume and an admin-only test notification under Alerts. Preserve existing behavior by default and skip tests during quiet hours.
- Document group actions, optional AbuseIPDB setup and notification testing.

- Security Dashboard: administrator-only sidebar panel, live overview, UTC activity chart, searchable/paginated event and IP-source views, cached IP profiles, alert history and monitoring status. Bundled responsive English/Swedish interface with light and dark themes.
- Add bounded dashboard queries and tests for filters, paging, admin websocket access, panel lifecycle and frontend rendering/escaping.

- Security Alerts: five-level local risk, configurable thresholds, exact IP/CIDR exceptions, optional grouped notifications, persistent cooldown, quiet-hours summaries, explicitly enabled critical-risk bypass and a sanitized automation event.
- Four new sensors, bounded alert delivery history, separate configuration menu and alert tests.

- IP Intelligence: optional read-only AbuseIPDB integration, admin-only source profiles, 24-hour cache, persistent daily quota, rate-limit backoff, private-address filtering and three diagnostic sensors.
- Add options flow, masked key input, provider and lifecycle tests.

- Checkpoint Charlie: bounded SQLite history, safe request labels, admin-only history action, source grouping, UTC daily summaries, rolling security counters and history storage diagnostics.
- Add tests for retention, queue overflow, redaction, reload, database failure recovery and admin access.

## 0.1.0b1

First development build. Adds local aggregate counters, a logging hook check, English and Swedish setup, bundled icons and automated validation. No external API or blocking.
