# Changelog

## Unreleased

- Count open findings on Automation Monitor overview cards. Show ignored and acknowledged observations separately.
- Add Cerberus read-only database checks, an isolated incident simulator and aggregate JSON diagnostics.

- Add Cerberus acknowledgements, temporary notification mutes, opt-in incident and recovery summaries, and an administrator test button.

- Add six read-only administrator views for [Cerberus](docs/WATCHDOG.md). Show years on the Automation Monitor annual chart, tooltips and exact values.

- Configure detail retention by age and row count. Cerberus separates capacity estimates from incidents and waits seven days before raising forecast alerts.
- Keep automation findings independently of starts. Retain 365 UTC days of daily totals and backfill them from available history on upgrade.

- Add Cerberus Core with independent health checks, bounded local history, retention estimates and 14 new sensors. See [Watchdog](docs/WATCHDOG.md).

- Add System Monitor notification thresholds, startup delay, temporary and permanent mutes, recovery notices, issue duration, recovery counts, log classification hints and individual occurrence review.

- Add the administrator System Monitor dashboard, grouped error history, known labels, observed integration recovery and a Core version timeline. See [System Monitor](docs/SYSTEM_MONITOR.md).

## 0.1.0b1

First public beta of HA Vantage Point for Home Assistant Core 2026.3.0 or later.

### Included

- Findings opens on unacknowledged observations outside ignored checks. Review active exceptions and delete individual findings with confirmation.
- Module, installation and privacy guides now live in docs.

- Checkpoint Charlie groups rejected authentication requests and observed IP bans. Its administrator dashboard includes source history, local risk indicators, optional read-only AbuseIPDB lookups and configurable alerts.
- Automation Monitor tracks starts, recognized execution errors, possible loops, conflicting commands and enabled-time inactivity. Review grouped findings, open traces, acknowledge observations and set individual or expiring exceptions.
- Optional automation summaries share destinations and quiet hours with security alerts. Test saved settings from each dashboard. Compatible mobile actions support iOS sounds and Android channels.
- Twenty sensors include aggregate system error counts and logging hook diagnostics. Setup and the panel support English and Swedish.

### Installation and limitations

- Install through a HACS custom repository or copy the complete integration folder. See the [installation guide](README.md#installation).
- Existing development users should back up and update in place. Removing the config entry deletes the local databases.
- Monitoring begins when loaded. Coverage depends on available events and log formats. An observed start does not confirm success. Indicators require investigation.
- External IP lookups and both notification modules are off by default. See [privacy and retention](README.md#privacy).
