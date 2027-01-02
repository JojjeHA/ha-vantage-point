<img src="custom_components/ha_vantage_point/brand/icon.png" width="108" alt="HA Vantage Point radar">

# HA Vantage Point

[![Validate](https://github.com/JojjeHA/ha-vantage-point/actions/workflows/validate.yml/badge.svg)](https://github.com/JojjeHA/ha-vantage-point/actions/workflows/validate.yml)

**v0.1.0b1 · First public beta** · Home Assistant Core 2026.3.0 or later

HA Vantage Point helps you investigate failed sign-ins, automation errors and overlapping commands. Open the administrator panel to see when something happened and which automation or IP address was involved. Monitoring starts at installation. No external account or Recorder changes are required.

| Module | What it does |
| --- | --- |
| [Checkpoint Charlie](docs/CHECKPOINT_CHARLIE.md) | Review failed authentication, observed bans and optional IP reputation checks. |
| [Automation Monitor](docs/AUTOMATION_MONITOR.md) | Investigate execution errors, frequent starts, conflicting commands and inactivity. |
| [System Monitor](docs/SYSTEM_MONITOR.md) | Review system errors and integration health, with optional issue and recovery notifications. |
| [Watchdog · Cerberus](docs/WATCHDOG.md) | Review monitoring health, storage and coverage. Acknowledge incidents, run isolated self-tests and export diagnostic summaries. |

The administrator panel includes Checkpoint Charlie, Automation Monitor, System Monitor and Cerberus. All four modules contribute to 34 sensors on one device. Use [Storage & retention](docs/WATCHDOG.md#storage-reports) to adjust local history limits.

For larger installations, the automation-start history limit is configurable up to two million rows. Local detail retention and annual daily summaries are independent; see [Storage & retention](docs/WATCHDOG.md#storage-reports).

## Installation

Use HACS to add `https://github.com/JojjeHA/ha-vantage-point` as a custom integration repository, or install manually. Restart Home Assistant and add **HA Vantage Point** under **Settings → Devices & services**.

[Installation, updates and troubleshooting](docs/INSTALLATION.md) · [Notifications and sounds](docs/NOTIFICATIONS.md)

## Privacy

Monitoring starts locally. IP addresses, system observations and automation activity are stored on your instance. External IP lookups and notifications are off by default. Findings are indicators for review. The integration does not block addresses or change automations.

[Privacy and retention](docs/PRIVACY.md) · [Roadmap](docs/ROADMAP.md) · [Changelog](CHANGELOG.md) · [Development](docs/DEVELOPMENT.md) · [MIT license](LICENSE)
