<img src="custom_components/ha_vantage_point/brand/icon.png" width="108" alt="HA Vantage Point radar">

# HA Vantage Point

[![Validate](https://github.com/JojjeHA/ha-vantage-point/actions/workflows/validate.yml/badge.svg)](https://github.com/JojjeHA/ha-vantage-point/actions/workflows/validate.yml)

A local monitoring integration for Home Assistant. The first beta exposes seven sensors on one device. Use the counts to see whether rejected requests, automation starts or logged errors are increasing.

| Module | What the first beta measures |
| --- | --- |
| Checkpoint Charlie | Local, external and unclassified authentication failures, plus newly observed IP bans |
| Automation Monitor | Observed automation starts, including manual runs |
| System Monitor | Error and critical records from Home Assistant and custom components |
| Watchdog | Whether the log handler is attached and the HTTP warning path appears enabled (1 = active, 0 = check configuration) |

## Installation

1. In HACS, open **Custom repositories** and add `https://github.com/JojjeHA/ha-vantage-point` as **Integration**. Download the integration and restart Home Assistant. For manual installation, copy only `custom_components/ha_vantage_point` into your configuration's `custom_components` folder and restart.
2. Open **Settings → Devices & services → Add integration**. Search for **HA Vantage Point** and confirm.
3. Open the device. Run an existing harmless automation and check the automation counter after 15 seconds. Reload the integration and check that the value is retained.

Target version is Home Assistant 2026.3 or later. This project is in development. See [the roadmap](docs/ROADMAP.md) for planned capabilities.

## Interpreting the sensors

Counts start when monitoring starts. There is no historical backfill. Sensors refresh every 15 seconds. Changed totals are saved every minute and on orderly shutdown or reload. A crash can lose recent increments. Removing the integration clears its own stored totals. Home Assistant manages Recorder history separately.

Checkpoint Charlie relies on the format and visibility of warnings from `homeassistant.components.http.ban`. Private IPv4 ranges and IPv6 unique local addresses count as local. Public unicast addresses count as external. Loopback and other special addresses may be unclassified. Proxies can hide the original source. Filters or changes to logging can cause missed records. An authentication failure alone does not establish an intrusion. Ban counts track observed messages, not the current blocklist.

An automation start does not prove its actions succeeded. The watchdog checks logging hooks only and cannot detect a stopped Core from inside Core.

## Privacy

This build stores aggregate numbers only. It makes no IP lookups, sends no notifications and changes no access controls. Home Assistant's own logs may contain sensitive details. Redact them before opening issues.

## Development

Use Python 3.14 in a virtual environment. Run the following from the repository root.

```sh
python -m pip install -r requirements-test.txt "homeassistant>=2026.3"
python -m pytest -v
ruff check .
ruff format --check .
```

GitHub Actions runs tests, a Core lifecycle smoke test, Hassfest and HACS validation. The smoke test uses a real event bus and local storage with a stub for platform registration. HACS can inspect the published release or default branch even during branch builds. Check the repository description, topics, issues and license in GitHub as well.

Distributed under the [MIT license](LICENSE).
