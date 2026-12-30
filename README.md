<img src="custom_components/ha_vantage_point/brand/icon.png" width="108" alt="HA Vantage Point radar">

# HA Vantage Point

[![Validate](https://github.com/JojjeHA/ha-vantage-point/actions/workflows/validate.yml/badge.svg)](https://github.com/JojjeHA/ha-vantage-point/actions/workflows/validate.yml)

A local monitoring integration for Home Assistant. The current development build exposes thirteen sensors on one device. Use the counts to see whether rejected requests, automation starts or logged errors are increasing.

| Module | What the first beta measures |
| --- | --- |
| Checkpoint Charlie | Local, external and unclassified authentication failures, observed IP bans, local event history, source grouping, rolling security statistics and storage diagnostics |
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

## Checkpoint Charlie – security history

History begins when the integration starts monitoring. Rejected authentication requests and observed IP bans are stored in a separate SQLite database in Home Assistant's configuration directory (`.storage/ha_vantage_point_security.db`). Normal restarts and reloads retain the history. Up to 90 days and 50,000 records are retained, whichever limit is reached first. Cleanup and the rolling statistics run at startup, every minute and on orderly reload/shutdown. A busy or unavailable disk can delay or prevent writes; a bounded queue of 2,048 events is kept in memory, and a crash can lose buffered records.

Additional sensors:

- Authentication failures in the last 24 hours (all source scopes).
- Unique external addresses with authentication failures in the last 24 hours.
- Suspected probe paths among authentication failures in the last 24 hours.
- Sources with at least five failures in the last ten minutes (all source scopes).
- History storage status (1 = last write succeeded, 0 = unavailable).
- History records dropped since the integration started.

These rolling counts represent retained observations, not all HTTP traffic. A low count does not prove that the system is safe. A path classified as a probe, or many failures from one IP, is an indicator rather than evidence of compromise.

As an administrator, open **Developer tools → Actions**, choose **YAML mode**, and run:

```yaml
action: ha_vantage_point.security_history
data:
  days: 7
  limit: 50
```

The response contains total events/failures/bans, recent sanitized events, grouped source IP addresses with first/last observation times within the selected period, and UTC daily counts. Add an optional `ip` field to filter the report by one address. Limits: 1–90 days, 1–200 events and source groups per response. Truncation flags indicate when further rows exist. This action requires an authenticated administrator, including when called through an API; context-free service calls are rejected.

## Privacy

The event history stores IP addresses, UTC timestamps, event type, address scope, fixed route labels and coarse, unverified user-agent families. It does not retain original messages, DNS hostnames, raw URLs, query strings, credentials, full user-agent strings or arbitrary path segments. Examples of known Home Assistant paths are preserved, while dynamic and unknown paths are redacted. IP addresses are never placed in sensor states or attributes. The database is local, is included in backups if the configuration storage is backed up, and is deleted when this integration is removed (backups are not affected).

No external IP enrichment, notifications or access-control changes are included yet. A proxy may hide the true originating address, and browser/client hints may be spoofed. Home Assistant's own logs may still contain sensitive details; redact them before opening issues.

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
