# System Monitor

[← HA Vantage Point](../README.md)

**System errors logged** counts log records at ERROR and CRITICAL level from Home Assistant and custom components. It is an aggregate counter. One underlying failure can produce multiple records.

Open **Settings → System → Logs** to investigate an increase. Search for the integration name and compare the time with recent changes. See [Automation Monitor](AUTOMATION_MONITOR.md) for recognized automation failures.

Counts start when monitoring starts. There is no historical backfill. Sensors refresh every 15 seconds. Changed totals are saved every minute and on orderly shutdown or reload. A crash can lose recent increments. Removing the integration clears its own stored totals. Home Assistant manages Recorder history separately.

See [Watchdog](WATCHDOG.md) to check log monitoring. Grouping and recovery tracking are future work.
