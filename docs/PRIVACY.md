# Privacy and retention

[← HA Vantage Point](../README.md)

The local HTTP event history stores IP addresses, UTC timestamps, event type, address scope, fixed route labels and coarse, unverified user-agent families. This history omits original messages, source hostnames from the warning, raw URLs, query strings, credentials, full user-agent strings or arbitrary path segments. Examples of known Home Assistant paths are preserved, while dynamic and unknown paths are redacted. IP addresses are never placed in sensor states or attributes. The database is local, is included in backups if the configuration storage is backed up, and is deleted when this integration is removed (backups are not affected).

Automation history contains entity IDs, timestamps and command details that may reveal household routines. The security and automation databases are pruned after 90 days or when their respective limits are reached (50,000 security events and 100,000 automation observations). Aggregate counters, last-start summaries, observation timers and permanent rules can persist longer. Dashboard access is restricted to administrators. Aggregate sensors and notifications follow Home Assistant permissions and the chosen recipients.

When enabled, AbuseIPDB receives eligible public addresses. Its separate profile cache can include domains and hostnames supplied by the provider. Disabling lookups clears the configured key and leaves existing profiles subject to cache retention. IP enrichment and both notification modules are off by default. Notification summaries contain aggregate counts. No automatic abuse reporting or access-control changes are performed. A proxy may hide the true originating address, and browser/client hints may be spoofed. Home Assistant's own logs may still contain sensitive details; redact them before opening issues.

See [security history](CHECKPOINT_CHARLIE.md#security-history) and [automation history](AUTOMATION_MONITOR.md) for storage details.

[System Monitor](SYSTEM_MONITOR.md) stores up to 50,000 local observations for up to 90 days. Source labels, integration domains, error categories, times, states and Core versions can reveal installed software. Known labels and unresolved domain states can persist longer. The system database omits log messages, stack traces, config entry titles, account identifiers and flow payloads. Removing HA Vantage Point deletes its system database. Earlier backups are unaffected.
