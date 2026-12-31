<img src="custom_components/ha_vantage_point/brand/icon.png" width="108" alt="HA Vantage Point radar">

# HA Vantage Point

[![Validate](https://github.com/JojjeHA/ha-vantage-point/actions/workflows/validate.yml/badge.svg)](https://github.com/JojjeHA/ha-vantage-point/actions/workflows/validate.yml)

**v0.1.0b1 · First public beta** · Home Assistant Core 2026.3.0 or later

HA Vantage Point helps you investigate failed sign-ins, automation errors and overlapping commands. Open the administrator panel to see when something happened and which automation or IP address was involved. Monitoring starts at installation. No external account or Recorder changes are required.

| Module | Available in this beta |
| --- | --- |
| Checkpoint Charlie | Dashboard for rejected authentication, observed bans, local risk indicators, optional AbuseIPDB profiles and security alerts |
| Automation Monitor | Dashboard for starts, logged errors, possible loops and conflicts, 30/90-day inactivity, exceptions and optional notifications |
| System Monitor | Sensor counting Home Assistant and custom component errors |
| Watchdog | Sensor checking the logging hook and warning level |

The two dashboards share one sidebar entry. The integration also creates one device with 20 sensors. System Monitor and Watchdog have no separate dashboard yet. See the [roadmap](docs/ROADMAP.md) and [release notes](CHANGELOG.md).

**Before you install** · This is an observation tool. It cannot confirm an intrusion, detect every failed run, block addresses or repair automations. It stores IP addresses and automation activity locally. External lookups and notifications start disabled. Read [Privacy](#privacy) before enabling optional services.

## Installation

### HACS custom repository

1. Open **HACS → ⋮ → Custom repositories**. Add `https://github.com/JojjeHA/ha-vantage-point` and choose **Integration**.
2. Open **HA Vantage Point** in HACS. If **v0.1.0b1** is available, select it, download and restart Home Assistant. If HACS does not offer this pre-release, use the manual instructions below.

### Manual installation

1. Download the source archive for the [v0.1.0b1 release](https://github.com/JojjeHA/ha-vantage-point/releases/tag/v0.1.0b1) and extract it.
2. Copy the complete `custom_components/ha_vantage_point` folder into your Home Assistant configuration directory. Check that `custom_components/ha_vantage_point/manifest.json` exists alongside `frontend/`, `brand/` and `translations/`. Restart Home Assistant.

### First run

1. Go to **Settings → Devices & services → Add integration**, search for **HA Vantage Point** and confirm the storage notice.
2. As an administrator, open **HA Vantage Point** in the sidebar. In **Checkpoint Charlie → Overview**, check **Log monitoring** and **History storage**. Zero events and disabled optional services are expected at first.
3. In **Automation Monitor → Automations**, search for an enabled automation. After its next normal run, refresh and check **Starts** and **Last observed start**. There is no historical import.

### Choose what to enable

| Goal | Where to start |
| --- | --- |
| Review rejected requests | [Security dashboard](#security-dashboard) |
| Look up public IP addresses | [IP Intelligence](#ip-intelligence-optional) |
| Configure destinations and quiet hours | [Security alerts](#security-alerts) |
| Test a phone sound | [Notification sounds](#notification-sounds-and-testing) |
| Investigate frequent starts | [Automation Monitor](#automation-monitor) |
| Receive summaries of automation issues | [Automation notifications](#automation-notifications) |

### Updating and troubleshooting

Back up your configuration first. Update the integration files, restart Home Assistant and keep the existing config entry. Removing the entry deletes the integration's local history. If the panel shows old labels after an update, refresh with **Ctrl + Shift + R** on Windows/Linux or **Cmd + Shift + R** on macOS. If the panel is missing, verify administrator access and check **Settings → System → Logs** for `ha_vantage_point`.

If a notification fails, verify the destination and quiet hours. Test the saved settings from the relevant dashboard. Delivery to a phone depends on the receiving app and device. When [reporting an issue](https://github.com/JojjeHA/ha-vantage-point/issues), include Core and integration versions and steps to reproduce. Remove IP addresses, tokens, private entity names and personal details from logs and screenshots.

## Automation Monitor

The module starts observing when the integration loads. It observes automations without disabling or editing them. No external API or Recorder configuration is required. The existing Automation starts sensor continues counting all observed starts, including manual and excluded runs. Older aggregate totals cannot be split retrospectively by automation.

| View | What to check |
| --- | --- |
| Overview | Enabled and loaded automation counts, starts, logged execution errors, suspected loops and conflicts. Select a metric to inspect the matching records. The chart uses UTC intervals for the past 24 hours or 7, 30 or 90 days. |
| Automations | Search the current inventory by friendly name or entity ID. Sort by starts, name, logged errors, bursts or conflicts. Last observed start may precede the selected period. |
| Findings | Filter by error, possible loop or possible conflict. Search by automation or target ID. For a conflict the earlier command is shown first. Check each automation's **Traces** at the displayed time before changing anything. |
| Inactivity | Select 30 or 90 days of accumulated enabled observation time since the last start or reset. This threshold is independent of the chart period. The list starts empty. |
| Exceptions | Search active per-automation rules, see the expiration time and restore one default at a time. |

### Automation notifications

1. In **Settings → Devices & services → HA Vantage Point → Configure → Security alerts**, check the shared destinations, language and quiet hours. For a YAML notify group such as `notify.household`, use the legacy action field and leave the entity selector empty. A persistent notification appears only in Home Assistant. Changing shared settings affects both modules.
2. Open **Configure → Automation notifications**. Delivery is off by default and has its own switch. You can leave security delivery off. Choose any combination of execution errors, possible loops, possible conflicts and crossings of 30 or 90 observed inactive days. The three finding types are preselected. Inactivity notifications are optional and only fire on a new threshold crossing.
3. Pick the minimum time between summaries (5–1440 minutes, default 30). On its minute cycle the monitor combines new observations into a single summary with counts only. No automation names, entity IDs, raw errors or action data are included. Use **Findings** and **Inactivity** in the administrator dashboard for details.
4. Save, then open **Automation Monitor → Overview**. Choose **Medium** or **High** and press **Send test notification**. All configured recipients receive the test. Listen on the receiving phone. A test does not consume the delivery interval, introduce findings or flush pending notices. A successful service call confirms acceptance by Home Assistant only.

The shared quiet window defaults to 22:00–07:30 local time. Real notices wait until quiet hours and the interval have ended. Tests during quiet hours are skipped. Automation Monitor never uses the security bypass or requests an iOS critical alert. Summaries containing execution errors use the High sound and all others use Medium. Custom sounds and Android channels require a compatible legacy notify action. Phone settings can affect playback.

Pending observations and the last delivery attempt survive restarts. Pending observations expire after 24 hours. Acknowledging a finding, clearing it or ignoring its check removes pending alerts for that finding before reservation. Existing history is not replayed. Disabling delivery drops the queue. Each summary is reserved before delivery to avoid duplicates. A failed or interrupted delivery is not automatically retried. The status shows the most recent attempt in this session or the current delivery restriction. Security alerts keep separate delivery state.

Dashboard times follow the profile's 12/24-hour preference. Chart time buckets stay in UTC.

### Individual monitoring rules

Under **Automations → Configure monitoring**, select one check, choose the setting and duration, then press **Apply**. The first duration is 24 hours. Other choices are 7 days, 30 days or permanent. Each save replaces only that check for the selected entity ID. Rules are local to this installation, shared by administrators and reloaded after restart. Time away counts toward expiration. Temporary rules return to the integration defaults. Permanent rules follow the entity ID even if reused. Remove obsolete rules from **Exceptions**.

- **Possible loop** can be ignored or given a threshold of 3–100 starts in 60 seconds. For a busy radio receiver, start with a temporary rule. A new threshold starts a fresh counting window.
- **Possible conflict** accepts a 1–300 second window for the automation issuing the later command. Ignoring conflicts suppresses new findings involving this automation in either role.
- **Execution error** suppression skips new error records for the automation in this module. Home Assistant logging continues.
- **Inactivity** suppression hides the automation from inactivity totals and lists while observation time continues. It may appear as soon as the rule expires.
- **Ignore similar findings** starts a rule for the displayed finding type and automation. For a conflict it applies to the second automation across all targets. It does not acknowledge the original finding. All rules retain starts and earlier observations. Integration-wide exclusions still take precedence and are managed separately in **Configure**.

### Review and clean up observations

- **Grouped** combines repeated findings across the selected period before pagination. Groups separate automation, type, review status, threshold and conflict partners, target and direction. Execution errors are grouped by automation because messages are discarded. The latest time and details appear with a count and first occurrence. Overview totals count occurrences. **Review individually** switches the list to **Individual** so each record can be acknowledged separately.

- Select an automation name in any view to open Home Assistant in a new tab. Both names in a conflict have their own links. Missing entities remain plain text. Links resolve the current entity ID, which may have been reused.
- **View trace** opens the automation's trace history when a configuration ID is available. Match the timestamp including seconds to a retained trace. The monitor stores neither trace IDs nor trace contents. Older traces may have expired.
- Choose **Acknowledge** in **Findings** to mark a row as reviewed for all administrators. Filter by **Open** or **Acknowledged**. **Reopen** reverses the mark. Counts include both states. Marks expire with their findings.
- To clean up tests, open **Automations**, search for the specific entity, then choose **Clear history** and check the displayed name and entity ID. Type **DELETE** (**RADERA** in Swedish) to enable confirmation. Monitoring rules are retained. Do this before removing test automations. This permanently deletes all dates for that entity in Automation Monitor, including shared conflicts with other automations. It resets the last start and inactivity counter. Other automations retain their own starts and errors. The aggregate starts sensor, Home Assistant logs and traces, security history and automation configuration are unaffected.

### How to interpret findings

- Starts come from observed automation_triggered events, including manual runs. Failed conditions before the action phase can produce no start. An observed start does not prove successful completion.
- Errors count recognized outer automation execution error log records with an automation entity ID. This is partial coverage. Suppressed errors, missing-service repairs, errors handled within scripts and different log formats can be missed. Raw messages, variables and exception text are discarded.
- A possible loop means at least 10 starts by the same automation within 60 seconds by default, reported at most once per minute per automation. Frequent scheduled work may be intentional.
- A possible conflict means two different automation contexts issued opposing on/off or open/close commands to the same explicit entity ID within 30 seconds by default. The count belongs to the later automation. This is a command observation, not confirmation of a state change. Supported targets include lights, switches, input booleans, fans, covers, humidifiers, media players, sirens and automations. Indirect area/device targets, nested contexts, toggles, dimming and thermostat changes may be missed. Contexts are matched for up to one hour, with bounded in-memory tracking, reset on reload.
- Observation time is sampled approximately once a minute. Time between restarts and sampling gaps over two minutes is excluded. Disabling, unavailability or exclusion resets coverage when observed. Changes while HA is offline cannot be detected. Entity IDs identify automations, so renaming an entity starts a new record and reusing an ID can carry old history. No schedule is inferred.

Use **Settings → Devices & services → HA Vantage Point → Configure → Automation Monitor** to change the burst threshold, conflict window or exclusions. Exclusions affect future detail collection and the current inventory. Prior findings and historical totals remain until pruned. Dashboard lists display 25 rows per page.

Local data is separate from security history in `.storage/ha_vantage_point_automations.db`. Up to 100,000 observations or 90 days are retained, whichever comes first. Coverage counters and last-start summaries persist separately for tracked entities. Entity IDs, timestamps, finding types, command direction and intervals can reveal household activity. No raw action payloads are stored. Protect backups. Data is buffered until a periodic flush, panel read or orderly shutdown. A crash or queue overflow can lose recent data. Removing the integration removes this database.

**First check:** run an existing harmless automation once. Refresh **Automation Monitor → Automations**, search for its name and check the start count and timestamp. Reload the integration and confirm the count persists. Avoid manually running locks, doors, alarms or heating just to generate statistics.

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

## IP Intelligence (optional)

Checkpoint Charlie can enrich recently observed external IP addresses using the read-only [AbuseIPDB Check API](https://docs.abuseipdb.com/api/v2). The feature is **off by default**. Local history and all existing counters keep working without an API account.

1. [Register for an AbuseIPDB account](https://www.abuseipdb.com/register). The free Individual plan is sufficient for the default budget. Confirm your email, open **API → Create Key**, name the key **HA Vantage Point**, and copy it privately.
2. In Home Assistant, open **Settings → Devices & services → HA Vantage Point → Configure → IP Intelligence**.
3. Enable **Enable AbuseIPDB checks**, enter the API key, set the daily limit and submit. The integration reloads automatically. Leave the key field blank to retain an existing key while enabled. Disabling erases the stored key but retains cached profiles.

The API key is stored in Home Assistant's config entry storage just like other integration credentials. Protect your configuration and backups, and never commit the key to source control or include it in diagnostics. The key is sent only in the HTTPS authentication header; redirects are disabled. The API request includes only the observed public IP and a 90-day reputation report window, not your local events, URLs, usernames or client details. No abuse reports are submitted.

The background worker runs approximately once per minute, checks at most five distinct public sources per cycle, and prioritizes recently observed sources. It looks back 24 hours for eligible events, caches successful profiles for 24 hours and refreshes a stale profile only when there has been a new observation. Expired profiles can remain visible with a stale marker while the corresponding local history is retained. The cache is capped at 5,000 profiles and pruned alongside the security history. Local and special-purpose IPs are never queried.

The default local budget is 100 requests per UTC day (configurable from 1 to 1,000). Attempts, including failed requests, consume this budget, which is persisted across reloads. The provider's rate-limit reset or retry delay is also respected and persisted. Transient errors pause new checks for five minutes; an invalid API key pauses checking until reload. These pauses do not stop local monitoring.

The existing administrator-only `ha_vantage_point.security_history` action now includes an `intelligence` object for each source and a top-level `ip_intelligence` status. The profile includes the provider, country code, ISP, usage type, domain, up to eight hostnames, Tor indicator, provider whitelist flag, abuse confidence score (0–100), total reports, distinct reporter count and last report time where available. Freshness indicates the profile's age, not whether the IP is safe. A zero score does not establish trust; country and provider information do not identify an attacker or their physical location. Client hints remain unverified. ASN and city-level geolocation are not returned by the standard AbuseIPDB check API; no second lookup provider is used.

Three additional diagnostic sensors show lookup status, requests used today (UTC) and the number of cached profiles. If there are no eligible sources, no requests are needed. "Ready" is not a successful authentication test until a lookup takes place. Provider errors never initiate blocking.

## Security Alerts

Risk assessment is independent of AbuseIPDB and runs approximately once per minute after the history write. It describes **observed** activity, not whether a system is compromised. New signals can arrive after an assessment; do not treat normal/low risk as proof the installation is safe. If the storage is unavailable, risk sensors are unknown. Dropped records and monitoring gaps can reduce the accuracy of assessment.

| Risk | Default criteria |
| --- | --- |
| Normal | No untrusted rejected authentication or ban observed in the last 15 minutes. |
| Low | One or more authentication failures in 15 minutes without other indicators. |
| Medium | At least 5 failures from one IP in 10 minutes, a suspected probe path, or a fresh elevated AbuseIPDB score (75 or higher) associated with a local observation in 15 minutes. |
| High | An observed ban in 15 minutes, at least 10 distinct external IPs with failures in 15 minutes, at least 30 failures in 5 minutes, or repeated failures from an IP with elevated fresh reputation. |
| Critical | Both the distributed-source and burst thresholds are reached together. This does not establish a successful intrusion. |

Reputation is supplemental and only contributes with recent local observations. Cached reputation older than 24 hours is excluded from risk. Trusted exact IP addresses and CIDR ranges are excluded **only** from risk and notifications. They remain in original history, counters and optional IP lookups; this is not an HA firewall or authentication allowlist. Avoid broad trusted ranges. Up to 100 individual IPs or strict CIDR networks are accepted, except all-address networks (0/0). Thresholds and trusted sources can be edited in **Configure → Risk thresholds and trusted sources**.

Alert delivery is disabled by default, while the risk level remains available. In **Configure → Security alerts** you can enable delivery, choose a minimum level (medium, high or critical), set the cooldown (30 minutes by default), set local quiet hours (22:00–07:30 by default), and select persistent Home Assistant notifications, an optional legacy notify action (for example `notify.mobile_app_phone` or an existing notify group), or an optional notify entity. Choose only one external notifier. Persistent notification uses a fixed ID so that new alerts replace the previous message. The notifier language can be auto (system language), English or Swedish.

Alerts are grouped across all monitored sources. The same or lower severity is normally sent at most once per cooldown period; a higher severity can escalate immediately. Sustained qualifying risk can produce a reminder after the cooldown. During quiet hours a single peak summary is retained for up to 24 hours, then delivered when permitted even if the risk has resolved. It reports the current level separately. Critical risk bypasses quiet hours only when the explicit option is enabled. Device-level critical sounds require a separate opt-in under Notification sounds.

A SQLite reservation and cooldown are stored before dispatch to prevent duplicate alerts across reloads. If HA crashes during delivery, the outcome can remain reserved/unknown; the integration avoids an immediate duplicate attempt. "Dispatched" means the HA actions returned without an error, not that a phone received or displayed the message. Delivery errors are recorded and local monitoring continues. The bounded alert attempt history is kept up to 90 days or 5,000 records, whichever comes first.

Every dispatched alert emits a sanitized `ha_vantage_point_security_alert` event (even for event-only configuration). The event contains severity, incident ID, reason codes, threshold values, counts, deferred/current risk, and translated title and message. It does not contain IP addresses, paths, API keys or raw logs. Use the event for your own automation if desired, rather than configuring two notification paths for the same recipient.

Example automation using a legacy notify action (replace the notifier with your own):

```yaml
alias: Checkpoint Charlie alerts
triggers:
  - trigger: event
    event_type: ha_vantage_point_security_alert
actions:
  - action: notify.mobile_app_phone
    data:
      title: "{{ trigger.event.data.title }}"
      message: "{{ trigger.event.data.message }}"
mode: queued
```

Four new sensors expose current risk, active risk indicator count, alert attempts in the last 24 hours and alert delivery status. The administrator-only `security_history` action also returns the latest global risk assessment, delivery status and bounded recent alert history. These global fields are not filtered by the optional IP filter. Viewing a report does not send an alert.

## Notification sounds and testing

1. Open **Settings → Devices & services → HA Vantage Point → Configure → Security alerts**. Enable delivery and choose a destination. For a YAML notify group such as `notify.household`, enter the action name in **Optional legacy notify action** and leave **Optional notify entity** empty. Verify the group forwards Companion App data. Changing the action resets audio mode to standard.
2. Open **Configure → Notification sounds**. Standard mode preserves existing behavior and supports notify entities. The iOS and Android options require a compatible legacy notify action. One platform applies to the whole destination. For mixed groups use standard mode or separate automations.
3. Choose **iOS** and submit to open three editable dropdowns, or choose **Android** to enter channel names. On Android leave fields blank for the default channel and control sound and volume in Android settings. Channel names and iOS filenames are stored separately when switching platforms.

### iPhone setup

- **Default** works without importing anything. The other presets are suggested filenames. The integration cannot scan a phone's sound library.
- For system sounds, open **Settings → Companion App → Notifications → Sounds → System → Import system sounds** on each iPhone, then restart the phone. Check that the selected file exists on that device. The available files vary across iOS versions. See [Companion App sound instructions](https://companion.home-assistant.io/docs/notifications/notification-sounds/).
- Under **Notification sounds → iOS**, choose a sound for Medium, High and Critical. For custom sounds, import the file first in the app, then type the exact filename with extension into the dropdown and select the custom entry. Use a simple name such as `HomeAlert.wav`. Do not enter paths or URLs.
- Optionally enable [iOS critical alerts](https://companion.home-assistant.io/docs/notifications/critical-notifications/) and allow Critical Alerts in the iPhone app permissions. These notifications may sound through mute and Focus. The minimum sound severity defaults to Critical. The volume slider only applies to critical sounds. Regular sounds follow device settings. Delivery thresholds and quiet hours are independent. Deferred summaries use ordinary sounds.

### Preview before saving

**Listen on the receiving phone.** Both the options preview and the dashboard test can be started on a computer. The browser does not play audio. Every member of a notify group receives the test. A persistent Home Assistant notification alone cannot play a phone sound.

1. Set **Next step** to **Preview – Medium**, **Preview – High** or **Preview – Critical**. Submit to review the filename and simulated level.
2. Check **Send this test notification** and submit to send a real test to **all recipients** of the saved notify action using the proposed sound, critical threshold and volume. To cancel, submit with the box unchecked. A preview sends only to the configured action. It skips persistent notifications.
3. Check the phone, then choose the return option to continue editing. The draft stays available in this flow. Select **Save settings** under **Next step** and submit to keep changes. Closing the flow discards the draft.
4. To test the full saved configuration including persistent notifications, use **HA Vantage Point → Checkpoint Charlie → Alerts → Send test notification**. The success message means Home Assistant accepted the calls. Check the receiving device for actual delivery and sound.

Tests require an administrator and enabled alert delivery. Quiet hours block tests even if critical bypass is enabled. No test is queued for later. Tests share a five-second minimum interval and do not emit the integration's alert event, use the real cooldown or write to security history. The dashboard uses a separate persistent test ID.

If the phone plays its default sound, verify the filename, app permissions and the group's forwarding of notification data. Try a direct Companion App notify action if necessary. After changing the destination, select the platform again.

## Security Dashboard

After installation or an update and restart, administrators can open **HA Vantage Point** directly from the Home Assistant sidebar. If you have customized your sidebar, check whether the panel is hidden. No dashboard YAML, extra card, external JavaScript, or second integration is required.

Checkpoint Charlie includes four views:

- **Overview:** latest risk assessment and contributing indicators, authentication failures, unique external sources with failures, observed bans, suspected probes, activity chart, most active sources, recent events, and monitoring status.
- **Events:** searchable event history with local/external/unknown and event-type filters, sanitized paths, client families, and time.
- **IP sources:** grouped observations, optional country/ISP and AbuseIPDB score, stale-profile indication, sorting by failures or recency. Select an IP to open its profile with first/last observation, provider details, observed paths and client families, and recent events.
- **Alerts:** severity-filtered, grouped alert attempts with risk reasons, deferred summaries and dispatch/channel outcomes.

Choose the past 24 hours, 7, 30 or 90 days. The risk indicator always describes the latest short-window assessment, independently of the selected history period. The activity chart uses UTC buckets (hourly, daily or seven-day intervals); event timestamps use Home Assistant's configured time zone where available. Tables paginate 25 rows at a time and search the retained database on the server. Search matches literal IP, path, client, ISP/profile text or country code. History is still subject to the 90-day/50,000-event limits. The panel reflects the latest observations approximately every 60 seconds while visible, and can be manually refreshed.

The panel follows Home Assistant's light/dark theme and supports English and Swedish (English fallback). Navigation, chart data and IP details are available on desktop and mobile layouts; wide detailed tables can scroll horizontally. The dashboard reads existing history and cached profiles, does not initiate provider checks or change firewall rules. Sending a test notification requires explicit confirmation. A displayed country is a network hint rather than an attacker's location. Settings remain in the integration's **Configure** menu.

The panel and its websocket commands are restricted to administrators; static assets contain only interface code, styles and branding. No history is persisted by the panel in browser storage. The existing admin-only history action remains available.

## Privacy

The local HTTP event history stores IP addresses, UTC timestamps, event type, address scope, fixed route labels and coarse, unverified user-agent families. This history omits original messages, source hostnames from the warning, raw URLs, query strings, credentials, full user-agent strings or arbitrary path segments. Examples of known Home Assistant paths are preserved, while dynamic and unknown paths are redacted. IP addresses are never placed in sensor states or attributes. The database is local, is included in backups if the configuration storage is backed up, and is deleted when this integration is removed (backups are not affected).

Automation history contains entity IDs, timestamps and command details that may reveal household routines. Both local history databases are pruned after 90 days or when their respective limits are reached (50,000 security events and 100,000 automation observations). Aggregate counters, last-start summaries, observation timers and permanent rules can persist longer. Dashboard access is restricted to administrators. Aggregate sensors and notifications follow Home Assistant permissions and the chosen recipients.

When enabled, AbuseIPDB receives eligible public addresses. Its separate profile cache can include domains and hostnames supplied by the provider. Disabling lookups clears the configured key and leaves existing profiles subject to cache retention. IP enrichment and both notification modules are off by default. Notification summaries contain aggregate counts. No automatic abuse reporting or access-control changes are performed. A proxy may hide the true originating address, and browser/client hints may be spoofed. Home Assistant's own logs may still contain sensitive details; redact them before opening issues.

## Development

Use Python 3.14 in a virtual environment and install Node.js to include dashboard tests. Run the following from the repository root.

```sh
python -m pip install -r requirements-test.txt "homeassistant>=2026.3"
python -m pytest -v
ruff check .
ruff format --check .
```

GitHub Actions runs tests, a Core lifecycle smoke test, Hassfest and HACS validation. The smoke test uses a real event bus and local storage with a stub for platform registration. HACS can inspect the published release or default branch even during branch builds. Check the repository description, topics, issues and license in GitHub as well.

Distributed under the [MIT license](LICENSE).
