# Automation Monitor

[← HA Vantage Point](../README.md)

The module starts observing when the integration loads. It observes automations without disabling or editing them. No external API or Recorder configuration is required. The existing Automation starts sensor continues counting all observed starts, including manual and excluded runs. Older aggregate totals cannot be split retrospectively by automation.

The **Starts** card counts starts. **Execution errors**, **Possible loops** and **Possible conflicts** count individual open observations and distinct affected automations. Selecting a card opens the corresponding review list. Grouped rows may represent several occurrences. A conflict counts once and includes both participants.

An active ignore rule on either participant removes a conflict from the open count. Seven ignored loops for one automation show zero open and seven ignored. Acknowledged items are shown separately. When both apply, the card counts the item once under ignored. Restoring a rule or letting it expire brings unacknowledged observations back into the open count. A custom threshold alone does not hide past findings. Choose **Findings → Review → All** for retained history.

| View | What to check |
| --- | --- |
| Overview | Enabled and loaded automation counts, starts, logged execution errors, suspected loops and conflicts. Select a metric to inspect the matching records. The chart uses UTC intervals for the past 24 hours or 7, 30 or 90 days. The annual view covers 365 UTC dates including today. Axis labels, tooltips and exact values show the year of each UTC bucket start. A weekly bucket can cross New Year. |
| Automations | Search the current inventory by friendly name or entity ID. Sort by starts, name, logged errors, bursts or conflicts. Last observed start may precede the selected period. |
| Findings | Filter by error, possible loop or possible conflict. Search by automation or target ID. For a conflict the earlier command is shown first. Check each automation's **Traces** at the displayed time before changing anything. |
| Inactivity | Select 30 or 90 days of accumulated enabled observation time since the last start or reset. This threshold is independent of the chart period. The list starts empty. |
| Exceptions | Search active per-automation rules, see the expiration time and restore one default at a time. |

## Review and clean up observations

- **Grouped** combines repeated findings across the selected period before pagination. Groups separate automation, type, review status, threshold and conflict partners, target and direction. Execution errors are grouped by automation because messages are discarded. The latest time and details appear with a count and first occurrence. Overview totals count occurrences. **Review individually** switches the list to **Individual** so each record can be acknowledged separately.

- Select an automation name in any view to open Home Assistant in a new tab. Both names in a conflict have their own links. Missing entities remain plain text. Links resolve the current entity ID, which may have been reused.
- **View trace** opens the automation's trace history when a configuration ID is available. Match the timestamp including seconds to a retained trace. The monitor stores neither trace IDs nor trace contents. Older traces may have expired.

### Review filters

**Open** is the default when you enter Findings. It lists unacknowledged observations outside currently ignored checks. The three finding cards follow Open. The chart and automation tables keep historical counts, including daily totals after detail expiry. Only retained findings can be reviewed.

| Filter | What you will see |
| --- | --- |
| Open | Findings that still need review |
| Acknowledged | Findings marked as reviewed, even if an exception also applies |
| Ignored | Historical findings covered by a current ignore rule, including acknowledged ones |
| All | All retained findings for the selected period, search and event type |

Use **Acknowledge** to remove an item from Open for all administrators. To undo, select **Acknowledged → Reopen**. An active ignore rule still hides it from Open.

**Ignore similar findings** stops new findings for the chosen check and hides matching history from Open. Under **Ignored** or **All**, the badge shows the active rule and expiry. **View exceptions** opens the rule list. An ignored conflict can involve either automation. A custom threshold keeps monitoring active.

When a temporary exception expires or is restored, unacknowledged older findings may appear in Open again. To keep an old item out of Open after expiry, acknowledge it. For example, a busy radio receiver can have loop warnings ignored for 24 hours while execution errors remain visible.

### Remove one occurrence

Choose **All** and search for the automation. In a group, choose **Review individually**. Check the timestamp, click **Delete finding**, type **DELETE** (**RADERA** in Swedish) and confirm. This permanently deletes one observation and its acknowledgement and cancels any unsent notice still queued for it. The corresponding finding count decreases. Starts, last-start time, rules, traces and other observations remain intact. A notification already delivered cannot be recalled.

### Clear the entire history of one automation

To clean up tests, open **Automations**, search for the specific entity, then choose **Clear history** and check the displayed name and entity ID. Type **DELETE** (**RADERA** in Swedish) to enable confirmation. Monitoring rules are retained. Do this before removing test automations. This permanently deletes all dates for that entity in Automation Monitor, including shared conflicts with other automations. It resets the last start and inactivity counter. Other automations retain their own starts and errors. The aggregate starts sensor, Home Assistant logs and traces, security history and automation configuration are unaffected.

## Individual monitoring rules

Under **Automations → Configure monitoring**, select one check, choose the setting and duration, then press **Apply**. The first duration is 24 hours. Other choices are 7 days, 30 days or permanent. Each save replaces only that check for the selected entity ID. Rules are local to this installation, shared by administrators and reloaded after restart. Time away counts toward expiration. Temporary rules return to the integration defaults. Permanent rules follow the entity ID even if reused. Remove obsolete rules from **Exceptions**.

- **Possible loop** can be ignored or given a threshold of 3–100 starts in 60 seconds. For a busy radio receiver, start with a temporary rule. A new threshold starts a fresh counting window.
- **Possible conflict** accepts a 1–300 second window for the automation issuing the later command. Ignoring conflicts suppresses new findings involving this automation in either role.
- **Execution error** suppression skips new error records for the automation in this module. Home Assistant logging continues.
- **Inactivity** suppression hides the automation from inactivity totals and lists while observation time continues. It may appear as soon as the rule expires.
- **Ignore similar findings** starts a rule for the displayed finding type and automation. For a conflict it applies to the second automation across all targets. It does not acknowledge the original finding. All rules retain starts and earlier observations. Integration-wide exclusions still take precedence and are managed separately in **Configure**.

## Automation notifications

See also [Notification sounds](NOTIFICATIONS.md).

1. In **Settings → Devices & services → HA Vantage Point → Configure → Security alerts**, check the shared destinations, language and quiet hours. For a YAML notify group such as `notify.household`, use the legacy action field and leave the entity selector empty. A persistent notification appears only in Home Assistant. Changing shared settings affects both modules.
2. Open **Configure → Automation notifications**. Delivery is off by default and has its own switch. You can leave security delivery off. Choose any combination of execution errors, possible loops, possible conflicts and crossings of 30 or 90 observed inactive days. The three finding types are preselected. Inactivity notifications are optional and only fire on a new threshold crossing.
3. Pick the minimum time between summaries (5–1440 minutes, default 30). On its minute cycle the monitor combines new observations into a single summary with counts only. No automation names, entity IDs, raw errors or action data are included. Use **Findings** and **Inactivity** in the administrator dashboard for details.
4. Save, then open **Automation Monitor → Overview**. Choose **Medium** or **High** and press **Send test notification**. All configured recipients receive the test. Listen on the receiving phone. A test does not consume the delivery interval, introduce findings or flush pending notices. A successful service call confirms acceptance by Home Assistant only.

The shared quiet window defaults to 22:00–07:30 local time. Real notices wait until quiet hours and the interval have ended. Tests during quiet hours are skipped. Automation Monitor never uses the security bypass or requests an iOS critical alert. Summaries containing execution errors use the High sound and all others use Medium. Custom sounds and Android channels require a compatible legacy notify action. Phone settings can affect playback.

Pending observations and the last delivery attempt survive restarts. Pending observations expire after 24 hours. Acknowledging a finding, clearing it or ignoring its check removes pending alerts for that finding before reservation. Existing history is not replayed. Disabling delivery drops the queue. Each summary is reserved before delivery to avoid duplicates. A failed or interrupted delivery is not automatically retried. The status shows the most recent attempt in this session or the current delivery restriction. Security alerts keep separate delivery state.

Dashboard times follow the profile's 12/24-hour preference. Chart time buckets stay in UTC.

## How to interpret findings

- Starts come from observed automation_triggered events, including manual runs. Failed conditions before the action phase can produce no start. An observed start does not prove successful completion.
- Errors count recognized outer automation execution error log records with an automation entity ID. This is partial coverage. Suppressed errors, missing-service repairs, errors handled within scripts and different log formats can be missed. Raw messages, variables and exception text are discarded.
- A possible loop means at least 10 starts by the same automation within 60 seconds by default, reported at most once per minute per automation. Frequent scheduled work may be intentional.
- A possible conflict means two different automation contexts issued opposing on/off or open/close commands to the same explicit entity ID within 30 seconds by default. The count belongs to the later automation. This is a command observation, not confirmation of a state change. Supported targets include lights, switches, input booleans, fans, covers, humidifiers, media players, sirens and automations. Indirect area/device targets, nested contexts, toggles, dimming and thermostat changes may be missed. Contexts are matched for up to one hour, with bounded in-memory tracking, reset on reload.
- Observation time is sampled approximately once a minute. Time between restarts and sampling gaps over two minutes is excluded. Disabling, unavailability or exclusion resets coverage when observed. Changes while HA is offline cannot be detected. Entity IDs identify automations, so renaming an entity starts a new record and reusing an ID can carry old history. No schedule is inferred.

Use **Settings → Devices & services → HA Vantage Point → Configure → Automation Monitor** to change the burst threshold, conflict window or exclusions. Exclusions affect future detail collection and the current inventory. Prior findings and historical totals remain until pruned. Dashboard lists display 25 rows per page.

Local data is separate from security history in `.storage/ha_vantage_point_automations.db`. By default, the database holds up to 100,000 starts and 50,000 findings independently for up to 90 days. Starts can be configured up to 2,000,000, findings up to 500,000. Raising a cap does not recover old details; retention still applies. Daily counts with entity IDs persist for 365 UTC days. See [storage settings](WATCHDOG.md#storage-reports). Coverage counters and last-start summaries persist separately for tracked entities. Entity IDs, timestamps, finding types, command direction and intervals can reveal household activity. No raw action payloads are stored. Protect backups. Data is buffered until a periodic flush, panel read or orderly shutdown. Dispatched writes finish even if a dashboard request is cancelled; actual crashes, exhausted buffers or persistent disk failures can still lose recent data. Removing the integration removes this database.

### Daily totals and detail

The first write after upgrade counts existing rows once before pruning. Previously deleted records cannot be reconstructed. Automatic cleanup preserves daily totals for starts, errors, possible loops and conflicts. A high volume of starts cannot evict findings. Daily totals store UTC dates, counts, automation IDs and the other participant in conflicts. They omit targets, exact timestamps and command details.

The 24-hour chart uses retained detail. Rolling 7, 30 and 90 day charts use daily totals for complete UTC dates and retained detail at the edges. If those partial dates have expired, the result can be low. For the 365-day view, even today's counts come from daily totals. Findings always lists retained details only. Its rows can therefore be fewer than historical chart totals.

**Delete finding** subtracts that occurrence from its daily count. **Clear history** also removes daily totals for the selected entity and shared conflicts. Acknowledging a finding keeps the count.

**First check:** run an existing harmless automation once. Refresh **Automation Monitor → Automations**, search for its name and check the start count and timestamp. Reload the integration and confirm the count persists. Avoid manually running locks, doors, alarms or heating just to generate statistics.
