# Notification sounds and testing

[← HA Vantage Point](../README.md)

Configure [security alerts](CHECKPOINT_CHARLIE.md#security-alerts), [automation notifications](AUTOMATION_MONITOR.md#automation-notifications), [system notifications](SYSTEM_MONITOR.md#system-notifications) and [Cerberus notifications](WATCHDOG.md#cerberus-notifications) separately. All four modules use the same destinations, quiet hours and language. The preview instructions below apply to Checkpoint Charlie.

1. Open **Settings → Devices & services → HA Vantage Point → Configure → Security alerts**. Enable delivery and choose a destination. For a YAML notify group such as `notify.household`, enter the action name in **Optional legacy notify action** and leave **Optional notify entity** empty. Verify the group forwards Companion App data. Changing the action resets audio mode to standard.
2. Open **Configure → Notification sounds**. Standard mode preserves existing behavior and supports notify entities. The iOS and Android options require a compatible legacy notify action. One platform applies to the whole destination. For mixed groups use standard mode or separate automations.
3. Choose **iOS** and submit to open three editable dropdowns, or choose **Android** to enter channel names. On Android leave fields blank for the default channel and control sound and volume in Android settings. Channel names and iOS filenames are stored separately when switching platforms.

## iPhone setup

- **Default** works without importing anything. The other presets are suggested filenames. The integration cannot scan a phone's sound library.
- For system sounds, open **Settings → Companion App → Notifications → Sounds → System → Import system sounds** on each iPhone, then restart the phone. Check that the selected file exists on that device. The available files vary across iOS versions. See [Companion App sound instructions](https://companion.home-assistant.io/docs/notifications/notification-sounds/).
- Under **Notification sounds → iOS**, choose a sound for Medium, High and Critical. For custom sounds, import the file first in the app, then type the exact filename with extension into the dropdown and select the custom entry. Use a simple name such as `HomeAlert.wav`. Do not enter paths or URLs.
- Optionally enable [iOS critical alerts](https://companion.home-assistant.io/docs/notifications/critical-notifications/) and allow Critical Alerts in the iPhone app permissions. These notifications may sound through mute and Focus. The minimum sound severity defaults to Critical. The volume slider only applies to critical sounds. Regular sounds follow device settings. Delivery thresholds and quiet hours are independent. Deferred summaries use ordinary sounds.

## Preview before saving

**Listen on the receiving phone.** Both the options preview and the dashboard test can be started on a computer. The browser does not play audio. Every member of a notify group receives the test. A persistent Home Assistant notification alone cannot play a phone sound.

1. Set **Next step** to **Preview – Medium**, **Preview – High** or **Preview – Critical**. Submit to review the filename and simulated level.
2. Check **Send this test notification** and submit to send a real test to **all recipients** of the saved notify action using the proposed sound, critical threshold and volume. To cancel, submit with the box unchecked. A preview sends only to the configured action. It skips persistent notifications.
3. Check the phone, then choose the return option to continue editing. The draft stays available in this flow. Select **Save settings** under **Next step** and submit to keep changes. Closing the flow discards the draft.
4. To test the full saved configuration including persistent notifications, use **HA Vantage Point → Checkpoint Charlie → Alerts → Send test notification**. The success message means Home Assistant accepted the calls. Check the receiving device for actual delivery and sound.

Tests require an administrator and enabled alert delivery. Quiet hours block tests even if critical bypass is enabled. No test is queued for later. Tests share a five-second minimum interval and do not emit the integration's alert event, use the real cooldown or write to security history. The dashboard uses a separate persistent test ID.

If the phone plays its default sound, verify the filename, app permissions and the group's forwarding of notification data. Try a direct Companion App notify action if necessary. After changing the destination, select the platform again.
