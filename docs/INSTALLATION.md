# Installation and troubleshooting

[← HA Vantage Point](../README.md)

## HACS custom repository

1. Open **HACS → ⋮ → Custom repositories**. Add `https://github.com/JojjeHA/ha-vantage-point` and choose **Integration**.
2. Open **HA Vantage Point** in HACS. If **v0.1.0b1** is available, select it, download and restart Home Assistant. If HACS does not offer this pre-release, use the manual instructions below.

## Manual installation

1. Download the source archive for the [v0.1.0b1 release](https://github.com/JojjeHA/ha-vantage-point/releases/tag/v0.1.0b1) and extract it.
2. Copy the complete `custom_components/ha_vantage_point` folder into your Home Assistant configuration directory. Check that `custom_components/ha_vantage_point/manifest.json` exists alongside `frontend/`, `brand/` and `translations/`. Restart Home Assistant.

## First run

1. Go to **Settings → Devices & services → Add integration**, search for **HA Vantage Point** and confirm the storage notice.
2. As an administrator, open **HA Vantage Point** in the sidebar. In **Checkpoint Charlie → Overview**, check **Log monitoring** and **History storage**. Zero events and disabled optional services are expected at first.
3. In **Automation Monitor → Automations**, search for an enabled automation. After its next normal run, refresh and check **Starts** and **Last observed start**. There is no historical import.
4. In **System Monitor → Integrations**, confirm the current domains appear. Check **Timeline** for the monitoring session and Core version.
5. Open **HA Vantage Point → Cerberus → Overview** in the sidebar as an administrator. On the HA Vantage Point device, open **Cerberus health** and inspect the module states. Detailed sensors are under **Diagnostic**. Allow two minutes for initial samples. See [Watchdog](WATCHDOG.md).

## Updating and troubleshooting

Back up your configuration first. Update the integration files, restart Home Assistant and keep the existing config entry. Removing the entry deletes the integration's local history. If the panel shows old labels after an update, refresh with **Ctrl + Shift + R** on Windows/Linux or **Cmd + Shift + R** on macOS. If the panel is missing, verify administrator access and check **Settings → System → Logs** for `ha_vantage_point`.

If a notification fails, verify the destination and quiet hours. Test the saved settings from the relevant dashboard. Delivery to a phone depends on the receiving app and device. When [reporting an issue](https://github.com/JojjeHA/ha-vantage-point/issues), include Core and integration versions and steps to reproduce. Remove IP addresses, tokens, private entity names and personal details from logs and screenshots.

## Where to go next

- [Review security events and enable optional IP lookups](CHECKPOINT_CHARLIE.md)
- [Review automation findings and set exceptions](AUTOMATION_MONITOR.md)
- [Choose destinations and test notification sounds](NOTIFICATIONS.md)
- [Understand stored data](PRIVACY.md)
