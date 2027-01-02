"""Single-instance setup and opt-in IP reputation settings."""

import voluptuous as vol
from homeassistant import config_entries
from homeassistant.core import callback
from homeassistant.helpers.selector import (
    EntitySelector,
    EntitySelectorConfig,
    NumberSelector,
    NumberSelectorConfig,
    NumberSelectorMode,
    SelectSelector,
    SelectSelectorConfig,
    SelectSelectorMode,
    TextSelector,
    TextSelectorConfig,
    TextSelectorType,
    TimeSelector,
)

from . import cerberus_alerts
from .automation_alerts import AUTO_DEFAULTS
from .const import DOMAIN, INTEL_API_KEY, INTEL_DAILY_LIMIT, INTEL_ENABLED, NAME
from .ip_intelligence import DEFAULT_DAILY_LIMIT, MAX_DAILY_LIMIT, valid_key
from .notification_sounds import (
    IOS_SOUNDS,
    KEYS,
    LEVELS,
    MODES,
    SoundSettings,
    valid_sound,
)
from .pruning import FIELDS
from .security_alerts import (
    DEFAULTS,
    RANGES,
    RISK_LEVELS,
    trusted_networks,
    valid_notify,
    valid_time,
)
from .system_alerts import BOUNDS as SYS_BOUNDS
from .system_alerts import DEFAULTS as SYS_DEFAULTS
from .system_monitor import WARNINGS_OPTION, warnings_enabled


class VantagePointConfigFlow(config_entries.ConfigFlow, domain=DOMAIN):
    """Create one local monitor per installation."""

    VERSION = 1

    async def async_step_user(self, user_input=None):
        """Show the privacy notice and confirm setup."""
        await self.async_set_unique_id(DOMAIN)
        self._abort_if_unique_id_configured()
        if user_input is None:
            return self.async_show_form(step_id="user", data_schema=vol.Schema({}))
        return self.async_create_entry(title=NAME, data={})

    @staticmethod
    @callback
    def async_get_options_flow(config_entry):
        return VantagePointOptionsFlow()


class VantagePointOptionsFlow(config_entries.OptionsFlowWithReload):
    """Enable external lookups explicitly, without echoing the previous API key."""

    async def async_step_init(self, user_input=None):
        return self.async_show_menu(
            step_id="init",
            menu_options=[
                "ip_intelligence",
                "security_alerts",
                "notification_sounds",
                "automation_monitor",
                "automation_alerts",
                "system_monitor",
                "system_alerts",
                "cerberus_alerts",
                "risk_thresholds",
                "storage",
            ],
        )

    async def async_step_storage(self, user_input=None):
        opts = self.config_entry.options
        if user_input is not None:
            values = {k: int(user_input[k]) for k in FIELDS}
            if all(low <= values[k] <= high for k, (_, low, high) in FIELDS.items()):
                return self._save_alert_options(values)
            raise vol.Invalid("Invalid storage limit")
        schema = {
            vol.Required(k, default=opts.get(k, default)): NumberSelector(
                NumberSelectorConfig(
                    min=low, max=high, step=1, mode=NumberSelectorMode.BOX
                )
            )
            for k, (default, low, high) in FIELDS.items()
        }
        return self.async_show_form(step_id="storage", data_schema=vol.Schema(schema))

    async def async_step_cerberus_alerts(self, user_input=None):
        opts = self.config_entry.options
        values = {
            k: (user_input or opts).get(k, v)
            for k, v in cerberus_alerts.DEFAULTS.items()
        }
        errors = {}
        if user_input is not None:
            for k in cerberus_alerts.BOUNDS:
                values[k] = int(values[k])
            if values["wd_enabled"] and not any(
                opts.get(k, DEFAULTS[k])
                for k in (
                    "alerts_persistent",
                    "alerts_notify_action",
                    "alerts_notify_entity",
                )
            ):
                errors["base"] = "auto_target"
            else:
                return self._save_alert_options(values)
        schema = {}
        for k, v in values.items():
            field = vol.Required(k, default=v)
            if k in cerberus_alerts.BOUNDS:
                low, high = cerberus_alerts.BOUNDS[k]
                schema[field] = NumberSelector(
                    NumberSelectorConfig(
                        min=low, max=high, step=1, mode=NumberSelectorMode.BOX
                    )
                )
            else:
                schema[field] = bool
        return self.async_show_form(
            step_id="cerberus_alerts", data_schema=vol.Schema(schema), errors=errors
        )

    async def async_step_system_monitor(self, user_input=None):
        if user_input is not None:
            return self._save_alert_options(
                {WARNINGS_OPTION: user_input[WARNINGS_OPTION] is True}
            )
        return self.async_show_form(
            step_id="system_monitor",
            data_schema=vol.Schema(
                {
                    vol.Required(
                        WARNINGS_OPTION,
                        default=warnings_enabled(self.config_entry.options),
                    ): bool,
                }
            ),
        )

    async def async_step_system_alerts(self, user_input=None):
        opts = self.config_entry.options
        values = {k: (user_input or opts).get(k, v) for k, v in SYS_DEFAULTS.items()}
        errors = {}
        if user_input is not None:
            for k in SYS_BOUNDS:
                values[k] = int(values[k])
            if values["sys_enabled"] and not (
                values["sys_errors"] or values["sys_issues"]
            ):
                errors["base"] = "auto_select"
            elif values["sys_enabled"] and not any(
                opts.get(k, DEFAULTS[k])
                for k in (
                    "alerts_persistent",
                    "alerts_notify_action",
                    "alerts_notify_entity",
                )
            ):
                errors["base"] = "auto_target"
            else:
                return self._save_alert_options(values)
        schema = {}
        for k, v in values.items():
            field = vol.Required(k, default=v)
            if k in SYS_BOUNDS:
                low, high = SYS_BOUNDS[k]
                schema[field] = NumberSelector(
                    NumberSelectorConfig(
                        min=low, max=high, step=1, mode=NumberSelectorMode.BOX
                    )
                )
            else:
                schema[field] = bool
        return self.async_show_form(
            step_id="system_alerts", data_schema=vol.Schema(schema), errors=errors
        )

    async def async_step_automation_alerts(self, user_input=None):
        opts = self.config_entry.options
        values = {k: (user_input or opts).get(k, v) for k, v in AUTO_DEFAULTS.items()}
        errors = {}
        if user_input is not None:
            values["auto_notify_minutes"] = int(values["auto_notify_minutes"])
            if values["auto_notify_enabled"] and not any(
                values[k]
                for k in values
                if k not in ("auto_notify_minutes", "auto_notify_enabled")
            ):
                errors["base"] = "auto_select"
            elif values["auto_notify_enabled"] and not any(
                opts.get(k, DEFAULTS[k])
                for k in (
                    "alerts_persistent",
                    "alerts_notify_action",
                    "alerts_notify_entity",
                )
            ):
                errors["base"] = "auto_target"
            else:
                return self._save_alert_options(values)
        schema = {
            vol.Required(k, default=v): bool
            for k, v in values.items()
            if k != "auto_notify_minutes"
        }
        schema[
            vol.Required("auto_notify_minutes", default=values["auto_notify_minutes"])
        ] = NumberSelector(
            NumberSelectorConfig(min=5, max=1440, step=1, mode=NumberSelectorMode.BOX)
        )
        return self.async_show_form(
            step_id="automation_alerts", data_schema=vol.Schema(schema), errors=errors
        )

    async def async_step_automation_monitor(self, user_input=None):
        opts = self.config_entry.options
        if user_input is not None:
            return self._save_alert_options(
                {
                    "automation_burst": int(user_input["automation_burst"]),
                    "automation_conflict": int(user_input["automation_conflict"]),
                    "automation_excluded": user_input.get("automation_excluded", []),
                }
            )
        schema = vol.Schema(
            {
                vol.Required(
                    "automation_burst", default=opts.get("automation_burst", 10)
                ): NumberSelector(
                    NumberSelectorConfig(
                        min=3, max=100, step=1, mode=NumberSelectorMode.BOX
                    )
                ),
                vol.Required(
                    "automation_conflict", default=opts.get("automation_conflict", 30)
                ): NumberSelector(
                    NumberSelectorConfig(
                        min=1,
                        max=300,
                        step=1,
                        unit_of_measurement="s",
                        mode=NumberSelectorMode.BOX,
                    )
                ),
                vol.Optional("automation_excluded"): EntitySelector(
                    EntitySelectorConfig(domain="automation", multiple=True)
                ),
            }
        )
        return self.async_show_form(
            step_id="automation_monitor",
            data_schema=self.add_suggested_values_to_schema(
                schema, {"automation_excluded": opts.get("automation_excluded", [])}
            ),
        )

    async def async_step_ip_intelligence(self, user_input=None):
        options = self.config_entry.options
        errors = {}
        enabled = options.get(INTEL_ENABLED, False)
        daily_limit = options.get(INTEL_DAILY_LIMIT, DEFAULT_DAILY_LIMIT)
        if user_input is not None:
            enabled = user_input[INTEL_ENABLED]
            daily_limit = user_input[INTEL_DAILY_LIMIT]
            key = user_input.get(INTEL_API_KEY, "").strip()
            if enabled:
                key = key or options.get(INTEL_API_KEY, "")
                if not valid_key(key):
                    errors[INTEL_API_KEY] = "invalid_api_key"
            if not errors:
                return self.async_create_entry(
                    title="",
                    data={
                        **options,
                        INTEL_ENABLED: enabled,
                        INTEL_API_KEY: key if enabled else "",
                        INTEL_DAILY_LIMIT: daily_limit,
                    },
                )

        return self.async_show_form(
            step_id="ip_intelligence",
            description_placeholders={
                "registration_url": "https://www.abuseipdb.com/register"
            },
            data_schema=vol.Schema(
                {
                    vol.Required(INTEL_ENABLED, default=enabled): bool,
                    vol.Optional(INTEL_API_KEY): TextSelector(
                        TextSelectorConfig(type=TextSelectorType.PASSWORD)
                    ),
                    vol.Required(INTEL_DAILY_LIMIT, default=daily_limit): vol.All(
                        vol.Coerce(int), vol.Range(min=1, max=MAX_DAILY_LIMIT)
                    ),
                }
            ),
            errors=errors,
        )

    def _alert_values(self, keys, user_input):
        options = self.config_entry.options
        return {
            key: (
                user_input.get(key, DEFAULTS[key])
                if user_input is not None
                else options.get(key, DEFAULTS[key])
            )
            for key in keys
        }

    def _save_alert_options(self, values):
        return self.async_create_entry(
            title="", data={**self.config_entry.options, **values}
        )

    async def async_step_security_alerts(self, user_input=None):
        keys = (
            "alerts_enabled",
            "alerts_min_severity",
            "alerts_cooldown_minutes",
            "alerts_quiet_enabled",
            "alerts_quiet_start",
            "alerts_quiet_end",
            "alerts_critical_bypass",
            "alerts_persistent",
            "alerts_notify_action",
            "alerts_notify_entity",
            "alerts_language",
        )
        v = self._alert_values(keys, user_input)
        errors = {}
        if user_input is not None:
            v["alerts_notify_action"] = (v["alerts_notify_action"] or "").strip()
            v["alerts_notify_entity"] = v["alerts_notify_entity"] or ""
            if not valid_notify(v["alerts_notify_action"]):
                errors["alerts_notify_action"] = "invalid_notify"
            if not valid_notify(v["alerts_notify_entity"], entity=True):
                errors["alerts_notify_entity"] = "invalid_notify"
            if v["alerts_notify_action"] and v["alerts_notify_entity"]:
                errors["base"] = "choose_one_notify"
            for key in ("alerts_quiet_start", "alerts_quiet_end"):
                try:
                    v[key] = valid_time(v[key])
                except ValueError:
                    errors[key] = "invalid_time"
            if not errors:
                if v["alerts_notify_action"] != self.config_entry.options.get(
                    "alerts_notify_action", ""
                ):
                    v.update(sound_mode="standard", sound_critical=False)
                return self._save_alert_options(v)
        schema = {
            vol.Required("alerts_enabled", default=v["alerts_enabled"]): bool,
            vol.Required(
                "alerts_min_severity", default=v["alerts_min_severity"]
            ): vol.In(RISK_LEVELS[2:]),
            vol.Required(
                "alerts_cooldown_minutes", default=v["alerts_cooldown_minutes"]
            ): vol.All(vol.Coerce(int), vol.Range(min=1, max=1440)),
            vol.Required(
                "alerts_quiet_enabled", default=v["alerts_quiet_enabled"]
            ): bool,
            vol.Required(
                "alerts_quiet_start", default=v["alerts_quiet_start"]
            ): TimeSelector(),
            vol.Required(
                "alerts_quiet_end", default=v["alerts_quiet_end"]
            ): TimeSelector(),
            vol.Required(
                "alerts_critical_bypass", default=v["alerts_critical_bypass"]
            ): bool,
            vol.Required("alerts_persistent", default=v["alerts_persistent"]): bool,
            vol.Optional(
                "alerts_notify_action", default=v["alerts_notify_action"]
            ): TextSelector(),
            vol.Required("alerts_language", default=v["alerts_language"]): vol.In(
                ("auto", "en", "sv")
            ),
        }
        schema[vol.Optional("alerts_notify_entity")] = EntitySelector(
            EntitySelectorConfig(domain="notify")
        )
        schema = self.add_suggested_values_to_schema(
            vol.Schema(schema),
            {"alerts_notify_entity": v["alerts_notify_entity"]}
            if v["alerts_notify_entity"]
            else {},
        )
        return self.async_show_form(
            step_id="security_alerts", data_schema=schema, errors=errors
        )

    async def async_step_risk_thresholds(self, user_input=None):
        keys = (
            "alerts_repeat_threshold",
            "alerts_distributed_threshold",
            "alerts_burst_threshold",
            "alerts_reputation_threshold",
            "alerts_trusted_sources",
        )
        v = self._alert_values(keys, user_input)
        errors = {}
        if user_input is not None:
            try:
                networks = trusted_networks(v["alerts_trusted_sources"] or "")
                v["alerts_trusted_sources"] = "\n".join(str(net) for net in networks)
            except ValueError:
                errors["alerts_trusted_sources"] = "invalid_trusted_sources"
            if not errors:
                return self._save_alert_options(v)
        schema = {}
        for key in keys[:-1]:
            low, high = RANGES[key]
            schema[vol.Required(key, default=v[key])] = vol.All(
                vol.Coerce(int), vol.Range(min=low, max=high)
            )
        schema[
            vol.Optional("alerts_trusted_sources", default=v["alerts_trusted_sources"])
        ] = TextSelector(TextSelectorConfig(multiline=True))
        return self.async_show_form(
            step_id="risk_thresholds", data_schema=vol.Schema(schema), errors=errors
        )

    async def async_step_notification_sounds(self, user_input=None):
        """Keep iOS settings and Android channels on separate forms."""
        options = self.config_entry.options
        current = SoundSettings.from_options(options)
        errors = {}
        if user_input is not None:
            mode = user_input["sound_mode"]
            if mode == "standard":
                saved = {"sound_mode": "standard", "sound_critical": False}
                if current.mode in ("ios", "android"):
                    saved[
                        "ios_filenames" if current.mode == "ios" else "android_channels"
                    ] = list(current.names)
                return self._save_alert_options(saved)
            if mode not in MODES or not options.get("alerts_notify_action"):
                errors["base"] = "sound_action_required"
            elif mode == "android":
                return await self.async_step_android_channels()
            else:
                self._ios_draft = {}
                return await self.async_step_ios_sounds()
        return self.async_show_form(
            step_id="notification_sounds",
            data_schema=vol.Schema(
                {
                    vol.Required("sound_mode", default=current.mode): _choice(
                        MODES, "platform"
                    )
                }
            ),
            errors=errors,
        )

    async def async_step_android_channels(self, user_input=None):
        options = self.config_entry.options
        current = SoundSettings.from_options(options)
        names = (
            current.names
            if current.mode == "android"
            else options.get("android_channels", [""] * 3)
        )
        values = dict(zip(KEYS, names, strict=True))
        errors = {}
        if user_input is not None:
            values = {k: user_input.get(k, "").strip() for k in KEYS}
            errors = {
                k: "invalid_sound"
                for k, name in values.items()
                if not valid_sound(name)
            }
            if not errors:
                extra = {}
                if current.mode == "ios":
                    extra["ios_filenames"] = list(current.names)
                return self._save_alert_options(
                    {
                        **values,
                        **extra,
                        "sound_mode": "android",
                        "sound_critical": False,
                        "android_channels": list(values.values()),
                    }
                )
        schema = vol.Schema({vol.Optional(k): TextSelector() for k in KEYS})
        return self.async_show_form(
            step_id="android_channels",
            data_schema=self.add_suggested_values_to_schema(
                schema, {k: n for k, n in values.items() if n}
            ),
            errors=errors,
        )

    async def async_step_ios_sounds(self, user_input=None):
        """Preview a validated, temporary copy. Persist changes only on Save."""
        options = self.config_entry.options
        current = SoundSettings.from_options(options)
        names = (
            current.names
            if current.mode == "ios"
            else options.get("ios_filenames", [""] * 3)
        )
        draft = getattr(self, "_ios_draft", {})
        errors = {}
        if user_input is not None:
            draft = {k: user_input[k].strip() or "default" for k in KEYS}
            errors = {
                k: "invalid_sound" for k, name in draft.items() if not valid_sound(name)
            }
            draft.update(
                sound_mode="ios",
                sound_critical=user_input["sound_critical"],
                sound_minimum=user_input["sound_minimum"],
                sound_volume=int(user_input["sound_volume"]),
            )
            if not errors:
                self._ios_draft = draft
                action = user_input["sound_action"]
                if action == "save":
                    extra = {"ios_filenames": [draft[k] for k in KEYS]}
                    if current.mode == "android":
                        extra["android_channels"] = list(current.names)
                    return self._save_alert_options({**draft, **extra})
                self._preview_level = action
                return await self.async_step_confirm_preview()
        schema = {}
        for key, name in zip(KEYS, names, strict=True):
            value = draft.get(key, name) or "default"
            choices = list(IOS_SOUNDS)
            if value not in choices and valid_sound(value):
                choices.append(value)
            schema[vol.Required(key, default=value)] = SelectSelector(
                SelectSelectorConfig(
                    options=choices,
                    mode=SelectSelectorMode.DROPDOWN,
                    custom_value=True,
                    sort=False,
                )
            )
        schema.update(
            {
                vol.Required(
                    "sound_critical",
                    default=draft.get("sound_critical", current.critical),
                ): bool,
                vol.Required(
                    "sound_minimum", default=draft.get("sound_minimum", current.minimum)
                ): _choice(LEVELS, "sound_level"),
                vol.Required(
                    "sound_volume", default=draft.get("sound_volume", current.volume)
                ): NumberSelector(
                    NumberSelectorConfig(
                        min=0,
                        max=100,
                        step=1,
                        unit_of_measurement="%",
                        mode=NumberSelectorMode.SLIDER,
                    )
                ),
                vol.Required("sound_action", default="save"): _choice(
                    ("save", *LEVELS), "sound_action"
                ),
            }
        )
        return self.async_show_form(
            step_id="ios_sounds",
            data_schema=vol.Schema(schema),
            errors=errors,
            description_placeholders={
                "sounds_url": "https://companion.home-assistant.io/docs/notifications/notification-sounds/"
            },
        )

    async def async_step_confirm_preview(self, user_input=None):
        draft = SoundSettings.from_options(self._ios_draft)
        level = self._preview_level
        errors = {}
        if user_input is not None:
            if not user_input["confirm_send"]:
                return await self.async_step_ios_sounds()
            runtime = self.hass.data.get(DOMAIN)
            status = (
                await runtime.async_test_notification(level, preview=draft)
                if runtime
                else "unavailable"
            )
            if status == "accepted":
                return self.async_show_menu(
                    step_id="preview_sent", menu_options=["ios_sounds"]
                )
            errors["base"] = "preview_" + (
                status
                if status in ("quiet", "wait", "disabled", "no_target")
                else "failed"
            )
        return self.async_show_form(
            step_id="confirm_preview",
            data_schema=vol.Schema({vol.Required("confirm_send", default=False): bool}),
            errors=errors,
            description_placeholders={
                "filename": draft.names[LEVELS.index(level)],
                "level": level,
            },
        )


def _choice(values, key):
    return SelectSelector(
        SelectSelectorConfig(
            options=list(values),
            translation_key=key,
            mode=SelectSelectorMode.DROPDOWN,
            sort=False,
        )
    )
