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
    TextSelector,
    TextSelectorConfig,
    TextSelectorType,
    TimeSelector,
)

from .const import DOMAIN, INTEL_API_KEY, INTEL_DAILY_LIMIT, INTEL_ENABLED, NAME
from .ip_intelligence import DEFAULT_DAILY_LIMIT, MAX_DAILY_LIMIT, valid_key
from .notification_sounds import KEYS, LEVELS, MODES, SoundSettings, valid_sound
from .security_alerts import (
    DEFAULTS,
    RANGES,
    RISK_LEVELS,
    trusted_networks,
    valid_notify,
    valid_time,
)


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
                "risk_thresholds",
            ],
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
        options = self.config_entry.options
        current = SoundSettings.from_options(options)
        errors = {}
        if user_input is not None:
            values = {k: user_input.get(k, "").strip() for k in KEYS}
            for k, name in values.items():
                if not valid_sound(name):
                    errors[k] = "invalid_sound"
            mode = user_input["sound_mode"]
            if mode != "standard" and not options.get("alerts_notify_action"):
                errors["base"] = "sound_action_required"
            if mode not in MODES or user_input["sound_minimum"] not in LEVELS:
                errors["base"] = "invalid_sound"
            if not errors:
                return self._save_alert_options(
                    {
                        **values,
                        "sound_mode": mode,
                        "sound_critical": mode == "ios"
                        and user_input["sound_critical"] is True,
                        "sound_minimum": user_input["sound_minimum"],
                        "sound_volume": int(user_input["sound_volume"]),
                    }
                )
        schema = {
            vol.Required("sound_mode", default=current.mode): vol.In(MODES),
            **{vol.Optional(k): TextSelector() for k in KEYS},
            vol.Required("sound_critical", default=current.critical): bool,
            vol.Required("sound_minimum", default=current.minimum): vol.In(LEVELS),
            vol.Required("sound_volume", default=current.volume): NumberSelector(
                NumberSelectorConfig(
                    min=0,
                    max=100,
                    step=1,
                    unit_of_measurement="%",
                    mode=NumberSelectorMode.SLIDER,
                )
            ),
        }
        suggestions = (
            user_input
            if user_input is not None
            else {k: n for k, n in zip(KEYS, current.names, strict=True) if n}
        )
        return self.async_show_form(
            step_id="notification_sounds",
            data_schema=self.add_suggested_values_to_schema(
                vol.Schema(schema), suggestions
            ),
            errors=errors,
        )
