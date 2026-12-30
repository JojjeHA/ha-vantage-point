"""Single-instance setup and opt-in IP reputation settings."""

import voluptuous as vol
from homeassistant import config_entries
from homeassistant.core import callback
from homeassistant.helpers.selector import (
    TextSelector,
    TextSelectorConfig,
    TextSelectorType,
)

from .const import DOMAIN, INTEL_API_KEY, INTEL_DAILY_LIMIT, INTEL_ENABLED, NAME
from .ip_intelligence import DEFAULT_DAILY_LIMIT, MAX_DAILY_LIMIT, valid_key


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
            step_id="init",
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
