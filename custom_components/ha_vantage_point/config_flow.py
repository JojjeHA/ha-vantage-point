"""Single-instance setup."""

import voluptuous as vol
from homeassistant import config_entries

from .const import DOMAIN, NAME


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
