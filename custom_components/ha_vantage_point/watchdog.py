"""Verify the logging hooks are still attached."""

import logging

from .checkpoint_charlie import LOGGER


def hooks_ready(handler):
    root = logging.getLogger()
    http = logging.getLogger(LOGGER)
    return (
        handler in root.handlers
        and http.isEnabledFor(logging.WARNING)
        and all(
            logging.getLogger(name).propagate
            for name in (
                LOGGER,
                "homeassistant.components.http",
                "homeassistant.components",
                "homeassistant",
            )
        )
    )
