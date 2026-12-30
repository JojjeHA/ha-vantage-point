"""Count Home Assistant and custom integration errors."""

import logging


def is_error(record: logging.LogRecord) -> bool:
    return record.levelno >= logging.ERROR and record.name.startswith(
        ("homeassistant.", "custom_components.")
    )
