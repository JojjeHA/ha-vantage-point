"""Aggregate events in fixed memory. No HA calls from logging threads."""

import logging

from .checkpoint_charlie import LOGGER, classify
from .const import COUNTERS
from .system_monitor import is_error


class Monitor(logging.Handler):
    def __init__(self, saved=None):
        super().__init__(logging.WARNING)
        self.counts = dict.fromkeys(COUNTERS, 0)
        if isinstance(saved, dict):
            for key in COUNTERS:
                value = saved.get(key)
                if type(value) is int and value >= 0:
                    self.counts[key] = value

    def increment(self, key):
        self.acquire()
        try:
            self.counts[key] += 1
        finally:
            self.release()

    def snapshot(self):
        self.acquire()
        try:
            return self.counts.copy()
        finally:
            self.release()

    def emit(self, record):
        if record.name == LOGGER and record.levelno == logging.WARNING:
            try:
                key = classify(record.getMessage()[:1024])
            except Exception:
                # A malformed external record must not break the logging chain.
                return
            if key:
                self.increment(key)
        elif is_error(record):
            self.increment("errors")
