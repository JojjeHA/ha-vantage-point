"""Aggregate events and buffer sanitized security records; no HA calls from threads."""

import logging
from collections import deque
from uuid import uuid4

from .automation_data import error_entity
from .checkpoint_charlie import LOGGER, parse
from .const import COUNTERS
from .security_history import QUEUE_LIMIT
from .system_monitor import is_error, is_warning, log_event


class Monitor(logging.Handler):
    def __init__(self, saved=None, *, warnings=False):
        super().__init__(logging.WARNING)
        self.counts = dict.fromkeys(COUNTERS, 0)
        self.pending = deque(maxlen=QUEUE_LIMIT)
        self.dropped = 0
        self.system_events = deque(maxlen=QUEUE_LIMIT)
        self.warning_events = deque(maxlen=QUEUE_LIMIT)
        self.warnings = warnings is True
        self.system_dropped = 0
        self.auto_errors = deque(maxlen=QUEUE_LIMIT)
        self.auto_dropped = 0
        self.security_stats = {}
        self.history_healthy = False
        if isinstance(saved, dict):
            for key in COUNTERS:
                value = saved.get(key)
                if type(value) is int and value >= 0:
                    self.counts[key] = value

    def increment(self, key):
        with self.lock:
            self.counts[key] += 1

    def snapshot(self):
        with self.lock:
            return self.counts.copy()

    def take_pending(self):
        with self.lock:
            records = list(self.pending)
            self.pending.clear()
            return records

    def restore_pending(self, records):
        """On database error, retry old records unless newer ones fill the buffer."""
        with self.lock:
            combined = records + list(self.pending)
            self.dropped += max(0, len(combined) - QUEUE_LIMIT)
            self.pending = deque(combined[-QUEUE_LIMIT:], maxlen=QUEUE_LIMIT)

    def set_history_stats(self, stats):
        with self.lock:
            self.history_healthy = stats is not None
            self.security_stats = stats or {}

    def history_value(self, key):
        with self.lock:
            if key == "security_history_status":
                return int(self.history_healthy)
            if key == "security_history_dropped":
                return self.dropped
            return self.security_stats.get(key)

    def take_automation_errors(self):
        with self.lock:
            result = list(self.auto_errors), self.auto_dropped
            self.auto_errors.clear()
            self.auto_dropped = 0
            return result

    def system_batch(self, retry=None):
        with self.lock:
            if retry is not None:
                errors = [row for row in retry if row[2] != "warning"] + list(
                    self.system_events
                )
                warnings = [row for row in retry if row[2] == "warning"] + list(
                    self.warning_events
                )
                self.system_dropped += max(0, len(errors) - QUEUE_LIMIT) + max(
                    0, len(warnings) - QUEUE_LIMIT
                )
                self.system_events = deque(errors[-QUEUE_LIMIT:], maxlen=QUEUE_LIMIT)
                self.warning_events = deque(warnings[-QUEUE_LIMIT:], maxlen=QUEUE_LIMIT)
                return None
            rows = list(self.system_events) + list(self.warning_events)
            self.system_events.clear()
            self.warning_events.clear()
            return rows

    def emit(self, record):
        if record.name == LOGGER and record.levelno == logging.WARNING:
            try:
                event = parse(record.getMessage()[:8192])
            except Exception:
                # A malformed external record must not break the logging chain.
                return
            if event:
                event["id"] = uuid4().hex
                event["ts"] = record.created
                key = "bans" if event["kind"] == "ban" else f"{event['scope']}_auth"
                with self.lock:
                    self.counts[key] += 1
                    if len(self.pending) == QUEUE_LIMIT:
                        self.dropped += 1
                    self.pending.append(event)
        elif is_error(record):
            with self.lock:
                self.counts["errors"] += 1
                if len(self.system_events) == QUEUE_LIMIT:
                    self.system_dropped += 1
                self.system_events.append(log_event(record))
            if key := error_entity(record):
                with self.lock:
                    if len(self.auto_errors) == QUEUE_LIMIT:
                        self.auto_dropped += 1
                    self.auto_errors.append((record.created, key))
        elif self.warnings and is_warning(record):
            with self.lock:
                if len(self.warning_events) == QUEUE_LIMIT:
                    self.system_dropped += 1
                self.warning_events.append(log_event(record))
