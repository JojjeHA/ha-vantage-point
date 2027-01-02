"""Allowlisted aggregate snapshot for HA and the Cerberus panel."""

from time import time

from homeassistant.const import __version__ as core_version

from .cerberus import LEVELS, MODULES, stamp
from .cerberus_alerts import CHECKS
from .const import VERSION

FIELDS = (
    "records",
    "limit",
    "retention_days",
    "minimum_days",
    "estimated_days",
    "removed_age",
    "removed_capacity",
    "bytes",
    "used_bytes",
    "reusable_bytes",
    "daily_rows",
    "unavailable",
)


def numbers(data, keys):
    return {
        k: data[k] for k in keys if k in data and type(data[k]) in (int, float, bool)
    }


def snapshot(watch):
    overall, modules, flags = watch.snapshot()
    storage = {}
    for k in MODULES:
        report = watch.report.get(k, {})
        storage[k] = numbers(report, FIELDS)
        if k == "automation":
            storage[k]["findings"] = numbers(report.get("findings", {}), FIELDS)
    return dict(
        schema=1,
        generated_utc=stamp(time()),
        core=core_version,
        integration_version=VERSION,
        health=overall["health"] if watch.started else "unknown",
        modules={k: modules[k] for k in MODULES} if watch.started else {},
        checks={
            k: LEVELS[v]
            for k, v in flags.items()
            if k.partition(".")[0] in MODULES and k.partition(".")[2] in CHECKS
        },
        metrics=numbers(
            watch.values,
            (
                "uptime",
                "gaps",
                "dropped",
                "failed",
                "pending",
                "free",
                "size",
                "growth",
                "growth_week",
                "recoveries",
            ),
        ),
        queues=numbers(watch.depth, (*MODULES, "automation_errors")),
        storage=storage,
        acknowledged=sum(bool(v.get("ack")) for v in watch.reviews.values()),
        muted=sum(v.get("until", 0) > time() for v in watch.reviews.values()),
    )


async def async_get_config_entry_diagnostics(hass, entry):
    return snapshot(entry.runtime_data.cerberus)
