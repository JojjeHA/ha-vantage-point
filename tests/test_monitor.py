"""Load pure monitoring code in isolation from the Home Assistant loader."""

import logging
import sys
from concurrent.futures import ThreadPoolExecutor
from importlib import import_module
from pathlib import Path
from types import ModuleType

import pytest

pkg = ModuleType("vantage_test")
pkg.__path__ = [
    str(Path(__file__).resolve().parents[1] / "custom_components/ha_vantage_point")
]
sys.modules[pkg.__name__] = pkg
security = import_module("vantage_test.checkpoint_charlie")
Monitor = import_module("vantage_test.monitor").Monitor
hooks_ready = import_module("vantage_test.watchdog").hooks_ready


def auth(ip):
    return f"Login attempt or request with invalid authentication from client.example ({ip}). Requested URL: '/api/?token=PRIVATE'. (agent)"


@pytest.mark.parametrize(
    "ip,result",
    [
        ("192.168.1.20", "local_auth"),
        ("172.16.0.2", "local_auth"),
        ("10.2.3.4", "local_auth"),
        ("fd00::1", "local_auth"),
        ("::ffff:10.1.2.3", "local_auth"),
        ("8.8.8.8", "external_auth"),
        ("2606:4700:4700::1111", "external_auth"),
        ("127.0.0.1", "unknown_auth"),
        ("::1", "unknown_auth"),
        ("100.64.0.1", "unknown_auth"),
        ("224.0.0.1", "unknown_auth"),
        ("999.9.9.9", None),
        ("bad", None),
    ],
)
def test_source(ip, result):
    assert security.classify(auth(ip)) == result


def test_only_counters_persist():
    monitor = Monitor()
    for logger, level, message in [
        (security.LOGGER, 30, auth("8.8.8.8")),
        (security.LOGGER, 30, "Banned IP 8.8.8.8 for too many login attempts"),
        ("other", 30, auth("8.8.8.8")),
        (security.LOGGER, 30, "unrelated " + auth("8.8.8.8")),
        ("homeassistant.core", 40, "PRIVATE"),
        ("custom_components.demo", 50, "PRIVATE"),
        ("unrelated", 40, "PRIVATE"),
    ]:
        monitor.handle(logging.LogRecord(logger, level, "", 1, message, (), None))
    assert monitor.snapshot() == dict(
        local_auth=0, external_auth=1, unknown_auth=0, bans=1, runs=0, errors=2
    )
    assert Monitor(monitor.snapshot()).snapshot() == monitor.snapshot()


def test_bad_storage():
    assert not any(
        Monitor({"errors": -1, "runs": True, "bans": "secret", "extra": 9})
        .snapshot()
        .values()
    )


def test_thread_safe():
    monitor = Monitor()
    with ThreadPoolExecutor(4) as pool:
        list(pool.map(monitor.increment, ["runs"] * 1000))
    assert monitor.snapshot()["runs"] == 1000


def test_watchdog():
    monitor = Monitor()
    root = logging.getLogger()
    assert not hooks_ready(monitor)
    root.addHandler(monitor)
    try:
        assert hooks_ready(monitor)
    finally:
        root.removeHandler(monitor)
        monitor.close()
    assert not hooks_ready(monitor)
