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


def test_sanitized_security_records():
    event = security.parse(auth("::ffff:8.8.8.8"))
    assert event == {
        "kind": "auth_failure",
        "ip": "8.8.8.8",
        "scope": "external",
        "path": "/api/",
        "client": "Unknown",
        "suspected_probe": False,
    }
    message = (
        "Login attempt or request with invalid authentication from host.example "
        "(8.8.8.8). Requested URL: '/api/webhook/SECRET?token=SECRET'. (Chrome/131.0 SECRET)"
    )
    event = security.parse(message)
    assert event["path"] == "/api/webhook/[redacted]"
    assert event["client"] == "Chrome"
    assert "SECRET" not in repr(event)
    assert "host.example" not in repr(event)
    assert security.sanitized_path("/.env?x=SECRET") == (
        "probe: known non-HA route",
        True,
    )
    assert security.sanitized_path("/api/%2e%2e/example") == (
        "probe: traversal-like path",
        True,
    )
    assert security.sanitized_path("/api/config") == ("/api/config", False)
    assert security.sanitized_path("/SECRET") == ("[redacted]", False)


def test_queue_bounds_and_retry():
    history = import_module("vantage_test.security_history")
    monitor = Monitor()
    for _ in range(history.QUEUE_LIMIT + 10):
        monitor.handle(
            logging.LogRecord(security.LOGGER, 30, "", 1, auth("8.8.8.8"), (), None)
        )
    assert monitor.snapshot()["external_auth"] == history.QUEUE_LIMIT + 10
    batch = monitor.take_pending()
    assert len(batch) == history.QUEUE_LIMIT
    assert len({e["id"] for e in batch}) == len(batch)
    assert monitor.history_value("security_history_dropped") == 10
    monitor.restore_pending(batch)
    assert monitor.take_pending() == batch
    assert monitor.history_value("security_history_dropped") == 10


def test_local_sqlite_history(tmp_path):
    history = import_module("vantage_test.security_history")
    now = 1_800_000_000
    db = history.SecurityHistory(tmp_path / "events.db", max_events=20)
    rows = []
    for i in range(7):
        event = security.parse(auth("8.8.8.8" if i < 5 else "192.168.1.1"))
        rows.append(dict(event, id=str(i), ts=now - i))
    rows.append(
        dict(
            security.parse("Banned IP 8.8.8.8 for too many login attempts"),
            id="ban",
            ts=now,
        )
    )
    rows.append(
        dict(security.parse(auth("8.8.4.4")), id="expired", ts=now - 91 * 86400)
    )
    stats = db.write(rows, now)
    assert stats == {
        "security_failures_24h": 7,
        "security_external_sources_24h": 1,
        "security_probes_24h": 0,
        "security_repeat_sources_10m": 1,
    }
    # Reopen the DB and retry a batch; IDs prevent duplicate rows.
    db = history.SecurityHistory(tmp_path / "events.db", max_events=20)
    assert db.write(rows, now) == stats
    report = db.report(90, 2, now=now)
    assert report["totals"] == {"events": 8, "sources": 2, "failures": 7, "bans": 1}
    assert report["events_truncated"]
    assert report["sources"][0]["ip"] == "8.8.8.8"
    assert report["sources"][0]["failures"] == 5
    assert report["sources"][0]["bans"] == 1
    assert report["sources"][0]["first_seen"].endswith("+00:00")
    assert sum(day["failures"] for day in report["daily"]) == 7
    assert db.report(90, 20, "192.168.1.1", now)["totals"]["events"] == 2
    assert "PRIVATE" not in repr(report)
    db.max_events = 3
    db.write([], now)
    assert db.report(90, 20, now=now)["totals"]["events"] == 3
    assert db.write([], now + 91 * 86400)["security_failures_24h"] == 0
    assert db.report(90, 20, now=now + 91 * 86400)["totals"]["events"] == 0
    db.remove()
    assert not db.path.exists()


def test_history_window_counts(tmp_path):
    history = import_module("vantage_test.security_history")
    now = 1_800_000_000
    db = history.SecurityHistory(tmp_path / "events.db")
    records = [
        dict(security.parse(auth("8.8.8.8")), id=str(i), ts=now - delta)
        for i, delta in enumerate([0, 1, 2, 3, 601, 86401])
    ]
    stats = db.write(records, now)
    assert stats["security_failures_24h"] == 5
    assert stats["security_repeat_sources_10m"] == 0
    assert db.write([], now + 86401)["security_failures_24h"] == 0


def _intel():
    return import_module("vantage_test.ip_intelligence")


def _history_db(tmp_path, ips, now):
    history = import_module("vantage_test.security_history")
    db = history.SecurityHistory(tmp_path / "events.db")
    records = [
        dict(security.parse(auth(ip)), id=str(i), ts=now - i)
        for i, ip in enumerate(ips)
    ]
    db.write(records, now)
    return db


def _provider_payload(ip):
    return {
        "data": {
            "ipAddress": ip,
            "isPublic": True,
            "countryCode": "se",
            "abuseConfidenceScore": 82,
            "isp": "<ISP>",
            "usageType": "Hosting",
            "domain": "example.net",
            "hostnames": ["host.example.net", "bad <html>"],
            "isTor": True,
            "isWhitelisted": False,
            "totalReports": 12,
            "numDistinctUsers": 8,
            "lastReportedAt": "2026-01-01T10:00:00+00:00",
            "reports": [{"comment": "SECRET"}],
            "unwanted": "SECRET",
        }
    }


@pytest.mark.parametrize(
    "ip",
    [
        "127.0.0.1",
        "192.168.1.1",
        "10.0.0.2",
        "100.64.0.1",
        "0.0.0.0",
        "192.0.2.1",
        "224.0.0.1",
        "::1",
        "fd00::1",
        "fe80::1",
        "::ffff:192.168.1.1",
        "bad",
        "8.8.8.8/24",
        134744072,
        None,
    ],
)
def test_intel_never_sends_special_addresses(ip):
    assert _intel().public_ip(ip) is None


def test_intel_parse_provider():
    intel = _intel()
    assert intel.public_ip("::ffff:8.8.8.8") == "8.8.8.8"
    profile = intel.normalize_profile(_provider_payload("8.8.8.8"), "8.8.8.8")
    assert profile["country_code"] == "SE"
    assert profile["abuse_confidence_score"] == 82
    assert profile["isp"] == "ISP"
    assert profile["hostnames"] == ["host.example.net"]
    assert profile["is_tor"] is True
    assert profile["report_age_days"] == 90
    assert "SECRET" not in repr(profile)
    with pytest.raises(ValueError):
        intel.normalize_profile(_provider_payload("8.8.8.8"), "1.1.1.1")
    payload = _provider_payload("8.8.8.8")
    payload["data"]["abuseConfidenceScore"] = True
    with pytest.raises(ValueError):
        intel.normalize_profile(payload, "8.8.8.8")
    assert intel.valid_key("fake-key")
    assert not intel.valid_key("invalid\nkey")


def test_intel_cache_and_daily_budget(tmp_path):
    import asyncio

    intel = _intel()
    now = 1_800_000_000
    db = _history_db(tmp_path, ["8.8.8.8", "1.1.1.1", "8.8.8.8", "10.0.0.1"], now)
    called = []

    async def executor(func, *args):
        return func(*args)

    async def lookup(ip):
        called.append(ip)
        return intel.normalize_profile(_provider_payload(ip), ip), 0

    async def run():
        disabled = intel.Intelligence(db, executor, clock=lambda: now)
        await disabled.async_run()
        assert called == [] and disabled.status == "disabled"
        worker = intel.Intelligence(
            db, executor, lookup, daily_limit=1, clock=lambda: now
        )
        await worker.async_run()
        assert called == ["8.8.8.8"]
        assert worker.status == "local_limit"
        assert worker.snapshot()["requests_today"] == 1
        assert worker.snapshot()["cached_profiles"] == 1
        # The local cap survives reconstruction (including options reload).
        new = intel.Intelligence(db, executor, lookup, daily_limit=1, clock=lambda: now)
        await new.async_run()
        assert called == ["8.8.8.8"]
        assert new.used == 1
        # Increase the local cap; no cached IP is queried again inside TTL.
        new.daily_limit = 10
        await new.async_run()
        await new.async_run()
        assert called == ["8.8.8.8", "1.1.1.1"]
        assert new.used == 2

    asyncio.run(run())
    report = db.report(7, 50, now=now)
    by_ip = {source["ip"]: source["intelligence"] for source in report["sources"]}
    assert by_ip["8.8.8.8"]["status"] == "fresh"
    assert by_ip["8.8.8.8"]["profile"]["country_code"] == "SE"
    assert by_ip["10.0.0.1"]["status"] == "not_eligible"
    later = now + intel.CACHE_SECONDS + 1
    assert db.intel_snapshot(later)["requests_today"] == 0
    assert not db.intel_candidates(later, 5)
    assert (
        db.report(7, 50, "8.8.8.8", later)["sources"][0]["intelligence"]["status"]
        == "stale"
    )
    db.write([dict(security.parse(auth("8.8.8.8")), id="fresh", ts=later)], later)
    assert db.intel_candidates(later, 5) == ["8.8.8.8"]
    db.write([], now + 92 * 86400)
    assert db.intel_snapshot(now + 92 * 86400)["cached_profiles"] == 0


def test_intel_persistent_provider_limit(tmp_path):
    import asyncio

    intel = _intel()
    now = 1_800_000_000
    db = _history_db(tmp_path, ["8.8.8.8", "1.1.1.1"], now)
    calls = []

    async def executor(func, *args):
        return func(*args)

    async def lookup(ip):
        calls.append(ip)
        raise intel.ProviderError("provider_limit", now + 3600)

    async def run():
        worker = intel.Intelligence(db, executor, lookup, clock=lambda: now)
        await worker.async_run()
        assert worker.status == "provider_limit"
        assert worker.used == 1
        worker = intel.Intelligence(db, executor, lookup, clock=lambda: now + 5)
        await worker.async_run()
        assert worker.status == "provider_limit"
        assert calls == ["8.8.8.8"]
        assert db.intel_snapshot(now)["pause_until"] == now + 3600

    asyncio.run(run())
    assert intel.provider_pause({"Retry-After": "120"}, now, True) == now + 120
    assert (
        intel.provider_pause(
            {"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": str(now + 10)}, now
        )
        == now + 10
    )
    assert intel.provider_pause({}, now, True) == intel.next_utc_day(now)


@pytest.mark.parametrize("error", ["auth_error", "unavailable"])
def test_intel_provider_failure_backoff(tmp_path, error):
    import asyncio

    intel = _intel()
    now = 1_800_000_000
    db = _history_db(tmp_path, ["8.8.8.8"], now)
    calls = []

    async def executor(func, *args):
        return func(*args)

    async def lookup(ip):
        calls.append(ip)
        raise intel.ProviderError(error)

    async def run():
        worker = intel.Intelligence(db, executor, lookup, clock=lambda: now)
        await worker.async_run()
        await worker.async_run()
        assert worker.status == error
        assert worker.used == 1
        assert calls == ["8.8.8.8"]

    asyncio.run(run())
    assert db.report(7, 50, now=now)["totals"]["events"] == 1


def test_intel_cycle_cap(tmp_path):
    import asyncio

    intel = _intel()
    now = 1_800_000_000
    db = _history_db(tmp_path, [f"8.8.4.{i}" for i in range(1, 21)], now)
    calls = []

    async def executor(func, *args):
        return func(*args)

    async def lookup(ip):
        calls.append(ip)
        return intel.normalize_profile(_provider_payload(ip), ip), 0

    worker = intel.Intelligence(db, executor, lookup, clock=lambda: now)
    asyncio.run(worker.async_run())
    assert len(calls) == intel.MAX_PER_CYCLE
    worker.stop()
    asyncio.run(worker.async_run())
    assert len(calls) == intel.MAX_PER_CYCLE
