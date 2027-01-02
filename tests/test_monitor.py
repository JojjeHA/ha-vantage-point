"""Load pure monitoring code in isolation from the Home Assistant loader."""

import logging
import sqlite3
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


def _alerts():
    return import_module("vantage_test.security_alerts")


def _alert_settings(**kwargs):
    return _alerts().AlertSettings.from_options(kwargs)


def _auth_rows(ips, now, prefix="record"):
    return [
        dict(security.parse(auth(ip)), id=f"{prefix}-{i}", ts=now - i)
        for i, ip in enumerate(ips)
    ]


@pytest.mark.parametrize(
    ("ips", "expected"),
    [
        ([], "normal"),
        (["8.8.8.8"], "low"),
        (["8.8.8.8"] * 4, "low"),
        (["8.8.8.8"] * 5, "medium"),
        (["8.8.8.8"] * 30, "high"),
        ([f"8.8.4.{i}" for i in range(1, 11)], "high"),
        ([f"8.8.4.{i}" for i in range(1, 11)] * 3, "critical"),
        ([f"10.0.0.{i}" for i in range(1, 11)], "low"),
    ],
)
def test_alert_risk_levels(tmp_path, ips, expected):
    now = 1_800_000_000
    db = _history_db(tmp_path, ips, now)
    result = db.alert_evaluate(_alert_settings(), False, now)
    assert result["assessment"]["severity"] == expected
    assert result["status"] == "disabled"
    assert result["alert"] is None
    assert result["attempts_24h"] == 0


def test_alert_trusted_sources_and_reputation(tmp_path):
    now = 1_800_000_000
    db = _history_db(tmp_path, ["8.8.8.8"] * 5 + ["10.0.0.1"] * 10, now)
    settings = _alert_settings(alerts_trusted_sources="10.0.0.0/24")
    db.intel_save("8.8.8.8", now, {"abuse_confidence_score": 90})
    report = db.alert_evaluate(settings, False, now)["assessment"]
    assert report["severity"] == "high"
    assert report["counts"]["ignored_events_15m"] == 10
    assert report["counts"]["repeated_reputation_sources"] == 1
    assert "8.8.8.8" not in repr(report)
    db.intel_save("8.8.8.8", now - 86401, {"abuse_confidence_score": 100})
    assert db.alert_evaluate(settings, False, now)["assessment"]["severity"] == "medium"
    trusted = _alert_settings(alerts_trusted_sources="10.0.0.0/24, ::ffff:8.8.8.8")
    assessment = db.alert_evaluate(trusted, False, now)["assessment"]
    assert assessment["severity"] == "normal"
    assert assessment["counts"]["ignored_events_15m"] == 15
    assert db.report(7, 50, now=now)["totals"]["events"] == 15
    assert (
        db.alert_evaluate(settings, False, now + 901)["assessment"]["severity"]
        == "normal"
    )


def test_alert_probe_ban_and_thresholds(tmp_path):
    now = 1_800_000_000
    db = _history_db(tmp_path, ["8.8.8.8"], now)
    event = security.parse(
        "Login attempt or request with invalid authentication from client "
        "(8.8.8.8). Requested URL: '/.env?SECRET'. (curl/1)"
    )
    db.write([dict(event, id="probe", ts=now)], now)
    assessment = db.alert_evaluate(_alert_settings(), False, now)["assessment"]
    assert assessment["severity"] == "medium"
    assert "SECRET" not in repr(assessment)
    assert assessment["counts"]["probes_15m"] == 1
    event = security.parse("Banned IP 8.8.8.8 for too many login attempts")
    db.write([dict(event, id="ban", ts=now)], now)
    assessment = db.alert_evaluate(_alert_settings(), False, now)["assessment"]
    assert assessment["severity"] == "high"
    assert assessment["counts"]["bans_15m"] == 1
    settings = _alert_settings(alerts_repeat_threshold=2, alerts_burst_threshold=2)
    assert (
        db.alert_evaluate(settings, False, now)["assessment"]["counts"][
            "repeated_sources_10m"
        ]
        == 1
    )


@pytest.mark.parametrize(
    "value", ["not-an-ip", "0.0.0.0/0", "::/0", "192.168.1.1/24", "10.0.0.1/33"]
)
def test_alert_rejects_bad_exceptions(value):
    with pytest.raises(ValueError):
        _alerts().trusted_networks(value)
    assert not _alert_settings(alerts_trusted_sources=value).trusted


def test_alert_quiet_window():
    from datetime import time

    settings = _alert_settings()
    assert settings.is_quiet(time(23))
    assert settings.is_quiet(time(7, 29))
    assert not settings.is_quiet(time(7, 30))
    assert not settings.is_quiet(time(12))
    assert _alerts().within_quiet_hours("10:00:00", "12:00:00", time(11))
    assert not _alerts().within_quiet_hours("10:00:00", "10:00:00", time(10))


def test_alert_grouping_and_persistent_cooldown(tmp_path):
    now = 1_800_000_000
    db = _history_db(tmp_path, ["8.8.8.8"] * 5, now)
    settings = _alert_settings(alerts_enabled=True)
    first = db.alert_evaluate(settings, False, now)
    assert first["alert"]["severity"] == "medium"
    assert first["status"] == "dispatching"
    db.alert_finish(first["alert"]["id"], "dispatched", {"event": True})
    # Reopen the DB as on a restart; the reservation prevents duplicate delivery.
    history = import_module("vantage_test.security_history")
    db = history.SecurityHistory(tmp_path / "events.db")
    assert db.alert_evaluate(settings, False, now + 60)["status"] == "cooldown"
    db.write(_auth_rows(["8.8.8.8"] * 30, now + 70, "burst"), now + 70)
    second = db.alert_evaluate(settings, False, now + 70)
    assert second["alert"]["severity"] == "high"
    assert second["alert"]["incident_id"] == first["alert"]["incident_id"]
    assert db.alert_evaluate(settings, False, now + 80)["status"] == "cooldown"
    report = db.report(7, 50, now=now + 80)
    assert len(report["alert_history"]) == 2
    assert report["alert_history"][-1]["outcome"] == "dispatched"
    assert "8.8.8.8" not in repr(report["alert_history"])
    assert (
        db.alert_evaluate(settings, False, now + 1800)["assessment"]["severity"]
        == "normal"
    )


def test_alert_quiet_deferred_summary(tmp_path):
    now = 1_800_000_000
    db = _history_db(tmp_path, ["8.8.8.8"] * 5, now)
    settings = _alert_settings(alerts_enabled=True)
    quiet = db.alert_evaluate(settings, True, now)
    assert quiet["status"] == "quiet_hours"
    assert quiet["alert"] is None
    # By morning the original risk has resolved, but its peak summary is retained.
    later = now + 8 * 3600
    report = db.alert_evaluate(settings, False, later)
    assert report["assessment"]["severity"] == "normal"
    assert report["alert"]["severity"] == "medium"
    assert report["alert"]["current_severity"] == "normal"
    assert report["alert"]["deferred"]
    assert db.alert_evaluate(settings, False, later + 60)["alert"] is None


def test_alert_critical_bypass_explicit_and_options_reset(tmp_path):
    now = 1_800_000_000
    db = _history_db(tmp_path, [f"8.8.4.{i}" for i in range(1, 11)] * 3, now)
    settings = _alert_settings(alerts_enabled=True)
    assert db.alert_evaluate(settings, True, now)["alert"] is None
    # A policy change clears previous deferred summaries; current risk is reassessed.
    bypass = _alert_settings(alerts_enabled=True, alerts_critical_bypass=True)
    result = db.alert_evaluate(bypass, True, now + 1)
    assert result["alert"]["severity"] == "critical"
    assert not result["alert"]["deferred"]
    assert db.alert_evaluate(bypass, True, now + 2)["alert"] is None
    db.alert_evaluate(_alert_settings(), True, now + 3)
    assert db.alert_evaluate(settings, False, now + 3600)["alert"] is None


def test_alert_pending_expiry_and_policy_reset(tmp_path):
    now = 1_800_000_000
    db = _history_db(tmp_path, ["8.8.8.8"] * 5, now)
    settings = _alert_settings(alerts_enabled=True)
    db.alert_evaluate(settings, True, now)
    assert db.alert_evaluate(settings, False, now + 86401)["alert"] is None
    db.write(_auth_rows(["8.8.8.8"] * 5, now + 86402, "again"), now + 86402)
    db.alert_evaluate(settings, True, now + 86402)
    changed = _alert_settings(alerts_enabled=True, alerts_trusted_sources="8.8.8.8")
    assert db.alert_evaluate(changed, False, now + 86403)["alert"] is None


def test_alert_delivery_outcome(tmp_path):
    import asyncio
    from datetime import time

    now = 1_800_000_000
    db = _history_db(tmp_path, ["8.8.8.8"] * 5, now)

    async def executor(func, *args):
        return func(*args)

    async def deliver(alert):
        assert alert["severity"] == "medium"
        return {"event": True, "notify": False}

    worker = _alerts().AlertWorker(
        db,
        executor,
        _alert_settings(alerts_enabled=True),
        deliver,
        lambda: time(12),
        clock=lambda: now,
    )
    asyncio.run(worker.async_run())
    assert worker.status == "delivery_error"
    assert worker.last_outcome == "partial"
    assert db.report(7, 50, now=now)["alert_history"][0]["channels"]["notify"] is False


def test_alert_schema_upgrade_preserves_existing_history(tmp_path):
    import sqlite3

    now = 1_800_000_000
    db = _history_db(tmp_path, ["8.8.8.8"], now)
    db.intel_save("8.8.8.8", now, {"abuse_confidence_score": 90})
    with sqlite3.connect(db.path) as connection:
        connection.execute("DROP TABLE alert_log")
        connection.execute("DROP TABLE alert_state")
    # Mimic opening a database from the previous IP Intelligence build.
    db.write([], now)
    result = db.alert_evaluate(_alert_settings(), False, now)
    assert result["assessment"]["severity"] == "medium"
    report = db.report(7, 50, now=now)
    assert report["totals"]["events"] == 1
    assert (
        report["sources"][0]["intelligence"]["profile"]["abuse_confidence_score"] == 90
    )
    assert report["alert_history"] == []


def test_dashboard_overview_and_ranges(tmp_path):
    now = 1_800_000_000
    db = _history_db(tmp_path, ["8.8.8.8"] * 30 + ["192.168.1.1"], now)
    db.write(
        [
            dict(security.parse(auth("8.8.4.4")), id="older", ts=now - 2 * 86400),
            dict(
                security.parse("Banned IP 8.8.8.8 for too many login attempts"),
                id="banned",
                ts=now,
            ),
        ],
        now,
    )
    for days, failures, sources, bucket in [
        (1, 31, 1, 3600),
        (7, 32, 2, 86400),
        (30, 32, 2, 86400),
        (90, 32, 2, 604800),
    ]:
        data = db.dashboard({"view": "overview", "days": days}, now=now)
        assert data["summary"]["failures"] == failures
        assert data["summary"]["external_sources"] == sources
        assert data["summary"]["bans"] == 1
        assert len(data["events"]) == 6
        assert data["trend"]["bucket_seconds"] == bucket
        assert sum(b["failures"] for b in data["trend"]["buckets"]) == failures
        assert sum(b["bans"] for b in data["trend"]["buckets"]) == 1
    assert "PRIVATE" not in repr(data)


def test_dashboard_pagination_and_filters(tmp_path):
    now = 1_800_000_000
    db = _history_db(tmp_path, ["8.8.8.8"] * 30 + ["192.168.1.1"], now)
    query = {"view": "events", "days": 7, "scope": "external"}
    first = db.dashboard(query, now=now)
    second = db.dashboard({**query, "page": 1}, now=now)
    assert first["total"] == second["total"] == 30
    assert len(first["items"]) == 25 and len(second["items"]) == 5
    assert first["items"][-1]["time_utc"] > second["items"][0]["time_utc"]
    assert db.dashboard({**query, "page": 2000}, now=now)["page"] == 1
    for term, total in [
        ("/api/", 30),
        ("8.8.8.8", 30),
        ("PRIVATE", 0),
        ("%", 0),
        ("' OR 1=1 --", 0),
    ]:
        assert db.dashboard({**query, "search": term}, now=now)["total"] == total
    assert db.dashboard({**query, "scope": "local"}, now=now)["total"] == 1
    assert db.dashboard({**query, "kind": "ban"}, now=now)["total"] == 0


def test_dashboard_source_and_profile(tmp_path):
    now = 1_800_000_000
    db = _history_db(tmp_path, ["8.8.4.4"] + ["8.8.8.8"] * 5 + ["10.0.0.1"], now)
    profile = _intel().normalize_profile(_provider_payload("8.8.8.8"), "8.8.8.8")
    db.intel_save("8.8.8.8", now - 86401, profile)
    q = {"view": "sources", "days": 7}
    assert db.dashboard(q, now=now)["items"][0]["ip"] == "8.8.8.8"
    assert db.dashboard({**q, "sort": "recent"}, now=now)["items"][0]["ip"] == "8.8.4.4"
    items = db.dashboard({**q, "search": "example.net"}, now=now)["items"]
    assert len(items) == 1 and items[0]["ip"] == "8.8.8.8"
    assert items[0]["intelligence"]["status"] == "stale"
    data = db.dashboard({"view": "profile", "days": 7, "ip": "8.8.8.8"}, now=now)
    assert data["source"]["failures"] == 5
    assert len(data["events"]) == 5 and data["paths"][0]["count"] == 5
    assert "PRIVATE" not in repr(data) and "SECRET" not in repr(data)
    assert (
        db.dashboard({"view": "profile", "days": 7, "ip": "8.8.8.9"}, now=now)["source"]
        is None
    )
    assert db.dashboard({"view": "profile", "days": 7, "ip": "10.0.0.1"}, now=now)[
        "source"
    ]["intelligence"] == {"status": "not_eligible"}


def test_dashboard_alerts_read_only(tmp_path):
    now = 1_800_000_000
    db = _history_db(tmp_path, ["8.8.8.8"] * 5, now)
    settings = _alert_settings(alerts_enabled=True)
    alert = db.alert_evaluate(settings, False, now)["alert"]
    db.alert_finish(alert["id"], "dispatched", {"event": True})
    q = {"view": "alerts", "days": 7}
    data = db.dashboard(q, now=now)
    assert data["total"] == 1 and data["items"][0]["outcome"] == "dispatched"
    assert data["items"][0]["channels"] == {"event": True}
    assert db.dashboard({**q, "severity": "high"}, now=now)["total"] == 0
    assert db.dashboard({**q, "severity": "medium"}, now=now)["total"] == 1
    assert db.dashboard(q, now=now) == data
    assert db.alert_evaluate(settings, False, now)["alert"] is None


@pytest.mark.parametrize(
    "bad",
    [
        {"days": 91},
        {"page": 20000},
        {"search": "x" * 129},
        {"view": "arbitrary"},
        {"scope": "bad"},
        {"kind": "bad"},
        {"sort": "bad"},
        {"severity": "low"},
        {"days": True},
        {"view": "profile"},
    ],
)
def test_dashboard_invalid_queries(tmp_path, bad):
    now = 1_800_000_000
    db = _history_db(tmp_path, [], now)
    with pytest.raises(ValueError):
        db.dashboard({"view": "events", "days": 7, **bad}, now=now)


@pytest.mark.parametrize("volume", [0, 25, 50, 100])
def test_notification_sounds(volume):
    module = import_module("vantage_test.notification_sounds")
    options = dict(
        sound_mode="ios",
        sound_medium="Ping.wav",
        sound_high="High.wav",
        sound_critical_level="Alarm.caf",
        sound_critical=True,
        sound_volume=volume,
    )
    sound = module.SoundSettings.from_options(options)
    assert sound.payload("medium") == {"push": {"sound": "Ping.wav"}}
    assert sound.payload("high") == {"push": {"sound": "High.wav"}}
    assert sound.payload("critical") == {
        "push": {"sound": {"critical": 1, "name": "Alarm.caf", "volume": volume / 100}}
    }
    assert sound.payload("critical", True) == {"push": {"sound": "Alarm.caf"}}
    assert (
        module.SoundSettings.from_options({**options, "sound_minimum": "high"}).payload(
            "high"
        )["push"]["sound"]["critical"]
        == 1
    )
    assert _alert_settings(**options).policy_id == _alert_settings().policy_id


def test_notification_platforms_and_validation():
    module = import_module("vantage_test.notification_sounds")
    build = module.SoundSettings.from_options
    assert build({}).payload("critical") == {}
    assert build(
        {"sound_mode": "android", "sound_critical": True, "sound_high": "Security"}
    ).payload("high") == {"channel": "Security"}
    assert build({"sound_mode": "ios"}).payload("critical") == {
        "push": {"sound": "default"}
    }
    for bad in ["../secret", "https://example.net", "x\ny", "a" * 121]:
        assert not module.valid_sound(bad)
    for volume in [101, -1, "50", True]:
        assert not build(
            {"sound_mode": "ios", "sound_critical": True, "sound_volume": volume}
        ).critical


def _automation_data():
    return import_module("vantage_test.automation_data")


def test_automation_conflicts_and_bursts():
    mod = _automation_data()
    a = mod.Activity(
        {
            "automation_burst": 3,
            "automation_conflict": 10,
            "automation_excluded": ["automation.excluded"],
        }
    )
    a.start("automation.excluded", "x", 1)
    assert not a.pending
    a.start("automation.a", "a", 2)
    a.start("automation.a", "aa", 3)
    a.start("automation.a", "aaa", 4)
    a.start("automation.a", "aaaa", 5)
    assert sum(r[3] == "burst" for r in a.pending) == 1
    a.start("automation.b", "b", 6)
    a.command("a", "light", "turn_on", "light.hall", 7)
    a.command("manual", "light", "turn_off", "light.hall", 8)
    a.command("a", "light", "turn_off", "light.hall", 9)
    a.command("b", "light", "turn_off", "light.hall", 10)
    a.command("a", "light", "turn_on", "light.hall", 21)
    a.command("b", "light", "toggle", "light.hall", 22)
    a.command("b", "light", "turn_off", ["light.hall"], 23)
    conflicts = [r for r in a.pending if r[3] == "conflict"]
    assert len(conflicts) == 1
    assert conflicts[0][2:] == (
        "automation.b",
        "conflict",
        "automation.a",
        "light.hall",
        "on → off · 2.0 s",
    )
    a.command("a", "light", "turn_on", "light.hall", 4000)
    assert len(a.pending) == 7


@pytest.mark.parametrize("days", [30, 90])
def test_automation_inactivity_and_gaps(tmp_path, days):
    from sqlite3 import connect

    mod = _automation_data()
    now = 1800000000
    key = "automation.a"
    inventory = {key: ("Garden", "on")}
    db = mod.AutomationHistory(tmp_path / "auto.db")
    query = {"view": "inactivity", "days": 1, "idle": days}
    db.write([], {key}, set(), now)
    assert db.report(inventory, query, now)["total"] == 0
    with connect(db.path) as conn:
        conn.execute("UPDATE coverage SET seconds=?", (days * 86400 - 60,))
    db.write([], {key}, set(), now + 86400)
    assert db.report(inventory, query, now + 86400)["total"] == 0
    db.write([], {key}, set(), now + 86460)
    assert db.report(inventory, query, now + 86460)["total"] == 1
    db = mod.AutomationHistory(db.path)
    db.write([], {key}, set(), now + 90000)
    assert db.report(inventory, query, now + 90000)["items"][0]["observed"] == days
    assert db.report({key: ("Garden", "off")}, query, now + 90000)["total"] == 0
    db.write([], {key}, {key}, now + 90060)
    assert db.report(inventory, query, now + 90060)["total"] == 0
    with connect(db.path) as conn:
        conn.execute("UPDATE coverage SET seconds=?", (days * 86400,))
    db.write(
        [("start", now + 90120, key, "start", None, None, None)],
        {key},
        set(),
        now + 90120,
    )
    assert db.report(inventory, query, now + 90120)["total"] == 0
    db.remove()
    assert not db.path.exists()


def test_automation_query_and_retention(tmp_path, monkeypatch):
    mod = _automation_data()
    db = mod.AutomationHistory(tmp_path / "activity.db")
    now = 1800000000
    keys = {f"automation.a{i}": (f"Åska {i}", "on") for i in range(32)}
    rows = [
        (str(i), now - i, key, "start", None, None, None) for i, key in enumerate(keys)
    ]
    rows.extend(
        [
            ("old", now - 91 * 86400, "automation.a1", "error", None, None, None),
            ("new", now - 20, "automation.a1", "error", None, None, None),
        ]
    )
    db.write(rows, set(keys), set(), now)
    db.write(rows, set(keys), set(), now)
    result = db.report(keys, {"view": "inventory", "days": 7, "page": 1}, now)
    assert len(result["items"]) == 7 and result["total"] == 32
    assert result["summary"]["starts"] == 32 and result["summary"]["errors"] == 1
    assert sum(b["starts"] for b in result["trend"]["buckets"]) == 32
    assert (
        db.report(keys, {"view": "findings", "days": 90, "search": "åSKA 1"}, now)[
            "total"
        ]
        == 1
    )
    assert (
        db.report(keys, {"view": "findings", "days": 7, "search": "%' OR 1=1"}, now)[
            "total"
        ]
        == 0
    )
    monkeypatch.setattr(mod, "LIMIT", 5)
    db.write([], set(keys), set(), now)
    result = db.report(keys, {"view": "activity", "days": 1}, now)
    assert result["trimmed"] and result["summary"]["starts"] == 5


def test_automation_error_privacy():
    monitor = Monitor()
    for msg, args in [
        ("Error while executing automation %s: %s", ("automation.a", "PRIVATE")),
        ("While executing automation %s", ("automation.b",)),
        ("Error executing script. %s", ("PRIVATE",)),
    ]:
        monitor.handle(
            logging.LogRecord(
                "homeassistant.components.automation.a",
                logging.ERROR,
                "",
                1,
                msg,
                args,
                None,
            )
        )
    errors, drops = monitor.take_automation_errors()
    assert [a[1] for a in errors] == ["automation.a", "automation.b"]
    assert "PRIVATE" not in repr(errors) and drops == 0
    assert monitor.take_automation_errors() == ([], 0)


def test_review_existing_history_and_expiry(tmp_path):
    import sqlite3

    mod = _automation_data()
    path = tmp_path / "existing.db"
    key = "automation.demo"
    now = 10000000
    with sqlite3.connect(path) as db:
        db.execute(
            "CREATE TABLE activity(id TEXT PRIMARY KEY, ts REAL, entity TEXT, kind TEXT, other TEXT, target TEXT, detail TEXT)"
        )
        db.execute(
            "INSERT INTO activity VALUES('before',?,?,'error',NULL,NULL,NULL)",
            (now - 1, key),
        )
    history = mod.AutomationHistory(path)
    history.write([("start", now, key, "start", None, None, None)], {key}, set(), now)
    assert history.manage("ack", "start") == 0
    assert history.manage("ack", "before") == 1
    assert history.manage("ack", "before") == 0
    result = history.report(
        {key: ("Demo", "on")}, {"days": 7, "view": "findings", "review": "handled"}, now
    )
    assert result["total"] == 1
    assert result["summary"]["starts"] == result["summary"]["errors"] == 1
    history.write([], {key}, set(), now + 91 * 86400)
    assert history.manage("reopen", "before") == 0


def test_meshcore_rules_and_grouping(tmp_path):
    mod = _automation_data()
    history = mod.AutomationHistory(tmp_path / "rules.db")
    now = 10000000
    key = "automation.meshcore"
    other = "automation.other"
    inventory = {key: ("MeshCore", "on"), other: ("Other", "on")}
    history.write([], set(inventory), set(), now)
    history.change_rule(key, "burst", 0, 7, now)
    history.change_rule(key, "conflict", 2, 0, now)
    history.change_rule(key, "inactivity", 0, 30, now)
    a = mod.Activity({})
    a.rules = history.write([], set(inventory), set(), now)
    for i in range(12):
        a.start(key, str(i), now + i)
    assert len(a.pending) == 12
    a.add(now + 5, key, "error")
    a.add(now + 9, key, "error")
    a.start(other, "b", now + 12)
    a.command("b", "light", "turn_on", "light.hall", now + 13)
    a.command("1", "light", "turn_off", "light.hall", now + 16)
    assert len(a.pending) == 15
    a.command("b", "light", "turn_on", "light.hall", now + 17)
    assert a.pending[-1][3] == "conflict"
    history.write(list(a.pending), set(inventory), set(), now + 20)
    q = {"days": 1, "view": "findings", "grouped": True}
    result = history.report(inventory, q, now + 20)
    assert result["total"] == 2
    assert result["summary"]["starts"] == 13
    assert result["summary"]["errors"] == 2
    row = result["items"][1]
    assert row["occurrences"] == 2 and row["time"] == mod.utc(now + 9)
    assert row["first"] == mod.utc(now + 5)
    history.manage("ack", row["id"])
    assert history.report(inventory, q, now + 20)["total"] == 3
    assert (
        history.report(inventory, {**q, "view": "exceptions"}, now + 20)["total"] == 3
    )
    end = now + 7 * mod.DAY
    for i in range(10):
        a.start(key, "c", end + i)
    assert a.pending[-1][3] == "burst"
    restored = mod.AutomationHistory(history.path)
    assert len(restored.write([], set(inventory), set(), end)) == 2
    restored.change_rule(key, "conflict", -1, 0, end)
    assert not restored.write([], set(inventory), set(), now + 30 * mod.DAY)
    for feature, value, duration in [
        ("burst", 2, 1),
        ("bad", 0, 0),
        ("error", 3, 7),
        ("conflict", 0, 2),
    ]:
        with pytest.raises(ValueError):
            history.change_rule(key, feature, value, duration, now)


def test_custom_burst_and_selective_conflict():
    mod = _automation_data()
    a = mod.Activity({})
    key = "automation.demo"
    a.rules = {(key, "burst"): (3, None), (key, "conflict"): (0, None)}
    for ts in range(3):
        a.start(key, "test", ts)
    assert a.pending[-1][3] == "burst"
    a.start("automation.b", "b", 3)
    a.command("test", "switch", "turn_on", "switch.a", 4)
    a.command("b", "switch", "turn_off", "switch.a", 5)
    a.command("test", "switch", "turn_on", "switch.a", 6)
    assert not any(row[3] == "conflict" for row in a.pending)


def test_digest_queue_and_cooldown(tmp_path):
    mod = _automation_data()
    now = 10000000
    path = tmp_path / "notify.db"
    db = mod.AutomationHistory(path)
    key = "automation.meshcore"

    def row(identifier, kind):
        return (identifier, now, key, kind, None, None, None)

    db.write([row("past", "error")], {key}, set(), now)
    db.notice_kinds = {"error", "burst"}
    db.write(
        [row("a", "error"), row("b", "burst"), row("c", "burst"), row("d", "conflict")],
        {key},
        set(),
        now,
    )
    db.manage("ack", "b")
    assert db.reserve_digest(now, 30) == {"burst": 1, "error": 1}
    db.write([row("e", "error")], {key}, set(), now)
    reload = mod.AutomationHistory(path)
    reload.notice_kinds = db.notice_kinds
    assert reload.reserve_digest(now + 1799, 30) is None
    assert reload.reserve_digest(now + 1800, 30) == {"error": 1}
    assert reload.reserve_digest(now + 3600, 30) is None
    reload.write([row("f", "burst")], {key}, set(), now + 3700)
    reload.change_rule(key, "burst", 0, 1, now + 3700)
    assert not reload.reserve_digest(now + 3700, 30)
    reload.write([row("g", "error")], {key}, set(), now + 3800)
    reload.manage("clear", key)
    assert not reload.reserve_digest(now + 3800, 30)
    reload.write([row("h", "error")], {key}, set(), now + 3900)
    assert not reload.reserve_digest(now + mod.DAY + 1, 30)


@pytest.mark.parametrize("days", [30, 90])
def test_inactivity_notification_once(tmp_path, days):
    import sqlite3

    mod = _automation_data()
    now = 10000000
    path = tmp_path / "idle.db"
    db = mod.AutomationHistory(path)
    key = "automation.porch"
    db.notice_kinds = {"idle30", "idle90"}
    db.write([], {key}, set(), now)
    with sqlite3.connect(path) as con:
        con.execute("UPDATE coverage SET seconds=?", (days * mod.DAY - 30,))
    db.write([], {key}, set(), now + 60)
    db.write([], {key}, set(), now + 90)
    assert db.reserve_digest(now + 90, 5) == {f"idle{days}": 1}
    db.write([], {key}, set(), now + 120)
    assert db.reserve_digest(now + 500, 5) is None


def test_findings_review_by_check_and_delete(tmp_path):
    mod = _automation_data()
    now = 1000000
    db = mod.AutomationHistory(tmp_path / "rules.db")
    a, b = "automation.a", "automation.b"
    inventory = {a: ("Radio", "on"), b: ("Other", "on")}
    db.notice_kinds = {"burst", "error", "conflict"}
    rows = [
        ("start", now, a, "start", None, None, None),
        ("error", now, a, "error", None, None, None),
        ("pair", now, b, "conflict", a, "switch.lamp", "on → off · 1 s"),
    ]
    rows.extend((str(i), now, a, "burst", None, None, "10") for i in range(30))
    db.write(rows, {a, b}, set(), now)
    db.change_rule(a, "burst", 0, 1, now)
    db.change_rule(a, "conflict", 0, 0, now)

    def report(review, at=now, **kw):
        return db.report(
            inventory, {"view": "findings", "days": 7, "review": review, **kw}, at
        )

    assert report("ignored")["total"] == 31
    assert report("ignored", grouped=True)["total"] == 2
    assert report("open")["items"][0]["id"] == "error"
    assert report("open", kind="burst")["total"] == 0
    assert report("all")["total"] == 32
    db.manage("ack", "0")
    assert report("handled")["total"] == 1
    assert report("open", now + 86400)["total"] == 30
    assert db.manage("delete", "start") == 0
    assert db.manage("delete", "0") == 1
    assert report("handled")["total"] == 0
    assert db.manage("delete", "error") == 1
    assert not db.reserve_digest(now, 30)
    assert report("all")["summary"]["starts"] == 1
    assert report("all")["summary"]["bursts"] == 29
    db.change_rule(a, "burst", 35, 0, now)
    assert report("open")["total"] == 29
    assert report("ignored")["total"] == 1


sysmon = import_module("vantage_test.system_monitor")


def test_system_security_and_groups(tmp_path):
    store = sysmon.SystemHistory(tmp_path / sysmon.DB_NAME)
    m = Monitor()
    now = 1800000000
    for level, age in [(40, 90000), (40, 20), (40, 10), (50, 1), (30, 1)]:
        record = logging.LogRecord(
            "custom_components.demo.PRIVATE",
            level,
            "PRIVATE",
            0,
            "SECRET %s",
            ("TOKEN",),
            (TimeoutError, TimeoutError("PASSWORD"), None),
        )
        record.created = now - age
        m.emit(record)
    batch = m.system_batch()
    assert len(batch) == 4
    m.system_batch(batch)
    q = dict(days=1, view="incidents")
    result = store.sync(m.system_batch(), {}, now, q)
    assert result["summary"] == dict(
        error=2, critical=1, warning=0, groups=2, attention=0
    )
    assert result["items"][1]["count"] == 2
    key = result["items"][1]["key"]
    assert key == "custom.demo:error:timeout"
    assert store.sync(batch, {}, now, dict(q, filter="newGroup"))["total"] == 1
    assert (
        store.sync([], {}, now, dict(q, mark=key, known=True, filter="known"))["total"]
        == 1
    )
    assert store.sync([], {}, now, dict(q, filter="unknownGroup"))["total"] == 1
    for value in (b"SECRET", b"PRIVATE", b"TOKEN", b"PASSWORD"):
        assert value not in store.path.read_bytes()
    assert store.sync([], {}, now + 91 * 86400, q)["total"] == 0
    assert (
        store.sync([], {}, now + 91 * 86400, dict(q, filter="known"))["items"][0][
            "count"
        ]
        == 0
    )
    assert (
        store.sync([], {}, now, dict(q, filter="known", mark=key, known=False))["total"]
        == 0
    )
    store.remove()
    assert not store.path.exists()


def test_system_transitions_and_versions(tmp_path, monkeypatch):
    store = sysmon.SystemHistory(tmp_path / sysmon.DB_NAME)
    q = dict(days=7, view="timeline")
    now = 1800000000
    for i, state in enumerate(
        ["reauth", "reauth", "pending", "loaded", "loaded", "setup_retry", None]
    ):
        states = {"demo": state} if state else {}
        store.sync(
            [sysmon.event(now + i, "session", "v1" if i == 0 else "v2", "attached")]
            if i < 2
            else [],
            states,
            now + i,
        )
    result = store.sync([], {}, now + 7, q)
    assert [r["detail"] for r in result["items"] if r["kind"] == "state"] == [
        "untracked",
        "setup_retry",
        "recovered",
        "reauth",
    ]
    assert sum(r["detail"] == "versionChanged" for r in result["items"]) == 1
    monkeypatch.setattr(sysmon, "LIMIT", 2)
    assert store.sync([], {}, now + 8, q)["total"] == 2


def test_system_sampling():
    from types import SimpleNamespace as NS

    def entry(key, s):
        return NS(
            domain="demo",
            entry_id=key,
            source="user",
            state=NS(value=s),
            disabled_by=None,
        )

    manager = NS(
        async_entries=lambda: [entry("a", "loaded"), entry("b", "setup_retry")],
        flow=NS(
            async_progress=lambda: [dict(context=dict(source="reauth", entry_id="a"))]
        ),
    )
    assert sysmon.sample(manager) == {"demo": "reauth"}
    manager.flow.async_progress = lambda: []
    assert sysmon.sample(manager) == {"demo": "setup_retry"}


def test_overview_unique_automation_counts(tmp_path):
    mod = _automation_data()
    now = 10000000
    db = mod.AutomationHistory(tmp_path / "cards.db")
    a, b, c = "automation.a", "automation.b", "automation.c"
    inventory = {a: ("Same", "on"), b: ("Same", "on")}
    rows = []

    def add(key, kind, other=None, age=1):
        rows.append((str(len(rows)), now - age, key, kind, other, None, None))

    for _ in range(7):
        add(a, "burst")
        add(a, "start")
    add(b, "start")
    add(a, "error", age=2 * mod.DAY)
    add(c, "error", age=2 * mod.DAY)
    add(a, "conflict", b)
    add(b, "conflict", a)
    add(a, "conflict", c, age=2 * mod.DAY)
    db.write(rows, set(inventory), set(), now)
    db.manage("ack", "0")

    def overview(days):
        return db.report(inventory, {"view": "activity", "days": days}, now)["summary"]

    day = overview(1)
    assert (day["starts"], day["bursts"], day["conflicts"]) == (8, 7, 2)
    assert day["unique_automations"] == dict(starts=2, errors=0, bursts=1, conflicts=2)
    assert overview(7)["unique_automations"] == dict(
        starts=2, errors=2, bursts=1, conflicts=3
    )
    empty = db.report(inventory, {"view": "activity", "days": 1}, now + 2 * mod.DAY)
    assert empty["summary"]["unique_automations"] == dict(
        starts=0, errors=0, bursts=0, conflicts=0
    )


@pytest.mark.parametrize(
    "message,category",
    [
        ("HTTP status 429", "rateLimit"),
        ("Authentication failed", "authentication"),
        ("Service unavailable", "apiFailure"),
        ("Connection refused", "connection"),
        ("Read timed out", "timeout"),
        ("Miscellaneous", "other"),
    ],
)
def test_system_text_categories(message, category):
    record = logging.LogRecord(
        "homeassistant.components.demo.api", 40, "", 1, "PRIVATE %s", (message,), None
    )
    result = sysmon.log_event(record)
    assert result[-1] == category
    assert "PRIVATE" not in repr(result)


def test_system_alert_window_and_cooldown(tmp_path):
    opts = {
        "sys_enabled": True,
        "sys_count": 2,
        "sys_window": 1,
        "sys_delay": 5,
        "sys_cooldown": 1,
    }
    now = 1800000000
    store = sysmon.SystemHistory(tmp_path / "sys.db", opts, now)

    def run(offset, kind="error", notify=True):
        ts = now + offset
        return store.sync(
            [sysmon.event(ts, kind, "ha.demo", "timeout")] if kind else [],
            {},
            ts,
            notify=notify,
        )

    assert not run(10, "critical")
    assert not run(300)
    assert not run(361)
    assert not run(400, notify=False)
    assert run(500, None) == ([], [], {"ha.demo": 2})
    assert not run(501, "critical")
    assert run(560, None) == ([], [], {"ha.demo": 1})
    assert not run(620, None)
    assert (
        store.sync([], {}, now + 620, dict(view="overview", days=1))["summary"][
            "critical"
        ]
        == 2
    )


def test_system_muting_outage_and_expiry(tmp_path):
    now = 1800000000
    opts = {"sys_enabled": True, "sys_delay": 0, "sys_cooldown": 1}
    store = sysmon.SystemHistory(tmp_path / "sys.db", opts, now)
    query = dict(view="integrations", days=1)
    bad = {"demo": "setup_retry"}
    good = {"demo": "loaded"}
    store.sync([], bad, now, dict(query, operation="mute", duration=1, key="demo"))
    assert not store.sync([], bad, now + 1, notify=True)
    store = sysmon.SystemHistory(store.path, opts)
    result = store.sync([], bad, now + 5, query)
    assert result["items"][0]["seconds"] == 5 and result["items"][0]["muted"]
    assert store.sync([], good, now + 6, query)["items"][0]["recoveries"] == 1
    assert not store.sync([], good, now + 12, notify=True)
    end = now + 86400
    assert not store.sync(
        [sysmon.event(end - 1, "critical", "ha.demo", "timeout")],
        good,
        end,
        notify=True,
    )
    assert store.sync([], bad, end + 1, notify=True) == (
        [("demo", "setup_retry")],
        [],
        {},
    )
    assert not store.sync([], bad, end + 65, notify=True)
    assert store.sync([], good, end + 66, notify=True) == ([], ["demo"], {})
    assert not store.sync([], good, end + 180, notify=True)
    store.sync(
        [], bad, end + 190, dict(query, operation="mute", duration=0, key="demo")
    )
    assert not store.sync([], bad, end + 200000, notify=True)
    store.sync([], bad, end + 200001, dict(query, operation="restore", key="demo"))
    assert store.sync([], bad, end + 200002, notify=True)[0] == [
        ("demo", "setup_retry")
    ]


def test_system_individual_review(tmp_path):
    now = 1800000000
    store = sysmon.SystemHistory(
        tmp_path / "sys.db", {"sys_enabled": True, "sys_count": 2}
    )
    rows = [sysmon.event(now, "error", "custom.demo", "other") for _ in range(2)]
    q = dict(view="records", days=1, search="custom.demo:error:other")
    key = rows[0][0]
    assert (
        store.sync(rows, {}, now, dict(q, operation="ack", key=key, filter="handled"))[
            "total"
        ]
        == 1
    )
    assert not store.sync([], {}, now, notify=True)
    assert (
        store.sync([], {}, now, dict(q, operation="reopen", key=key, filter="open"))[
            "total"
        ]
        == 2
    )
    data = store.sync([], {}, now, dict(q, operation="delete", key=key))
    assert data["total"] == 1 and data["items"][0]["id"] == rows[1][0]
    assert data["summary"]["error"] == 1


def test_system_disable_and_transient_issue(tmp_path):
    now = 1800000000
    bad = {"demo": "reauth"}
    store = sysmon.SystemHistory(tmp_path / "sys.db")
    assert not store.sync([], bad, now, notify=True)
    store = sysmon.SystemHistory(store.path, {"sys_enabled": True}, now)
    assert not store.sync([], bad, now + 1, notify=True)
    assert not store.sync([], {"demo": "loaded"}, now + 301, notify=True)


cerberus = import_module("vantage_test.cerberus")


@pytest.mark.parametrize(
    "seconds,expected", [(0, 0), (119, 0), (120, 1), (300, 2), (600, 3)]
)
def test_cerberus_heartbeat(seconds, expected):
    assert cerberus.rank(seconds) == expected


def cerberus_stores(folder, now):
    import_module("vantage_test.security_history").SecurityHistory(
        folder / cerberus.SECURITY_DB
    ).write([], now)
    _automation_data().AutomationHistory(folder / cerberus.AUTO_DB).write(
        [], set(), set(), now
    )
    sysmon.SystemHistory(folder / cerberus.SYSTEM_DB).sync([], {}, now)
    return cerberus.History(folder)


def test_cerberus_coverage_loss_and_reload(tmp_path):
    now = 1800000000
    store = cerberus_stores(tmp_path, now)
    data = dict(flags={}, depth={"security": 3}, drops={"security": 0}, failed=0)
    first, flags, _ = store.write(now, data)
    assert not flags and first["uptime"] is None
    second, _, _ = store.write(now + 60, data)
    assert second["uptime"] == 100 and second["pending"] == 3
    data.update(drops={"security": 2}, failed=1)
    values, flags, _ = store.write(now + 120, data)
    assert flags["security.loss"] == 3 and values["failed"] == 1
    assert values["dropped"] == 2
    values, flags, _ = store.write(now + 180, data)
    assert not flags and values["recoveries"] == 2 and values["dropped"] == 2
    restart = cerberus.History(tmp_path)
    data.update(drops={"security": 0}, failed=0)
    values, flags, _ = restart.write(now + 480, data)
    assert values["gaps"] == 1 and flags["cerberus.gap"] == 2
    assert values["uptime"] == 12.5 and values["failed"] == 1
    values, flags, _ = restart.write(now + cerberus.DAY + 600, data)
    assert values["failed"] == values["dropped"] == 0
    assert values["growth"] is not None


def test_cerberus_capacity_and_pruning(tmp_path, monkeypatch):
    now = 1800000000
    store = cerberus_stores(tmp_path, now)
    mod = _automation_data()
    monkeypatch.setattr(mod, "LIMIT", 3)
    db = mod.AutomationHistory(tmp_path / cerberus.AUTO_DB)
    rows = [
        (str(i), now - i * 86400, "automation.private", "start", None, None, None)
        for i in [0, 1, 2, 3, 95]
    ]
    db.write(rows, set(), set(), now)
    data = dict(flags={}, depth={}, drops={}, failed=0)
    monkeypatch.setitem(
        cerberus.DATABASES, "automation", (cerberus.AUTO_DB, "activity", 3)
    )
    values, flags, report = store.write(now, data)
    assert "automation.capacity" not in flags
    assert report["automation"]["forecast"] == "learning"
    assert report["automation"]["removed_age"] == 1
    assert report["automation"]["removed_capacity"] == 1
    assert report["automation"]["estimated_days"] == 2
    assert "private" not in repr(report)
    assert values["healthy"] == 4
    store.remove()
    assert not store.path.exists()


def test_cerberus_missing_database(tmp_path):
    now = 1800000000
    store = cerberus_stores(tmp_path, now)
    path = tmp_path / cerberus.AUTO_DB
    path.unlink()
    data = dict(flags={}, depth={}, drops={}, failed=0)
    values, flags, _ = store.write(now, data)
    assert not path.exists()
    assert values["size"] is None and flags["automation.read"] == 2
    _automation_data().AutomationHistory(path).write([], set(), set(), now)
    assert store.write(now + 60, data)[0]["healthy"] == 4


def test_cerberus_orderly_reload_and_retention(tmp_path):
    now = 1800000000
    data = dict(flags={}, depth={}, drops={}, failed=0)
    store = cerberus_stores(tmp_path, now)
    store.write(now, data)
    store.write(now + 90, data, stop=True)
    guard = cerberus.History(tmp_path)
    values, flags, _ = guard.write(now + 100, data)
    assert not flags and values["gaps"] == 0 and values["uptime"] == 90
    _, _, report = guard.write(now + 92 * cerberus.DAY, data)
    assert report["cerberus"]["removed_age"] == 3


def test_cerberus_disk_space(tmp_path, monkeypatch):
    from types import SimpleNamespace

    now = 1800000000
    store = cerberus_stores(tmp_path, now)
    monkeypatch.setattr(
        cerberus.shutil, "disk_usage", lambda _: SimpleNamespace(free=100 * 1024**2)
    )
    values, flags, _ = store.write(now, dict(flags={}, depth={}, drops={}, failed=0))
    assert flags["cerberus.disk"] == 3 and values["health"] == "critical"


@pytest.mark.parametrize(
    ("estimate", "expected", "level"),
    [
        (None, "unknown", 0),
        (90, "ok", 0),
        (30, "info", 0),
        (25, "info", 0),
        (14, "info", 0),
        (13.99, "degraded", 1),
        (7, "degraded", 1),
        (6.99, "warning", 2),
    ],
)
def test_capacity_boundaries(estimate, expected, level):
    assert cerberus.assessment(estimate, 7, 90, 14) == (expected, level)
    assert cerberus.assessment(estimate, 6.99, 90, 14)[1] == 0
    assert cerberus.assessment(25, 7, 90, 30) == ("degraded", 1)
    assert cerberus.assessment(7, 7, 7, 14) == ("ok", 0)


def test_capacity_learning_survives_reload_and_short_history(tmp_path):
    day = 86400
    now = 1800000000
    cerberus_stores(tmp_path, now)
    options = {"automation_rows": 3}
    db = _automation_data().AutomationHistory(tmp_path / cerberus.AUTO_DB, options)
    data = dict(flags={"system.write": 3}, depth={}, drops={}, failed=0)
    for i in range(9):
        ts = now + i * day
        db.write(
            [(str(i), ts, "automation.a", "start", None, None, None)], set(), set(), ts
        )
        _, flags, report = cerberus.History(tmp_path, options).write(ts, data)
        assert flags["system.write"] == 3
        assert flags.get("automation.capacity", 0) == (2 if i >= 7 else 0)
    assert report["automation"]["evidence_days"] == 8
    assert report["automation"]["observed_days"] == 2


def test_storage_migration_boundaries_and_manual_cleanup(tmp_path):
    import sqlite3

    day = 86400
    now = 20000 * day + 3600
    a, b = "automation.a", "automation.b"
    path = tmp_path / "old.db"
    with sqlite3.connect(path) as old:
        old.execute(
            "CREATE TABLE activity(id TEXT PRIMARY KEY, ts REAL, entity TEXT, kind TEXT, other TEXT, target TEXT, detail TEXT)"
        )
        old.executemany(
            "INSERT INTO activity VALUES(?,?,?,?,?,?,?)",
            [
                ("old", now - 365 * day, a, "start", None, None, None),
                ("first", now - 364 * day, a, "start", None, None, None),
                ("conf", now - 11 * day, a, "conflict", b, None, None),
                ("err", now - 10 * day, a, "error", None, None, None),
            ],
        )
    history = _automation_data().AutomationHistory(
        path, {"automation_days": 7, "findings_days": 30}
    )
    rows = [
        (str(i), now - offset, a, "start", None, None, None)
        for i, offset in enumerate([8 * day, 7 * day + 1, 7 * day, day, 3600, 0])
    ]
    history.write(rows, set(), set(), now)
    history.write(rows[2:], set(), set(), now)

    def report(days, view="activity"):
        result = history.report({a: (a, "on")}, {"view": view, "days": days}, now)
        assert (
            sum(r["starts"] for r in result["trend"]["buckets"])
            == result["summary"]["starts"]
        )
        return result

    assert report(1)["summary"]["starts"] == 3
    assert report(7)["summary"]["starts"] == 4
    assert report(30)["summary"]["starts"] == 6
    assert report(365)["summary"]["starts"] == 7
    assert report(365)["summary"]["unique_automations"]["conflicts"] == 2
    assert report(30, "findings")["total"] == 2
    assert history.manage("ack", "err") == 1
    assert history.manage("delete", "err") == 1
    assert report(365)["summary"]["errors"] == 0
    history.manage("clear", b)
    assert report(365)["summary"]["conflicts"] == 0
    history.manage("clear", a)
    assert report(365)["summary"]["starts"] == 0


def test_independent_detail_limits_and_utc_midnight(tmp_path):
    day = 86400
    now = 20000 * day
    history = _automation_data().AutomationHistory(
        tmp_path / "data.db", {"automation_rows": 2, "findings_rows": 1}
    )
    rows = [
        (str(i), now - offset, "automation.a", kind, None, None, None)
        for i, (offset, kind) in enumerate(
            [
                (day, "error"),
                (day, "burst"),
                (day, "start"),
                (60, "start"),
                (60, "start"),
                (60, "start"),
            ]
        )
    ]
    history.write(rows, set(), set(), now)
    result = history.report({}, {"view": "findings", "days": 1}, now)
    assert result["total"] == 1 and result["items"][0]["kind"] == "burst"
    assert result["summary"]["starts"] == 2
    assert result["trend"]["buckets"][-2]["starts"] == 2
    annual = history.report({}, {"view": "activity", "days": 365}, now)
    assert annual["summary"]["errors"] == 1 and annual["summary"]["starts"] == 4


def test_cerberus_dashboard_episodes_and_timeline(tmp_path):
    import sqlite3

    view = import_module("vantage_test.cerberus_dashboard")
    now = 1800000000
    store = cerberus_stores(tmp_path, now)
    for i, level in enumerate([0, 1, 1, 1, 2, 0, 0, 3]):
        flags = {"automation.queue": level} if level else {}
        store.write(now - 420 + 60 * i, dict(flags=flags, depth={}, drops={}, failed=0))
    data = view.history(store.path, "incidents", 1, 0, now)
    assert data["total"] == 2
    latest, previous = data["items"]
    assert latest["peak"] == "critical" and latest["cleared"] is None
    assert previous["first"] == cerberus.stamp(now - 360)
    assert previous["peak"] == "warning" and previous["cleared"] == cerberus.stamp(
        now - 120
    )
    assert previous["last"] == cerberus.stamp(now - 180)
    timeline = view.history(store.path, "timeline", 1, 0, now)
    assert (
        timeline["step"] == 3600 and sum(i["samples"] for i in timeline["items"]) == 8
    )
    assert timeline["items"][0]["peak"] == "critical"
    with sqlite3.connect(store.path) as db:
        db.executemany(
            "INSERT INTO samples VALUES(?,?,?,?,?,?,?,?,?)",
            [
                (
                    now - 10000 + i * 60,
                    '{"system.logging":3}' if i % 2 else "{}",
                    "tick",
                    0,
                    60,
                    0,
                    0,
                    0,
                    1,
                )
                for i in range(60)
            ],
        )
    data = view.history(store.path, "incidents", 7, 1, now)
    assert data["total"] == 32 and len(data["items"]) == 7
    assert view.history(store.path, "timeline", 7, 0, now)["step"] == 86400


def test_cerberus_review_and_notifications(tmp_path):
    import sqlite3

    alerts = import_module("vantage_test.cerberus_alerts")
    path = tmp_path / "wd.db"
    opts = {"wd_enabled": True}
    code = "system.write"

    def tick(t, level, ready=True):
        with sqlite3.connect(path) as db:
            return alerts.update(db, {code: level} if level else {}, t, opts, ready)

    assert tick(1, 1)[1] == []
    assert tick(2, 2, False)[1] == []
    state, batch = tick(3, 2)
    assert batch == [(code, 2)]
    token = state[code]["id"]
    assert tick(4, 2)[1] == []
    alerts.change(path, code, token, "ack", 24, 4)
    assert tick(5, 2)[0][code]["ack"] == 2
    alerts.change(path, code, token, "reopen", 24, 5)
    assert not tick(6, 2)[0][code].get("ack")
    alerts.change(path, code, token, "ack", 24, 6)
    assert tick(7, 3)[1] == [(code, 3)]
    assert not tick(8, 3)[0][code].get("ack")
    assert tick(9, 0)[1] == [(code, 0)]
    assert tick(10, 2)[1] == []
    with pytest.raises(ValueError):
        alerts.change(path, code, token, "ack", 1, 10)
    token = tick(11, 2)[0][code]["id"]
    mute = alerts.change(path, code, token, "mute", 1, 11)
    assert tick(12, 0)[0][code]["until"] == 3611
    assert tick(2000, 3)[1] == []
    alerts.change(path, code, mute["mute_id"], "resume", 1, 2000)
    assert tick(2001, 3)[1] == [(code, 3)]
    token = tick(2002, 3)[0][code]["id"]
    alerts.change(path, code, token, "mute", 24, 2002)
    assert tick(2003, 0)[1] == []
    assert tick(88401, 2)[1] == []
    assert tick(88402, 2)[1] == [(code, 2)]
    opts["wd_enabled"] = False
    assert tick(88403, 3)[1] == []
    opts.update(wd_enabled=True, wd_degraded=True, wd_recovery=False)
    assert tick(88404, 1)[1] == [(code, 1)]
    assert tick(88405, 0)[1] == []
    with sqlite3.connect(path) as db:
        assert (
            alerts.update(db, {"cerberus.notification": 2}, 88406, opts, True)[1] == []
        )


def test_meshcore_open_cards(tmp_path):
    mod = _automation_data()
    now = 1800000000
    store = mod.AutomationHistory(tmp_path / "mesh.db")
    a, b = "automation.meshcore", "automation.other"
    rows = [(str(i), now, a, "burst", None, None, "10") for i in range(7)]
    rows.extend(
        [
            ("pair", now, b, "conflict", a, "light.test", "on → off"),
            ("err", now, a, "error", None, None, None),
        ]
    )
    store.write(rows, {a, b}, set(), now)

    def cards(at=now):
        summary = store.report({}, {"view": "activity", "days": 365}, at)["summary"]
        for metric, groups in summary["review_counts"].items():
            opened = store.report(
                {},
                {
                    "view": "findings",
                    "days": 365,
                    "review": "open",
                    "kind": metric[:-1],
                },
                at,
            )
            assert groups["open"]["count"] == opened["total"]
        return summary["review_counts"]

    assert cards()["bursts"]["open"] == dict(count=7, automations=1)
    store.change_rule(a, "burst", 0, 1, now)
    store.change_rule(a, "conflict", 0, 0, now)
    store.manage("ack", "err")
    selected = cards()
    assert selected["bursts"]["open"] == dict(count=0, automations=0)
    assert selected["bursts"]["ignored"] == dict(count=7, automations=1)
    assert selected["conflicts"]["ignored"] == dict(count=1, automations=2)
    assert selected["errors"]["handled"]["count"] == 1
    store.manage("ack", "0")
    assert cards()["bursts"]["handled"]["count"] == 0
    assert cards(now + 86400)["bursts"]["open"]["count"] == 6
    store.manage("reopen", "err")
    assert cards()["errors"]["open"]["count"] == 1
    store.change_rule(a, "burst", -1, 0, now)
    assert cards()["bursts"]["open"]["count"] == 6
    store.manage("delete", "1")
    assert cards()["bursts"]["open"]["count"] == 5


def test_isolated_watchdog_tools(tmp_path):
    tools = import_module("vantage_test.cerberus_tests")
    assert not tools.probes(tmp_path)["automation"]
    assert not list(tmp_path.iterdir())
    before = tools.simulate(["warning", "ack", "critical", "mute", "recover"])
    assert before[1]["ack"] and not before[2]["ack"]
    assert before[-1]["muted"] and before[-1]["notice"] is None
    assert tools.simulate(["warning", "mute", "expire"])[-1]["muted"] is False
    with pytest.raises(ValueError):
        tools.simulate(["ack"])


def test_grouped_and_compact_findings_match(tmp_path):
    mod = _automation_data()
    now = 1800000000
    store = mod.AutomationHistory(tmp_path / "findings.db")
    a, b = "automation.a", "automation.b"
    inv = {a: ("Åska", "on"), b: ("Other", "on")}
    rows = [
        ("start", now, a, "start", None, None, None),
        ("newer", now, a, "conflict", b, "switch.a", "on → off · 4 s"),
        (
            "older_inserted_later",
            now - 1,
            a,
            "conflict",
            b,
            "switch.a",
            "on → off · 1 s",
        ),
        ("tie", now, a, "conflict", b, "switch.a", "on → off · 5 s"),
        ("opposite", now, a, "conflict", b, "switch.a", "off → on · 1 s"),
        ("handled", now, a, "conflict", b, "switch.a", "on → off · 9 s"),
    ]
    store.write(rows, set(inv), set(), now)
    store.manage("ack", "handled")
    for status in ("all", "open", "handled", "ignored"):
        for grouped in (False, True):
            query = dict(
                view="findings", days=1, grouped=grouped, review=status, search="åska"
            )
            full = store.report(inv, query, now)
            compact = store.report(inv, dict(query, compact=True, page=19999), now)
            assert (
                full["items"] == compact["items"] and full["total"] == compact["total"]
            )
            assert compact["trend"]["buckets"] == []
    data = store.report(inv, dict(view="findings", days=1, grouped=True), now)
    by_id = {r["id"]: r for r in data["items"]}
    assert data["total"] == 3
    assert by_id["tie"]["occurrences"] == 3 and by_id["tie"]["first"] == mod.utc(
        now - 1
    )
    assert by_id["tie"]["detail"] == "on → off · 5 s"


def test_replay_does_not_recreate_reserved_notice(tmp_path):
    mod = _automation_data()
    now = 1800000000
    store = mod.AutomationHistory(tmp_path / "notice.db")
    store.notice_kinds = {"error"}
    rows = [("error", now, "automation.a", "error", None, None, None)]
    store.write(rows, set(), set(), now)
    assert store.reserve_digest(now, 0) == {"error": 1}
    store.write(rows, set(), set(), now)
    assert store.reserve_digest(now, 0) is None
    assert (
        store.report({}, dict(view="activity", days=1), now)["summary"]["errors"] == 1
    )


def test_compact_system_pages_and_review_filters(tmp_path):
    now = 1800000000
    store = sysmon.SystemHistory(tmp_path / "sys.db")
    rows = [sysmon.event(now - i, "error", "custom.demo", "other") for i in range(60)]
    rows += [sysmon.event(now - i, "state", "demo", "recovered") for i in range(60)]
    store.sync(rows, {}, now)
    store.sync(
        [], {}, now, dict(view="records", days=1, operation="ack", key=rows[0][0])
    )
    for view in ("timeline", "records"):
        for status in ("all", "handled", "open", "critical", "error"):
            for page in (0, 1, 19999):
                query = dict(view=view, days=1, page=page, filter=status, search="demo")
                full = store.sync([], {}, now, query)
                small = store.sync([], {}, now, dict(query, compact=True))
                assert (
                    full["items"] == small["items"] and full["total"] == small["total"]
                )
                assert full["page"] == small["page"]
                assert len(small["items"]) <= 25
                assert small["trend"]["buckets"] == []
    assert (
        store.sync([], {}, now, dict(view="records", days=1, page=19999))["page"] == 2
    )


def test_storage_permissions_and_allocation(tmp_path):
    import os
    import sqlite3
    from contextlib import closing

    now = 1800000000
    cerberus_stores(tmp_path, now)
    guard = cerberus.History(tmp_path)
    data = dict(flags={}, drops={}, failed=0, depth={})
    guard.write(now, data)
    if os.name == "posix":
        for name, (filename, _, _) in cerberus.DATABASES.items():
            path = tmp_path / filename
            assert path.stat().st_mode & 0o777 == 0o600, name
        sys_path = tmp_path / sysmon.DB_NAME
        sys_path.chmod(0o644)
        sysmon.SystemHistory(sys_path).sync([], {}, now)
        assert sys_path.stat().st_mode & 0o777 == 0o600
    for name, (filename, _, _) in cerberus.DATABASES.items():
        report = guard.report[name]
        assert report["reusable_bytes"] >= 0 and report["used_bytes"] > 0
        with closing(sqlite3.connect(tmp_path / filename)) as db:
            allocated = (
                db.execute("PRAGMA page_size").fetchone()[0]
                * db.execute("PRAGMA page_count").fetchone()[0]
            )
        # Cerberus creates its current sample after measuring, so a page may be added.
        assert report["reusable_bytes"] + report["used_bytes"] <= allocated


@pytest.mark.parametrize(
    "message,category",
    [
        ("No station provides rain data in the area TEST_LOCATION", "dataUnavailable"),
        (
            "Exception. Type: <class 'OSError'> Args: [Errno 113] Host is unreachable",
            "connection",
        ),
        (
            "Device at PRIVATE_ADDRESS became unavailable: watchdog timeout",
            "deviceUnavailable",
        ),
        ("No updates from PRIVATE_ADDRESS for 180 seconds, reconnecting", "connection"),
        (
            "Client.__init__() got an unexpected keyword argument 'transports'",
            "compatibility",
        ),
        ("The deprecated constant UNIT was used from PRIVATE_COMPONENT", "deprecation"),
        (
            "Timeout, host PRIVATE_ADDRESS looks like a purifier but doesn't answer",
            "timeout",
        ),
        ("[Errno -3] Temporary failure in name resolution", "dnsFailure"),
        ("SSL: certificate verify failed", "tlsFailure"),
        ("Integration setup failed", "setupFailure"),
        ("Error fetching coordinator data", "updateFailure"),
        ("Failed to call service", "serviceFailure"),
        ("database is locked", "databaseFailure"),
        ("Detected blocking call to open with args PRIVATE_PATH", "blockingCall"),
        ("No module named PRIVATE_MODULE", "dependency"),
        ("Invalid configuration for PRIVATE_COMPONENT", "configuration"),
        ("Permission denied", "permission"),
    ],
)
def test_system_extended_categories(message, category):
    record = logging.LogRecord(
        "custom_components.example", logging.WARNING, "", 1, "%s", (message,), None
    )
    row = sysmon.log_event(record)
    assert row[2:] == ("warning", "custom.example", category)
    assert "PRIVATE" not in repr(row) and "TEST_LOCATION" not in repr(row)


def test_system_exception_arguments_and_untrusted_objects():
    import socket
    import ssl

    for exc, category in (
        (socket.gaierror(-3, "PRIVATE"), "dnsFailure"),
        (ssl.SSLError("PRIVATE"), "tlsFailure"),
        (TypeError("unexpected keyword argument 'PRIVATE'"), "compatibility"),
        (OSError(113, "Host is unreachable PRIVATE"), "connection"),
        (ValueError("PRIVATE"), "invalidData"),
    ):
        rec = logging.LogRecord(
            "homeassistant.components.demo",
            logging.ERROR,
            "",
            0,
            "Error",
            (),
            (type(exc), exc, None),
        )
        result = sysmon.log_event(rec)
        assert result[-1] == category and "PRIVATE" not in repr(result)

    class Unformattable:
        def __str__(self):
            raise AssertionError("formatting must not be used")

    rec = logging.LogRecord(
        "homeassistant.components.demo",
        logging.ERROR,
        "",
        0,
        "Error %s",
        (Unformattable(),),
        None,
    )
    assert sysmon.log_event(rec)[-1] == "other"


def test_warning_opt_in_and_buffers(tmp_path):
    def record(name, message, level=logging.WARNING, args=()):
        rec = logging.LogRecord(name, level, "", 0, message, args, None)
        rec.created = 1800000000
        return rec

    warning = record("custom_components.example", "Device unavailable")
    routine = record(
        "homeassistant.loader",
        "We found a custom integration %s which has not been tested by Home Assistant.",
        args=("PRIVATE",),
    )
    error = record("custom_components.example", "Error", logging.ERROR)
    off = Monitor()
    off.emit(warning)
    assert off.system_batch() == [] and off.snapshot()["errors"] == 0
    on = Monitor(warnings=True)
    on.emit(routine)
    on.emit(warning)
    on.emit(error)
    assert len(on.system_events) == len(on.warning_events) == 1
    assert on.snapshot()["errors"] == 1
    assert on.take_automation_errors()[0] == []
    before = on.system_batch()
    on.system_batch(before)
    assert on.system_batch() == before
    for _ in range(on.warning_events.maxlen + 1):
        on.emit(warning)
    on.emit(error)
    assert on.system_dropped == 1 and len(on.system_events) == 1
    store = sysmon.SystemHistory(tmp_path / "sys.db", {"sys_warnings": True})
    result = store.sync(
        on.system_batch(), {}, warning.created, dict(view="overview", days=1)
    )
    assert result["summary"]["warning"] == on.warning_events.maxlen
    assert result["summary"]["error"] == 1
    assert result["warnings_enabled"]


def test_system_warnings_are_separate_and_reviewable(tmp_path):
    now = 1800000000
    opts = {"sys_warnings": True, "sys_enabled": True, "sys_count": 2, "sys_delay": 0}
    history = sysmon.SystemHistory(tmp_path / "sys.db", opts, now)
    warning_rows = [
        sysmon.event(now, "warning", "custom.example", "deviceUnavailable")
        for _ in range(7)
    ]
    error_row = sysmon.event(now, "error", "custom.example", "connection")
    # Same source, same time: warnings cannot help the first error reach 2.
    assert history.sync(warning_rows + [error_row], {}, now, notify=True) is None
    q = dict(view="overview", days=7)
    result = history.sync([], {}, now, q)
    assert result["summary"] == dict(
        error=1, critical=0, warning=7, groups=1, attention=0
    )
    assert len(result["items"]) == 1 and result["items"][0]["kind"] == "error"
    assert sum(r["warnings"] for r in result["trend"]["buckets"]) == 7
    assert sum(r["failures"] for r in result["trend"]["buckets"]) == 1
    assert (
        history.sync(
            [], {}, now, dict(q, view="incidents", filter="warning", compact=True)
        )["items"][0]["count"]
        == 7
    )
    assert (
        history.sync([], {}, now, dict(q, view="incidents", filter="errorGroups"))[
            "total"
        ]
        == 1
    )
    assert history.sync([], {}, now, dict(q, view="timeline"))["total"] == 0
    rec = dict(q, view="records", compact=True, filter="warning")
    assert history.sync([], {}, now, rec)["total"] == 7
    assert (
        history.sync(
            [],
            {},
            now,
            dict(rec, operation="ack", key=warning_rows[0][0], filter="handled"),
        )["total"]
        == 1
    )
    assert (
        history.sync(
            [], {}, now, dict(rec, operation="delete", key=warning_rows[0][0])
        )["total"]
        == 6
    )
    assert history.sync(
        [sysmon.event(now + 1, "error", "custom.example", "connection")],
        {},
        now + 1,
        notify=True,
    ) == ([], [], {"custom.example": 2})
    # Disable collection, not erase old observations.
    history = sysmon.SystemHistory(history.path)
    result = history.sync([], {}, now + 1, q)
    assert not result["warnings_enabled"] and result["summary"]["warning"] == 6


def test_system_known_confirmation_across_periods_and_upgrade(tmp_path):
    now = 1800000000
    path = tmp_path / "sys.db"
    history = sysmon.SystemHistory(path)
    old = sysmon.event(now - 3 * 86400, "error", "ha.netatmo", "other")
    new = sysmon.event(now, "error", "ha.netatmo", "dataUnavailable")
    q = dict(view="incidents", days=1, compact=True, filter="known", search="netatmo")
    old_key = "ha.netatmo:error:other"
    new_key = "ha.netatmo:error:dataUnavailable"
    history.sync([old, new], {}, now)
    result = history.sync([], {}, now, dict(q, mark=old_key, known=True))
    assert result["review"] == {"key": old_key, "known": True, "saved": True}
    assert result["items"][0]["count"] == 0
    history = sysmon.SystemHistory(path, {"sys_warnings": True})
    assert history.sync([], {}, now, dict(q, days=7))["items"][0]["key"] == old_key
    # More precise classification is intentionally not an automatic known rule.
    assert (
        history.sync([], {}, now, dict(q, filter="unknownGroup"))["items"][0]["key"]
        == new_key
    )
    assert history.sync([], {}, now, dict(q, mark=new_key, known=True))["review"][
        "saved"
    ]
    result = history.sync([], {}, now, dict(q, search=new_key))
    assert result["total"] == 1
    missing = history.sync(
        [], {}, now, dict(q, mark="ha.missing:error:other", known=True)
    )
    assert missing["review"]["saved"] is False
    result = history.sync([], {}, now, dict(q, mark=new_key, known=False))
    assert result["review"] == {"key": new_key, "known": False, "saved": True}


def test_warning_retention_protects_error_history(tmp_path):
    now = 1800000000
    history = sysmon.SystemHistory(tmp_path / "sys.db", {"system_rows": 10000})
    errors = [sysmon.event(now - 100, "error", "ha.demo", "timeout") for _ in range(2)]
    warnings = [sysmon.event(now, "warning", "ha.demo", "other") for _ in range(10001)]
    history.sync(errors + warnings, {}, now)
    result = history.sync([], {}, now, dict(view="overview", days=1))
    assert result["summary"]["error"] == 2 and result["summary"]["warning"] == 9998
    with sqlite3.connect(history.path) as db:
        assert db.execute("SELECT cap FROM cerberus_pruning").fetchone()[0] == 3


def test_system_review_totals_independent_from_history_and_known(tmp_path):
    now = 1800000000
    history = sysmon.SystemHistory(tmp_path / "sys.db")
    warning = sysmon.event(now, "warning", "custom.demo", "timeout")
    error = sysmon.event(now, "error", "custom.demo", "timeout")
    critical = sysmon.event(now, "critical", "ha.demo", "connection")
    old_error = sysmon.event(now - 3 * 86400, "error", "ha.old", "other")
    q = dict(view="overview", days=1)
    result = history.sync([warning, error, critical, old_error], {}, now, q)
    totals, trend = result["summary"], result["trend"]
    assert result["review_counts"] == {
        "warning": {"acknowledged": 0, "unreviewed": 1},
        "error": {"acknowledged": 0, "unreviewed": 1},
        "critical": {"acknowledged": 0, "unreviewed": 1},
        "groups": {"known": 0, "unknown": 2},
    }
    # Known labels are independent of review, and historical labels outside the
    # period and warning groups do not count as known error groups.
    for key in (
        "custom.demo:warning:timeout",
        "custom.demo:error:timeout",
        "ha.old:error:other",
    ):
        history.sync([], {}, now, dict(q, view="incidents", mark=key, known=True))
    result = history.sync([], {}, now, q)
    assert result["review_counts"]["groups"] == {"known": 1, "unknown": 1}
    assert result["review_counts"]["warning"]["unreviewed"] == 1
    assert result["review_counts"]["error"]["unreviewed"] == 1
    history.sync([], {}, now, dict(q, view="records", operation="ack", key=warning[0]))
    result = history.sync([], {}, now, q)
    assert result["summary"] == totals and result["trend"] == trend
    assert result["review_counts"]["warning"] == {"acknowledged": 1, "unreviewed": 0}
    assert result["review_counts"]["error"] == {"acknowledged": 0, "unreviewed": 1}

    # Severity and review are independent; compact records still paginate in SQL.
    records = dict(q, view="records", compact=True, filter="warning")
    acknowledged = history.sync([], {}, now, dict(records, record_review="handled"))
    assert acknowledged["total"] == 1
    assert acknowledged["items"][0]["id"] == warning[0]
    assert acknowledged["items"][0]["handled"] and acknowledged["items"][0]["known"]
    assert history.sync([], {}, now, dict(records, record_review="open"))["total"] == 0
    unreviewed_error = history.sync(
        [], {}, now, dict(records, filter="error", record_review="open")
    )
    assert unreviewed_error["total"] == 1
    assert (
        unreviewed_error["items"][0]["known"]
        and not unreviewed_error["items"][0]["handled"]
    )
    result = history.sync(
        [], {}, now, dict(q, operation="reopen", view="records", key=warning[0])
    )
    assert result["summary"]["warning"] == 1
    assert history.sync([], {}, now, q)["review_counts"]["warning"]["unreviewed"] == 1
    history.sync(
        [], {}, now, dict(q, operation="delete", view="records", key=warning[0])
    )
    assert history.sync([], {}, now, q)["review_counts"]["warning"] == {
        "acknowledged": 0,
        "unreviewed": 0,
    }


def test_system_group_acknowledgement_exact_period_and_all_pages(tmp_path):
    now = 1800000000
    opts = {"sys_enabled": True, "sys_count": 500, "sys_delay": 0}
    history = sysmon.SystemHistory(tmp_path / "sys.db", opts, now - 7 * 86400)
    group = "custom.demo:error:timeout"
    current = [
        sysmon.event(now - i, "error", "custom.demo", "timeout") for i in range(61)
    ]
    outside = sysmon.event(now - 2 * 86400, "error", "custom.demo", "timeout")
    other = [
        sysmon.event(now, "warning", "custom.demo", "timeout"),
        sysmon.event(now, "error", "custom.demo", "connection"),
        sysmon.event(now, "error", "ha.demo", "timeout"),
        sysmon.event(now, "critical", "custom.demo", "timeout"),
    ]
    history.sync([*current, outside, *other], {}, now)
    q = dict(view="incidents", days=1, compact=True, search=group)
    history.sync([], {}, now, dict(q, mark=group, known=True))
    history.sync(
        [], {}, now, dict(q, view="records", operation="ack", key=current[0][0])
    )
    result = history.sync([], {}, now, q)
    assert result["total"] == 1 and result["items"][0]["count"] == 61
    assert result["items"][0]["acknowledged"] == 1
    assert result["items"][0]["unreviewed"] == 60
    operation = dict(q, operation="ack_group", key=group, confirm=group)
    result = history.sync([], {}, now, operation)
    assert result["group_review"] == {"key": group, "acknowledged": 60, "saved": True}
    row = result["items"][0]
    assert row["known"] and row["count"] == row["acknowledged"] == 61
    assert row["unreviewed"] == 0
    assert result["summary"]["error"] == 63
    assert result["review_counts"]["error"] == {"acknowledged": 61, "unreviewed": 2}
    assert history.sync([], {}, now, operation)["group_review"]["acknowledged"] == 0
    # Scope: exclude older observations, unrelated categories/sources and levels.
    with sqlite3.connect(history.path) as db:
        assert {r[0] for r in db.execute("SELECT id FROM reviews")} == {
            r[0] for r in current
        }
        assert {r[0] for r in db.execute("SELECT id FROM eligible")} == {
            r[0] for r in other if r[2] in ("error", "critical")
        }
    # Retry a previously written batch and then record a genuinely new event.
    # Acknowledged observations cannot re-enter pending notification calculations.
    fresh = sysmon.event(now + 1, "error", "custom.demo", "timeout")
    history = sysmon.SystemHistory(history.path, opts, now)
    result = history.sync([current[1], fresh], {}, now + 1, dict(q, days=7))
    assert result["items"][0]["known"]
    assert result["items"][0]["unreviewed"] == 2  # outside-period and new
    assert result["items"][0]["acknowledged"] == 61
    with sqlite3.connect(history.path) as db:
        assert (
            db.execute("SELECT 1 FROM eligible WHERE id=?", (current[1][0],)).fetchone()
            is None
        )
        assert db.execute("SELECT 1 FROM eligible WHERE id=?", (fresh[0],)).fetchone()
    records = dict(q, view="records", days=7, filter="error", record_review="open")
    # Search key scopes the history to the exact group.
    result = history.sync([], {}, now + 1, records)
    assert {row["id"] for row in result["items"]} == {outside[0], fresh[0]}
    assert all(row["known"] and not row["handled"] for row in result["items"])


def test_system_group_ack_prevents_pending_threshold_but_not_future_alerts(tmp_path):
    now = 1800000000
    opts = {"sys_enabled": True, "sys_count": 2, "sys_delay": 0}
    history = sysmon.SystemHistory(tmp_path / "sys.db", opts, now)
    rows = [sysmon.event(now, "error", "custom.demo", "other") for _ in range(2)]
    group = "custom.demo:error:other"
    history.sync(rows, {}, now)
    history.sync(
        [],
        {},
        now,
        dict(view="incidents", days=1, operation="ack_group", key=group, confirm=group),
    )
    assert history.sync([], {}, now, notify=True) is None
    history.sync([sysmon.event(now + 1, "error", "custom.demo", "other")], {}, now + 1)
    assert history.sync([], {}, now + 1, notify=True) is None
    assert history.sync(
        [sysmon.event(now + 2, "error", "custom.demo", "other")],
        {},
        now + 2,
        notify=True,
    ) == ([], [], {"custom.demo": 2})
