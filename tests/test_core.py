"""Exercise the HA event bus, Store, secured service and lifecycle with a platform stub."""

import asyncio
import logging
import sqlite3
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

import pytest
from homeassistant.core import Context, HomeAssistant
from homeassistant.exceptions import HomeAssistantError, Unauthorized
from homeassistant.helpers.storage import Store

from custom_components import ha_vantage_point as integration
from custom_components.ha_vantage_point import config_flow, sensor
from custom_components.ha_vantage_point.checkpoint_charlie import LOGGER
from custom_components.ha_vantage_point.const import DOMAIN
from custom_components.ha_vantage_point.security_history import DB_NAME


def test_core(tmp_path):
    asyncio.run(lifecycle(tmp_path))


async def lifecycle(tmp_path):
    hass = HomeAssistant(str(tmp_path))
    hass.http = SimpleNamespace(async_register_static_paths=AsyncMock())
    hass.config_entries = Mock()
    hass.config_entries.async_forward_entry_setups = AsyncMock()
    hass.config_entries.async_unload_platforms = AsyncMock(return_value=True)
    hass.auth = Mock()
    hass.auth.async_get_user = AsyncMock(
        side_effect=lambda user_id: SimpleNamespace(is_admin=user_id == "admin")
    )
    assert config_flow.VantagePointConfigFlow.VERSION == 1
    assert await integration.async_setup(hass, {})

    async def report(user_id="admin", data=None):
        return await hass.services.async_call(
            DOMAIN,
            integration.HISTORY_ACTION,
            data or {},
            blocking=True,
            return_response=True,
            context=Context(user_id=user_id),
        )

    with pytest.raises(HomeAssistantError):
        await report()
    for cycle in range(2):
        cleanup = []
        entry = SimpleNamespace(
            entry_id="test", options={}, async_on_unload=cleanup.append
        )
        assert await integration.async_setup_entry(hass, entry)
        entities = []
        await sensor.async_setup_entry(hass, entry, entities.extend)
        assert len(entities) == 34
        by_key = {entity.translation_key: entity for entity in entities}
        assert by_key["watchdog"].native_value == 1
        guard = entry.runtime_data.cerberus
        assert by_key["cerberus_health"].native_value == "healthy", guard.flags
        assert by_key["cerberus_healthy"].native_value == 4
        assert by_key["cerberus_size"].native_value > 0
        assert by_key["cerberus_growth"].native_value is None
        assert by_key["cerberus_last_check"].native_value.tzinfo
        assert len(by_key["cerberus_size"].extra_state_attributes["databases"]) == 4
        assert "SECRET" not in repr([e.extra_state_attributes for e in entities])
        if cycle == 0:
            with patch.object(
                guard.history, "write", side_effect=sqlite3.OperationalError
            ):
                await guard.check()
            assert guard.read("health") == "critical"
            await guard.check()
            assert guard.read("health") == "healthy"
            queue = entry.runtime_data.monitor.pending
            queue.extend([None] * int(queue.maxlen * 0.8))
            try:
                await guard.check()
                assert guard.read("health") == "healthy"
                await guard.check()
                assert guard.read("health") == "warning"
                assert guard.read("pending") == len(queue)
            finally:
                queue.clear()
            await guard.check()
            assert guard.read("health") == "healthy"
            guard.beats["automation"] -= 610
            assert guard.read("critical") == 1
            await entry.runtime_data.async_persist(schedule_lookup=False)
            await guard.check()
            assert guard.read("critical") == 0
            logging.getLogger().removeHandler(entry.runtime_data.monitor)
            try:
                await guard.check()
                assert guard.read("health") == "critical"
            finally:
                logging.getLogger().addHandler(entry.runtime_data.monitor)
            await guard.check()
            assert guard.read("health") == "healthy"
            assert guard.read("recoveries") >= 1
        assert by_key["security_history_status"].native_value == 1
        hass.bus.async_fire("automation_triggered", {"entity_id": "automation.demo"})
        logging.getLogger(LOGGER).warning(
            "Banned IP 192.0.2.1 for too many login attempts"
        )
        logging.getLogger(LOGGER).warning(
            "Login attempt or request with invalid authentication from client "
            "(8.8.8.8). Requested URL: '/api/config?token=SECRET'. (curl/1)"
        )
        await hass.async_block_till_done()
        assert by_key["bans"].native_value == by_key["runs"].native_value == cycle + 1
        assert by_key["external_auth"].native_value == cycle + 1
        with pytest.raises(Unauthorized):
            await report("not-admin")
        with pytest.raises(Unauthorized):
            await report(None)
        data = await report(data={"ip": "8.8.8.8"})
        assert data["totals"]["events"] == cycle + 1
        assert data["events"][0]["path"] == "/api/config"
        assert "SECRET" not in repr(data)
        assert by_key["security_failures_24h"].native_value == cycle + 1 + cycle

        if cycle == 0:
            runtime = entry.runtime_data
            logging.getLogger(LOGGER).warning(
                "Login attempt or request with invalid authentication from client (10.0.0.2)."
            )
            with patch.object(
                runtime.history, "write", side_effect=sqlite3.OperationalError
            ):
                with pytest.raises(HomeAssistantError):
                    await report()
                assert by_key["security_history_status"].native_value == 0
            assert (await report(data={"ip": "10.0.0.2"}))["totals"]["events"] == 1
            assert by_key["security_history_status"].native_value == 1

        assert await integration.async_unload_entry(hass, entry)
        for unsubscribe in cleanup:
            unsubscribe()
        assert by_key["watchdog"].native_value == 0
        with pytest.raises(HomeAssistantError):
            await report()
    await integration.async_remove_entry(hass, entry)
    assert await Store(hass, 1, DOMAIN).async_load() is None
    assert not Path(hass.config.path(".storage", DB_NAME)).exists()
    assert guard.closed and not guard.history.path.exists()


def test_abuseipdb_adapter():
    import json
    from unittest.mock import MagicMock

    from custom_components.ha_vantage_point.abuseipdb import CHECK_URL, AbuseIPDB
    from custom_components.ha_vantage_point.ip_intelligence import ProviderError

    async def exercise():
        session = MagicMock()
        response = session.get.return_value.__aenter__.return_value
        response.status = 200
        response.headers = {}

        async def chunks(_size):
            yield json.dumps(
                {
                    "data": {
                        "ipAddress": "8.8.8.8",
                        "isPublic": True,
                        "abuseConfidenceScore": 0,
                    }
                }
            ).encode()

        response.content.iter_chunked = chunks
        client = AbuseIPDB(session, "dummy-key")
        data, pause = await client.async_check("8.8.8.8")
        assert data["abuse_confidence_score"] == 0 and pause == 0
        args, kwargs = session.get.call_args
        assert args == (CHECK_URL,)
        assert kwargs["headers"]["Key"] == "dummy-key"
        assert kwargs["allow_redirects"] is False
        assert kwargs["params"] == {"ipAddress": "8.8.8.8", "maxAgeInDays": "90"}
        with pytest.raises(ProviderError):
            await client.async_check("192.168.1.1")
        assert session.get.call_count == 1
        response.status = 429
        response.headers = {"Retry-After": "120"}
        with pytest.raises(ProviderError) as err:
            await client.async_check("8.8.8.8")
        assert err.value.status == "provider_limit"
        response.status = 401
        with pytest.raises(ProviderError) as err:
            await client.async_check("8.8.8.8")
        assert err.value.status == "auth_error"
        assert "dummy-key" not in str(err.value)
        response.status = 301
        with pytest.raises(ProviderError):
            await client.async_check("8.8.8.8")

    asyncio.run(exercise())


def test_options_flow():
    from unittest.mock import PropertyMock

    from custom_components.ha_vantage_point.const import (
        INTEL_API_KEY,
        INTEL_DAILY_LIMIT,
        INTEL_ENABLED,
    )

    async def exercise():
        flow = config_flow.VantagePointOptionsFlow()
        entry = SimpleNamespace(
            options={
                INTEL_ENABLED: True,
                INTEL_API_KEY: "saved-key",
                INTEL_DAILY_LIMIT: 100,
            }
        )
        with patch.object(
            config_flow.VantagePointOptionsFlow,
            "config_entry",
            new_callable=PropertyMock,
            return_value=entry,
        ):
            form = await flow.async_step_ip_intelligence()
            import json

            component = Path(config_flow.__file__).parent
            for name in (
                "strings.json",
                "translations/en.json",
                "translations/sv.json",
            ):
                translations = json.loads(
                    (component / name).read_text(encoding="utf-8")
                )
                description = translations["options"]["step"]["ip_intelligence"][
                    "description"
                ]
                assert "https://" not in description
                rendered = description.format(**form["description_placeholders"])
                assert "](https://www.abuseipdb.com/register)" in rendered
            assert "saved-key" not in repr(form["data_schema"])
            result = await flow.async_step_ip_intelligence(
                {INTEL_ENABLED: True, INTEL_DAILY_LIMIT: 100}
            )
            assert result["data"][INTEL_API_KEY] == "saved-key"
            result = await flow.async_step_ip_intelligence(
                {INTEL_ENABLED: False, INTEL_DAILY_LIMIT: 100}
            )
            assert not result["data"][INTEL_API_KEY]
            entry.options = {}
            result = await flow.async_step_ip_intelligence(
                {INTEL_ENABLED: True, INTEL_DAILY_LIMIT: 100}
            )
            assert result["errors"][INTEL_API_KEY] == "invalid_api_key"

    asyncio.run(exercise())


def test_enabled_intelligence_lifecycle(tmp_path):
    """Test end-to-end integration with a fake provider (no live key or traffic)."""
    from custom_components.ha_vantage_point import runtime
    from custom_components.ha_vantage_point.const import (
        INTEL_API_KEY,
        INTEL_DAILY_LIMIT,
        INTEL_ENABLED,
    )

    async def exercise():
        hass = HomeAssistant(str(tmp_path))
        hass.http = SimpleNamespace(async_register_static_paths=AsyncMock())
        hass.config_entries = Mock()
        hass.config_entries.async_forward_entry_setups = AsyncMock()
        hass.config_entries.async_unload_platforms = AsyncMock(return_value=True)
        hass.auth = Mock()
        hass.auth.async_get_user = AsyncMock(
            return_value=SimpleNamespace(is_admin=True)
        )
        assert await integration.async_setup(hass, {})
        cleanup = []
        entry = SimpleNamespace(
            entry_id="test",
            options={
                INTEL_ENABLED: True,
                INTEL_API_KEY: "fake-key",
                INTEL_DAILY_LIMIT: 10,
            },
            async_on_unload=cleanup.append,
        )
        fake = AsyncMock(
            return_value=(
                {
                    "provider": "AbuseIPDB",
                    "country_code": "SE",
                    "abuse_confidence_score": 10,
                },
                0,
            )
        )
        with (
            patch.object(runtime, "async_get_clientsession"),
            patch.object(runtime, "AbuseIPDB") as client,
        ):
            client.return_value.async_check = fake
            assert await integration.async_setup_entry(hass, entry)
            await entry.runtime_data.intel_task
            assert fake.await_count == 0
            for ip in ("8.8.8.8", "10.0.0.1", "8.8.8.8"):
                logging.getLogger(LOGGER).warning(
                    "Login attempt or request with invalid authentication from client (%s).",
                    ip,
                )
            await entry.runtime_data.async_persist()
            await entry.runtime_data.intel_task
            fake.assert_awaited_once_with("8.8.8.8")
            report = await hass.services.async_call(
                DOMAIN,
                integration.HISTORY_ACTION,
                {"ip": "8.8.8.8"},
                blocking=True,
                return_response=True,
                context=Context(user_id="admin"),
            )
            assert report["sources"][0]["intelligence"]["status"] == "fresh"
            assert (
                report["sources"][0]["intelligence"]["profile"]["country_code"] == "SE"
            )
            assert report["ip_intelligence"]["requests_today"] == 1
            assert "fake-key" not in repr(report)
            assert await integration.async_unload_entry(hass, entry)
            for unsubscribe in cleanup:
                unsubscribe()
            assert entry.runtime_data.intel_task.done()

    asyncio.run(exercise())


def test_security_alert_options():
    from unittest.mock import PropertyMock

    async def exercise():
        flow = config_flow.VantagePointOptionsFlow()
        entry = SimpleNamespace(options={"abuseipdb_api_key": "existing-secret"})
        with patch.object(
            config_flow.VantagePointOptionsFlow,
            "config_entry",
            new_callable=PropertyMock,
            return_value=entry,
        ):
            menu = await flow.async_step_init()
            assert set(menu["menu_options"]) == {
                "ip_intelligence",
                "security_alerts",
                "notification_sounds",
                "automation_monitor",
                "automation_alerts",
                "system_monitor",
                "system_alerts",
                "cerberus_alerts",
                "storage",
                "risk_thresholds",
            }
            storage_form = await flow.async_step_storage()
            fields = storage_form["data_schema"]({})
            assert (
                fields["minimum_history_days"] == 14
                and fields["automation_rows"] == 100000
            )
            fields["automation_rows"] = 500000
            saved = (await flow.async_step_storage(fields))["data"]
            assert (
                saved["automation_rows"] == 500000
                and saved["abuseipdb_api_key"] == "existing-secret"
            )
            fields["automation_rows"] = 2_000_000
            fields = storage_form["data_schema"](fields)
            assert (await flow.async_step_storage(fields))["data"][
                "automation_rows"
            ] == 2_000_000
            import voluptuous as vol

            with pytest.raises(vol.Invalid):
                storage_form["data_schema"]({**fields, "automation_rows": 2_000_001})
            with pytest.raises(vol.Invalid):
                storage_form["data_schema"]({**fields, "findings_rows": 500_001})
            wd_form = await flow.async_step_cerberus_alerts()
            wd = wd_form["data_schema"]({})
            assert not wd["wd_enabled"]
            wd["wd_enabled"] = True
            assert (await flow.async_step_cerberus_alerts(wd))["data"]["wd_delay"] == 5
            monitor_form = await flow.async_step_system_monitor()
            opts = monitor_form["data_schema"]({})
            assert opts == {"sys_warnings": False}
            saved = (await flow.async_step_system_monitor({"sys_warnings": True}))[
                "data"
            ]
            assert saved == {**entry.options, "sys_warnings": True}
            sys_form = await flow.async_step_system_alerts()
            config = sys_form["data_schema"]({})
            assert not config["sys_enabled"]
            config["sys_enabled"] = True
            assert (await flow.async_step_system_alerts(config))["data"][
                "sys_count"
            ] == 5
            auto_form = await flow.async_step_automation_alerts()
            defaults = auto_form["data_schema"]({})
            assert not defaults["auto_notify_enabled"]
            defaults["auto_notify_enabled"] = True
            assert (await flow.async_step_automation_alerts(defaults))["data"][
                "auto_notify_minutes"
            ] == 30
            defaults.update(
                auto_notify_error=False,
                auto_notify_burst=False,
                auto_notify_conflict=False,
            )
            assert (await flow.async_step_automation_alerts(defaults))["errors"][
                "base"
            ] == "auto_select"
            form = await flow.async_step_security_alerts()
            assert "existing-secret" not in repr(form["data_schema"])
            valid = form["data_schema"](
                {
                    "alerts_enabled": True,
                    "alerts_notify_action": "notify.household",
                }
            )
            result = await flow.async_step_security_alerts(valid)
            assert result["data"]["alerts_enabled"] is True
            assert result["data"]["abuseipdb_api_key"] == "existing-secret"
            assert result["data"]["alerts_notify_action"] == "notify.household"
            result = await flow.async_step_security_alerts(
                {"alerts_notify_action": "switch.turn_on"}
            )
            assert result["errors"]["alerts_notify_action"] == "invalid_notify"
            result = await flow.async_step_security_alerts(
                {
                    "alerts_notify_action": "notify.mobile_app",
                    "alerts_notify_entity": "notify.phone",
                }
            )
            assert result["errors"]["base"] == "choose_one_notify"
            result = await flow.async_step_risk_thresholds(
                {"alerts_trusted_sources": "192.168.1.0/24"}
            )
            assert result["data"]["alerts_trusted_sources"] == "192.168.1.0/24"
            result = await flow.async_step_risk_thresholds(
                {"alerts_trusted_sources": "0.0.0.0/0"}
            )
            assert (
                result["errors"]["alerts_trusted_sources"] == "invalid_trusted_sources"
            )

    asyncio.run(exercise())


def test_security_alert_lifecycle(tmp_path):
    from custom_components.ha_vantage_point.security_alerts import ALERT_EVENT

    async def exercise():
        hass = HomeAssistant(str(tmp_path))
        hass.http = SimpleNamespace(async_register_static_paths=AsyncMock())
        hass.config_entries = Mock()
        hass.config_entries.async_forward_entry_setups = AsyncMock()
        hass.config_entries.async_unload_platforms = AsyncMock(return_value=True)
        hass.auth = Mock()
        hass.auth.async_get_user = AsyncMock(
            return_value=SimpleNamespace(is_admin=True)
        )
        assert await integration.async_setup(hass, {})
        received = []
        notices = []
        mobile = []

        async def collect_notice(call):
            notices.append(dict(call.data))

        async def collect_mobile(call):
            mobile.append(dict(call.data))

        hass.services.async_register(
            "persistent_notification", "create", collect_notice
        )
        hass.services.async_register("notify", "household", collect_mobile)
        unsub = hass.bus.async_listen(
            ALERT_EVENT, lambda event: received.append(dict(event.data))
        )

        cleanup = []
        entry = SimpleNamespace(
            entry_id="test",
            options={
                "alerts_enabled": True,
                "alerts_quiet_enabled": False,
                "alerts_notify_action": "notify.household",
                "alerts_language": "sv",
            },
            async_on_unload=cleanup.append,
        )
        assert await integration.async_setup_entry(hass, entry)
        await entry.runtime_data.alert_task
        assert not notices and not mobile
        for _ in range(5):
            logging.getLogger(LOGGER).warning(
                "Login attempt or request with invalid authentication from client "
                "(8.8.8.8). Requested URL: '/api/?token=PRIVATE'. (agent)"
            )
        await entry.runtime_data.async_persist()
        await entry.runtime_data.alert_task
        await hass.async_block_till_done()
        assert len(received) == len(notices) == len(mobile) == 1
        assert received[0]["severity"] == "medium"
        assert notices[0]["notification_id"] == "ha_vantage_point_checkpoint_charlie"
        assert "Måttlig" in mobile[0]["title"]
        assert "8.8.8.8" not in repr(received + notices + mobile)
        assert "PRIVATE" not in repr(received + notices + mobile)
        report = await hass.services.async_call(
            DOMAIN,
            integration.HISTORY_ACTION,
            {},
            blocking=True,
            return_response=True,
            context=Context(user_id="admin"),
        )
        assert report["alert_history"][0]["outcome"] == "dispatched"
        assert report["security_alerts"]["risk_level"] == "medium"
        # Another evaluation does not send duplicate alerts.
        await entry.runtime_data.async_persist()
        await entry.runtime_data.alert_task
        assert len(notices) == 1
        assert await integration.async_unload_entry(hass, entry)
        for unsubscribe in cleanup:
            unsubscribe()
        unsub()

    asyncio.run(exercise())


def test_notify_entity_without_title_support(tmp_path):
    from custom_components.ha_vantage_point.alert_delivery import AlertDelivery
    from custom_components.ha_vantage_point.security_alerts import AlertSettings

    async def exercise():
        hass = HomeAssistant(str(tmp_path))
        hass.states.async_set("notify.phone", "unknown", {"supported_features": 0})
        calls = []

        async def collect(call):
            calls.append(dict(call.data))

        hass.services.async_register("notify", "send_message", collect)
        settings = AlertSettings.from_options(
            {
                "alerts_enabled": True,
                "alerts_persistent": False,
                "alerts_notify_entity": "notify.phone",
                "alerts_language": "en",
            }
        )
        result = await AlertDelivery(hass, settings).async_deliver(
            {
                "severity": "medium",
                "current_severity": "medium",
                "id": "test",
                "incident_id": "test",
                "deferred": False,
                "observed_at": "2026-01-01T00:00:00+00:00",
                "reasons": [],
                "counts": {},
                "thresholds": {},
            }
        )
        assert result["notify"] is True
        assert "Checkpoint Charlie" in calls[0]["message"]
        assert "title" not in calls[0]
        hass.states.async_remove("notify.phone")
        result = await AlertDelivery(hass, settings).async_deliver(
            {
                "severity": "medium",
                "current_severity": "medium",
                "id": "test",
                "incident_id": "test",
                "deferred": False,
                "observed_at": "2026-01-01T00:00:00+00:00",
                "reasons": [],
                "counts": {},
                "thresholds": {},
            }
        )
        assert result["notify"] is False
        assert len(calls) == 1

    asyncio.run(exercise())


def test_dashboard_admin_endpoint_and_panel(tmp_path):
    import voluptuous as vol
    from homeassistant.components.frontend import DATA_PANELS

    from custom_components.ha_vantage_point.dashboard import (
        PANEL_PATH,
        WS_COMMAND,
        websocket_dashboard,
    )

    async def exercise():
        hass = HomeAssistant(str(tmp_path))
        hass.http = SimpleNamespace(async_register_static_paths=AsyncMock())
        hass.config_entries = Mock()
        hass.config_entries.async_forward_entry_setups = AsyncMock()
        hass.config_entries.async_unload_platforms = AsyncMock(return_value=True)
        assert await integration.async_setup(hass, {})
        paths = hass.http.async_register_static_paths.call_args.args[0]
        assert len(paths) == 3
        assert all(Path(path.path).is_file() for path in paths)
        cleanup = []
        entry = SimpleNamespace(
            entry_id="test", options={}, async_on_unload=cleanup.append
        )
        assert await integration.async_setup_entry(hass, entry)
        assert hass.data[DATA_PANELS][PANEL_PATH].require_admin
        assert (
            hass.data[DATA_PANELS][PANEL_PATH].config["_panel_custom"]["name"]
            == "ha-vantage-point-panel"
        )
        logging.getLogger(LOGGER).warning(
            "Login attempt or request with invalid authentication from client "
            "(8.8.8.8). Requested URL: '/api/config?token=SECRET'. (curl/1)"
        )
        msg = websocket_dashboard._ws_schema({"type": WS_COMMAND, "id": 1})
        for user in [None, SimpleNamespace(is_admin=False)]:
            with pytest.raises(Unauthorized):
                websocket_dashboard(hass, SimpleNamespace(user=user), msg)
        for invalid in [
            {"days": 91},
            {"view": "invalid"},
            {"page": 20000},
            {"ip": "x"},
        ]:
            with pytest.raises(vol.Invalid):
                websocket_dashboard._ws_schema({"type": WS_COMMAND, "id": 1, **invalid})

        async def query(**kwargs):
            completed = asyncio.Event()
            conn = Mock()
            conn.user = SimpleNamespace(is_admin=True)
            conn.send_result.side_effect = lambda *_: completed.set()
            conn.send_error.side_effect = lambda *_: completed.set()
            conn.async_handle_exception.side_effect = lambda *_: completed.set()
            websocket_dashboard(
                hass,
                conn,
                websocket_dashboard._ws_schema({"id": 2, "type": WS_COMMAND, **kwargs}),
            )
            await asyncio.wait_for(completed.wait(), 3)
            assert not conn.async_handle_exception.called
            return conn

        from custom_components.ha_vantage_point.dashboard import (
            websocket_cerberus,
            websocket_cerberus_tools,
            websocket_system,
        )

        tool = {"type": DOMAIN + "/cerberus_tools", "tool": "test", "id": 14}
        with pytest.raises(Unauthorized):
            websocket_cerberus_tools(
                hass,
                SimpleNamespace(user=None),
                websocket_cerberus_tools._ws_schema(tool),
            )
        for steps in [["warning"] * 25, ["other"]]:
            with pytest.raises(vol.Invalid):
                websocket_cerberus_tools._ws_schema({**tool, "steps": steps})

        async def run_tool(name, steps):
            done = asyncio.Event()
            conn = Mock()
            conn.user = SimpleNamespace(is_admin=True)
            conn.send_result.side_effect = lambda *_: done.set()
            conn.async_handle_exception.side_effect = lambda *_: done.set()
            conn.send_error.side_effect = lambda *_: done.set()
            websocket_cerberus_tools(
                hass,
                conn,
                websocket_cerberus_tools._ws_schema(
                    {**tool, "tool": name, "steps": steps}
                ),
            )
            await asyncio.wait_for(done.wait(), 3)
            assert conn.send_result.called
            return conn.send_result.call_args.args[1]

        watch = entry.runtime_data.cerberus
        baseline = watch.history.path.read_bytes()
        checks = await run_tool("test", [])
        assert len(checks) == 8 and all(checks.values()), checks
        simulation = await run_tool("simulate", ["warning", "ack", "reopen", "recover"])
        assert simulation[-1]["notice"] == "recovered"
        watch.report["security"]["private"] = "SECRET"
        export = await run_tool("export", [])
        from custom_components.ha_vantage_point.diagnostics import (
            async_get_config_entry_diagnostics,
        )

        native = await async_get_config_entry_diagnostics(hass, entry)
        assert export["storage"] == native["storage"]
        assert export["integration_version"] == "0.1.0b1"
        assert all(
            "reusable_bytes" in x and "used_bytes" in x
            for x in export["storage"].values()
        )
        assert "SECRET" not in repr(export) and "8.8.8.8" not in repr(export)
        del watch.report["security"]["private"]
        assert watch.history.path.read_bytes() == baseline
        wd = {"type": DOMAIN + "/cerberus_dashboard", "id": 13}
        with pytest.raises(Unauthorized):
            websocket_cerberus(
                hass,
                SimpleNamespace(user=SimpleNamespace(is_admin=False)),
                websocket_cerberus._ws_schema(wd),
            )
        for bad in [{"days": 365}, {"view": "raw"}, {"page": -1}]:
            with pytest.raises(vol.Invalid):
                websocket_cerberus._ws_schema({**wd, **bad})
        for tab in (
            "overview",
            "modules",
            "incidents",
            "storage",
            "timeline",
            "diagnostics",
        ):
            done = asyncio.Event()
            conn = Mock()
            conn.user = SimpleNamespace(is_admin=True)
            conn.send_result.side_effect = lambda *_: done.set()
            conn.async_handle_exception.side_effect = lambda *_: done.set()
            websocket_cerberus(
                hass, conn, websocket_cerberus._ws_schema({**wd, "view": tab})
            )
            await asyncio.wait_for(done.wait(), 3)
            assert not conn.async_handle_exception.called
            result = conn.send_result.call_args.args[1]
            assert result["view"] == tab and "SECRET" not in repr(result)
            assert len(result["modules"]) == 4

        sysmsg = websocket_system._ws_schema(
            {"type": DOMAIN + "/system_dashboard", "id": 9}
        )
        with pytest.raises(Unauthorized):
            websocket_system(
                hass, SimpleNamespace(user=SimpleNamespace(is_admin=False)), sysmsg
            )
        hass.config_entries.async_entries.return_value = []
        hass.config_entries.flow.async_progress.return_value = []
        logging.getLogger("custom_components.example").error("SECRET")
        completed = asyncio.Event()
        client = Mock()
        client.user = SimpleNamespace(is_admin=True)
        client.send_result.side_effect = lambda *_: completed.set()
        websocket_system(hass, client, sysmsg)
        await asyncio.wait_for(completed.wait(), 3)
        overview = client.send_result.call_args.args[1]
        group = "custom.example:error:other"

        async def system_request(**kwargs):
            completed.clear()
            client.reset_mock()
            client.send_result.side_effect = lambda *_: completed.set()
            client.send_error.side_effect = lambda *_: completed.set()
            websocket_system(
                hass, client, websocket_system._ws_schema(dict(sysmsg, **kwargs))
            )
            await asyncio.wait_for(completed.wait(), 3)
            assert not client.send_error.called
            return client.send_result.call_args.args[1]

        result = await system_request(
            view="incidents", compact=True, filter="known", mark=group, known=True
        )
        assert result["review"] == {"key": group, "known": True, "saved": True}
        result = await system_request(view="incidents", filter="known", compact=True)
        assert any(row["key"] == group and row["known"] for row in result["items"])
        assert (await system_request(view="incidents", mark=group, known=False))[
            "review"
        ]["saved"]
        # Bulk review requires an administrator, the exact group and confirmation.
        result = await system_request(
            view="incidents",
            compact=True,
            operation="ack_group",
            key=group,
            confirm=group,
        )
        assert (
            result["group_review"]["saved"]
            and result["group_review"]["acknowledged"] >= 1
        )
        result = await system_request(
            view="records",
            compact=True,
            filter="error",
            record_review="handled",
            search=group,
        )
        assert result["total"] >= 1 and all(r["handled"] for r in result["items"])
        logging.getLogger("custom_components.example").error("SECRET")
        result = await system_request(
            view="records",
            compact=True,
            filter="error",
            record_review="open",
            search=group,
        )
        assert result["total"] == 1 and not result["items"][0]["handled"]
        for invalid in (
            dict(view="records", operation="ack_group", key=group, confirm=group),
            dict(view="incidents", operation="ack_group", key=group),
            dict(view="incidents", operation="ack_group", key=group, confirm="wrong"),
            dict(
                view="incidents",
                operation="ack_group",
                key="wrong:error:other",
                confirm="wrong:error:other",
            ),
        ):
            completed.clear()
            client.reset_mock()
            client.send_error.side_effect = lambda *_: completed.set()
            websocket_system(
                hass, client, websocket_system._ws_schema(dict(sysmsg, **invalid))
            )
            await asyncio.wait_for(completed.wait(), 3)
            assert client.send_error.call_args.args[1] == "invalid_format"
            assert not client.send_result.called
        result = await system_request(
            view="records",
            compact=True,
            filter="error",
            record_review="open",
            search=group,
        )
        assert result["total"] == 1
        invalid_delete = websocket_system._ws_schema(
            dict(sysmsg, view="records", operation="delete", key="a" * 32)
        )
        completed.clear()
        client.send_error.side_effect = lambda *_: completed.set()
        websocket_system(hass, client, invalid_delete)
        await asyncio.wait_for(completed.wait(), 3)
        assert client.send_error.call_args.args[1] == "invalid_format"
        assert overview["summary"]["error"] >= 1 and "SECRET" not in repr(overview)
        conn = await query(view="overview")
        assert conn.send_result.call_args.args[1]["summary"]["failures"] == 1
        data = (await query(view="profile", ip="8.8.8.8")).send_result.call_args.args[1]
        assert data["source"]["ip"] == "8.8.8.8"
        assert data["events"][0]["path"] == "/api/config"
        assert "SECRET" not in repr(data)
        assert (await query(view="profile")).send_error.call_args.args[
            1
        ] == "invalid_format"
        assert await integration.async_unload_entry(hass, entry)
        for unsub in cleanup:
            unsub()
        assert PANEL_PATH not in hass.data[DATA_PANELS]
        assert (await query()).send_error.call_args.args[1] == "not_loaded"

    asyncio.run(exercise())


def test_sound_options():
    from unittest.mock import PropertyMock

    import voluptuous as vol

    async def exercise():
        flow = config_flow.VantagePointOptionsFlow()
        entry = SimpleNamespace(
            options={
                "alerts_notify_action": "notify.group",
                "abuseipdb_api_key": "secret",
            }
        )
        with patch.object(
            config_flow.VantagePointOptionsFlow,
            "config_entry",
            new_callable=PropertyMock,
            return_value=entry,
        ):
            form = await flow.async_step_notification_sounds()
            assert form["data_schema"]({})["sound_mode"] == "standard"
            form = await flow.async_step_notification_sounds({"sound_mode": "ios"})
            assert form["step_id"] == "ios_sounds"
            schema = form["data_schema"]
            for key, selector in schema.schema.items():
                if str(key) in ("sound_medium", "sound_high", "sound_critical_level"):
                    assert selector.config["mode"] == "dropdown"
                    assert selector.config["custom_value"]
                    assert "Tink.caf" in selector.config["options"]
            with pytest.raises(vol.Invalid):
                schema({"sound_volume": 101})
            data = schema(
                {
                    "sound_medium": "Tink.caf",
                    "sound_high": "Ping.wav",
                    "sound_critical": True,
                    "sound_volume": 37,
                }
            )
            result = await flow.async_step_ios_sounds(data)
            assert (
                result["data"]["sound_volume"] == 37
                and result["data"]["sound_critical"]
            )
            assert result["data"]["abuseipdb_api_key"] == "secret"
            entry.options = result["data"]
            changed = await flow.async_step_security_alerts(
                {"alerts_notify_action": "notify.new"}
            )
            assert (
                changed["data"]["sound_mode"] == "standard"
                and not changed["data"]["sound_critical"]
            )
            bad = await flow.async_step_ios_sounds({**data, "sound_high": "../invalid"})
            assert bad["errors"]["sound_high"] == "invalid_sound"
            restored = await flow.async_step_notification_sounds({"sound_mode": "ios"})
            saved = restored["data_schema"]({})
            assert saved["sound_high"] == "Ping.wav" and saved["sound_volume"] == 37
            assert saved["sound_action"] == "save"
            form = await flow.async_step_notification_sounds({"sound_mode": "android"})
            assert form["step_id"] == "android_channels"
            android = await flow.async_step_android_channels(
                {"sound_medium": "Home alerts"}
            )
            assert android["data"]["sound_medium"] == "Home alerts"
            assert android["data"]["sound_critical"] is False
            entry.options = android["data"]
            restored = await flow.async_step_notification_sounds({"sound_mode": "ios"})
            assert restored["data_schema"]({})["sound_high"] == "Ping.wav"
            entry.options = {"alerts_notify_entity": "notify.phone"}
            invalid = await flow.async_step_notification_sounds({"sound_mode": "ios"})
            assert invalid["errors"]["base"] == "sound_action_required"

    asyncio.run(exercise())


def test_notification_button(tmp_path):
    from datetime import time

    import voluptuous as vol

    from custom_components.ha_vantage_point.dashboard import websocket_test_notification
    from custom_components.ha_vantage_point.runtime import Runtime
    from custom_components.ha_vantage_point.security_alerts import ALERT_EVENT

    async def exercise():
        hass = HomeAssistant(str(tmp_path))
        notices, phones, events = [], [], []

        async def receive(call):
            phones.append(dict(call.data))

        async def persistent(call):
            notices.append(dict(call.data))

        hass.services.async_register("notify", "group", receive)
        hass.services.async_register("persistent_notification", "create", persistent)
        unsub = hass.bus.async_listen(ALERT_EVENT, lambda event: events.append(event))
        opts = {
            "alerts_enabled": True,
            "alerts_language": "sv",
            "alerts_notify_action": "notify.group",
            "sound_mode": "ios",
            "sound_critical": True,
            "sound_volume": 35,
            "alerts_critical_bypass": True,
        }
        runtime = await Runtime.async_create(hass, opts)
        hass.data[DOMAIN] = runtime
        before = runtime.alerts.snapshot()
        runtime.alerts.local_time = lambda: time(23, 30)
        assert await runtime.async_test_notification("critical") == "quiet"
        assert not notices and not phones
        runtime.alerts.local_time = lambda: time(10, 30)
        runtime.next_test = 0
        message = {
            "type": f"{DOMAIN}/test_notification",
            "id": 4,
            "severity": "critical",
        }
        with pytest.raises(vol.Invalid):
            websocket_test_notification._ws_schema({**message, "severity": "normal"})
        with pytest.raises(vol.Invalid):
            websocket_test_notification._ws_schema(
                {**message, "target": "notify.someone"}
            )
        conn = Mock()
        conn.user = SimpleNamespace(is_admin=False)
        with pytest.raises(Unauthorized):
            websocket_test_notification(hass, conn, message)
        conn.user = SimpleNamespace(is_admin=True)
        done = asyncio.Event()
        conn.send_result.side_effect = lambda *_: done.set()
        websocket_test_notification(hass, conn, message)
        await asyncio.wait_for(done.wait(), 3)
        conn.send_result.assert_called_once_with(4, {"result": "accepted"})
        assert await runtime.async_test_notification("critical") == "wait"
        await hass.async_block_till_done()
        assert len(phones) == len(notices) == 1 and not events
        assert notices[0]["notification_id"].endswith("_test")
        assert "Testnotis" in phones[0]["title"]
        assert phones[0]["data"]["push"]["sound"] == {
            "name": "default",
            "critical": 1,
            "volume": 0.35,
        }
        assert runtime.alerts.snapshot() == before
        assert not runtime.history.path.exists()
        assert await runtime.delivery._send("Real", "Summary", "critical", True) == {
            "persistent": True,
            "notify": True,
        }
        assert phones[-1]["data"]["push"]["sound"] == "default"
        assert notices[-1]["notification_id"] != notices[0]["notification_id"]
        unsub()

    asyncio.run(exercise())


def test_sound_preview_draft(tmp_path):
    from datetime import time
    from unittest.mock import PropertyMock

    from custom_components.ha_vantage_point.runtime import Runtime
    from custom_components.ha_vantage_point.security_alerts import ALERT_EVENT

    async def exercise():
        hass = HomeAssistant(str(tmp_path))
        options = {
            "alerts_enabled": True,
            "alerts_notify_action": "notify.group",
            "sound_mode": "ios",
            "sound_critical": True,
            "sound_volume": 40,
            "sound_critical_level": "Old.wav",
            "alerts_critical_bypass": True,
        }
        runtime = await Runtime.async_create(hass, options)
        hass.data[DOMAIN] = runtime
        phones = []
        events = []

        async def receive(call):
            phones.append(dict(call.data))

        hass.services.async_register("notify", "group", receive)
        unsub = hass.bus.async_listen(ALERT_EVENT, lambda event: events.append(event))
        flow = config_flow.VantagePointOptionsFlow()
        flow.hass = hass
        before = runtime.alerts.snapshot()
        with patch.object(
            config_flow.VantagePointOptionsFlow,
            "config_entry",
            new_callable=PropertyMock,
            return_value=SimpleNamespace(options=options),
        ):
            form = await flow.async_step_notification_sounds({"sound_mode": "ios"})
            assert form["data_schema"]({})["sound_critical_level"] == "Old.wav"
            draft = form["data_schema"](
                {
                    "sound_critical_level": "Suspense.caf",
                    "sound_volume": 25,
                    "sound_action": "critical",
                }
            )
            confirm = await flow.async_step_ios_sounds(draft)
            assert confirm["step_id"] == "confirm_preview"
            assert confirm["description_placeholders"]["filename"] == "Suspense.caf"
            back = await flow.async_step_confirm_preview(confirm["data_schema"]({}))
            assert back["step_id"] == "ios_sounds" and not phones
            await flow.async_step_ios_sounds(draft)
            runtime.alerts.local_time = lambda: time(23, 50)
            blocked = await flow.async_step_confirm_preview({"confirm_send": True})
            assert blocked["errors"]["base"] == "preview_quiet" and not phones
            runtime.next_test = 0
            runtime.alerts.local_time = lambda: time(12, 0)
            sent = await flow.async_step_confirm_preview({"confirm_send": True})
            assert sent["step_id"] == "preview_sent"
            assert len(phones) == 1
            assert phones[0]["data"]["push"]["sound"] == {
                "name": "Suspense.caf",
                "volume": 0.25,
                "critical": 1,
            }
            assert (
                runtime.delivery.sounds.volume == 40
                and options["sound_critical_level"] == "Old.wav"
            )
            assert await runtime.async_test_notification("medium") == "wait"
            await hass.async_block_till_done()
            assert (
                not events
                and before == runtime.alerts.snapshot()
                and not runtime.history.path.exists()
            )
            form = await flow.async_step_ios_sounds()
            data = form["data_schema"]({})
            assert data["sound_action"] == "save" and data["sound_volume"] == 25
            result = await flow.async_step_ios_sounds(data)
            assert result["data"]["sound_critical_level"] == "Suspense.caf"
            assert "sound_action" not in result["data"]
            assert len(phones) == 1
        unsub()

    asyncio.run(exercise())


def test_automation_module(tmp_path):
    import voluptuous as vol
    from homeassistant.components.frontend import DATA_PANELS

    from custom_components.ha_vantage_point.dashboard import (
        PANEL_PATH,
        websocket_automations,
    )

    async def exercise():
        hass = HomeAssistant(str(tmp_path))
        hass.http = SimpleNamespace(async_register_static_paths=AsyncMock())
        hass.config_entries = Mock()
        hass.config_entries.async_forward_entry_setups = AsyncMock()
        hass.config_entries.async_unload_platforms = AsyncMock(return_value=True)
        await integration.async_setup(hass, {})
        cleanup = []
        entry = SimpleNamespace(
            entry_id="test", options={}, async_on_unload=cleanup.append
        )
        hass.states.async_set("automation.on_rule", "on", {"friendly_name": "Hall on"})
        hass.states.async_set(
            "automation.off_rule", "on", {"friendly_name": "Hall off"}
        )
        assert await integration.async_setup_entry(hass, entry)
        assert hass.data[DATA_PANELS][PANEL_PATH].require_admin
        msg = websocket_automations._ws_schema(
            {"id": 8, "type": DOMAIN + "/automation_dashboard", "view": "findings"}
        )
        with pytest.raises(vol.Invalid):
            websocket_automations._ws_schema({**msg, "view": "raw"})
        with pytest.raises(Unauthorized):
            websocket_automations(hass, SimpleNamespace(user=None), msg)

        async def service(call):
            pass

        for action in ("on", "off"):
            ctx = Context()
            hass.services.async_register("light", "turn_" + action, service)
            hass.bus.async_fire(
                "automation_triggered",
                {"entity_id": f"automation.{action}_rule"},
                context=ctx,
            )
            await hass.services.async_call(
                "light",
                "turn_" + action,
                {"entity_id": "light.hall", "sensitive": "PRIVATE"},
                context=ctx,
                blocking=True,
            )
        logging.getLogger("homeassistant.components.automation.on_rule").error(
            "Error while executing automation %s: %s", "automation.on_rule", "PRIVATE"
        )
        await hass.async_block_till_done()
        conn = Mock()
        conn.user = SimpleNamespace(is_admin=True)
        done = asyncio.Event()
        conn.send_result.side_effect = lambda *_: done.set()
        websocket_automations(hass, conn, msg)
        await asyncio.wait_for(done.wait(), 3)
        data = conn.send_result.call_args.args[1]
        assert data["summary"]["starts"] == 2
        assert data["summary"]["conflicts"] == 1
        assert data["summary"]["errors"] == 1
        assert "PRIVATE" not in repr(data)
        from custom_components.ha_vantage_point.dashboard import (
            websocket_review,
            websocket_rule,
        )

        rule = websocket_rule._ws_schema(
            {
                "type": DOMAIN + "/automation_rule",
                "id": 11,
                "entity": "automation.on_rule",
                "feature": "burst",
                "value": 0,
                "duration": 7,
            }
        )
        with pytest.raises(Unauthorized):
            websocket_rule(hass, SimpleNamespace(user=None), rule)
        for invalid in [
            {"entity": "light.hall"},
            {"duration": 365},
            {"feature": "all"},
        ]:
            with pytest.raises(vol.Invalid):
                websocket_rule._ws_schema({**rule, **invalid})
        done.clear()
        websocket_rule(hass, conn, rule)
        await asyncio.wait_for(done.wait(), 3)
        assert conn.send_result.call_args.args[1] == {"changed": 1}
        finding = next(row for row in data["items"] if row["kind"] == "error")
        ack = websocket_review._ws_schema(
            {
                "type": DOMAIN + "/automation_review",
                "id": 9,
                "action": "ack",
                "key": finding["id"],
            }
        )
        with pytest.raises(Unauthorized):
            websocket_review(hass, SimpleNamespace(user=None), ack)
        with pytest.raises(vol.Invalid):
            websocket_review._ws_schema({**ack, "action": "delete_all"})
        done.clear()
        websocket_review(hass, conn, ack)
        await asyncio.wait_for(done.wait(), 3)
        assert conn.send_result.call_args.args[1] == {"changed": 1}
        clear = {**ack, "action": "clear", "key": "automation.on_rule"}
        conn.send_error.side_effect = lambda *_: done.set()
        for invalid in [
            clear,
            {**clear, "confirm": "automation.off_rule"},
            {**clear, "key": "*", "confirm": "*"},
        ]:
            done.clear()
            websocket_review(hass, conn, invalid)
            await asyncio.wait_for(done.wait(), 3)
            assert conn.send_error.call_args.args[1] == "invalid_target"
        path = entry.runtime_data.automations.history.path
        assert b"PRIVATE" not in path.read_bytes()
        assert await integration.async_unload_entry(hass, entry)
        for unsub in cleanup:
            unsub()
        cleanup.clear()
        assert await integration.async_setup_entry(hass, entry)
        data = await entry.runtime_data.automations.flush(msg)
        assert data["summary"]["starts"] == 2
        monitor = entry.runtime_data.automations
        rules = await monitor.flush({**msg, "view": "exceptions"})
        assert rules["items"][0]["feature"] == "burst"
        assert rules["items"][0]["expires"]
        assert monitor.activity.setting_for("automation.on_rule", "burst", 0, 10) == 0
        assert monitor.activity.setting_for("automation.on_rule", "error", 0, 1) == 1
        await monitor.flush(operation=("rule", "automation.on_rule", "error", 0, 1))
        logging.getLogger("homeassistant.components.automation.on_rule").error(
            "Error while executing automation %s: %s", "automation.on_rule", "PRIVATE"
        )
        reviewed = await monitor.flush({**msg, "review": "handled"})
        assert [r["id"] for r in reviewed["items"]] == [finding["id"]]
        assert reviewed["summary"]["errors"] == 1
        assert (await monitor.flush({**msg, "review": "open"}))["total"] == 1
        assert await monitor.flush(operation=("reopen", finding["id"])) == {
            "changed": 1
        }
        assert (await monitor.flush({**msg, "review": "open"}))["total"] == 1
        assert (await monitor.flush({**msg, "review": "ignored"}))["total"] == 1
        await monitor.flush(operation=("rule", "automation.on_rule", "error", -1, 0))
        assert (await monitor.flush({**msg, "review": "open"}))["total"] == 2
        await monitor.flush(operation=("ack", finding["id"]))
        done.clear()
        delete = websocket_review._ws_schema({**ack, "action": "delete"})
        websocket_review(hass, conn, delete)
        await asyncio.wait_for(done.wait(), 3)
        assert conn.send_error.call_args.args[1] == "invalid_target"
        done.clear()
        websocket_review(hass, conn, {**delete, "confirm": finding["id"]})
        await asyncio.wait_for(done.wait(), 3)
        assert conn.send_result.call_args.args[1] == {"changed": 1}
        remaining = await monitor.flush(msg)
        assert remaining["summary"]["starts"] == 2
        assert remaining["summary"]["conflicts"] == 1
        assert remaining["summary"]["errors"] == 0
        done.clear()
        websocket_review(hass, conn, {**clear, "confirm": clear["key"]})
        await asyncio.wait_for(done.wait(), 3)
        assert conn.send_result.call_args.args[1] == {"changed": 2}
        fresh = await monitor.flush({**msg, "view": "inventory"})
        assert fresh["summary"]["conflicts"] == fresh["summary"]["errors"] == 0
        assert fresh["summary"]["starts"] == 1
        assert fresh["items"][0]["entity"] == "automation.off_rule"
        assert fresh["items"][1]["last"] is None
        with sqlite3.connect(path) as db:
            assert db.execute("SELECT COUNT(*) FROM acknowledged").fetchone() == (0,)
        assert await integration.async_unload_entry(hass, entry)
        for unsub in cleanup:
            unsub()
        await integration.async_remove_entry(hass, entry)
        assert not path.exists()

    asyncio.run(exercise())


def test_automation_delivery(tmp_path):
    from datetime import time
    from time import time as timestamp

    from custom_components.ha_vantage_point.runtime import Runtime
    from custom_components.ha_vantage_point.security_alerts import ALERT_EVENT

    async def exercise():
        hass = HomeAssistant(str(tmp_path))
        phones, notices, events = [], [], []

        async def receive(call):
            phones.append(dict(call.data))

        async def persistent(call):
            notices.append(dict(call.data))

        hass.services.async_register("notify", "group", receive)
        hass.services.async_register("persistent_notification", "create", persistent)
        unsub = hass.bus.async_listen(ALERT_EVENT, lambda e: events.append(e))
        opts = {
            "alerts_notify_action": "notify.group",
            "alerts_language": "sv",
            "sound_mode": "ios",
            "sound_critical": True,
            "sound_minimum": "medium",
            "sound_high": "Spell.caf",
            "alerts_critical_bypass": True,
        }
        runtime = await Runtime.async_create(hass, opts)
        assert (
            await runtime.async_test_notification("medium", automation=True)
            == "disabled"
        )
        runtime = await Runtime.async_create(
            hass, {**opts, "auto_notify_enabled": True}
        )
        runtime.auto_alerts.local_time = lambda: time(23, 0)
        assert (
            await runtime.async_test_notification("medium", automation=True) == "quiet"
        )
        runtime.automations.activity.add(
            timestamp(), "automation.private", "error", detail="PRIVATE"
        )
        await runtime.automations.flush()
        await runtime.auto_alerts.run()
        assert not notices and not phones
        runtime.auto_alerts.local_time = lambda: time(8, 0)
        runtime.next_test = 0
        assert (
            await runtime.async_test_notification("high", automation=True) == "accepted"
        )
        assert (
            notices[0]["notification_id"] == "ha_vantage_point_automation_monitor_test"
        )
        await runtime.auto_alerts.run()
        await runtime.auto_alerts.run()
        assert len(phones) == len(notices) == 2
        assert not events
        assert notices[1]["notification_id"] == "ha_vantage_point_automation_monitor"
        assert "Körfel: 1" in phones[1]["message"]
        assert "private" not in repr(phones).lower()
        assert phones[1]["data"] == {"push": {"sound": "Spell.caf"}}
        unsub()

    asyncio.run(exercise())


def test_system_delivery(tmp_path):
    from datetime import time

    from custom_components.ha_vantage_point.runtime import Runtime

    async def exercise():
        hass = HomeAssistant(str(tmp_path))
        hass.config_entries = Mock()
        hass.config_entries.async_entries.return_value = []
        hass.config_entries.flow.async_progress.return_value = []
        notices, phones = [], []

        async def receive(call):
            phones.append(dict(call.data))

        async def persistent(call):
            notices.append(dict(call.data))

        hass.services.async_register("notify", "group", receive)
        hass.services.async_register("persistent_notification", "create", persistent)
        runtime = await Runtime.async_create(
            hass,
            {
                "sys_enabled": True,
                "sys_delay": 0,
                "sys_count": 1,
                "alerts_language": "sv",
                "alerts_notify_action": "notify.group",
                "alerts_persistent": True,
            },
        )
        runtime.sys_alerts.clock = lambda: time(23, 30)
        assert await runtime.sys_alerts.send() == "quiet"
        runtime.monitor.emit(
            logging.LogRecord(
                "homeassistant.components.demo", 40, "", 1, "PRIVATE 429", (), None
            )
        )
        await runtime.async_persist()
        assert not notices and not phones
        runtime.sys_alerts.clock = lambda: time(12, 30)
        await runtime.async_persist()
        await runtime.sys_alerts.task
        assert len(phones) == len(notices) == 1
        assert "ha.demo" in phones[0]["message"] and "PRIVATE" not in repr(phones)
        assert (
            await runtime.async_test_notification("medium", system=True) == "accepted"
        )
        assert "Testnotis" in phones[-1]["message"]
        await runtime.async_close()
        await hass.async_block_till_done()

    asyncio.run(exercise())


def test_cerberus_delivery(tmp_path):
    from datetime import time

    from custom_components.ha_vantage_point.dashboard import (
        websocket_cerberus_review,
        websocket_test_notification,
    )
    from custom_components.ha_vantage_point.runtime import Runtime

    async def exercise():
        hass = HomeAssistant(str(tmp_path))
        phones, notes = [], []

        async def receive(call):
            phones.append(dict(call.data))

        async def note(call):
            notes.append(dict(call.data))

        hass.services.async_register("notify", "group", receive)
        hass.services.async_register("persistent_notification", "create", note)
        runtime = await Runtime.async_create(
            hass,
            {
                "wd_enabled": True,
                "wd_delay": 0,
                "alerts_notify_action": "notify.group",
                "alerts_language": "sv",
                "sound_mode": "ios",
                "sound_critical": True,
                "sound_minimum": "medium",
                "sound_high": "Spell.caf",
                "alerts_critical_bypass": True,
            },
        )
        alerts = runtime.wd_alerts
        alerts.local_time = lambda: time(23, 0)
        assert await runtime.async_test_notification("medium", cerberus=True) == "quiet"
        assert not phones
        alerts.local_time = lambda: time(8, 0)
        runtime.next_test = 0
        assert (
            await runtime.async_test_notification("high", cerberus=True) == "accepted"
        )
        assert "Testnotis från Cerberus" in phones[0]["message"]
        assert notes[0]["notification_id"] == "ha_vantage_point_cerberus_test"
        watch = runtime.cerberus
        with patch(
            "custom_components.ha_vantage_point.cerberus.signals",
            return_value=dict(flags={"system.write": 3}, depth={}, drops={}, failed=0),
        ):
            await watch.check()
            await alerts.task
            assert len(phones) == 2 and "Kritisk" in phones[-1]["message"]
            assert phones[-1]["data"] == {"push": {"sound": "Spell.caf"}}
            await watch.check()
            assert len(phones) == 2
            token = watch.reviews["system.write"]["id"]
            msg = websocket_cerberus_review._ws_schema(
                {
                    "type": DOMAIN + "/cerberus_review",
                    "id": 9,
                    "action": "ack",
                    "code": "system.write",
                    "token": token,
                }
            )
            with pytest.raises(Unauthorized):
                websocket_cerberus_review(hass, SimpleNamespace(user=None), msg)
            await watch.review(msg)
            assert watch.reviews["system.write"]["ack"] == 3
            assert watch.flags["system.write"] == 3
            await watch.review({**msg, "action": "reopen"})
        with patch(
            "custom_components.ha_vantage_point.cerberus.signals",
            return_value=dict(flags={}, depth={}, drops={}, failed=0),
        ):
            await watch.check()
            await alerts.task
            assert "Återställd" in phones[-1]["message"]
        client = Mock()
        client.user = SimpleNamespace(is_admin=True)
        websocket_test_notification(
            hass, client, {"id": 11, "severity": "critical", "cerberus": True}
        )
        await hass.async_block_till_done()
        assert client.send_error.called

    asyncio.run(exercise())


@pytest.mark.parametrize("after_commit", [False, True])
def test_cancelled_automation_flush_drains(tmp_path, after_commit):
    from time import time

    from custom_components.ha_vantage_point.automation_monitor import AutomationMonitor
    from custom_components.ha_vantage_point.monitor import Monitor

    async def exercise():
        hass = HomeAssistant(str(tmp_path))
        auto = AutomationMonitor(hass, Monitor(), {})
        key = "automation.demo"
        hass.states.async_set(key, "on")
        auto.history.notice_kinds = {"error"}
        now = time()
        auto.activity.start(key, "start", now)
        auto.activity.add(now, key, "error")
        entered, release = asyncio.Event(), asyncio.Event()
        executor = hass.async_add_executor_job
        writes = 0

        async def gated(fn, *args):
            nonlocal writes
            if fn == auto.history.write:
                writes += 1
                if writes == 1:
                    if after_commit:
                        result = await executor(fn, *args)
                    entered.set()
                    await release.wait()
                    if after_commit:
                        return result
            return await executor(fn, *args)

        with patch.object(hass, "async_add_executor_job", side_effect=gated):
            first = asyncio.create_task(auto.flush())
            await asyncio.wait_for(entered.wait(), 3)
            first.cancel()
            await asyncio.sleep(0)
            first.cancel()
            await asyncio.sleep(0)
            auto.activity.start(key, "second", time())
            second = asyncio.create_task(auto.flush())
            await asyncio.sleep(0)
            assert auto.lock.locked() and writes == 1 and not second.done()
            release.set()
            with pytest.raises(asyncio.CancelledError):
                await first
            await second
        assert auto.activity.dropped == 0 and not auto.activity.pending
        with sqlite3.connect(auto.history.path) as db:
            assert db.execute("SELECT COUNT(*) FROM activity").fetchone()[0] == 3
            assert db.execute("SELECT SUM(n) FROM daily").fetchone()[0] == 3
            assert db.execute("SELECT COUNT(*) FROM notices").fetchone()[0] == 1
            assert (
                db.execute(
                    "SELECT seconds FROM coverage WHERE entity=?", (key,)
                ).fetchone()[0]
                == 0
            )
        await hass.async_block_till_done()

    asyncio.run(exercise())


def test_executor_cancel_before_write_restores_automation_batch(tmp_path):
    from time import time

    from custom_components.ha_vantage_point.automation_monitor import AutomationMonitor
    from custom_components.ha_vantage_point.monitor import Monitor

    async def exercise():
        hass = HomeAssistant(str(tmp_path))
        auto = AutomationMonitor(hass, Monitor(), {})
        key = "automation.demo"
        hass.states.async_set(key, "on")
        auto.activity.start(key, "first", time())
        batch = list(auto.activity.pending)
        with patch.object(
            hass, "async_add_executor_job", side_effect=asyncio.CancelledError
        ):
            with pytest.raises(asyncio.CancelledError):
                await auto.flush()
        assert list(auto.activity.pending) == batch
        assert key in auto.activity.resets and auto.activity.dropped == 0
        await auto.flush()
        assert auto.healthy and not auto.activity.pending
        with sqlite3.connect(auto.history.path) as db:
            assert db.execute("SELECT COUNT(*) FROM activity").fetchone()[0] == 1
        await hass.async_block_till_done()

    asyncio.run(exercise())


def test_failed_worker_and_final_flush_on_unload(tmp_path):
    from time import time

    async def exercise():
        hass = HomeAssistant(str(tmp_path))
        hass.http = SimpleNamespace(async_register_static_paths=AsyncMock())
        hass.config_entries = Mock()
        hass.config_entries.async_forward_entry_setups = AsyncMock()
        hass.config_entries.async_unload_platforms = AsyncMock(return_value=True)
        await integration.async_setup(hass, {})
        cleanup = []
        entry = SimpleNamespace(
            entry_id="test", options={}, async_on_unload=cleanup.append
        )
        assert await integration.async_setup_entry(hass, entry)
        runtime = entry.runtime_data
        await runtime.intel_task

        async def fail():
            raise RuntimeError("PRIVATE WORKER DATA")

        runtime.intel_task = asyncio.create_task(fail())
        await asyncio.sleep(0)
        runtime.monitor.increment("runs")
        runtime.automations.activity.start("automation.demo", "test", time())
        # Even an unrelated final writer failure must not skip the other writers.
        with patch.object(
            runtime, "_flush_history", side_effect=OSError("PRIVATE PATH")
        ):
            assert await integration.async_unload_entry(hass, entry)
        for callback in cleanup:
            callback()
        assert (
            not runtime.active
            and runtime.automations.closed
            and runtime.cerberus.closed
        )
        assert runtime.monitor not in logging.getLogger().handlers
        assert runtime.close_task.done()
        with sqlite3.connect(runtime.automations.history.path) as db:
            assert db.execute("SELECT COUNT(*) FROM activity").fetchone()[0] == 1
        with sqlite3.connect(runtime.cerberus.history.path) as db:
            assert (
                db.execute(
                    "SELECT kind FROM samples ORDER BY ts DESC LIMIT 1"
                ).fetchone()[0]
                == "stop"
            )
            count = db.execute("SELECT COUNT(*) FROM samples").fetchone()[0]
        await runtime.async_close()
        with sqlite3.connect(runtime.cerberus.history.path) as db:
            assert db.execute("SELECT COUNT(*) FROM samples").fetchone()[0] == count
        await hass.async_block_till_done()

    asyncio.run(exercise())
