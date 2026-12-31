"""Verify what will actually be distributed."""

import json
import struct
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
COMP = ROOT / "custom_components" / "ha_vantage_point"


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def test_metadata():
    manifest = read(COMP / "manifest.json")
    assert manifest["domain"] == COMP.name
    assert manifest["name"] == read(ROOT / "hacs.json")["name"]
    assert manifest["config_flow"] is True
    assert manifest["version"] in (ROOT / "CHANGELOG.md").read_text()
    assert manifest["documentation"].endswith("/JojjeHA/ha-vantage-point")
    assert (COMP / "config_flow.py").is_file()


def test_localizations():
    strings = read(COMP / "strings.json")
    assert strings == read(COMP / "translations/en.json")
    sv = read(COMP / "translations/sv.json")
    keys = strings["entity"]["sensor"].keys()
    assert (
        keys
        == sv["entity"]["sensor"].keys()
        == read(COMP / "icons.json")["entity"]["sensor"].keys()
    )
    assert len(keys) == 20
    for data in (strings, sv):
        assert data["config"]["step"]["user"]["description"]
        assert data["config"]["abort"]["already_configured"]
        assert all(data["entity"]["sensor"][k]["name"] for k in keys)


@pytest.mark.parametrize("filename,size", [("icon.png", 256), ("icon@2x.png", 512)])
def test_brand(filename, size):
    data = (COMP / "brand" / filename).read_bytes()
    assert data.startswith(b"\x89PNG\r\n\x1a\n")
    assert struct.unpack(">II", data[16:24]) == (size, size)
    assert data[25] == 6


def test_workflow():
    flow = yaml.load(
        (ROOT / ".github/workflows/validate.yml").read_text(), Loader=yaml.BaseLoader
    )
    assert {"push", "pull_request", "workflow_dispatch"} <= flow["on"].keys()
    assert {"tests", "hassfest", "hacs"} <= flow["jobs"].keys()


def test_service_fields_localized():
    actions = yaml.safe_load((COMP / "services.yaml").read_text())
    for name in ("strings.json", "translations/en.json", "translations/sv.json"):
        metadata = read(COMP / name)["services"]
        assert metadata.keys() == actions.keys()
        assert (
            metadata["security_history"]["fields"].keys()
            == actions["security_history"]["fields"].keys()
        )


def test_dashboard_assets():
    import shutil
    import subprocess

    assets = COMP / "frontend"
    assert (assets / "panel.css").stat().st_size > 0
    js = assets / "panel.js"
    assert "ha_vantage_point/security_dashboard" in js.read_text()
    assert not any(
        term in js.read_text()
        for term in ("localStorage", "sessionStorage", "https://")
    )
    if shutil.which("node"):
        subprocess.run(
            ["node", "--input-type=module", "--check"],
            input=js.read_bytes(),
            check=True,
        )
        subprocess.run(["node", str(ROOT / "tests/test_dashboard.mjs")], check=True)


def test_sound_flow_translations():
    for path in ["strings.json", "translations/en.json", "translations/sv.json"]:
        data = read(COMP / path)
        steps = data["options"]["step"]
        assert set(steps["ios_sounds"]["data"]) == {
            "sound_medium",
            "sound_high",
            "sound_critical_level",
            "sound_minimum",
            "sound_volume",
            "sound_critical",
            "sound_action",
        }
        assert set(steps["android_channels"]["data"]) == {
            "sound_medium",
            "sound_high",
            "sound_critical_level",
        }
        assert "{sounds_url}" in steps["ios_sounds"]["description"]
        assert "https://" not in json.dumps(steps)
        assert set(data["selector"]["sound_action"]["options"]) == {
            "save",
            "medium",
            "high",
            "critical",
        }
        assert "ios_sounds" in steps["preview_sent"]["menu_options"]
        assert all(
            "preview_" + status in data["options"]["error"]
            for status in ("quiet", "wait", "failed", "disabled", "no_target")
        )
