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
    assert f'VERSION = "{manifest["version"]}"' in (COMP / "const.py").read_text()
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
    assert len(keys) == 34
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


def test_release_documentation():
    """Catch missing release assets and mismatched changelog entries."""
    version = read(COMP / "manifest.json")["version"]
    notes = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8").splitlines()
    assert notes.count(f"## {version}") == 1
    assert (ROOT / "LICENSE").is_file()
    assert (ROOT / "docs" / "ROADMAP.md").is_file()
    for path in ("frontend/panel.css", "frontend/panel.js", "brand/icon.png"):
        assert (COMP / path).is_file()
    for path in ("strings.json", "translations/en.json", "translations/sv.json"):
        setup = read(COMP / path)["config"]["step"]["user"]["description"]
        assert "90" in setup and "100000" in setup.replace(",", "").replace(" ", "")


def test_options_translation_keys():
    """Compare every options form and selector with the source language."""

    def paths(value):
        if not isinstance(value, dict):
            return {()}
        return {(key, *tail) for key, child in value.items() for tail in paths(child)}

    expected = paths(read(COMP / "strings.json"))
    for lang in ("sv", "en"):
        assert paths(read(COMP / "translations" / f"{lang}.json")) == expected


def test_documentation_links():
    """Ensure repo-local docs and section links survive a documentation move."""
    import re

    for page in [
        ROOT / "README.md",
        ROOT / "CHANGELOG.md",
        *(ROOT / "docs").glob("*.md"),
    ]:
        body = page.read_text(encoding="utf-8")
        assert body.count("```") % 2 == 0
        for link in re.findall(r"\]\(([^)]+)\)", body):
            if link.startswith(("https://", "http://")):
                continue
            name, _, anchor = link.partition("#")
            target = (page.parent / name).resolve() if name else page
            assert target.is_relative_to(ROOT) and target.is_file(), (page, link)
            if anchor:
                headings = re.findall(
                    r"^#+ (.+)$", target.read_text(encoding="utf-8"), re.M
                )
                assert anchor in {
                    re.sub(r"[^\w -]", "", h.lower()).replace(" ", "-")
                    for h in headings
                }, (page, link)
