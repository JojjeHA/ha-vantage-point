"""Reproduce synthetic large-history tests in disposable databases."""

import argparse
import sqlite3
import sys
from contextlib import closing
from importlib import import_module
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter
from types import ModuleType

NOW = 1800000123.0
DAY = 86400
BATCH = 4096


def measure(label, operation):
    start = perf_counter()
    result = operation()
    print(f"{label}: {perf_counter() - start:.3f}s", flush=True)
    return result


def integrity(path):
    with closing(sqlite3.connect(path)) as db:
        assert db.execute("PRAGMA quick_check").fetchone() == ("ok",)
    print(f"{path.name}: {path.stat().st_size / 1e6:.2f} MB", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--starts", type=int, default=400000)
    parser.add_argument("--start-cap", type=int, default=500000)
    parser.add_argument("--automations", type=int, default=241)
    parser.add_argument("--findings", type=int, default=50000)
    parser.add_argument("--system", type=int, default=50000)
    args = parser.parse_args()
    if not (
        0 <= args.starts <= 2_000_000
        and 10_000 <= args.start_cap <= 2_000_000
        and 1 <= args.automations <= 10_000
        and 0 <= args.findings <= 500_000
        and 0 <= args.system <= 500_000
    ):
        parser.error("Choose counts within supported storage limits")
    pkg = ModuleType("hardening_bench")
    pkg.__path__ = [
        str(Path(__file__).resolve().parents[1] / "custom_components/ha_vantage_point")
    ]
    sys.modules[pkg.__name__] = pkg
    auto = import_module("hardening_bench.automation_data")
    system = import_module("hardening_bench.system_monitor")
    keys = [f"automation.load_{i}" for i in range(args.automations)]
    enabled = set(keys)
    inventory = {key: (key, "on") for key in keys}

    with TemporaryDirectory() as folder:
        root = Path(folder)
        path = root / auto.DB_NAME
        history = auto.AutomationHistory(
            path, {"automation_rows": args.start_cap, "findings_rows": 500000}
        )
        if args.starts:
            started = perf_counter()
            for base in range(0, args.starts, BATCH):
                rows = [
                    (
                        f"s{i:031x}",
                        NOW - (args.starts - i) * 90 * DAY / args.starts,
                        keys[i % len(keys)],
                        "start",
                        None,
                        None,
                        None,
                    )
                    for i in range(base, min(base + BATCH, args.starts))
                ]
                history.write(rows, enabled, set(), rows[-1][1])
            print(
                f"{args.starts:,} starts written in {perf_counter() - started:.3f}s",
                flush=True,
            )
            with closing(sqlite3.connect(path)) as db:
                raw = db.execute("SELECT COUNT(*) FROM activity").fetchone()[0]
                assert raw == min(args.starts, args.start_cap)
                assert (
                    db.execute("SELECT SUM(n) FROM daily").fetchone()[0] == args.starts
                )
            for days in (1, 7, 30, 90, 365):
                report = measure(
                    f"Starts, {days} days",
                    lambda: history.report(
                        inventory, {"view": "activity", "days": days}, NOW
                    ),
                )
                assert report["summary"]["starts"] == sum(
                    b["starts"] for b in report["trend"]["buckets"]
                )
                if days == 365:
                    assert report["summary"]["starts"] == args.starts
            integrity(path)

        if args.findings:
            path = root / "benchmark_findings.db"
            history = auto.AutomationHistory(path, {"findings_rows": 500000})
            for base in range(0, args.findings, BATCH):
                rows = [
                    (
                        f"{i:032x}",
                        NOW - (args.findings - i) * 10,
                        keys[i % len(keys)],
                        "conflict",
                        keys[(i // len(keys) + i) % len(keys)],
                        "switch.bench",
                        "on → off · 1.0 s",
                    )
                    for i in range(base, min(base + BATCH, args.findings))
                ]
                history.write(rows, enabled, set(), rows[-1][1])
            overview = measure(
                f"{args.findings:,} findings overview",
                lambda: history.report(
                    inventory, {"view": "activity", "days": 90}, NOW
                ),
            )
            assert overview["summary"]["conflicts"] == args.findings
            result = measure(
                "Grouped findings",
                lambda: history.report(
                    inventory,
                    {
                        "view": "findings",
                        "days": 90,
                        "grouped": True,
                        "review": "open",
                        "compact": True,
                    },
                    NOW,
                ),
            )
            assert 0 < result["total"] <= args.findings
            last_page = (args.findings - 1) // 25
            result = measure(
                "Last raw findings page",
                lambda: history.report(
                    inventory,
                    {
                        "view": "findings",
                        "days": 90,
                        "grouped": False,
                        "review": "open",
                        "compact": True,
                        "page": last_page,
                    },
                    NOW,
                ),
            )
            assert result["total"] == args.findings and result["page"] == last_page
            assert len(result["items"]) == (args.findings - 1) % 25 + 1
            integrity(path)

        if args.system:
            history = system.SystemHistory(
                root / system.DB_NAME, {"system_rows": 500000}
            )
            for base in range(0, args.system, BATCH):
                rows = [
                    (
                        f"{i:032x}",
                        NOW - (args.system - i) * 10,
                        "error",
                        f"ha.domain_{i % 100}",
                        "other",
                    )
                    for i in range(base, min(base + BATCH, args.system))
                ]
                history.sync(rows, {}, rows[-1][1])
            result = measure(
                f"{args.system:,} system overview",
                lambda: history.sync([], {}, NOW, {"view": "overview", "days": 90}),
            )
            assert result["summary"]["error"] == args.system
            last_page = (args.system - 1) // 25
            result = measure(
                "Last system records page",
                lambda: history.sync(
                    [],
                    {},
                    NOW,
                    {"view": "records", "days": 90, "compact": True, "page": last_page},
                ),
            )
            assert result["total"] == args.system and result["page"] == last_page
            assert len(result["items"]) == (args.system - 1) % 25 + 1
            integrity(history.path)


if __name__ == "__main__":
    main()
