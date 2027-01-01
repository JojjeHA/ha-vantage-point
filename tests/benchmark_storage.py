"""Run manually with python tests/benchmark_storage.py. Uses a disposable directory."""

import sqlite3
import sys
from importlib import import_module
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter
from types import ModuleType


def main():
    pkg = ModuleType("storage_bench")
    pkg.__path__ = [
        str(Path(__file__).resolve().parents[1] / "custom_components/ha_vantage_point")
    ]
    sys.modules[pkg.__name__] = pkg
    mod = import_module("storage_bench.automation_data")
    now = 1800000000
    entities = {f"automation.load_{i}": (str(i), "on") for i in range(241)}
    keys = list(entities)
    with TemporaryDirectory() as folder:
        path = Path(folder) / mod.DB_NAME
        history = mod.AutomationHistory(path, {"automation_rows": 500000})
        history.write(
            [("error", now - 80 * 86400, keys[0], "error", None, None, None)],
            set(),
            set(),
            now - 80 * 86400,
        )
        start = perf_counter()
        for base in range(0, 500000, 4000):
            rows = [
                (
                    f"{i:032x}",
                    now - (499999 - i) * 12,
                    keys[i % 241],
                    "start",
                    None,
                    None,
                    None,
                )
                for i in range(base, base + 4000)
            ]
            history.write(rows, set(keys), set(), rows[-1][1])
        print(
            f"500000 starts + 1 finding: {perf_counter() - start:.3f}s, {path.stat().st_size / 1e6:.1f} MB"
        )
        for period in (1, 7, 30, 90, 365):
            start = perf_counter()
            result = history.report(entities, {"view": "activity", "days": period}, now)
            assert result["summary"]["starts"] == min(500000, period * 7200 + 1)
            assert (
                sum(b["starts"] for b in result["trend"]["buckets"])
                == result["summary"]["starts"]
            )
            print(f"{period} days: {perf_counter() - start:.3f}s")
        history = mod.AutomationHistory(path)
        start = perf_counter()
        history.write([], set(keys), set(), now)
        print(f"Prune 400000 rows: {perf_counter() - start:.3f}s")
        with sqlite3.connect(path) as db:
            assert db.execute("SELECT COUNT(*) FROM activity").fetchone() == (100001,)
            assert db.execute("PRAGMA quick_check").fetchone() == ("ok",)
        result = history.report(entities, {"view": "activity", "days": 365}, now)
        assert (
            result["summary"]["starts"] == 500000 and result["summary"]["errors"] == 1
        )


if __name__ == "__main__":
    main()
