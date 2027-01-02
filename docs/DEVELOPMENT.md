# Development

[← HA Vantage Point](../README.md)

Use Python 3.14 in a virtual environment and install Node.js to include dashboard tests. Run the following from the repository root.

```sh
python -m pip install -r requirements-test.txt "homeassistant>=2026.3"
python -m pytest -v
node tests/test_dashboard.mjs
ruff check .
ruff format --check .
```

GitHub Actions runs tests, a Core lifecycle smoke test, Hassfest and HACS validation. The smoke test uses a real event bus and local storage with a stub for platform registration. HACS can inspect the published release or default branch even during branch builds. Check the repository description, topics, issues and license in GitHub as well.

## Performance tests

Run the following separately from the functional tests. They use synthetic IDs and disposable SQLite databases, not the Home Assistant configuration or Recorder database.

```sh
python tests/benchmark_storage.py
python tests/benchmark_hardening.py --start-cap 100000
python tests/benchmark_hardening.py
python tests/benchmark_hardening.py --starts 1494000 --automations 1000 --start-cap 2000000 --findings 500000 --system 500000
```

The first benchmark verifies that pruning detail rows preserves annual totals. The second benchmark checks configurable retention, chart totals, grouping and access to the last page of findings and System Monitor records. The last scenario needs several hundred MB of temporary disk space and may take a few minutes. Report query and write times together with the platform, hardware, Python and SQLite versions; these are synthetic workloads, not Home Assistant end-to-end response times. On Linux, peak process RSS can be measured with `/usr/bin/time -v`. Live HA memory, queue health and write errors still need observation across normal restarts and longer operation.

Distributed under the [MIT license](../LICENSE).
