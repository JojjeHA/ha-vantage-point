# Development

[← HA Vantage Point](../README.md)

Use Python 3.14 in a virtual environment and install Node.js to include dashboard tests. Run the following from the repository root.

```sh
python -m pip install -r requirements-test.txt "homeassistant>=2026.3"
python -m pytest -v
ruff check .
ruff format --check .
```

GitHub Actions runs tests, a Core lifecycle smoke test, Hassfest and HACS validation. The smoke test uses a real event bus and local storage with a stub for platform registration. HACS can inspect the published release or default branch even during branch builds. Check the repository description, topics, issues and license in GitHub as well.

Distributed under the [MIT license](../LICENSE).
