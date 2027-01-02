"""Count automatic retention deletions in the same transaction as the data."""


def record_pruning(db, age, cap):
    db.execute("CREATE TABLE IF NOT EXISTS cerberus_pruning(age INTEGER,cap INTEGER)")
    db.execute(
        "INSERT INTO cerberus_pruning SELECT 0,0 WHERE NOT EXISTS(SELECT 1 FROM cerberus_pruning)"
    )
    if age or cap:
        db.execute("UPDATE cerberus_pruning SET age=age+?,cap=cap+?", (age, cap))


CAPS = {
    "security": 50000,
    "automation": 100000,
    "findings": 50000,
    "system": 50000,
    "cerberus": 140000,
}
MAX_ROWS = {module: 2_000_000 if module == "automation" else 500_000 for module in CAPS}
PAGE_SIZE = 25
MAX_PAGE = (MAX_ROWS["system"] - 1) // PAGE_SIZE

FIELDS = {"minimum_history_days": (14, 7, 90)}
for module, default in CAPS.items():
    FIELDS[f"{module}_days"] = (90, 7, 90)
    FIELDS[f"{module}_rows"] = (default, 10000, MAX_ROWS[module])


def storage(options, module, fallback=None):
    """Return configured days and row limit, including pre-upgrade defaults."""
    opts = options or {}
    return (
        int(opts.get(module + "_days", 90)),
        int(
            opts.get(
                module + "_rows", fallback if fallback is not None else CAPS[module]
            )
        ),
    )
