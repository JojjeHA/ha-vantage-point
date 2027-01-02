"""Private SQLite files and aggregate file allocation metrics."""

import os
import stat


def private_database(path):
    """Create with private permissions; tighten pre-existing databases on write."""
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError:
        if os.name == "posix" and stat.S_IMODE(path.stat().st_mode) != 0o600:
            path.chmod(0o600)
    else:
        os.close(fd)


def allocation(db):
    """SQLite allocation, not logical payload size or free filesystem capacity."""
    page_size = db.execute("PRAGMA page_size").fetchone()[0]
    pages = db.execute("PRAGMA page_count").fetchone()[0]
    reusable = db.execute("PRAGMA freelist_count").fetchone()[0] * page_size
    return {"used_bytes": pages * page_size - reusable, "reusable_bytes": reusable}
