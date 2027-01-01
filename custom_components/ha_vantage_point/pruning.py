"""Count automatic retention deletions in the same transaction as the data."""


def record_pruning(db, age, cap):
    db.execute("CREATE TABLE IF NOT EXISTS cerberus_pruning(age INTEGER,cap INTEGER)")
    db.execute(
        "INSERT INTO cerberus_pruning SELECT 0,0 WHERE NOT EXISTS(SELECT 1 FROM cerberus_pruning)"
    )
    if age or cap:
        db.execute("UPDATE cerberus_pruning SET age=age+?,cap=cap+?", (age, cap))
