"""Install capacity meters and consume the offline converter's one-time baseline."""

from ..capacity import (
    AGGREGATE_TABLES,
    METADATA_TABLES,
    accounting,
    active_page_bytes,
    offline_counter,
    version,
)


def migration_baseline(connection, stream):
    # Only the offline converter issues a single-use handoff. An extra commit
    # (including REINDEX without DML) makes the file counter mismatch.
    if not connection.execute("SELECT 1 FROM sqlite_schema WHERE type='table' AND name='storage_l2_handoff'").fetchone():
        return None
    with connection:
        connection.execute("BEGIN IMMEDIATE")
        expected = connection.execute("SELECT expected FROM storage_l2_handoff").fetchone()
        if not expected:
            return None
        connection.execute("DELETE FROM storage_l2_handoff")
        if (connection.execute("PRAGMA journal_mode").fetchone()[0] != "delete"
                or connection.execute("PRAGMA auto_vacuum").fetchone()[0]
                or expected[0] != offline_counter(stream)):
            return None
        row = accounting(connection)
        if row["exact"] and row["balance"] is not None and 0 <= row["balance"] <= active_page_bytes(connection):
            return (connection.execute("PRAGMA data_version").fetchone()[0], version(row)[:2])


def install_accounting(connection, *, handoff=None):
    if handoff is not None and any(row[1] == "released_bytes" for row in connection.execute("PRAGMA table_info(storage_l2_deltas)")):
        row = accounting(connection)
        if (row["balance"] is not None and handoff == (
                connection.execute("PRAGMA data_version").fetchone()[0], version(row)[:2])):
            # The converter installed this exact schema, triggers and deltas.
            return
    # Schema migration and process restart invalidate any previous baseline.
    # A revision in the same transaction covers cascading and external DML.
    connection.execute("""
        INSERT INTO storage_l2_ledger(id,schema_version,exact) VALUES (1,-1,0)
        ON CONFLICT(id) DO UPDATE SET used_bytes=NULL,revision=revision+1
    """)
    # One bounded accumulator, updated per isolated cold batch, never per packet.
    # Reset with the baseline so no pre-restart delta is trusted.
    connection.execute("""
        CREATE TABLE IF NOT EXISTS storage_l2_deltas (
            id INTEGER PRIMARY KEY CHECK(id=1),
            revisions INTEGER NOT NULL, net_bytes INTEGER NOT NULL, released_bytes INTEGER NOT NULL DEFAULT 0
        )
    """)
    if not any(row[1] == "released_bytes" for row in connection.execute("PRAGMA table_info(storage_l2_deltas)")):
        connection.execute("ALTER TABLE storage_l2_deltas ADD COLUMN released_bytes INTEGER NOT NULL DEFAULT 0")
    connection.execute("INSERT OR REPLACE INTO storage_l2_deltas VALUES(1,0,0,0)")
    connection.execute("""
        CREATE TABLE IF NOT EXISTS storage_capacity_samples (
            layer TEXT PRIMARY KEY CHECK(layer IN ('l2','l3')), sample TEXT NOT NULL
        )
    """)
    physical = {r[0] for r in connection.execute("SELECT name FROM sqlite_schema WHERE type='table'")}
    for table in METADATA_TABLES + AGGREGATE_TABLES:
        if table not in physical:
            continue
        update = ("revision=revision+1, used_bytes=NULL" if table in METADATA_TABLES
                  else "aggregate_revision=aggregate_revision+1")
        for action in ("INSERT", "DELETE", "UPDATE"):
            connection.execute(f"""
                CREATE TRIGGER IF NOT EXISTS meter_{table}_{action.lower()} AFTER {action} ON {table}
                BEGIN UPDATE storage_l2_ledger SET {update} WHERE id=1; END
            """)
