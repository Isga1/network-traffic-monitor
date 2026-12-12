"""SQLite allocation accounting for the metadata and aggregate layers."""

import sqlite3
from dataclasses import dataclass


METADATA_TABLES = ("packets", "flows")
AGGREGATE_TABLES = (
    "traffic_buckets", "traffic_rollups", "monitor_buckets", "alerts", "capture_insights",
)


def active_page_bytes(connection):
    # Read the page counters from the same snapshot, including WAL changes
    # and allocations in the caller's current write transaction.
    return connection.execute("""
        SELECT (page_count-freelist_count)*page_size
        FROM pragma_page_count,pragma_freelist_count,pragma_page_size
    """).fetchone()[0]


def dbstat_missing(error):
    return isinstance(error, sqlite3.OperationalError) and str(error) == "no such table: dbstat"


def table_size_query(tables):
    placeholders = ",".join("?" for _ in tables)
    # Keep the schema rows outermost so SQLite can constrain dbstat by name.
    # Each table and index is visited once, including its overflow pages.
    return f"""
        SELECT COALESCE(SUM(stat.pgsize),0)
        FROM main.sqlite_schema AS objects CROSS JOIN dbstat('main',1) AS stat
        WHERE objects.tbl_name IN ({placeholders}) AND objects.rootpage>0
        AND stat.name=objects.name
    """


def measure_tables(connection, tables):
    try:
        return connection.execute(table_size_query(tables), tables).fetchone()[0], True
    except sqlite3.OperationalError as error:
        if not dbstat_missing(error):
            raise
        # Some builds omit dbstat. The live pages of the entire main database
        # bound the pages of each layer, including table indexes and overflow.
        return active_page_bytes(connection), False


def table_bytes(connection, tables=METADATA_TABLES):
    return measure_tables(connection, tables)[0]


def install_accounting(connection):
    # Schema migration and process restart invalidate any previous baseline.
    # A revision in the same transaction covers cascading and external DML.
    connection.execute("""
        INSERT INTO storage_l2_ledger(id,schema_version,exact) VALUES (1,-1,0)
        ON CONFLICT(id) DO UPDATE SET used_bytes=NULL,revision=revision+1
    """)
    for table in METADATA_TABLES + AGGREGATE_TABLES:
        update = ("revision=revision+1, used_bytes=NULL" if table in METADATA_TABLES
                  else "aggregate_revision=aggregate_revision+1")
        for action in ("INSERT", "DELETE", "UPDATE"):
            connection.execute(f"""
                CREATE TRIGGER IF NOT EXISTS meter_{table}_{action.lower()} AFTER {action} ON {table}
                BEGIN UPDATE storage_l2_ledger SET {update} WHERE id=1; END
            """)


def accounting(connection):
    return connection.execute("""
        SELECT revision,aggregate_revision,exact,measured_at,
               (SELECT schema_version FROM pragma_schema_version) AS ddl,
               CASE WHEN schema_version=(SELECT schema_version FROM pragma_schema_version)
                    THEN used_bytes END AS balance
        FROM storage_l2_ledger WHERE id=1
    """).fetchone()


def ledger_bytes(connection):
    return accounting(connection)["balance"]


def version(row):
    return row["ddl"], row["revision"], row["aggregate_revision"]


def set_balance(connection, used, exact, measured_at):
    connection.execute("""
        UPDATE storage_l2_ledger SET used_bytes=?,schema_version=(SELECT schema_version FROM pragma_schema_version),
            exact=?,measured_at=? WHERE id=1
    """, (used, int(exact), measured_at))


@dataclass(frozen=True, slots=True)
class CapacitySnapshot:
    metadata_bytes: int
    aggregate_bytes: int
    measured_at: float
    l2_ms: float
    l3_ms: float
    version: tuple
    metadata_at: float
    exact: bool
