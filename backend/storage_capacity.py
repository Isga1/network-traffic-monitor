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


def table_bytes(connection, tables=METADATA_TABLES):
    try:
        return connection.execute(table_size_query(tables), tables).fetchone()[0]
    except sqlite3.OperationalError as error:
        if not dbstat_missing(error):
            raise
        # Some builds omit dbstat. The live pages of the entire main database
        # bound the pages of each layer, including table indexes and overflow.
        return active_page_bytes(connection)


@dataclass(frozen=True, slots=True)
class CapacitySnapshot:
    metadata_bytes: int
    aggregate_bytes: int
    measured_at: float
    l2_ms: float
    l3_ms: float
