"""SQLite allocation accounting for the metadata and aggregate layers."""

import json
import sqlite3
import sys
import time
from contextlib import contextmanager
from dataclasses import asdict, dataclass

from ..core.analyzer import AnalysisError


METADATA_TABLES = ("packets", "flows", "packet_keys", "packet_codes", "packet_data")
AGGREGATE_TABLES = (
    "traffic_buckets", "traffic_rollups", "monitor_buckets", "monitor_summary_samples", "alerts", "capture_insights",
    "detection_features", "detection_events", "detection_hits", "detection_evaluations", "detection_policy_states",
)


def _page_state(connection):
    # Read the page counters from the same snapshot, including WAL changes
    # and allocations in the caller's current write transaction.
    return connection.execute("""
        SELECT (page_count-freelist_count)*page_size,page_count*page_size
        FROM pragma_page_count,pragma_freelist_count,pragma_page_size
    """).fetchone()


def active_page_bytes(connection):
    return _page_state(connection)[0]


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


def offline_counter(stream):
    """SQLite rollback-journal header with a valid in-header page count."""
    header = stream.read(100)
    if (len(header) != 100 or header[:16] != b"SQLite format 3\0"
            or header[18:20] != b"\x01\x01" or header[24:28] != header[92:96]):
        return None
    counter = int.from_bytes(header[24:28], "big")
    return counter if 0 < counter < 0xffffffff else None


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


def accounting(connection):
    return connection.execute("""
        SELECT revision,aggregate_revision,exact,measured_at,
               (SELECT schema_version FROM pragma_schema_version) AS ddl,
               CASE WHEN schema_version=(SELECT schema_version FROM pragma_schema_version)
                    THEN used_bytes END AS balance
        FROM storage_l2_ledger WHERE id=1
    """).fetchone()


def calibration_mark(connection, row):
    # Unmetered DML, REINDEX and external invalidations advance revision but
    # never covered. A later metered write cannot conceal an earlier gap.
    covered, delta = connection.execute(
        "SELECT revisions,net_bytes FROM storage_l2_deltas WHERE id=1"
    ).fetchone()
    return (row["ddl"], row["revision"] - covered), delta


def ledger_bytes(connection):
    return accounting(connection)["balance"]


def version(row):
    return row["ddl"], row["revision"], row["aggregate_revision"]


def set_balance(connection, used, exact, measured_at):
    connection.execute("""
        UPDATE storage_l2_ledger SET used_bytes=?,schema_version=(SELECT schema_version FROM pragma_schema_version),
            exact=?,measured_at=? WHERE id=1
    """, (used, int(exact), measured_at))


class MetadataPressure(AnalysisError):
    def __init__(self, growth):
        super().__init__("METADATA_QUOTA_EXCEEDED", "逐包元数据容量不足，请调整配额或清理历史数据后重试")
        self.growth = growth


@contextmanager
def capacity_phase(phases, name):
    started = time.monotonic()
    try:
        yield
    finally:
        elapsed = time.monotonic() - started
        phases[name] = phases.get(name, 0) + elapsed
        phases["capacity"] = phases.get("capacity", 0) + elapsed


class CalibrationRequired(AnalysisError):
    def __init__(self):
        super().__init__("METADATA_CALIBRATION_REQUIRED", "L2 页数需要重新核算，已停止发布")


# Python 3.10 registers None as a callback, denying subsequent SQL on the
# shared writer. Restore normal access only after leaving the metered section.
def _normal_access(*_args):
    return sqlite3.SQLITE_OK


_DEFAULT_AUTHORIZER = None if sys.version_info >= (3, 11) else _normal_access


def _isolated_write(action, arg, _column, db, source):
    # No other main B-tree may allocate OR release space between the counters.
    # Allow only the fixed-size, single-row invalidation triggers on the ledger.
    if db == "main" and action in (sqlite3.SQLITE_INSERT, sqlite3.SQLITE_UPDATE, sqlite3.SQLITE_DELETE):
        if arg not in METADATA_TABLES and not (
            arg == "storage_l2_ledger" and action == sqlite3.SQLITE_UPDATE
            and source in _METERS
        ):
            return sqlite3.SQLITE_DENY
    return sqlite3.SQLITE_OK


_METERS = {f"meter_{t}_{action}" for t in METADATA_TABLES for action in ("insert", "delete", "update")}


@dataclass(slots=True)
class Allocation:
    growth: int | None = None


@contextmanager
def metadata_write(connection, quota=None, phases=None):
    """Isolate all L2 allocation changes in one main-database write transaction."""
    if not connection.in_transaction:
        raise RuntimeError("L2 accounting requires a write transaction")
    if phases is None:
        phases = {}
    with capacity_phase(phases, "capacity_page_count"):
        row = accounting(connection)
        used = row["balance"]
        before, file_before = _page_state(connection)
        auto_vacuum = connection.execute("PRAGMA main.auto_vacuum").fetchone()[0]
    allocation = Allocation()
    connection.set_authorizer(_isolated_write)
    try:
        yield allocation
    finally:
        connection.set_authorizer(_DEFAULT_AUTHORIZER)
    with capacity_phase(phases, "capacity_transaction_check"):
        after, file_after = _page_state(connection)
        growth = after - before
        # auto_vacuum can release pointer-map pages unrelated to L2. The
        # whole active database remains a conservative fallback in that case.
        # SQLite skips one lock-byte page when a file grows past 1 GiB.
        # Never certify an exact count based on a delta crossing that page.
        crossed = file_before <= 1 << 30 < file_after
        if not auto_vacuum and not crossed:
            connection.execute("""
                UPDATE storage_l2_deltas SET
                    revisions=revisions+((SELECT revision FROM storage_l2_ledger WHERE id=1)-?),
                    net_bytes=net_bytes+?, released_bytes=released_bytes+? WHERE id=1
            """, (row["revision"], growth, max(0, -growth)))
        if used is None or auto_vacuum:
            if quota is not None and after > quota:
                raise CalibrationRequired()
            connection.execute("UPDATE storage_l2_ledger SET used_bytes=NULL WHERE id=1")
            return
        balance = used + growth
        if balance < 0 or (row["exact"] and balance > after):
            raise CalibrationRequired()
        balance = min(after, balance)
        if quota is not None and balance > quota:
            raise MetadataPressure(growth)
        set_balance(connection, balance, row["exact"] and not crossed, time.time())
        if row["exact"] and not crossed:
            allocation.growth = growth


def confirm_publication(connection, quota, phases=None):
    """Catch unexpected L2 side effects in subsequent business writes."""
    with capacity_phase(phases if phases is not None else {}, "capacity_transaction_check"):
        balance = ledger_bytes(connection)
        if (active_page_bytes(connection) if balance is None else balance) > quota:
            raise CalibrationRequired()


@dataclass(frozen=True, slots=True)
class CapacitySample:
    """Display-only sample. Never consulted by quota admission or recovery."""
    used: int
    measured_at: float
    elapsed_ms: float
    version: tuple
    exact: bool
    metadata_at: float | None = None
    flow_bytes: int | None = None
    spans: dict | None = None
    flow_basis: list | None = None

    def save(self, connection, layer):
        connection.execute("""
            INSERT INTO storage_capacity_samples VALUES (?,?)
            ON CONFLICT(layer) DO UPDATE SET sample=excluded.sample
        """, (layer, json.dumps(asdict(self))))

    @classmethod
    def load(cls, raw):
        data = json.loads(raw)
        data["version"] = tuple(data["version"])
        sample = cls(**data)
        if len(sample.version) != 3 or not isinstance(sample.used, int) or sample.used < 0:
            raise ValueError("Invalid capacity sample")
        return sample


@dataclass(slots=True)
class LayerRefresh:
    sample: CapacitySample | None = None
    due: float = 0
    retry_at: float = 0
    failures: int = 0
    attempted: float | None = None
    error: dict | None = None
    refreshing: bool = False

    def stale(self, layer, token):
        if not self.due or not self.sample or self.error:
            return True
        previous = self.sample.version
        if layer == "l2":
            return previous[:2] != token[:2]
        if not self.sample.exact:
            return previous != token
        return (previous[0], previous[2]) != (token[0], token[2])
