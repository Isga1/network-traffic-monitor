"""Apply startup migrations before the application's single writer starts."""

from contextlib import ExitStack
from typing import TYPE_CHECKING

from .accounting import install_accounting, migration_baseline
from .indexes import install_indexes
from .schema import COMPACT_SCHEMA, COMPACT_VERSION, DEFAULT_VERSION, SCHEMA
from .upgrades import apply_upgrades
from .v15 import create as create_compact_packets

if TYPE_CHECKING:
    from ..db import Database


def _create_schema(connection, version, new_schema):
    if version > COMPACT_VERSION:
        raise RuntimeError("unsupported newer database schema")
    if version == COMPACT_VERSION:
        connection.executescript(COMPACT_SCHEMA)
    elif new_schema == COMPACT_VERSION and version == 0 and not connection.execute(
        "SELECT 1 FROM sqlite_schema WHERE type='table' AND name NOT LIKE 'sqlite_%'"
    ).fetchone():
        # Only a new, empty database may opt into compact storage at startup.
        connection.executescript("BEGIN IMMEDIATE;\n" + COMPACT_SCHEMA)
        create_compact_packets(connection)
        connection.execute(f"PRAGMA user_version={COMPACT_VERSION}")
        connection.commit()
        return COMPACT_VERSION
    else:
        connection.executescript(SCHEMA)
    return version


def _finalize(connection, compact, handoff):
    # The flow FK cascade looks up packets by flow_id alone. Put that
    # column first in the existing index and reuse pages from its old
    # layout. Keep the index and version change atomic on upgrade.
    connection.execute("SAVEPOINT packet_flow_index")
    connection.execute("DROP INDEX IF EXISTS packets_capture_flow")
    if not compact:
        connection.execute("CREATE INDEX IF NOT EXISTS packets_flow_capture ON packets(flow_id,capture_id,packet_id)")
    install_accounting(connection, handoff=handoff)
    if not compact:
        connection.execute(f"PRAGMA user_version = {DEFAULT_VERSION}")
    connection.execute("RELEASE packet_flow_index")
    if handoff is not None:
        connection.commit()
        connection.execute("PRAGMA journal_mode = WAL")


def migrate(database: "Database", *, new_schema: int) -> bool:
    """Return the active packet layout after all startup migrations complete."""
    # Closing a second descriptor can drop SQLite's process-wide POSIX locks.
    # Keep the optional header stream open until the SQLite connection closes.
    with ExitStack() as resources, database.connect() as connection:
        version = connection.execute("PRAGMA user_version").fetchone()[0]
        handoff = None
        if version == COMPACT_VERSION and connection.execute("PRAGMA journal_mode").fetchone()[0] == "delete":
            stream = resources.enter_context(database.path.open("rb"))
            handoff = migration_baseline(connection, stream)
        if handoff is None:
            connection.execute("PRAGMA journal_mode = WAL")

        # Finish the backfills before publishing v14 so that interrupted
        # upgrades can retry using the original version on the next startup.
        version = _create_schema(connection, version, new_schema)
        apply_upgrades(connection, version)
        install_indexes(connection)
        compact = version == COMPACT_VERSION
        _finalize(connection, compact, handoff)
        return compact
