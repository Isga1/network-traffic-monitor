import sqlite3

import pytest

from backend.storage.db import Database
from backend.storage.migrations import SCHEMA


def test_interrupted_upgrade_retries_backfills_before_publishing_version(tmp_path):
    db = Database(tmp_path / "legacy.sqlite3")
    with db.connect() as c:
        c.executescript(SCHEMA)
        c.executescript("""
            PRAGMA user_version = 4;
            INSERT INTO captures(id, import_id, filename, file_size, created_at, status, alert_count)
            VALUES ('a', 'b', 'a.pcap', 60, 100, 'completed', 1);
            INSERT INTO traffic_buckets VALUES ('a', 123, 'outbound', 1, 60);
            CREATE TRIGGER interrupt_upgrade BEFORE INSERT ON storage_l2_ledger
            BEGIN SELECT RAISE(ABORT, 'interrupted'); END;
        """)
    with pytest.raises(sqlite3.IntegrityError, match="interrupted"):
        db.initialize()
    with db.connect() as c:
        assert c.execute("PRAGMA user_version").fetchone()[0] == 4
        c.execute("DROP TRIGGER interrupt_upgrade")

    for _ in range(2):
        db.initialize(new_schema=15)
        assert not db.compact
        with db.read() as c:
            assert c.execute("PRAGMA user_version").fetchone()[0] == 14
            assert c.execute("SELECT protected_until FROM captures").fetchone()[0] == 86500
            rows = c.execute("""
                SELECT interval_seconds, bucket_start, packet_count, byte_count
                FROM traffic_rollups ORDER BY interval_seconds
            """)
            assert [tuple(row) for row in rows] == [(60, 120, 1, 60), (3600, 0, 1, 60)]
            assert not c.execute("PRAGMA foreign_key_check").fetchall()


def test_unversioned_nonempty_database_keeps_standard_packets(tmp_path):
    db = Database(tmp_path / "existing.sqlite3")
    with db.connect() as c:
        c.execute("CREATE TABLE existing(id INTEGER PRIMARY KEY)")
    db.initialize(new_schema=15)
    with db.read() as c:
        assert c.execute("PRAGMA user_version").fetchone()[0] == 14
        assert c.execute("SELECT type FROM sqlite_schema WHERE name='packets'").fetchone()[0] == "table"


def test_newer_database_rejected_before_creating_tables(tmp_path):
    db = Database(tmp_path / "future.sqlite3")
    with db.connect() as c:
        c.execute("PRAGMA user_version = 16")
    with pytest.raises(RuntimeError, match="unsupported newer database schema"):
        db.initialize()
    with db.read() as c:
        assert c.execute("PRAGMA user_version").fetchone()[0] == 16
        assert not c.execute("SELECT 1 FROM sqlite_schema").fetchone()
