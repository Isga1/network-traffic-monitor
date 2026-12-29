from contextlib import closing
import os
import sqlite3

import pytest
from fastapi.testclient import TestClient

from backend.storage.compact import migrate_copy
from backend.main import create_app
from backend.storage.capacity import table_bytes, ledger_bytes
from conftest import import_file
from support import session


def test_compact_migration_and_restart(settings, tmp_path, baseline):
    with TestClient(create_app(settings)) as client:
        job, ids = session(client, tmp_path)
        root = "/api/v1/analysis/monitors/"+job
        urls = [root+"/flows",root+"/packets?protocol=tcp&port=443&sort=frame_length&order=desc",
                root+"/insights", root+"/insights?temporary_local_ips=10.0.0.2&direction=outbound",
                root+"/packets?start=1970-01-01T00:01:40.9Z"]
        expected = [client.get(url).json() for url in urls]
        path = client.app.state.database.path
        available = client.app.state.storage.dbstat_available
    with closing(sqlite3.connect(path)) as c:
        c.execute("PRAGMA foreign_keys=ON")
        if not available:
            with pytest.raises(sqlite3.OperationalError):
                migrate_copy(c)
            assert c.execute("PRAGMA user_version").fetchone()[0] == 14
            return
        policy = c.execute("SELECT configuration FROM storage_policy").fetchone()[0]
        with c:
            c.execute("UPDATE storage_policy SET configuration=json_set(configuration,'$.metadata_quota_bytes',1)")
        with pytest.raises(ValueError):
            migrate_copy(c)
        with c:
            c.execute("UPDATE storage_policy SET configuration=?", (policy,))
        assert c.execute("SELECT count(*) FROM packets").fetchone()[0] == 4
        assert c.execute("PRAGMA user_version").fetchone()[0] == 14
        assert migrate_copy(c)["rows"] == 4
        assert "packet_keys" in str(c.execute("EXPLAIN QUERY PLAN SELECT * FROM packets WHERE capture_id=?", (ids[0],)).fetchall())
    with TestClient(create_app(settings)) as client:
        db = client.app.state.database
        assert db.compact
        client.app.state.storage._balance('maintenance')
        for url,reference in zip(urls,expected):
            assert client.get(url).json() == reference
        assert client.post(root+"/ips/query", json={"view":"endpoints"}).json()["window_packets"] == 4
        capture = import_file(client, baseline)["capture_id"]
        prefix = "/api/v1/captures/"+capture
        assert client.get(prefix+"/packets?sort=frame_length&order=desc").json()["total"] == 1379
        with db.read() as c:
            assert ledger_bytes(c) == table_bytes(c)
            assert c.execute("SELECT COUNT(*) FROM packet_codes").fetchone()[0] > 0
            assert not c.execute("PRAGMA foreign_key_check").fetchall()
        assert client.delete(prefix+"/raw").status_code in (200,204)
        with db.read() as c:
            assert c.execute("SELECT COUNT(*) FROM packet_data").fetchone()[0] == 4
            assert ledger_bytes(c) == table_bytes(c)


def test_compact_bounded_dictionary_keeps_literal_addresses_and_non_ip(tmp_path):
    from backend.storage.compact import add_codes, create, encode, FIELDS
    from backend.storage.db import SCHEMA

    with closing(sqlite3.connect(tmp_path / "fields.db")) as c:
        c.executescript(SCHEMA)
        c.execute("ALTER TABLE packets ADD COLUMN tcp_flags INTEGER")
        c.execute("ALTER TABLE packets RENAME TO original")
        c.execute("DROP INDEX packets_capture_time")
        create(c)
        c.execute("INSERT INTO packet_keys VALUES(1,'cid',NULL)")
        for i, (display, ip) in enumerate([
            ("Ethernet", None), ("named endpoint", "2001:db8::1"), ("001", "001"),
            *((f"2001:db8::{n:x}", f"2001:db8::{n:x}") for n in range(2, 600)),
        ]):
            c.execute("""INSERT INTO original VALUES
                ('cid',?,100,?,64,64,?,'广播','001','eth:ip',?,?,NULL,NULL,NULL,NULL,'unknown',NULL,NULL)""",
                (i + 1, 999999999 - i, display, "完整信息 #" + str(i), ip))
        add_codes(c, "original", 1024**2)
        assert c.execute("SELECT COUNT(*) FROM packet_codes").fetchone()[0] == 512
        values = ",".join(map(encode, FIELDS))
        c.execute(f"INSERT INTO packet_data SELECT 1,{values} FROM original p")
        for order in ("packet_id", "time_nanoseconds", "source_ip,packet_id"):
            assert c.execute("SELECT * FROM packets ORDER BY " + order).fetchall() == c.execute(
                "SELECT * FROM original ORDER BY " + order).fetchall()


@pytest.mark.skipif(os.getenv("RUN_LIVE_CAPTURE_TESTS") != "1", reason="Native dumpcap acceptance")
@pytest.mark.parametrize("rotation", ["size", "duration"])
def test_compact_live_rotation(tmp_path, tshark, rotation):
    from support import run_native_rotation
    from backend.storage.db import Database
    from backend.storage.storage import StoragePolicy

    db = Database(tmp_path / "native" / "monitor.sqlite3")
    db.initialize()
    with db.connect() as c:
        if not c.execute("SELECT sqlite_compileoption_used('ENABLE_DBSTAT_VTAB')").fetchone()[0]:
            pytest.skip("offline migration requires dbstat")
        c.execute("INSERT INTO storage_policy VALUES (1,?,0)", (StoragePolicy().model_dump_json(),))
        c.commit()
        migrate_copy(c)
    def establish_baseline(client):
        # Startup invalidates the offline ledger. Small captures may finish
        # using the conservative database upper bound before async calibration.
        balance = client.app.state.storage._balance("maintenance")
        with db.read() as c:
            assert balance == table_bytes(c)

    run_native_rotation(tmp_path, tshark, rotation, before_capture=establish_baseline)
    with db.read() as c:
        assert ledger_bytes(c) == table_bytes(c)
        assert c.execute("SELECT COUNT(*) FROM packet_data").fetchone()[0] > 0
        assert not c.execute("SELECT 1 FROM monitor_jobs WHERE queue_pauses>0").fetchone()


@pytest.mark.parametrize("extra_commit", [False, True])
def test_offline_migration_handoff_is_single_use(settings, tmp_path, extra_commit):
    from pathlib import Path
    from backend.storage.db import Database
    from backend.storage.storage import StorageManager

    backup = tmp_path / "backup.sqlite3"
    source = Database(backup)
    source.initialize()
    store = StorageManager(settings, source)
    try:
        if not store.dbstat_available:
            pytest.skip("offline migration requires dbstat")
        with source.connect() as c:
            c.execute("""INSERT INTO captures(id,import_id,filename,file_size,created_at,status)
                         VALUES('offline','offline','sample',0,1,'completed')""")
            c.execute("""INSERT INTO packets(capture_id,packet_id,time_seconds,time_nanoseconds,
                frame_length,captured_length,source,destination,protocol,protocols,info,direction)
                VALUES('offline',1,1,0,60,60,'a','b','DATA','data','sample','unknown')""")
    finally:
        store.close()
    output = tmp_path / "candidate.sqlite3"
    # Exercise the real offline converter with the same SQLite build as the test.
    import runpy
    converter = runpy.run_path(str(Path(__file__).resolve().parents[2] / "scripts/benchmarks/compact-packets.py"))
    result = converter["build"](backup, output)
    with closing(sqlite3.connect(output)) as c:
        assert c.execute("SELECT used_bytes FROM storage_l2_ledger").fetchone()[0] == result["used"]
        if extra_commit:
            c.execute("REINDEX packets_capture_time")
            c.commit()
    db = Database(output)
    db.initialize()
    with db.read() as c:
        if extra_commit:
            assert ledger_bytes(c) is None
        else:
            assert ledger_bytes(c) == table_bytes(c) == result["used"]
        assert c.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
        assert not c.execute("SELECT * FROM storage_l2_handoff").fetchall()
    db.initialize()
    with db.read() as c:
        assert ledger_bytes(c) is None


@pytest.mark.parametrize("existing", [False, True])
def test_managed_schema_creates_compact_only_for_empty_database(settings, baseline, existing):
    from backend.storage.db import Database
    database = Database(settings.data_dir / "monitor.sqlite3")
    if existing:
        database.initialize()
    settings.new_db_schema = 15
    for attempt in range(2):
        with TestClient(create_app(settings)) as client:
            with client.app.state.database.read() as c:
                assert c.execute("PRAGMA user_version").fetchone()[0] == (14 if existing else 15)
                assert c.execute("SELECT type FROM sqlite_schema WHERE name='packets'").fetchone()[0] == (
                    "table" if existing else "view")
            if attempt == 0:
                capture_id = import_file(client, baseline)["capture_id"]
            assert client.get(f"/api/v1/captures/{capture_id}/packets").json()["total"] == 1379
            storage = client.app.state.storage
            storage._balance("test")
            with client.app.state.database.read() as c:
                if storage.dbstat_available:
                    assert ledger_bytes(c) == table_bytes(c)
