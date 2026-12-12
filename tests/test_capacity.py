import sqlite3
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from backend.db import Database
from backend.performance import Performance
from backend.storage import StorageManager
from backend.storage_capacity import accounting, ledger_bytes, version


def fixture_store(settings):
    db = Database(settings.data_dir / "monitor.sqlite3")
    db.initialize()
    return db, StorageManager(settings, db)


def insert_packet(c, cid="a", size=128):
    c.execute("""INSERT OR IGNORE INTO captures
        (id,import_id,filename,file_size,created_at,completed_at,status,packet_index_status)
        VALUES (?,?,'sample',0,?,?,'completed','ready')""", (cid, cid, time.time(), time.time()))
    c.execute("""INSERT INTO packets(capture_id,packet_id,time_seconds,time_nanoseconds,frame_length,
        captured_length,source,destination,protocol,protocols,info,direction)
        VALUES (?,1,1,0,60,60,'a','b','DATA','data',?,'unknown')""", (cid, "x" * size))


def test_concurrent_readers_share_calibration_and_discard_obsolete_reads(settings, monkeypatch):
    db, storage = fixture_store(settings)
    entered, release = threading.Event(), threading.Event()
    calls = []

    def blocked(reader):
        assert reader.in_transaction
        calls.append(1)
        entered.set()
        assert release.wait(8)
        return 1234

    try:
        monkeypatch.setattr(storage, "metadata_size", blocked)
        monkeypatch.setattr(storage, "dbstat_available", True)
        with ThreadPoolExecutor(max_workers=2) as pool:
            first = pool.submit(storage._balance, "maintenance")
            assert entered.wait(5)
            second = storage._request_calibration("precheck")
            assert second is storage.metadata_task
            # The scanner holds neither the scheduling lock nor the SQLite writer.
            with sqlite3.connect(db.path, timeout=.25) as other:
                insert_packet(other)
            other.close()
            release.set()
            assert first.result() is None and second.result() is None
            assert len(calls) == 1
            assert storage._balance("page") == 1234
            assert storage._balance("maintenance") == 1234
            assert len(calls) == 2
        with db.connect() as c:
            c.execute("CREATE INDEX new_packets_idx ON packets(info)")
            assert ledger_bytes(c) is None
    finally:
        release.set()
        storage.close()


def test_idle_ttl_and_layer_versions(settings):
    db, storage = fixture_store(settings)
    try:
        storage.capacity_ttl = .001
        storage.status()
        storage.capacity_task.result(timeout=5)
        first = storage.capacity_task
        with db.read() as c:
            token = version(accounting(c))
        for _ in range(4):
            storage.maintain()
            assert storage.status()["capacity"]["state"] == "fresh"
            assert storage.capacity_task is first
        with db.connect() as c:
            insert_packet(c)
            c.rollback()
            assert version(accounting(c)) == token
            insert_packet(c)
            assert ledger_bytes(c) is None
        assert storage.status()["capacity"]["stale"]
        storage.capacity_task.result(timeout=5)
        with db.connect() as c:
            balance = ledger_bytes(c)
            token = version(accounting(c))
            c.execute("INSERT INTO traffic_buckets VALUES ('a',1,'unknown',1,64)")
            assert version(accounting(c))[:2] == token[:2]
            assert version(accounting(c))[2] > token[2]
            assert ledger_bytes(c) == balance
            c.execute("DELETE FROM captures WHERE id='a'")
            assert ledger_bytes(c) is None
    finally:
        storage.close()


def test_long_tail_and_bounded_diagnostics():
    perf = Performance(2)
    for n in range(190):
        perf.segment("job", {"capacity": 3.0 if n == 189 else 1.0, "capacity_dbstat": .5},
                     100, 1000, sequence=n)
    result = perf.summary("job")
    distribution = result["processing"]
    assert distribution["samples"] == 128 and distribution["over_period"] == 1
    assert distribution["p99_ms"] == 1000 and distribution["max_ms"] == 3000
    assert result["slow_operations"][0]["sequence"] == 189
    assert not perf.summary("other")["slow_operations"]
