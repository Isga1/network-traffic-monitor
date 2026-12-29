import sqlite3
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

from backend.storage.db import Database
from backend.performance import Performance
from backend.storage.storage import StorageManager
from backend.storage.capacity import CalibrationRequired, MetadataPressure, accounting, active_page_bytes, ledger_bytes, confirm_publication, metadata_write, table_bytes, version


def fixture_store(settings):
    db = Database(settings.data_dir / "monitor.sqlite3")
    db.initialize()
    return db, StorageManager(settings, db)


def new_capture(c, cid):
    c.execute("""INSERT OR IGNORE INTO captures
        (id,import_id,filename,file_size,created_at,completed_at,status,packet_index_status)
        VALUES (?,?,'sample',0,?,?,'completed','ready')""", (cid, cid, time.time(), time.time()))


def insert_packet(c, cid="a", size=128, *, existing=False):
    if not existing:
        new_capture(c, cid)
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
            assert storage._balance("page") is None  # Polling must respect the shared cooldown.
            with storage.metadata_lock:
                storage.calibration_retry_at = 0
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


def check_pages(db):
    with db.read() as c:
        used = ledger_bytes(c)
        if accounting(c)["exact"]:
            assert used == table_bytes(c)
        else:
            assert used <= active_page_bytes(c)
        return used


def test_python310_authorizer_restored_after_denied_and_successful_write(settings, monkeypatch):
    from backend.storage import capacity as storage_capacity

    monkeypatch.setattr(storage_capacity, "_DEFAULT_AUTHORIZER", storage_capacity._normal_access)
    db, store = fixture_store(settings)
    try:
        with db.connect() as c:
            c.execute("BEGIN IMMEDIATE")
            c.execute("CREATE TABLE side(id INTEGER)")
            with pytest.raises(sqlite3.DatabaseError, match="not authorized"):
                with metadata_write(c):
                    c.execute("INSERT INTO side VALUES(1)")
            c.execute("INSERT INTO side VALUES(2)")
            with metadata_write(c):
                c.execute("DELETE FROM packets WHERE capture_id='unused'")
            c.execute("INSERT INTO side VALUES(3)")
            assert c.execute("SELECT sum(id) FROM side").fetchone()[0] == 5
    finally:
        store.close()


def test_page_invariant_overflow_reuse_rollback_and_indexes(settings):
    db, store = fixture_store(settings)
    try:
        with db.connect() as c:
            new_capture(c, "a")
            c.execute("CREATE TABLE side(payload BLOB)")
            c.execute("INSERT INTO side VALUES(zeroblob(4194304))")
            c.execute("DELETE FROM side")
        # Force the writer to observe any out-of-band schema changes before calibration.
        with db.connect() as c:
            c.execute("BEGIN IMMEDIATE")
        initial = store._balance("test")
        with db.connect() as c:
            c.execute("BEGIN IMMEDIATE")
            pages = c.execute("PRAGMA page_count").fetchone()[0]
            with metadata_write(c, 8 * 1024**2):
                insert_packet(c, size=2**20, existing=True)
                c.executemany("""INSERT INTO packets(capture_id,packet_id,time_seconds,time_nanoseconds,
                    frame_length,captured_length,source,destination,protocol,protocols,info,direction)
                    VALUES ('a',?,1,?,60,60,'a','b','DATA','data','sample','unknown')""",
                              ((i, i) for i in range(2, 3500)))
            assert c.execute("PRAGMA page_count").fetchone()[0] == pages
        filled = check_pages(db)
        assert filled > initial + 2**20
        with pytest.raises(MetadataPressure):
            with db.connect() as c:
                c.execute("BEGIN IMMEDIATE")
                with metadata_write(c, filled):
                    c.execute("UPDATE packets SET info=zeroblob(2097152) WHERE packet_id=1")
        assert check_pages(db) == filled
        with db.connect() as c:
            c.execute("BEGIN IMMEDIATE")
            with metadata_write(c):
                c.execute("DELETE FROM packets WHERE capture_id='a'")
            c.rollback()
        assert check_pages(db) == filled
        with db.connect() as c:
            c.execute("INSERT INTO side VALUES(zeroblob(1048576))")
            with metadata_write(c):
                c.execute("DELETE FROM packets WHERE capture_id='a'")
            c.execute("DELETE FROM side")
        assert check_pages(db) == initial
    finally:
        store.close()


def test_external_reindex_and_unmetered_write_cannot_authorize_publication(settings):
    db, store = fixture_store(settings)
    try:
        with db.connect() as c:
            insert_packet(c, size=2**17)
        store._balance("test")
        with sqlite3.connect(db.path) as external:
            external.execute("REINDEX packets_capture_time")
        external.close()
        with db.connect() as c:
            c.execute("BEGIN IMMEDIATE")
            assert ledger_bytes(c) is None
        assert store._balance("test") == check_pages(db)
        with pytest.raises(CalibrationRequired):
            with db.connect() as c:
                c.execute("UPDATE packets SET info='unmetered'")
                with metadata_write(c, 4096):
                    c.execute("DELETE FROM packets")
        assert check_pages(db) > 0
    finally:
        store.close()


def test_foreign_trigger_cannot_hide_growth(settings):
    db, store = fixture_store(settings)
    try:
        with db.connect() as c:
            new_capture(c, "a")
            c.execute("CREATE TABLE other(payload BLOB)")
            c.execute("INSERT INTO other VALUES (zeroblob(2097152))")
            c.execute("CREATE TRIGGER other_delete AFTER INSERT ON packets BEGIN DELETE FROM other; END")
        store._balance("test")
        with pytest.raises(sqlite3.DatabaseError, match="authorized"):
            with db.connect() as c:
                c.execute("BEGIN IMMEDIATE")
                with metadata_write(c, 1024**2):
                    insert_packet(c, size=2**20, existing=True)
        with db.read() as c:
            assert c.execute("SELECT count(*) FROM other").fetchone()[0] == 1
            assert c.execute("SELECT count(*) FROM packets").fetchone()[0] == 0
    finally:
        store.close()


def test_restart_after_abrupt_exit_and_vacuum(settings):
    db, store = fixture_store(settings)
    try:
        with db.connect() as c:
            insert_packet(c, size=65536)
        prior = store._balance("test")
        assert prior == check_pages(db)
    finally:
        store.close()
    # Kill the test writer after both the B-tree and its balance changed but
    # before commit. No Python context manager or application shutdown runs.
    child = """
import os, sys
from pathlib import Path
from backend.storage.db import Database
from backend.storage.capacity import metadata_write
db = Database(Path(sys.argv[1]))
db.start_writer()
with db.connect() as c:
    c.execute("BEGIN IMMEDIATE")
    with metadata_write(c, 8 * 1024**2):
        c.execute("UPDATE packets SET info=zeroblob(4000000)")
    os._exit(23)
"""
    assert subprocess.run([sys.executable, "-c", child, str(db.path)]).returncode == 23
    with db.read() as c:
        assert c.execute("SELECT length(info) FROM packets").fetchone()[0] == 65536
        assert ledger_bytes(c) == prior
    db, store = fixture_store(settings)
    try:
        with db.read() as c:
            assert ledger_bytes(c) is None
        assert store._balance("test") == check_pages(db)
        with db.connect() as c:
            c.execute("VACUUM")
        assert store._balance("test") == check_pages(db)
    finally:
        store.close()


def test_concurrent_publications_cannot_spend_the_same_pages(settings):
    db, store = fixture_store(settings)
    try:
        with db.connect() as c:
            for key in ("a", "b"):
                new_capture(c, key)
        quota = store._balance("test") + 768 * 1024
        ready = threading.Barrier(2)

        def publish(key):
            ready.wait(timeout=5)
            try:
                with db.connect() as c:
                    c.execute("BEGIN IMMEDIATE")
                    with metadata_write(c, quota):
                        insert_packet(c, key, 512 * 1024, existing=True)
                return True
            except MetadataPressure:
                return False

        with ThreadPoolExecutor(max_workers=2) as pool:
            assert sum(pool.map(publish, ("a", "b"))) == 1
        assert check_pages(db) <= quota
        with db.read() as c:
            assert c.execute("SELECT count(*) FROM packets").fetchone()[0] == 1
    finally:
        store.close()

def test_cold_admission_and_replay_join_one_calibration(settings, monkeypatch):
    from backend.http_utils import APIError

    db, store = fixture_store(settings)
    entered, resume = threading.Event(), threading.Event()
    calls = []

    def measure(reader):
        calls.append(threading.current_thread().name)
        entered.set()
        assert resume.wait(5)
        return 8192

    try:
        with db.connect() as c:
            policy = store.policy(c).model_copy(update={"metadata_quota_bytes": 2**20})
            c.execute("UPDATE storage_policy SET configuration=?", (policy.model_dump_json(),))
            c.execute("CREATE TABLE side(payload)")
            c.execute("INSERT INTO side VALUES(zeroblob(2097152))")
        monkeypatch.setattr(store, "metadata_size", measure)
        monkeypatch.setattr(store, "dbstat_available", True)
        with pytest.raises(APIError) as cold:
            store.require_metadata_baseline()
        assert cold.value.code == "METADATA_CALIBRATING"
        assert entered.wait(5)
        store.expire_metadata()
        with ThreadPoolExecutor(max_workers=1) as worker:
            replay = worker.submit(store.require_metadata_baseline, replay=True)
            assert store.retirement_lock.acquire(blocking=False)
            store.retirement_lock.release()
            resume.set()
            replay.result(timeout=5)
        store.require_metadata_baseline()
        assert len(calls) == 1
    finally:
        resume.set()
        store.close()


def test_post_meter_trigger_cannot_bypass_quota(settings):
    db, store = fixture_store(settings)
    try:
        with db.connect() as c:
            new_capture(c, "a")
            c.execute("""CREATE TRIGGER unexpected AFTER UPDATE ON captures
                    BEGIN UPDATE packets SET info=zeroblob(2097152); END""")
        quota = store._balance("test") + 65536
        with pytest.raises(CalibrationRequired):
            with db.connect() as c:
                c.execute("BEGIN IMMEDIATE")
                with metadata_write(c, quota):
                    insert_packet(c, existing=True)
                c.execute("UPDATE captures SET file_size=1 WHERE id='a'")
                confirm_publication(c, quota)
        with db.read() as c:
            assert not c.execute("SELECT 1 FROM packets").fetchone()
            assert ledger_bytes(c) == quota - 65536
    finally:
        store.close()


def test_watermark_starts_before_first_rejection_and_requires_an_active_run(settings):
    db, storage = fixture_store(settings)
    try:
        now = time.time()
        with db.connect() as c:
            c.execute("""INSERT INTO monitor_jobs(id,request_id,parameters,interface,profile,local_ips,
                source_label,status,created_at) VALUES ('job','request','{}','lo','all','[]','','running',?)""",
                      (now,))
            c.execute("INSERT INTO monitor_capture_runs VALUES ('run','job',?,NULL,?,'running')", (now, now))
            c.execute("""INSERT INTO monitor_segments(id,monitor_id,sequence,source_path,status,closed_at,capture_run_id)
                VALUES ('open','job',1,'file','writing',?,'run')""", (now,))
            for index in range(12):
                insert_packet(c, str(index), 2**17)
                c.execute("UPDATE captures SET completed_at=? WHERE id=?", (now - 100 + index, str(index)))
        used = storage._balance("test")
        with db.connect() as c:
            policy = storage.policy(c).model_copy(update={"metadata_quota_bytes": used})
            c.execute("UPDATE storage_policy SET configuration=? WHERE id=1", (policy.model_dump_json(),))
        storage.observe_growth("run", 16384)
        with db.read() as c:
            run, target = storage._watermark(c, used, used)
            assert run == "run" and used - used // 3 <= target < used
        with db.file_lease("0"):
            storage.expire_metadata()
        with db.read() as c:
            events = c.execute("SELECT capture_id,byte_count FROM storage_events WHERE reason='metadata_watermark'").fetchall()
            if storage.dbstat_available:
                assert len(events) == 1 and events[0][0] == "1"
                assert events[0][1] == used - ledger_bytes(c) > 0
                assert ledger_bytes(c) == table_bytes(c)
            else:
                assert not events
        with db.connect() as c:
            c.execute("UPDATE monitor_jobs SET status='paused'")
            assert storage._watermark(c, used, used) == (None, used)
            c.execute("UPDATE monitor_jobs SET status='running'")
            storage.observe_growth("other", 16384)
            assert storage._watermark(c, used, used) == (None, used)
    finally:
        storage.close()


def test_idle_conservative_upper_bound_does_not_evict_unexpired_metadata(settings, monkeypatch):
    db, storage = fixture_store(settings)
    try:
        monkeypatch.setattr(storage, "dbstat_available", False)
        with db.connect() as c:
            insert_packet(c)
            c.execute("CREATE TABLE side(payload BLOB)")
            c.execute("INSERT INTO side VALUES(zeroblob(2097152))")
            policy = storage.policy(c).model_copy(update={"metadata_quota_bytes": 2**20})
            c.execute("UPDATE storage_policy SET configuration=?", (policy.model_dump_json(),))
        assert storage._balance("test") > 2**20
        task = storage.metadata_task
        assert not storage.recovery_metadata_fits(2**20)
        storage.request_recovery_reclaim("job", 2**20, 2**20)
        assert not storage.expire_metadata()
        assert storage.metadata_task is task and storage.recovery_reclaim_task is None
        with db.read() as c:
            assert c.execute("SELECT COUNT(*) FROM packets").fetchone()[0] == 1
            assert not c.execute("SELECT 1 FROM storage_events WHERE layer='L2'").fetchone()
    finally:
        storage.close()


@pytest.mark.parametrize("compact", [False, True])
def test_cold_scan_catches_up_with_live_publications(settings, monkeypatch, compact):
    from backend.storage.compact import migrate_copy, delete_packets
    from backend.storage.capacity import AGGREGATE_TABLES

    db, store = fixture_store(settings)
    if not store.dbstat_available:
        store.close()
        pytest.skip("Requires dbstat")
    with db.connect() as c:
        insert_packet(c, "old", 512 * 1024)
    store.close()
    if compact:
        with db.connect() as c:
            migrate_copy(c)
    db, store = fixture_store(settings)
    entered, resume = threading.Event(), threading.Event()
    scans = []

    def slow_scan(reader, *args):
        result = table_bytes(reader, *args)
        if not args:
            scans.append(result)
            entered.set()
            assert resume.wait(15)
        return result

    try:
        monkeypatch.setattr(store, "metadata_size", slow_scan)
        store.prepare_metadata({})
        assert entered.wait(5)
        assert store.status()["capacity"]["state"] == "refreshing"
        quota = store.policy().metadata_quota_bytes
        for i in range(6):
            cid = str(i)
            with db.connect() as c:
                new_capture(c, cid)
                with metadata_write(c, quota):
                    if compact:
                        c.execute("INSERT INTO packet_keys(kid,uuid) VALUES(?,?)", (i + 20, cid))
                        c.execute("""INSERT INTO packet_data(kid,packet_id,time_seconds,time_nanoseconds,
                            frame_length,captured_length,protocol,protocols,info,direction)
                            VALUES (?,1,1,0,60,60,'DATA','data',zeroblob(131072),'unknown')""", (i + 20,))
                    else:
                        insert_packet(c, cid, 131072, existing=True)
                c.execute("INSERT INTO traffic_buckets VALUES (?,1,'unknown',1,60)", (cid,))
                confirm_publication(c, quota)
                if i == 2:
                    c.rollback()
            store.prepare_metadata({})
        with db.connect() as c:
            c.execute("BEGIN IMMEDIATE")
            with metadata_write(c):
                delete_packets(c, "old")
            assert ledger_bytes(c) is None
        resume.set()
        store.capacity_task.result(timeout=10)
        status = store.status()
        assert status["capacity"]["state"] == "fresh", status["capacity"]
        with db.read() as c:
            assert ledger_bytes(c) == table_bytes(c) == status["usage"]["metadata_bytes"]
            assert status["usage"]["aggregate_bytes"] == table_bytes(c, AGGREGATE_TABLES)
        for _ in range(5):
            store.prepare_metadata({})
            store.status()
        assert len(scans) == 1
        assert store.performance.summary()["capacity_counters"]["precheck.caught_up"] == 1
    finally:
        resume.set()
        store.close()


def test_cold_unmetered_change_is_not_hidden_by_later_publication(settings, monkeypatch):
    db, store = fixture_store(settings)
    def measure(reader):
        with db.connect() as c:
            insert_packet(c, "untracked", 65536)
            new_capture(c, "tracked")
            with metadata_write(c, 2**24):
                insert_packet(c, "tracked", existing=True)
        return 1234

    try:
        monkeypatch.setattr(store, "dbstat_available", True)
        monkeypatch.setattr(store, "metadata_size", measure)
        assert store._balance("maintenance") is None
        for source in ("precheck", "publication", "recovery", "maintenance"):
            assert store._request_calibration(source) is None
        with db.read() as c:
            assert ledger_bytes(c) is None
        assert store.performance.summary()["capacity_counters"]["maintenance.discarded"] == 1
    finally:
        store.close()


def test_persisted_samples_never_authorize_writes_and_l3_survives_l2_failure(settings, monkeypatch):
    db, store = fixture_store(settings)
    try:
        with db.connect() as c:
            insert_packet(c, "first", 65536)
            c.execute("INSERT INTO traffic_buckets VALUES ('first',1,'unknown',1,60)")
        store.status()
        store.capacity_task.result(timeout=10)
        prior = store.status()
    finally:
        store.close()
    db, store = fixture_store(settings)
    calls = []
    def unavailable(reader, *args):
        calls.append(args)
        if not args:
            raise RuntimeError("injected L2 failure")
        return 32768

    try:
        monkeypatch.setattr(store, "dbstat_available", True)
        monkeypatch.setattr(store, "metadata_size", unavailable)
        pending = store.status()
        for key in ("metadata_bytes", "aggregate_bytes"):
            assert pending["usage"][key] == prior["usage"][key]
        assert pending["capacity"]["stale"] and not pending["capacity"]["metadata_live"]
        store.capacity_task.result(timeout=10)
        failed = store.status()
        assert failed["capacity"]["layers"]["l2"]["state"] == "failed"
        assert failed["capacity"]["layers"]["l3"]["state"] == "fresh"
        assert failed["usage"]["aggregate_bytes"] == 32768
        with db.read() as c:
            assert ledger_bytes(c) is None
        with pytest.raises(CalibrationRequired):
            with db.connect() as c:
                c.execute("BEGIN IMMEDIATE")
                with metadata_write(c, 4096):
                    c.execute("UPDATE packets SET info=zeroblob(100000)")
        for _ in range(10):
            store.prepare_metadata({})
            store.status()
        assert len(calls) == 2
        assert [store._retry_delay(n) for n in (1, 2, 3, 10)] == [15, 30, 60, 300]
    finally:
        store.close()


def test_layer_versions_throttle_scans_and_live_ledger_keeps_advancing(settings, monkeypatch):
    db, store = fixture_store(settings)
    try:
        store.status()
        store.capacity_task.result(timeout=10)
        before = store.status()
        initial = store.capacity_task
        with db.connect() as c:
            new_capture(c, "new")
            with metadata_write(c, 2**24):
                insert_packet(c, "new", 131072, existing=True)
        current = store.status()
        assert current["usage"]["metadata_bytes"] > before["usage"]["metadata_bytes"]
        assert current["capacity"]["metadata_live"]
        assert current["capacity"]["layers"]["l2"]["state"] == "stale"
        assert store.capacity_task is initial
        if store.dbstat_available:
            assert current["capacity"]["layers"]["l3"]["state"] == "fresh"
            with store.metadata_lock:
                store.capacity_layers["l2"].due = time.monotonic() - 1
            store.status()
            store.capacity_task.result(timeout=10)
            assert store.performance.summary()["capacity_counters"]["page.l3_scans"] == 1
            with db.connect() as c:
                c.execute("INSERT INTO traffic_buckets VALUES ('new',1,'unknown',1,60)")
            with store.metadata_lock:
                store.capacity_layers["l3"].due = time.monotonic() - 1
            store.status()
            store.capacity_task.result(timeout=10)
            counts = store.performance.summary()["capacity_counters"]
            assert counts["page.l3_scans"] == counts["page.flow_scans"] == 2
    finally:
        store.close()


def test_busy_snapshot_write_keeps_measured_values_without_rescanning(settings, monkeypatch):
    from backend.storage.capacity import CapacitySample

    def busy(*_):
        raise sqlite3.OperationalError("database is locked")

    db, store = fixture_store(settings)
    try:
        monkeypatch.setattr(CapacitySample, "save", busy)
        store.status()
        store.capacity_task.result(timeout=10)
        previous = store.capacity_task
        for _ in range(3):
            status = store.status()
            assert status["capacity"]["state"] == "fresh"
            assert status["usage"]["aggregate_bytes"] is not None
            assert store.capacity_task is previous
        assert store.performance.summary()["capacity_counters"]["page.snapshot_write_errors"] == 2
    finally:
        store.close()


def test_capacity_audit_resolves_compressed_path_inside_lease(settings, monkeypatch):
    from contextlib import contextmanager
    from pathlib import Path
    import runpy
    import struct
    from backend.core.pcap import block, compress_capture

    verify = runpy.run_path(str(Path(__file__).resolve().parents[2] / "scripts/benchmarks/benchmark-capacity.py"))["verify_files"]
    db, store = fixture_store(settings)
    try:
        original = settings.data_dir / "original.pcapng"
        target = settings.data_dir / "compressed.pcapng.zst"
        marker = b"capacity"
        packet = marker + bytes(8)
        original.write_bytes(
            block("<", 0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
            + block("<", 1, struct.pack("<HHI", 1, 0, 65535))
            + block("<", 6, struct.pack("<IIIII", 0, 0, 0, len(packet), len(packet)) + packet)
        )
        with db.connect() as c:
            new_capture(c, "first")
            c.execute("UPDATE captures SET raw_path=? WHERE id='first'", (original.name,))
            c.execute("""INSERT INTO monitor_jobs(id,request_id,parameters,interface,profile,local_ips,
                source_label,status,created_at) VALUES ('job','request','{}','lo','all','[]','','completed',1)""")
            c.execute("""INSERT INTO monitor_segments(id,monitor_id,sequence,capture_id,source_path,status,closed_at)
                VALUES ('s','job',1,'first','file','completed',1)""")
        lease = db.file_lease

        @contextmanager
        def publish_before_lease(cid):
            compress_capture(original, target)
            with db.connect() as c:
                c.execute("UPDATE captures SET raw_path=? WHERE id=?", (target.name, cid))
            original.unlink()
            with lease(cid):
                yield

        monkeypatch.setattr(db, "file_lease", publish_before_lease)
        result = verify(db, settings, "job", marker, 1)
        assert target.exists() and not db.raw_readers
        assert result["files"] == 1 and result["missing_files"] == result["missing"] == 0
    finally:
        store.close()


def test_soft_quota_returns_borrowed_flow_space_only_under_pressure(settings):
    from backend.storage.capacity import CapacitySample

    db, store = fixture_store(settings)
    try:
        if not store.dbstat_available:
            pytest.skip("Requires dbstat")
        with db.connect() as c:
            insert_packet(c, "packets", 1024 * 1024)
            new_capture(c, "flows")
            c.execute("UPDATE captures SET packet_index_status='unavailable' WHERE id='flows'")
            c.execute("""WITH RECURSIVE seq(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM seq WHERE i<800)
                INSERT INTO flows(capture_id,protocol,a_ip,a_port,b_ip,b_port,start_time,end_time,
                                  a_to_b_packets,a_to_b_bytes,b_to_a_packets,b_to_a_bytes,direction)
                SELECT 'flows','UDP','10.0.0.1',i,'10.0.0.2',53,1,2,1,60,0,0,'unknown' FROM seq""")
        total = store._balance("test")
        with db.read() as c:
            flow = table_bytes(c, ("flows",))
            token = version(accounting(c))
            basis = store._flow_basis(c, accounting(c))
        store.capacity_layers["l2"].sample = CapacitySample(total, time.time(), 0, token, True, flow_bytes=flow, flow_basis=basis)
        with db.connect() as c:
            policy = store.policy(c).model_copy(update={"metadata_quota_bytes": total, "flow_soft_quota_percent": 5})
            c.execute("UPDATE storage_policy SET configuration=?", (policy.model_dump_json(),))
        store.expire_metadata()
        with db.read() as c:
            assert c.execute("SELECT COUNT(*) FROM flows").fetchone()[0] == 800
        assert store.expire_metadata(flow // 2)
        with db.read() as c:
            assert c.execute("SELECT COUNT(*) FROM flows").fetchone()[0] == 0
            assert c.execute("SELECT COUNT(*) FROM packets").fetchone()[0] == 1
            assert ledger_bytes(c) == table_bytes(c)
    finally:
        store.close()


def test_retained_windows_deduplicate_overlaps_and_exclude_gaps(settings):
    db, store = fixture_store(settings)
    try:
        with db.connect() as c:
            for cid, lo, hi in (("a", 100, 120), ("b", 110, 125), ("c", 140, 150)):
                insert_packet(c, cid, 8192)
                c.execute("UPDATE captures SET start_time=?,end_time=? WHERE id=?", (lo, hi, cid))
        store.status()
        store.capacity_task.result(timeout=10)
        window = store.status()["usage"]["retained_windows"]
        assert window["packets"]["indexed_seconds"] == 35
        assert window["flows"]["indexed_seconds"] == 35
        if store.dbstat_available:
            assert window["packets"]["estimated_seconds"] > 0
    finally:
        store.close()


@pytest.mark.parametrize("reason", ["metadata_pressure", "disk_watermark"])
def test_metadata_pressure_recovery_reclaims_only_needed_headroom(settings, reason):
    db, store = fixture_store(settings)
    try:
        if not store.dbstat_available:
            pytest.skip("Requires dbstat")
        with db.connect() as c:
            insert_packet(c, "old", 131072)
            insert_packet(c, "new", 1024**2)
            c.execute("UPDATE captures SET completed_at=? WHERE id='old'", (time.time() - 100,))
            c.execute("""INSERT INTO monitor_jobs(id,request_id,parameters,interface,profile,local_ips,
                source_label,status,created_at,pause_reason,recovery_policy)
                VALUES ('job','request','{}','lo','all','[]','','paused',?,?,'{"on_pressure":true}')""",
                (time.time(), reason))
        used = store._balance("test")
        quota = used + 16384
        target = store.recovery_metadata_target(quota, reason, 65536)
        assert used > target > quota * .8
        assert store.recovery_metadata_fits(store.recovery_metadata_target(quota, "queue_pressure", 0))
        with db.file_lease("old"), db.file_lease("new"):
            store._reclaim_for_recovery("job", target, time.monotonic() + 2)
            assert not store.recovery_metadata_fits(target)
        store._reclaim_for_recovery("job", target, time.monotonic() + 2)
        assert store.recovery_metadata_fits(target)
        with db.read() as c:
            assert ledger_bytes(c) > used * .8
            assert ledger_bytes(c) == table_bytes(c)
            assert c.execute("SELECT capture_id FROM storage_events WHERE reason='metadata_recovery'").fetchall()[0][0] == "old"
    finally:
        store.close()


@pytest.mark.parametrize("trigger", ["maintenance", "recovery"])
def test_lock_page_upper_bound_recalibrates_before_paused_recovery(settings, monkeypatch, trigger):
    from backend.storage import capacity

    db, store = fixture_store(settings)
    started, resume = threading.Event(), threading.Event()
    try:
        if not store.dbstat_available:
            pytest.skip("Requires dbstat")
        with db.connect() as c:
            insert_packet(c, "old", 131072)
            c.execute("UPDATE captures SET completed_at=? WHERE id='old'", (time.time() - 100,))
            new_capture(c, "new")
            c.execute("""INSERT INTO monitor_jobs(id,request_id,parameters,interface,profile,local_ips,
                source_label,status,created_at,pause_reason,recovery_policy)
                VALUES ('job','request','{}','lo','all','[]','','paused',?,'metadata_pressure','{"on_pressure":true}')""",
                (time.time(),))
        store._balance("test")
        # Simulate just the extra reserved page and the file sizes at the
        # 1 GiB boundary. All L2 writes, measurements and deletions are real.
        original = capacity._page_state
        pages = iter((0, 4096))

        def crossing(c):
            extra = next(pages)
            return original(c)[0] + extra, 2**30 + extra

        with monkeypatch.context() as patch, db.connect() as c:
            patch.setattr(capacity, "_page_state", crossing)
            c.execute("BEGIN IMMEDIATE")
            with metadata_write(c):
                insert_packet(c, "new", 2**20, existing=True)
        with db.read() as c:
            used = table_bytes(c)
            assert not accounting(c)["exact"]
            assert ledger_bytes(c) == used + 4096

        def delayed(reader):
            started.set()
            assert resume.wait(8)
            return table_bytes(reader)

        monkeypatch.setattr(store, "metadata_size", delayed)
        target = used - 65536
        if trigger == "maintenance":
            store.expire_metadata()
            assert started.wait(5)
        assert not store.recovery_metadata_fits(target)
        assert started.wait(5)
        store.request_recovery_reclaim("job", target, used)
        assert store.recovery_reclaim_task is None
        assert not store._reclaim_for_recovery("job", target, time.monotonic() + 2)
        with db.read() as c:
            assert c.execute("SELECT COUNT(*) FROM packets").fetchone()[0] == 2
        resume.set()
        store.metadata_task.result(timeout=5)
        with db.read() as c:
            assert accounting(c)["exact"] and ledger_bytes(c) == used
        assert store._reclaim_for_recovery("job", target, time.monotonic() + 2)
        assert store.recovery_metadata_fits(target)
        with db.read() as c:
            assert ledger_bytes(c) == table_bytes(c)
            assert [r[0] for r in c.execute("SELECT capture_id FROM packets")] == ["new"]
        counters = store.performance.summary()["capacity_counters"]
        assert counters[trigger + ".l2_scans"] == 1
        assert counters.get("maintenance.l2_scans", 0) + counters.get("recovery.l2_scans", 0) == 1
    finally:
        resume.set()
        store.close()


def test_manual_cleanup_preview_scope_and_idempotency(client):
    from uuid import uuid4

    app = client.app
    db, store = app.state.database, app.state.storage
    if not store.dbstat_available:
        pytest.skip("Requires dbstat")
    with db.connect() as c:
        for cid in ("leased", "remove"):
            insert_packet(c, cid, 131072)
            c.execute("UPDATE captures SET packet_index_status='ready',raw_path=? WHERE id=?", (cid + ".pcapng", cid))
            c.execute("""INSERT INTO flows(capture_id,protocol,a_ip,a_port,b_ip,b_port,start_time,end_time,
                a_to_b_packets,a_to_b_bytes,b_to_a_packets,b_to_a_bytes,direction)
                VALUES (?,'UDP','a',1,'b',2,1,2,1,60,0,0,'unknown')""", (cid,))
            c.execute("INSERT INTO traffic_buckets VALUES (?,1,'unknown',1,60)", (cid,))
    store._balance("test")
    root = "/api/v1/storage"
    def run(layer, **scope):
        preview = client.post(root + "/metadata/preview", json={"layer": layer, **scope}).raise_for_status().json()
        body = {"preview_id": preview["preview_id"], "request_id": str(uuid4())}
        result = client.post(root + "/maintenance", json=body).raise_for_status().json()
        assert result["task_id"] == body["request_id"]
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            task = client.get(root + "/maintenance/" + result["task_id"]).raise_for_status().json()
            if task["state"] == "completed":
                assert client.post(root + "/maintenance", json=body).json() == task
                return task["cleanup"]
            assert task["state"] != "failed", task
            time.sleep(.02)
        pytest.fail("Cleanup did not finish")

    assert client.post(root + "/maintenance", json={"preview_id": str(uuid4())}).status_code == 409
    with db.file_lease("leased"):
        packets = run("packets", mode="target", target_bytes=4096)
    assert packets["removed"] == packets["skipped"] == 1 and packets["released_bytes"] > 0
    assert packets["outcome"] == "partial"
    flows = run("flows", mode="all")
    assert flows["removed"] == 1 and flows["outcome"] == "completed"
    with db.read() as c:
        assert c.execute("SELECT capture_id FROM flows").fetchone()[0] == "leased"
        assert c.execute("SELECT capture_id FROM packets").fetchone()[0] == "leased"
        assert c.execute("SELECT COUNT(*) FROM traffic_buckets").fetchone()[0] == 2
        assert c.execute("SELECT COUNT(*) FROM captures WHERE raw_path IS NOT NULL").fetchone()[0] == 2
        assert ledger_bytes(c) == table_bytes(c)


def test_metadata_cleanup_can_cancel_before_first_batch(client):
    from uuid import uuid4

    db, store = client.app.state.database, client.app.state.storage
    blocker = threading.Event()
    store.maintenance_executor.submit(blocker.wait, 8)
    root = "/api/v1/storage"
    try:
        with db.connect() as c:
            insert_packet(c, "keep", 131072)
        store._balance("test")
        preview = client.post(root + "/metadata/preview", json={"layer": "packets", "mode": "all"}).raise_for_status().json()
        request_id = str(uuid4())
        client.post(root + "/maintenance", json={"preview_id": preview["preview_id"],
                    "request_id": request_id}).raise_for_status()
        url = root + "/maintenance/" + request_id
        assert client.post(url + "/cancel").raise_for_status().json()["cancel_requested"]
        blocker.set()
        store.maintenance_task.result(timeout=10)
        assert client.get(url).json()["cleanup"]["outcome"] == "cancelled"
        with db.read() as c:
            assert c.execute("SELECT COUNT(*) FROM packets").fetchone()[0] == 1
    finally:
        blocker.set()


def test_running_metadata_cleanup_is_marked_interrupted_after_restart(settings):
    db, store = fixture_store(settings)
    try:
        with db.connect() as c:
            c.execute("""INSERT INTO storage_maintenance_tasks(id,state,phase,created_at,request,result)
                VALUES ('test','running','metadata_cleanup',1,'{}','{"released_bytes":4096,"removed":1,"skipped":0}')""")
    finally:
        store.close()
    db, store = fixture_store(settings)
    try:
        task = store.maintenance_status("test")
        assert task["state"] == "interrupted"
        assert task["cleanup"] == {"outcome": "interrupted", "released_bytes": 4096, "removed": 1, "skipped": 0}
    finally:
        store.close()


def test_reclaim_deadline_does_not_wait_behind_busy_writer(settings):
    db, store = fixture_store(settings)
    try:
        with db.connect() as c:
            insert_packet(c, "old", 131072)
        used = store._balance("test")
        with db.read() as c:
            policy_at = c.execute("SELECT updated_at FROM storage_policy WHERE id=1").fetchone()[0]
        started = time.monotonic()
        with db.writer.lock, ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(store._retire_packet_metadata, "old", policy_at, time.time(),
                                 "metadata_quota", used - 4096, None, "packets", 0,
                                 deadline=time.monotonic() + .15)
            assert future.result(timeout=1) is None
        assert time.monotonic() - started < 1
        with db.read() as c:
            assert c.execute("SELECT COUNT(*) FROM packets").fetchone()[0] == 1
        assert store.performance.summary()["capacity_counters"]["reclaim.writer_busy"] == 1
    finally:
        store.close()
