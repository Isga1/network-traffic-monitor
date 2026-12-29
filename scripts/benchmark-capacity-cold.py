"""Reproduce cold L2 snapshot starvation using a disposable v15 database."""
import argparse
import json
import math
import sys
import tempfile
import threading
import time
from pathlib import Path


def capture(connection, name):
    connection.execute("""
        INSERT INTO captures(id,import_id,filename,file_size,created_at,status,packet_index_status)
        VALUES(?,?,'sample',1,?,'completed','ready')
    """, (name, name, time.time()))


def seed(path, rows):
    from backend.storage.migrations import migrate_copy
    from backend.config import Settings
    from backend.storage.db import Database
    from backend.storage.storage import StorageManager

    db = Database(path)
    db.initialize()
    store = StorageManager(Settings(data_dir=path.parent), db)
    try:
        if not store.dbstat_available:
            raise RuntimeError("SQLite dbstat is required")
        with db.connect() as c:
            capture(c, "history")
            c.execute("""
                WITH RECURSIVE t(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM t WHERE i<?)
                INSERT INTO packets(capture_id,packet_id,time_seconds,time_nanoseconds,frame_length,
                    captured_length,source,destination,source_ip,destination_ip,source_port,
                    destination_port,protocol,protocols,info,direction)
                SELECT 'history',i,1700000000+i/1000,i%1000,128,128,'10.0.0.1','10.0.0.2',
                    '10.0.0.1','10.0.0.2',50001,53,'UDP','ip:udp:dns','sample payload 12345678901234567890','unknown'
                FROM t
            """, (rows,))
    finally:
        store.close()
    with db.connect() as c:
        migrate_copy(c)


def measure(path, rows):
    from backend import VERSION
    from backend.config import Settings
    from backend.storage.db import Database
    from backend.storage.storage import StorageManager
    from backend.storage.capacity import AGGREGATE_TABLES, confirm_publication, ledger_bytes, metadata_write, table_bytes

    db = Database(path)
    db.initialize()
    store = StorageManager(Settings(data_dir=path.parent), db)
    scans, latency = [], []
    entered, published = threading.Event(), threading.Event()

    def scan(reader, *args):
        if args:
            return table_bytes(reader, *args)
        # The read snapshot already exists. Ensure publication precedes
        # reconciliation even when a small or warm database is very fast.
        entered.set()
        start = time.perf_counter()
        value = table_bytes(reader)
        scans.append(round((time.perf_counter() - start) * 1000, 3))
        if not published.wait(30):
            raise TimeoutError("Writer failed to publish")
        return value

    store.metadata_size = scan
    try:
        quota = store.policy().metadata_quota_bytes
        for i in range(4):
            entered.clear()
            published.clear()
            store.prepare_metadata({})
            if store.metadata_task and not store.metadata_task.done() and not entered.wait(30):
                raise TimeoutError("Calibration did not start")
            for _ in range(6):
                start = time.perf_counter()
                pending = store.status()
                latency.append((time.perf_counter() - start) * 1000)
            with db.connect() as c:
                capture(c, str(i))
                with metadata_write(c, quota):
                    c.execute("INSERT INTO packet_keys(kid,uuid) VALUES(?,?)", (20 + i, str(i)))
                    c.execute("""
                        INSERT INTO packet_data(kid,packet_id,time_seconds,time_nanoseconds,frame_length,
                            captured_length,protocol,protocols,info,direction)
                        VALUES (?,1,1,0,60,60,'DATA','data',zeroblob(131072),'unknown')
                    """, (20 + i,))
                c.execute("INSERT INTO traffic_buckets VALUES (?,1,'unknown',1,60)", (str(i),))
                confirm_publication(c, quota)
            published.set()
            if store.metadata_task:
                store.metadata_task.result(timeout=60)
            store.capacity_task.result(timeout=60)
        with db.read() as c:
            used = ledger_bytes(c)
            actual = table_bytes(c)
            aggregate = table_bytes(c, AGGREGATE_TABLES)
            assert c.execute("SELECT count(*) FROM packet_data").fetchone()[0] == rows + 4
        # Avoid starting a fifth calibration on the old implementation.
        page = (store.status() if used is not None else pending)["usage"]
        return dict(version=VERSION, rows=rows + 4, scan_ms=scans, ledger=used, actual=actual,
                    l3_actual=aggregate, page_l2=page.get("metadata_bytes"), page_l3=page.get("aggregate_bytes"),
                    status_calls=len(latency), status_p95_ms=round(sorted(latency)[math.ceil(.95*len(latency))-1], 3),
                    counters=store.performance.summary()["capacity_counters"])
    finally:
        published.set()
        store.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--rows", type=int, default=1_000_000)
    parser.add_argument("--sqlite-dll", type=Path)
    parser.add_argument("--baseline", action="store_true", help="Report non-convergence without failing")
    options = parser.parse_args()
    if not 1 <= options.rows <= 1_000_000:
        parser.error("Expected 1 to 1,000,000 rows")
    if options.sqlite_dll:
        import ctypes
        ctypes.WinDLL(str(options.sqlite_dll.resolve()))
    sys.path.insert(0, str(options.repo.resolve()))
    with tempfile.TemporaryDirectory(prefix="capacity-cold-") as folder:
        path = Path(folder) / "monitor.sqlite3"
        seed(path, options.rows)
        result = measure(path, options.rows)
        print(json.dumps(result))
        if not options.baseline:
            assert len(result["scan_ms"]) == 1
            assert result["ledger"] == result["actual"] == result["page_l2"]
            assert result["page_l3"] == result["l3_actual"]


if __name__ == "__main__":
    main()
