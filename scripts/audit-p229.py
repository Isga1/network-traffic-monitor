"""Exercise the actual offline converter, including every ledger object, on a masked sample."""
import argparse
import hashlib
import json
import os
import runpy
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from backend.storage.db import Database
from backend.storage.storage import StoragePolicy
from backend.storage.compact import delete_packets
from backend.packets.index import PacketStage, PACKET_COLUMNS
from backend.storage.capacity import confirm_publication, ledger_bytes, metadata_write, set_balance, table_bytes


def usage():
    out = {"cpu": time.process_time()}
    if os.name == "nt":
        import ctypes
        handle = ctypes.c_void_p(ctypes.windll.kernel32.GetCurrentProcess())
        counters = (ctypes.c_uint64 * 6)()
        if ctypes.windll.kernel32.GetProcessIoCounters(handle, counters):
            out.update(read_bytes=counters[3], write_bytes=counters[4])
        class Memory(ctypes.Structure):
            _fields_ = [("size", ctypes.c_uint32), ("faults", ctypes.c_uint32),
                        ("peak", ctypes.c_size_t), ("other", ctypes.c_size_t * 7)]
        m = Memory()
        if ctypes.windll.psapi.GetProcessMemoryInfo(handle, ctypes.byref(m), ctypes.sizeof(m)):
            out["peak_rss"] = m.peak
    else:
        import resource
        out["peak_rss"] = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * (1 if sys.platform == "darwin" else 1024)
    return out


def exercise(path, sample, directory):
    """Real packet publication and retirement transactions, with an overlapping snapshot reader."""
    db = Database(path)
    db.initialize()
    start_usage = usage()
    report = {"publish_ms": [], "delete_ms": [], "read_ms": [], "wal_peak": 0}
    stop = threading.Event()
    started = threading.Event()
    order = " ORDER BY frame_length DESC,capture_id,packet_id LIMIT 50 OFFSET 10000"
    query = "SELECT * FROM packets WHERE capture_id IN (SELECT value FROM json_each(?))" + order

    def history(ids):
        with db.connect(reader=True) as reader:
            while not stop.is_set():
                tick = time.perf_counter()
                started.set()
                rows = list(map(tuple, reader.execute(query, (ids,))))
                report["read_ms"].append(1000 * (time.perf_counter() - tick))
                digest = hashlib.sha256(repr(rows).encode()).hexdigest()
                assert report.setdefault("digest", digest) == digest

    with db.connect() as c:
        c.execute("ATTACH DATABASE ? AS sample", (str(sample),))
        ids = [r[0] for r in c.execute("SELECT DISTINCT capture_id FROM sample.packets ORDER BY capture_id")]
        c.execute("BEGIN IMMEDIATE")
        initial = table_bytes(c)
        set_balance(c, initial, True, time.time())
        c.commit()
        quota = StoragePolicy().metadata_quota_bytes
        assert initial <= quota
        report["plan"] = [r[-1] for r in c.execute("EXPLAIN QUERY PLAN " + query, ("[]",))]
        with ThreadPoolExecutor(max_workers=1) as worker:
            task = worker.submit(history, json.dumps(ids[100:]))
            try:
                assert started.wait(10)
                for cid in ids[:100]:
                    with PacketStage(directory) as stage:
                        fields = ",".join([*PACKET_COLUMNS[:-1], "flow_id"])
                        data = list(c.execute(f"SELECT {fields} FROM sample.packets WHERE capture_id=?", (cid,)))
                        stage.buffer.extend(data)
                        stage.finish()
                        mapping = [(i, i) for i in {r[-1] for r in data} if i is not None]
                        for op in ("delete", "publish"):
                            with db.connect() as writer:
                                writer.execute("BEGIN IMMEDIATE")
                                tick = time.perf_counter()
                                with metadata_write(writer, quota):
                                    if op == "delete":
                                        delete_packets(writer, cid)
                                    else:
                                        stage.publish(writer, cid, mapping)
                                confirm_publication(writer, quota)
                                writer.commit()
                                report[op + "_ms"].append(1000 * (time.perf_counter() - tick))
                                report["wal_peak"] = max(report["wal_peak"], Path(str(path)+"-wal").stat().st_size)
                        assert c.execute("SELECT COUNT(*) FROM packets WHERE capture_id=?", (cid,)).fetchone()[0] == len(data)
            finally:
                stop.set()
                task.result()
        report["used"] = table_bytes(c)
        assert report["used"] == ledger_bytes(c) <= quota
        assert not c.execute("PRAGMA foreign_key_check").fetchone()
    report["usage"] = {k: v if k == "peak_rss" else v-start_usage[k] for k, v in usage().items()}
    return report


def audit(source, directory, steady=False):
    before, after = directory/"v14.backup", directory/"v15.sqlite"
    db = Database(before)
    db.initialize()
    with db.connect() as c:
        c.execute("ATTACH DATABASE ? AS sample", (str(source),))
        c.execute("INSERT INTO storage_policy VALUES(1,?,0)", (StoragePolicy().model_dump_json(),))
        c.execute("""INSERT INTO captures(id,import_id,filename,file_size,created_at,status,packet_index_status)
            SELECT capture_id,capture_id,'sample',0,0,'completed','ready' FROM (
                SELECT capture_id FROM sample.packets UNION SELECT capture_id FROM sample.flows)""")
        c.execute("INSERT INTO flows SELECT * FROM sample.flows")
        c.execute("INSERT INTO packets SELECT * FROM sample.packets NOT INDEXED")
        baseline = table_bytes(c)
    build = runpy.run_path(str(Path(__file__).with_name("compact-packets.py")))["build"]
    start = time.perf_counter()
    cpu = time.process_time()
    report = build(before, after)
    report.update(elapsed_s=time.perf_counter()-start,cpu_s=time.process_time()-cpu,
                  original_l2=baseline,file_bytes=after.stat().st_size)
    db = Database(after)
    db.initialize()
    with db.connect() as c:
        report["pages"] = dict(c.execute("SELECT name,pgsize FROM dbstat('main',1)"))
        report["free_bytes"] = c.execute("SELECT freelist_count*page_size FROM pragma_freelist_count,pragma_page_size").fetchone()[0]
        report["flow_bytes"] = table_bytes(c, ("flows",))
        report["packet_cost"] = (report["used"]-report["flow_bytes"])/report["rows"]
    if steady:
        report["v14"] = exercise(before, source, directory)
        report["v15"] = exercise(after, source, directory)
        assert report["v14"]["digest"] == report["v15"]["digest"]
    with db.connect() as c:
        c.execute("BEGIN IMMEDIATE")
        set_balance(c, table_bytes(c), True, time.time())
        c.commit()
        for rollback in (True, False):
            c.execute("BEGIN IMMEDIATE")
            for row in c.execute("SELECT uuid FROM packet_keys WHERE kid>0 ORDER BY kid LIMIT 32").fetchall():
                with metadata_write(c):
                    delete_packets(c,row[0])
            if rollback:
                c.rollback()
            else:
                c.commit()
            assert ledger_bytes(c) == table_bytes(c)
    report["delete_rollback_verified"] = True
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("sample",type=Path)
    parser.add_argument("report",type=Path)
    parser.add_argument("--steady", action="store_true", help="also exercise 100 retire/publish pairs")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=args.report.parent) as tmp:
        source = Path(tmp)/"sample.db"
        runpy.run_path(str(Path(__file__).with_name("benchmark-p229.py")))["load"](args.sample,source)
        result = audit(source,Path(tmp),args.steady)
        args.report.write_text(json.dumps(result,indent=2),encoding="utf8")
        print(result["rows"],result["packet_cost"])
