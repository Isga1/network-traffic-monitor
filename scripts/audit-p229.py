"""Exercise the actual offline converter, including every ledger object, on a masked sample."""
import argparse
import json
import runpy
import sqlite3
import sys
import tempfile
import time
from contextlib import closing
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from backend.db import Database
from backend.storage import StoragePolicy
from backend.storage_capacity import table_bytes
from backend.compact import delete_packets
from backend.storage_capacity import metadata_write, set_balance, ledger_bytes


def audit(source, directory):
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
        report["free_bytes"] = c.execute("PRAGMA freelist_count").fetchone()[0]*4096
        report["flow_bytes"] = table_bytes(c, ("flows",))
        report["packet_cost"] = (report["used"]-report["flow_bytes"])/report["rows"]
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
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=args.report.parent) as tmp:
        source = Path(tmp)/"sample.db"
        runpy.run_path(str(Path(__file__).with_name("benchmark-p229.py")))["load"](args.sample,source)
        result = audit(source,Path(tmp))
        args.report.write_text(json.dumps(result,indent=2),encoding="utf8")
        print(result["rows"],result["packet_cost"])
