"""Replay a masked sample into disposable databases. Never opens a live database."""
import argparse
import functools
import gzip
import hashlib
import ipaddress
import json
import os
import sqlite3
from contextlib import closing
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from backend.storage.migrations import SCHEMA


def load(source, path):
    c = sqlite3.connect(path, uri=True)
    c.executescript(SCHEMA)
    c.execute("ALTER TABLE packets ADD COLUMN tcp_flags INTEGER")
    c.execute("CREATE INDEX packets_flow_capture ON packets(flow_id,capture_id,packet_id)")
    fields = {}
    with gzip.open(source, "rt", encoding="utf8") as file:
        for line in file:
            name, names = json.loads(line)
            batch = []
            insert = f"INSERT INTO {name} VALUES ({','.join('?' for _ in names)})"
            for record in file:
                item = json.loads(record)
                if item[0] == "end":
                    fields[name] = item[1:]
                    break
                batch.append(item)
                if len(batch) == 5000:
                    c.executemany(insert, batch)
                    batch.clear()
            c.executemany(insert, batch)
    assert set(fields) == {"packets", "flows"}
    c.commit()
    c.close()
    return fields


@functools.lru_cache(16384)
def packed(value):
    if not value:
        return value
    try:
        ip = ipaddress.ip_address(value)
        return ip.packed if str(ip) == value else value
    except ValueError:
        return value


def unpack(value):
    return str(ipaddress.ip_address(value)) if isinstance(value, bytes) else value


def sizes(c):
    return dict(c.execute("SELECT name,pgsize FROM dbstat('main',1)"))


def timed(c, sql, args=()):
    start = time.perf_counter()
    rows = c.execute(sql, args).fetchall()
    return round(1000*(time.perf_counter()-start), 3), rows


def run(source, path, group):
    with closing(sqlite3.connect(path, uri=True)) as c:
        return measure(c, source, path, group)


def measure(c, source, path, group):
    c.execute("PRAGMA journal_mode=WAL")
    c.execute("PRAGMA temp_store=FILE")
    c.execute("ATTACH DATABASE ? AS src", (source.as_uri() + "?mode=ro",))
    c.create_function("pack", 1, packed, deterministic=True)
    c.create_function("unpack", 1, unpack, deterministic=True)
    sql = c.execute("SELECT sql FROM src.sqlite_schema WHERE name='packets'").fetchone()[0]
    columns = [r[1] for r in c.execute("PRAGMA src.table_info(packets)")]
    integer = group != "A"
    coded = group in ("D", "E", "Eid")
    addresses = group in ("E", "Eid")
    if integer:
        sql = sql.replace("capture_id TEXT", "capture_id INTEGER")
        c.execute("CREATE TABLE keys(id INTEGER PRIMARY KEY AUTOINCREMENT, uuid TEXT UNIQUE)")
    if group not in ("A", "B"):
        sql += " WITHOUT ROWID"
    inputs = {name: "p."+name for name in columns}
    outputs = inputs.copy()
    joins = ""
    c.execute(sql)
    c.execute("CREATE INDEX packets_capture_time ON packets(capture_id,time_seconds,time_nanoseconds)")
    c.execute("CREATE INDEX packets_flow_capture ON packets(flow_id,capture_id,packet_id)")
    start = time.perf_counter()
    if integer:
        c.execute("INSERT INTO keys(uuid) SELECT DISTINCT capture_id FROM src.packets")
        inputs["capture_id"] = "(SELECT id FROM keys WHERE uuid=p.capture_id)"
        outputs["capture_id"] = "k.uuid"
        joins = " JOIN keys k ON k.id=p.capture_id"
    if coded:
        # Keep native INTEGER affinity in dictionary references, including NULL.
        c.execute("DROP TABLE packets")
        for col in ["protocol","protocols","transport_protocol","direction"] + (["source_ip","destination_ip"] if group=="Eid" else []):
            sql = sql.replace(col+" TEXT", col+" INTEGER")
            c.execute(f"CREATE TABLE d_{col}(id INTEGER PRIMARY KEY, v TEXT UNIQUE)")
            c.execute(f"INSERT INTO d_{col}(v) SELECT DISTINCT {col} FROM src.packets WHERE {col} IS NOT NULL")
            inputs[col] = f"(SELECT id FROM d_{col} WHERE v=p.{col})"
            outputs[col] = f"(SELECT v FROM d_{col} WHERE id=p.{col})"
        if addresses:
            for side in ("source","destination"):
                sql = sql.replace(side+" TEXT NOT NULL",side+" TEXT")
                if group == "E":
                    inputs[side+"_ip"] = f"pack(p.{side}_ip)"
                    outputs[side+"_ip"] = f"unpack(p.{side}_ip)"
                inputs[side] = f"NULLIF(p.{side},p.{side}_ip)"
                outputs[side] = f"COALESCE(p.{side},{outputs[side+'_ip']})"
        c.execute(sql)
        c.execute("CREATE INDEX packets_capture_time ON packets(capture_id,time_seconds,time_nanoseconds)")
        c.execute("CREATE INDEX packets_flow_capture ON packets(flow_id,capture_id,packet_id)")
    c.execute("INSERT INTO packets SELECT "+",".join(inputs.values())+" FROM src.packets p NOT INDEXED")
    c.commit()
    result = {"build_s": round(time.perf_counter()-start, 3), "sizes": sizes(c),
              "wal": os.stat(str(path)+"-wal").st_size, "main": path.stat().st_size,
              "free": c.execute("PRAGMA freelist_count").fetchone()[0]*4096}
    view = ",".join(f"{expr} AS {col}" for col,expr in outputs.items())
    c.execute("CREATE TEMP VIEW decoded AS SELECT "+view+" FROM packets p"+joins)
    # Bidirectional identity: all keys unique, equal cardinality and every field equal.
    comparison = " AND ".join(f"d.{x} IS s.{x}" for x in columns)
    n = c.execute("SELECT COUNT(*) FROM packets").fetchone()[0]
    assert n == c.execute("SELECT COUNT(*) FROM src.packets").fetchone()[0]
    assert n == c.execute("SELECT COUNT(*) FROM decoded d CROSS JOIN src.packets s ON "
                          "s.capture_id=d.capture_id AND s.packet_id=d.packet_id WHERE "+comparison).fetchone()[0]
    result.update(rows=n, bytes_per_packet=round(sum(result["sizes"].values())/n, 2))
    ids = c.execute("SELECT capture_id,MAX(time_seconds) t FROM src.packets GROUP BY capture_id ORDER BY t DESC").fetchall()
    common = c.execute("SELECT source_ip,protocol,destination_port FROM src.packets WHERE destination_port IS NOT NULL "
                       "GROUP BY 1,2,3 ORDER BY count(*) DESC LIMIT 1").fetchone()
    result["queries"] = {}
    for window in (0,300,3600,86400):
        subset = [i for i,t in ids if t >= ids[0][1]-window] if window else [ids[0][0]]
        for filtered in (False,True):
            query = "SELECT * FROM decoded WHERE capture_id IN (SELECT value FROM json_each(?))"
            params = [json.dumps(subset)]
            if filtered:
                query += " AND source_ip=? AND protocol=? AND destination_port=?"
                params += list(common)
            query += " ORDER BY frame_length DESC,capture_id,packet_id LIMIT 50 OFFSET ?"
            params += [0 if filtered else min(10000,n//2) if window else 0]
            c.execute("PRAGMA shrink_memory")
            times = []
            for _ in range(3):
                ms, rows = timed(c, query, params)
                times.append(ms)
            result["queries"][str(window)+("-filter" if filtered else "")] = [
                times, hashlib.sha256(repr(rows).encode()).hexdigest(), len(rows)]
    result["plan"] = [r[-1] for r in c.execute("EXPLAIN QUERY PLAN "+query,params)]
    result["fk_plan"] = [r[-1] for r in c.execute("EXPLAIN QUERY PLAN SELECT 1 FROM packets WHERE flow_id=1")]
    result["retire_ms"] = []
    for cid,_ in ids[:100]:
        key = c.execute("SELECT id FROM keys WHERE uuid=?", (cid,)).fetchone()[0] if integer else cid
        before = time.perf_counter()
        c.execute("DELETE FROM packets WHERE capture_id=?", (key,))
        c.commit()
        result["retire_ms"].append(round(1000*(time.perf_counter()-before),3))
    c.close()
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("input",type=Path)
    parser.add_argument("output",type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=args.output.parent) as tmp:
        source = Path(tmp).resolve()/"baseline.db"
        summary = {"fields":load(args.input,source)}
        with closing(sqlite3.connect(source)) as db:
            summary["source"] = sizes(db)
        for group in ("A","B","C","D","E","Eid"):
            target = source.with_name(group+".db")
            item = run(source,target,group)
            summary[group] = item
            assert all(v[1:] == summary["A"]["queries"][k][1:] for k,v in item["queries"].items())
            args.output.write_text(json.dumps(summary,indent=2),encoding="utf8")
            print(group,item["rows"],item["bytes_per_packet"],item["build_s"],flush=True)
            target.unlink()
