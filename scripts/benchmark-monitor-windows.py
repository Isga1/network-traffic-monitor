"""Replay real TShark fields into isolated monitor databases for window benchmarks."""

import argparse
import hashlib
import json
import math
import os
import re
import shutil
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import contextmanager
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

LOCAL = "172.18.19.4"
SAMPLE = ROOT / "document/testdata/tcp-baseline.pcapng"
WINDOWS = (300, 3600, 86400, 604800)


def seed(directory, sizes):
    from backend.config import find_tshark
    from backend.core.analyzer import analyze_capture

    template = []
    analyze_capture(SAMPLE, find_tshark(), {LOCAL}, 60, packet_sink=template.append)
    for size in sizes:
        target = directory / str(size)
        target.mkdir(parents=True, exist_ok=True)
        if (target / "monitor.sqlite3").exists():
            raise ValueError(f"Fixture already exists: {target}")
        fixture = seed_size(target, size, template)
        (target / "fixture.json").write_text(json.dumps(fixture, indent=2), encoding="utf-8")
        print(json.dumps(fixture), flush=True)


def seed_size(target, size, template):
    from backend.storage.db import Database

    db = Database(target / "monitor.sqlite3")
    db.initialize()
    end = (int(time.time()) // 3600 - 1) * 3600
    start = end - WINDOWS[-1]
    # Leave the latest window dense, most of the week sparse, and introduce
    # unconfirmed intervals between recordings. Selected shards rotate
    # addresses using the same mapping on both ends of each tuple.
    blocks = (
        (start, end - 86400, 500, size * 42 // 100),
        (end - 86400, end - 3600, 480, size * 30 // 100),
        (end - 3600, end - 300, 330, size * 20 // 100),
    )
    blocks += ((end - 300, end, 30, size - sum(b[3] for b in blocks)),)
    job, run = str(uuid4()), str(uuid4())
    ips = json.dumps([LOCAL])
    columns = tuple(key for key in asdict(template[0]) if key != "flow_index")
    with db.connect() as c:
        c.execute("INSERT INTO monitor_jobs (id,request_id,parameters,interface,profile,local_ips,source_label,status,created_at,started_at,stopped_at) "
                  "VALUES (?,?,'{}','benchmark','all',?,'PCAP replay','completed',?,?,?)", (job, job, ips, start, start, end))
        c.execute("INSERT INTO monitor_capture_runs (id,monitor_id,started_at,ended_at,observed_until,status) VALUES (?,?,?,?,?,'ended')",
                  (run, job, start, end, end))
        c.execute(f"CREATE TEMP TABLE template ({','.join(columns)})")
        c.executemany(f"INSERT INTO template VALUES ({','.join('?' for _ in columns)})",
                      (tuple(getattr(p, name) for name in columns) for p in template))
        c.execute("CREATE TEMP TABLE copies (copy INTEGER PRIMARY KEY)")
        c.executemany("INSERT INTO copies VALUES (?)", ((i,) for i in range(math.ceil(size / len(template)))))
        c.execute("""CREATE TEMP TABLE batch AS SELECT *,NULL AS a_ip,NULL AS a_port,
                    NULL AS b_ip,NULL AS b_port FROM template WHERE 0""")
        c.commit()
        offset, max_batch = 0, 0
        for low, high, count, packets in blocks:
            for slot in range(count):
                sequence = offset + slot
                begin = low + (high - low) * slot // count
                finish = begin + 10
                n = packets * (slot + 1) // count - packets * slot // count
                if count == 500 and slot % 13 == 0 and slot + 1 < count:
                    n -= 1
                if count == 500 and slot % 13 == 1:
                    n += 1
                max_batch = max(n, max_batch)
                replay_segment(c, columns, len(template), job, run, sequence, begin, finish, n, ips)
                if sequence % 24 == 23:
                    c.commit()
            offset += count
        c.commit()
        c.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        summary = c.execute("SELECT COUNT(*),SUM(analyzed_packet_count),SUM(total_byte_count) FROM captures").fetchone()
        distinct = c.execute("SELECT COUNT(*) FROM (SELECT DISTINCT protocol,a_ip,a_port,b_ip,b_port FROM flows)").fetchone()[0]
        addresses = c.execute("SELECT COUNT(*) FROM (SELECT a_ip FROM flows UNION SELECT b_ip FROM flows)").fetchone()[0]
        published = c.execute("SELECT processed_packets FROM monitor_jobs WHERE id=?", (job,)).fetchone()[0]
        assert published == size, (published, size)
    return {"packets": size, "analyzed_packets": summary[1], "frame_bytes": summary[2], "job": job, "start": start, "end": end,
            "segments": summary[0], "max_segment_packets": max_batch, "unique_five_tuples": distinct, "unique_flow_ips": addresses,
            "template_packets": len(template), "sqlite_bytes": db.path.stat().st_size}


def replay_segment(c, columns, sample_size, job, run, sequence, begin, finish, n, ips):
    from backend.packets.insights import aggregate_packets, save_insights
    from backend.monitor.monitor import publish_segment
    from backend.storage.storage import publish_rollups

    cid = str(uuid4())
    c.execute("DELETE FROM batch")
    # Use the captured nanoseconds and display fields. Spread template frames
    # over the shard; selected shards remap routable identities consistently.
    c.execute(f"""
        INSERT INTO batch ({','.join(columns)})
        WITH replay AS (
            SELECT t.*,packet_id+copy*? AS number,
                (copy+1+(?%500)*73)*256 AS address_base
            FROM copies CROSS JOIN template t
            WHERE copy<? AND packet_id+copy*?<=?
        ), mapped AS (
            SELECT *,CASE WHEN ? AND source_ip<>? AND substr(source_ip,1,1) BETWEEN '1' AND '9'
                            AND instr(source_ip,':')=0
                        THEN printf('10.%d.%d.%d',address_base/65536%256,address_base/256%256,
                            CAST(substr(source_ip, length(rtrim(source_ip,'0123456789'))+1) AS INTEGER)%254+1)
                        ELSE source_ip END AS src,
                     CASE WHEN ? AND destination_ip<>? AND substr(destination_ip,1,1) BETWEEN '1' AND '9'
                            AND instr(destination_ip,':')=0
                        THEN printf('10.%d.%d.%d',address_base/65536%256,address_base/256%256,
                            CAST(substr(destination_ip, length(rtrim(destination_ip,'0123456789'))+1) AS INTEGER)%254+1)
                        ELSE destination_ip END AS dst
            FROM replay
        )
        SELECT number,?+(number-1)*10/MAX(?,1),time_nanoseconds,frame_length,captured_length,
               COALESCE(src,source),COALESCE(dst,destination),protocol,protocols,info,
               src,dst,source_port,destination_port,transport_protocol,direction,tcp_flags
        FROM mapped ORDER BY number
    """, (sample_size, sequence, math.ceil(n / sample_size), sample_size, n,
          sequence % 3 == 0, LOCAL, sequence % 3 == 0, LOCAL, begin, n))
    c.execute("""UPDATE batch SET
              a_ip=IIF((ip_key(source_ip),source_port)<=(ip_key(destination_ip),destination_port),source_ip,destination_ip),
              a_port=IIF((ip_key(source_ip),source_port)<=(ip_key(destination_ip),destination_port),source_port,destination_port),
              b_ip=IIF((ip_key(source_ip),source_port)<=(ip_key(destination_ip),destination_port),destination_ip,source_ip),
              b_port=IIF((ip_key(source_ip),source_port)<=(ip_key(destination_ip),destination_port),destination_port,source_port)
              WHERE source_ip IS NOT NULL AND destination_ip IS NOT NULL AND source_port IS NOT NULL
              AND destination_port IS NOT NULL AND transport_protocol IS NOT NULL""")
    c.execute("""INSERT INTO captures (id,import_id,filename,source_type,local_ips,file_size,created_at,completed_at,status,
                 start_time,end_time,total_packet_count,analyzed_packet_count,total_byte_count,analyzed_byte_count,
                 packet_index_status,monitor_id,segment_index)
                 SELECT ?,?,'tcp-baseline.pcapng','monitor_segment',?,0,?,?,'completed',
                     MIN(time_seconds+time_nanoseconds/1e9),MAX(time_seconds+time_nanoseconds/1e9),
                     COUNT(*),COUNT(a_ip),COALESCE(SUM(frame_length),0),
                     COALESCE(SUM(IIF(a_ip IS NOT NULL,frame_length,0)),0),'ready',?,? FROM batch""",
              (cid, cid, ips, begin, finish, job, sequence))
    c.execute("""INSERT INTO flows (capture_id,protocol,a_ip,a_port,b_ip,b_port,start_time,end_time,
                 a_to_b_packets,a_to_b_bytes,b_to_a_packets,b_to_a_bytes,direction)
                 SELECT ?,transport_protocol,a_ip,a_port,b_ip,b_port,
                     MIN(time_seconds+time_nanoseconds/1e9),MAX(time_seconds+time_nanoseconds/1e9),
                     SUM(source_ip=a_ip AND source_port=a_port),
                     SUM(IIF(source_ip=a_ip AND source_port=a_port,frame_length,0)),
                     SUM(NOT(source_ip=a_ip AND source_port=a_port)),
                     SUM(IIF(source_ip=a_ip AND source_port=a_port,0,frame_length)),
                     COALESCE(IIF(MIN(IIF(tcp_flags & 18=2,direction,NULL))=MAX(IIF(tcp_flags & 18=2,direction,NULL)),
                                  MIN(IIF(tcp_flags & 18=2,direction,NULL)),NULL),'unknown')
                 FROM batch WHERE a_ip IS NOT NULL GROUP BY transport_protocol,a_ip,a_port,b_ip,b_port""", (cid,))
    c.execute("UPDATE captures SET flow_count=(SELECT COUNT(*) FROM flows WHERE capture_id=?) WHERE id=?", (cid, cid))
    c.execute(f"""INSERT INTO packets (capture_id,{','.join(columns)},flow_id)
        SELECT ?,{','.join('b.' + name for name in columns)},f.id FROM batch b
        LEFT JOIN flows f ON f.capture_id=? AND (f.protocol,f.a_ip,f.a_port,f.b_ip,f.b_port)
        =(b.transport_protocol,b.a_ip,b.a_port,b.b_ip,b.b_port)""", (cid, cid))
    c.execute("INSERT INTO traffic_buckets SELECT ?,time_seconds,direction,COUNT(*),SUM(frame_length) FROM batch "
              "WHERE a_ip IS NOT NULL GROUP BY time_seconds,direction", (cid,))
    c.execute("""INSERT INTO monitor_segments (id,monitor_id,sequence,capture_id,source_path,status,closed_at,
                   capture_run_id,coverage_start,coverage_end,coverage_source)
                 VALUES (?,?,?,?,?,'analyzing',?,?,?,?,'file_birthtime')""",
              (cid, job, sequence, cid, cid, finish, run, begin, finish))
    save_insights(c, cid, aggregate_packets(c, cid))
    publish_rollups(c, cid)
    publish_segment(c, cid)


def iso(timestamp):
    return datetime.fromtimestamp(timestamp, timezone.utc).isoformat().replace("+00:00", "Z")


def cases(size, span, end, extras):
    start = end - span
    time_range = {"start": iso(start), "end": iso(end)}
    grain = 1 if span <= 3600 else 60 if span <= 86400 else 3600
    yield "summary", "GET", "", time_range
    yield "flows", "GET", "/flows", time_range
    yield "packets", "GET", "/packets", time_range
    yield "insights", "GET", "/insights", time_range
    yield "ips", "POST", "/ips/query", time_range
    yield "traffic", "GET", "/traffic", {**time_range, "interval_seconds": grain}
    if extras:
        depth = min(100000, size // 20)
        yield "summary_light", "GET", "", {**time_range, "light": "true"}
        yield "packets_deep_time", "GET", "/packets", {**time_range, "offset": depth}
        yield "packets_sorted_deep", "GET", "/packets", {**time_range, "offset": depth, "sort": "frame_length", "order": "desc"}
        yield "flows_sorted_filtered", "GET", "/flows", {**time_range, "ip": LOCAL, "sort": "byte_count", "order": "desc", "offset": 300}
        yield "insights_boundary_filtered", "GET", "/insights", {
            "start": iso(start + .123456), "end": iso(end - 5.876543), "protocol": "tcp",
        }
        yield "ips_source_sorted", "POST", "/ips/query", {**time_range, "view": "source", "sort": "ip", "min_packets": 2, "offset": 100}
        yield "ips_endpoints_filtered", "POST", "/ips/query", {
            **time_range, "view": "endpoints", "ip": LOCAL, "min_flows": 2, "sort": "flow_count",
        }


def exact_payload(data):
    data = dict(data)
    for key in ("data_version", "totals_count_basis", "address_notes", "geoip_status"):
        data.pop(key, None)
    if "coverage" in data:
        data["coverage"] = {key: data["coverage"][key] for key in (
            "layers", "aggregate_resolutions", "totals_available", "partial_metadata", "unavailable_count",
        )}
    for item in data.get("items", []):
        for key in ("address_geo", "address_notes"):
            item.pop(key, None)
    return data


def digest(data):
    return hashlib.sha256(json.dumps(exact_payload(data), sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def metrics(values):
    return {"median": round(statistics.median(values), 3), "p95": round(sorted(values)[math.ceil(len(values) * .95) - 1], 3)}


def measure(directory, args):
    import httpx
    from fastapi.testclient import TestClient

    sys.path.insert(0, str(args.repo))
    from backend.config import Settings
    from backend.main import create_app

    results = {}
    for size in args.sizes:
        data_path = directory / str(size)
        fixture = json.loads((data_path / "fixture.json").read_text(encoding="utf-8"))
        with agent(args, data_path) as (host, token), tempfile.TemporaryDirectory(prefix="window-panel-") as panel:
            settings = Settings(data_dir=Path(panel), mode="panel", web_enabled=False, panel_admin_password_file=None)
            with httpx.Client(base_url=host, trust_env=False, timeout=10) as monitor, TestClient(create_app(settings)) as client:
                node = client.post("/api/v1/nodes", json={"name": "Benchmark Agent", "base_url": host, "token": token}).raise_for_status()
                root = "/api/v1/nodes/" + node.json()["node_id"]
                client.get(root + "/health").raise_for_status()
                base = root + "/analysis/monitors/" + fixture["job"]
                before = monitor.get("/bench/metrics").json()
                records = {}
                results[str(size)] = {"fixture": fixture, "windows": records, "agent_start": before}
                for span in WINDOWS:
                    records[str(span)] = records_by_case = {}
                    for name, method, route, params in cases(size, span, fixture["end"], args.extras):
                        if args.only and name not in args.only:
                            continue
                        monitor.post("/bench/reset").raise_for_status()
                        initial = monitor.get("/bench/metrics").json()
                        samples, headers, statuses, hashes = [], [], [], []
                        for _ in range(args.repeats):
                            tick = time.perf_counter()
                            response = client.request(method, base + route, **({"json": params} if method == "POST" else {"params": params}))
                            samples.append((time.perf_counter() - tick) * 1000)
                            statuses.append(response.status_code)
                            if response.is_success:
                                hashes.append(digest(response.json()))
                            headers.append({name: float(ms) for name, ms in
                                            re.findall(r"([a-z_]+);dur=([\d.]+)", response.headers.get("server-timing", ""))})
                            if not response.is_success:
                                break
                        post = monitor.get("/bench/metrics").json()
                        phases = {key: metrics([m[key] for m in headers if key in m]) for key in {k for m in headers for k in m}}
                        records_by_case[name] = {
                            "e2e_ms": metrics(samples), "cold_ms": round(samples[0], 3),
                            "warm_ms": metrics(samples[1:]) if len(samples) > 1 else None,
                            "samples_ms": [round(v, 3) for v in samples], "statuses": statuses,
                            "payload_sha256": sorted(set(hashes)), "server_timing_ms": phases,
                            "agent_cpu_ms": round((post["cpu_seconds"] - initial["cpu_seconds"]) * 1000, 2),
                            "peak_working_set_kib": post["peak_working_set_kib"], "sqlite_temp_peak_bytes": post["temp_bytes"],
                        }
                        if not response.is_success:
                            records_by_case[name]["error"] = response.json()
                    print(f"{args.repo.name} {size} {span}s: " +
                          ", ".join(f"{k}={v['cold_ms']}/{v['statuses'][0]}" for k, v in records_by_case.items()), flush=True)
                    results[str(size)]["agent_end"] = monitor.get("/bench/metrics").json()
                    args.output.write_text(json.dumps(results, indent=2), encoding="utf-8")
                if args.explain and size == args.sizes[0]:
                    monitor.post("/bench/explain").raise_for_status()
                    for _, method, route, params in cases(size, WINDOWS[-1], fixture["end"], True):
                        client.request(method, base + route, **({"json": params} if method == "POST" else {"params": params}))
                    results[str(size)]["explain_query_plan"] = monitor.get("/bench/explain").raise_for_status().json()
        args.output.write_text(json.dumps(results, indent=2), encoding="utf-8")


@contextmanager
def agent(args, directory, native=False):
    import httpx

    with socket.socket() as port:
        port.bind(("127.0.0.1", 0))
        number = port.getsockname()[1]
    host, token = f"http://127.0.0.1:{number}", uuid4().hex
    with tempfile.TemporaryDirectory(prefix="window-sqlite-", ignore_cleanup_errors=True) as scratch:
        env = {**os.environ, "TEMP": scratch, "TMP": scratch, "SQLITE_TMPDIR": scratch, "WINDOW_BENCH_TOKEN": token}
        command = [sys.executable, __file__, str(directory), "--repo", str(args.repo), "--serve", str(number)]
        if native:
            command.extend(("--interface", args.interface))
        process = subprocess.Popen(command, env=env)
        try:
            with httpx.Client(base_url=host, trust_env=False, timeout=3) as client:
                deadline = time.monotonic() + 30
                while time.monotonic() < deadline:
                    if process.poll() is not None:
                        raise RuntimeError(f"Agent exited: {process.returncode}")
                    try:
                        client.get("/bench/metrics").raise_for_status()
                        break
                    except httpx.TransportError:
                        time.sleep(.1)
                else:
                    raise RuntimeError("Agent did not start")
            yield host, token
        finally:
            process.terminate()
            process.wait(timeout=15)


def serve(directory, args):
    import uvicorn

    sys.path.insert(0, str(args.repo))
    from backend.config import Settings
    from backend.main import create_app
    from backend.storage.storage import StorageManager
    from backend.monitor.capture import dumpcap_health
    from backend.core.analyzer import check_tshark

    settings = Settings(data_dir=directory, mode="agent", web_enabled=False, agent_token=os.environ["WINDOW_BENCH_TOKEN"],
                        capture_interfaces=[args.interface] if args.interface else [])
    app = create_app(settings)
    database = app.state.database
    database.initialize()
    if not args.interface:
        # Benchmark >2 GiB indexes without triggering production L2 cleanup.
        # Only the real query handlers and authorization run on this worker.
        app.state.tshark = check_tshark(settings.tshark_path)
        app.state.dumpcap = dumpcap_health(settings)
        app.state.storage = StorageManager(settings, database)
    scratch = Path(os.environ["SQLITE_TMPDIR"])
    peak = {"temp_bytes": 0, "temp_files": 0}
    plans = []
    tracing = threading.Event()
    original_connect = database.connect

    @contextmanager
    def traced_connection():
        with original_connect() as c:
            def explain(sql):
                normalized = " ".join(sql.split())
                if not normalized.startswith(("EXPLAIN", "SELECT", "WITH", "CREATE TEMP", "INSERT INTO")):
                    return
                if not re.search(r"\b(packets|flows|monitor_buckets|monitor_segments|capture_insights|ip_groups)\b", normalized):
                    return
                plan = [row[3] for row in c.execute("EXPLAIN QUERY PLAN " + normalized)]
                if plan:
                    item = {"statement": normalized[:250], "plan": plan}
                    if item not in plans:
                        plans.append(item)

            if tracing.is_set():
                c.set_trace_callback(explain)
            yield c

    database.connect = traced_connection

    def sample_temp():
        while True:
            sizes = []
            for path in scratch.iterdir():
                try:
                    sizes.append(path.stat().st_size)
                except FileNotFoundError:
                    pass
            peak["temp_bytes"] = max(peak["temp_bytes"], sum(sizes))
            peak["temp_files"] = max(peak["temp_files"], len(sizes))
            time.sleep(.005)

    threading.Thread(target=sample_temp, daemon=True).start()

    @app.get("/bench/metrics")
    def read_metrics():
        return {"cpu_seconds": time.process_time(), "peak_working_set_kib": peak_rss(), **peak}

    @app.post("/bench/reset")
    def reset():
        if cache := getattr(database, "analysis_cache", None):
            with cache.lock:
                cache.items.clear()
                cache.bytes = 0
        peak.update(temp_bytes=0, temp_files=0)
        return {}

    @app.post("/bench/explain")
    def start_plans():
        tracing.set()
        return {}

    @app.get("/bench/explain")
    def finish_plans():
        tracing.clear()
        return plans

    uvicorn.run(app, host="127.0.0.1", port=args.serve, lifespan="on" if args.interface else "off", access_log=False, log_level="warning")


def peak_rss():
    if os.name != "nt":
        import resource

        return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    import ctypes

    class Memory(ctypes.Structure):
        _fields_ = [("size", ctypes.c_ulong), ("faults", ctypes.c_ulong), ("peak_working_set", ctypes.c_size_t),
                    ("working_set", ctypes.c_size_t), ("others", ctypes.c_size_t * 6)]

    counters = Memory()
    counters.size = ctypes.sizeof(counters)
    current = ctypes.windll.kernel32.GetCurrentProcess
    current.restype = ctypes.c_void_p
    ctypes.windll.psapi.GetProcessMemoryInfo(ctypes.c_void_p(current()), ctypes.byref(counters), counters.size)
    return counters.peak_working_set // 1024


def index_trial(directory, size):
    import sqlite3

    from backend.storage.db import Database

    db = Database(directory / str(size) / "monitor.sqlite3")
    with tempfile.TemporaryDirectory(prefix="window-index-trial-") as scratch, db.connect() as c:
        c.execute("ATTACH DATABASE ? AS trial", (str(Path(scratch) / "minutes.sqlite3"),))
        try:
            existing = dict(c.execute("SELECT name,SUM(pgsize) FROM dbstat WHERE name IN "
                                      "('packets','flows','capture_insights','monitor_buckets') GROUP BY name"))
        except sqlite3.OperationalError:
            existing = {}
        options = {
            "five_tuple": ("minute,transport,a_ip,a_port,b_ip,b_port", """
                SELECT p.time_seconds/60 AS minute,f.protocol AS transport,f.a_ip,f.a_port,f.b_ip,f.b_port,
                       COUNT(*),SUM(p.frame_length) FROM packets p JOIN flows f ON f.id=p.flow_id
                GROUP BY minute,transport,f.a_ip,f.a_port,f.b_ip,f.b_port
            """),
            "remote_ip_direction": ("minute,ip,direction", """
                SELECT time_seconds/60 AS minute,
                       CASE WHEN source_ip=? THEN destination_ip ELSE source_ip END AS ip,direction,COUNT(*),SUM(frame_length)
                FROM packets WHERE source_ip IS NOT NULL AND destination_ip IS NOT NULL
                    AND (source_ip=?) != (destination_ip=?)
                GROUP BY minute,ip,direction
            """),
            "protocol_stack": ("minute,protocols,protocol", """
                SELECT time_seconds/60 AS minute,protocols,protocol,COUNT(*),SUM(frame_length)
                FROM packets GROUP BY minute,protocols,protocol
            """),
        }
        result = {"packets": size, "existing_table_bytes": existing, "sqlite_bytes": db.path.stat().st_size, "minutes": {}}
        for name, (keys, sql) in options.items():
            params = (LOCAL, LOCAL, LOCAL) if name == "remote_ip_direction" else ()
            before = c.execute("PRAGMA trial.page_count").fetchone()[0]
            plan = [row[3] for row in c.execute("EXPLAIN QUERY PLAN " + sql, params)]
            started, cpu = time.perf_counter(), time.process_time()
            c.execute(f"CREATE TABLE trial.{name} ({keys},packet_count,byte_count,PRIMARY KEY({keys})) WITHOUT ROWID")
            c.execute(f"INSERT INTO trial.{name} " + sql, params)
            c.commit()
            written = c.execute("PRAGMA trial.page_count").fetchone()[0] - before
            result["minutes"][name] = {
                "rows": c.execute(f"SELECT COUNT(*) FROM trial.{name}").fetchone()[0],
                "bytes": written * c.execute("PRAGMA trial.page_size").fetchone()[0],
                "build_ms": round((time.perf_counter() - started) * 1000, 1),
                "cpu_ms": round((time.process_time() - cpu) * 1000, 1),
                "explain_query_plan": plan,
            }
        return result


def verify_counts(directory, args):
    import sqlite3
    import httpx

    result = {}
    for size in args.sizes:
        target = directory / str(size)
        fixture = json.loads((target / "fixture.json").read_text(encoding="utf-8"))
        end = fixture["end"]
        expected = {}
        with sqlite3.connect(target / "monitor.sqlite3") as c:
            bins = c.execute("""
                SELECT CASE WHEN time_seconds>=? THEN 300 WHEN time_seconds>=? THEN 3600
                            WHEN time_seconds>=? THEN 86400 ELSE 604800 END AS span,
                    COUNT(*),SUM(frame_length),COUNT(flow_id),
                    SUM(CASE WHEN flow_id IS NOT NULL THEN frame_length ELSE 0 END)
                FROM packets WHERE time_seconds>=? AND time_seconds<? GROUP BY span
            """, (end - 300, end - 3600, end - 86400, end - 604800, end)).fetchall()
            for span in WINDOWS:
                expected[span] = [sum(row[i] for row in bins if row[0] <= span) for i in range(1, 5)]
            flows = c.execute("""
                SELECT COUNT(*) FROM (
                    SELECT f.protocol,f.a_ip,f.a_port,f.b_ip,f.b_port FROM flows f
                    WHERE EXISTS (SELECT 1 FROM packets p WHERE p.capture_id=f.capture_id AND p.flow_id=f.id)
                    GROUP BY f.protocol,f.a_ip,f.a_port,f.b_ip,f.b_port
                )
            """).fetchone()[0]
        with agent(args, target) as (host, token), httpx.Client(
            base_url=host, headers={"Authorization": "Bearer " + token}, trust_env=False, timeout=45,
        ) as client:
            path = "/api/v1/analysis/monitors/" + fixture["job"]
            received_flows = None
            for span in WINDOWS:
                summary = client.get(path, params={"start": iso(end - span), "end": iso(end), "light": span != WINDOWS[-1]}).raise_for_status().json()
                observed = [summary[name] for name in ("total_packet_count", "total_byte_count", "analyzed_packet_count", "analyzed_byte_count")]
                assert observed == expected[span], (size, span, observed, expected[span])
                if span == WINDOWS[-1]:
                    received_flows = summary["flow_count"]
            assert received_flows == flows, (received_flows, flows)
        result[str(size)] = {"count_fields": ["total_packet_count", "total_byte_count", "analyzed_packet_count", "analyzed_byte_count"],
                             "window_totals": expected, "week_distinct_five_tuples": flows}
        print(json.dumps(result[str(size)]), flush=True)
    return result


def prepare_saved_lengths(source, destination, sizes):
    from backend.storage.db import Database
    from backend.packets.insights import frame_length_counts

    results = {}
    for size in sizes:
        original, target = source / str(size), destination / str(size)
        target.mkdir(parents=True, exist_ok=True)
        db = Database(target / "monitor.sqlite3")
        if db.path.exists():
            raise ValueError(f"Fixture already exists: {target}")
        shutil.copyfile(original / db.path.name, db.path)
        fixture = json.loads((original / "fixture.json").read_text(encoding="utf-8"))
        started, cpu = time.perf_counter(), time.process_time()
        with db.connect() as c:
            captures = c.execute("SELECT id FROM captures ORDER BY segment_index").fetchall()
            bins = encoded = 0
            for i, (cid,) in enumerate(captures, 1):
                if (counts := frame_length_counts(c, cid)) is not None:
                    payload = json.dumps(counts, separators=(",", ":"))
                    c.execute("UPDATE capture_insights SET summary_json=json_set(summary_json,'$.frame_lengths',json(?)) WHERE capture_id=?",
                              (payload, cid))
                    bins += len(counts)
                    encoded += len(payload)
                if i % 32 == 0:
                    c.commit()
            c.commit()
            c.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        fixture.update({"sqlite_bytes": db.path.stat().st_size, "frame_length_bins": bins, "frame_length_json_bytes": encoded,
                        "length_rollup_offline_ms": round((time.perf_counter() - started) * 1000, 2),
                        "length_rollup_offline_cpu_ms": round((time.process_time() - cpu) * 1000, 2)})
        (target / "fixture.json").write_text(json.dumps(fixture, indent=2), encoding="utf-8")
        print(json.dumps(fixture), flush=True)
        results[str(size)] = fixture
    return results


def native_capture(directory, args):
    import httpx
    from fastapi.testclient import TestClient

    sys.path.insert(0, str(args.repo))
    from backend.config import Settings
    from backend.main import create_app
    from backend.monitor.capture import capture_interfaces

    source = directory / "1000000"
    fixture = json.loads((source / "fixture.json").read_text(encoding="utf-8"))
    if not args.interface:
        args.interface = next(i["name"] for i in capture_interfaces(Settings()) if i["loopback"])
    result = {}
    with tempfile.TemporaryDirectory(prefix="window-native-") as tmp:
        data = Path(tmp) / "agent"
        data.mkdir()
        shutil.copyfile(source / "monitor.sqlite3", data / "monitor.sqlite3")
        panel = Settings(data_dir=Path(tmp) / "panel", mode="panel", web_enabled=False, panel_admin_password_file=None)
        with (
            agent(args, data, native=True) as (host, token),
            TestClient(create_app(panel)) as client,
            httpx.Client(base_url=host, trust_env=False, timeout=10) as monitor,
        ):
            node = client.post("/api/v1/nodes", json={"name": "Native loopback", "base_url": host, "token": token}).raise_for_status()
            root = "/api/v1/nodes/" + node.json()["node_id"]
            client.get(root + "/health").raise_for_status()
            for name, readers in (("capture_only", False), ("capture_with_window_queries", True)):
                result[name] = capture_case(client, root, monitor, args.interface, fixture, args.native, readers)
                print(json.dumps(result[name]), flush=True)
    return result


def capture_case(client, root, monitor, interface, fixture, seconds, readers):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sink:
        sink.bind(("127.0.0.1", 0))
        port = sink.getsockname()[1]
        job = client.post(root + "/monitor/jobs", json={
            "request_id": str(uuid4()), "interface": interface, "profile": "all",
            "local_ips": ["127.0.0.1"], "source_label": "Window benchmark native",
        }).raise_for_status().json()["job_id"]
        job_url = root + "/monitor/jobs/" + job
        history = root + "/analysis/monitors/" + fixture["job"]
        finished = threading.Event()
        observations = []

        def query_history():
            requests = []
            shift = 0
            while not finished.is_set():
                for name, method, route, params in cases(fixture["packets"], 86400, fixture["end"] - shift, False):
                    if finished.is_set():
                        break
                    tick = time.perf_counter()
                    response = client.request(method, history + route, **({"json": params} if method == "POST" else {"params": params}))
                    requests.append({"name": name, "status": response.status_code, "ms": (time.perf_counter() - tick) * 1000})
                shift += 1
            return requests

        def wait_status(ready):
            deadline = time.monotonic() + 50
            while time.monotonic() < deadline:
                state = client.get(job_url).raise_for_status().json()
                if ready(state):
                    return state
                if state["status"] in ("failed", "interrupted"):
                    raise RuntimeError(str(state))
                time.sleep(.2)
            raise RuntimeError("Capture state did not converge")

        requests, sent = [], 0
        before = monitor.get("/bench/metrics").json()
        try:
            warm = wait_status(lambda row: row["status"] == "running")
            with ThreadPoolExecutor(max_workers=1) as executor, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
                history_reads = executor.submit(query_history) if readers else None
                end = time.monotonic() + seconds
                next_check = time.monotonic()
                try:
                    while time.monotonic() < end:
                        sender.sendto(b"monitor-window-benchmark", ("127.0.0.1", port))
                        sent += 1
                        if time.monotonic() >= next_check:
                            state = client.get(job_url).raise_for_status().json()
                            observations.append({k: state[k] for k in ("pending_segments", "lag_seconds", "processed_packets")})
                            next_check += 1
                        time.sleep(.005)
                finally:
                    finished.set()
                if history_reads:
                    requests = history_reads.result()
        finally:
            client.post(job_url + "/stop").raise_for_status()
        state = wait_status(lambda row: row["status"] == "completed")
        after = monitor.get("/bench/metrics").json()
        return {
            "seconds": seconds, "sent_udp": sent, "published_packets": state["processed_packets"] - warm["processed_packets"],
            "published_segments": state["processed_segments"] - warm["processed_segments"],
            "lost_segments": state["lost_segments"], "failed_segments": state["failed_segments"], "queue_pauses": state["queue_pauses"],
            "peak_pending_segments": max(item["pending_segments"] for item in observations),
            "peak_lag_seconds": max((item["lag_seconds"] or 0) for item in observations),
            "pending_at_end": state["pending_segments"], "capture_phases": state["performance"],
            "agent_cpu_ms": round((after["cpu_seconds"] - before["cpu_seconds"]) * 1000, 2),
            "agent_peak_rss_kib": after["peak_working_set_kib"], "requests": len(requests),
            "history_latency_ms": metrics([r["ms"] for r in requests]) if requests else None,
            "failed_requests": [r for r in requests if r["status"] >= 400],
        }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--seed", nargs="+", type=int, metavar="PACKETS")
    parser.add_argument("--sizes", nargs="+", type=int, default=[100000, 1000000, 5000000, 6000000])
    parser.add_argument("--repo", type=Path, default=ROOT)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--repeats", type=int, default=4)
    parser.add_argument("--extras", action="store_true")
    parser.add_argument("--only", nargs="+", metavar="CASE")
    parser.add_argument("--explain", action="store_true")
    parser.add_argument("--serve", type=int)
    parser.add_argument("--interface")
    parser.add_argument("--native", type=int, metavar="SECONDS")
    parser.add_argument("--index-trial", type=int, metavar="PACKETS")
    parser.add_argument("--verify-counts", action="store_true")
    parser.add_argument("--prepare-saved-lengths", type=Path, metavar="NEW_FIXTURE_DIRECTORY")
    args = parser.parse_args()
    if args.seed:
        seed(args.directory, args.seed)
    elif args.serve:
        serve(args.directory, args)
    elif args.native:
        args.output.write_text(json.dumps(native_capture(args.directory, args), indent=2), encoding="utf-8")
    elif args.index_trial:
        args.output.write_text(json.dumps(index_trial(args.directory, args.index_trial), indent=2), encoding="utf-8")
    elif args.verify_counts:
        args.output.write_text(json.dumps(verify_counts(args.directory, args), indent=2), encoding="utf-8")
    elif args.prepare_saved_lengths:
        args.output.write_text(json.dumps(prepare_saved_lengths(args.directory, args.prepare_saved_lengths, args.sizes), indent=2),
                               encoding="utf-8")
    elif args.output:
        measure(args.directory, args)


if __name__ == "__main__":
    main()
