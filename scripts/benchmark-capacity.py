"""Sustained loopback capture with a full L2, a larger L3 and concurrent WAL readers."""

import argparse
import json
import os
import socket
import struct
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from uuid import uuid4


def seed(db, settings, batches=24, packets=400):
    from backend.storage.storage import StorageManager, StoragePolicy
    from backend.storage.capacity import active_page_bytes

    db.initialize()
    now = time.time() - 86400
    with db.connect() as c:
        if not c.execute("SELECT sqlite_compileoption_used('ENABLE_DBSTAT_VTAB')").fetchone()[0]:
            raise RuntimeError("This benchmark requires SQLite dbstat for independent quota checks")
        # Small closed captures make the test run through several watermark
        # cycles. Keep enough real bucket rows for the whole DB to exceed L2.
        for index in range(batches):
            cid = str(uuid4())
            c.execute("""
                INSERT INTO captures(id,import_id,filename,file_size,status,packet_index_status,created_at,
                                     completed_at,total_packet_count,total_byte_count)
                VALUES (?,?,'history',0,'completed','ready',?,?,?,?)
            """, (cid, cid, now + index, now + index, packets, packets * 64))
            flow = c.execute("""
                INSERT INTO flows(capture_id,protocol,a_ip,a_port,b_ip,b_port,start_time,end_time,
                    a_to_b_packets,a_to_b_bytes,b_to_a_packets,b_to_a_bytes,direction)
                VALUES (?,'UDP','127.0.0.1',1234,'127.0.0.1',5678,?,?,?,?,0,0,'unknown')
            """, (cid, now + index, now + index + .4, packets, packets * 64)).lastrowid
            c.executemany("""
                INSERT INTO packets(capture_id,packet_id,time_seconds,time_nanoseconds,frame_length,captured_length,
                    source,destination,protocol,protocols,info,direction,flow_id)
                VALUES (?,?,?,?,64,64,'127.0.0.1','127.0.0.1','UDP','null:ip:udp:data','1234 to 5678','unknown',?)
            """, ((cid, n + 1, int(now + index), n * (10**9 // packets), flow) for n in range(packets)))
        c.executemany("INSERT INTO traffic_buckets VALUES (?,?,'unknown',1,64)",
                      ((cid, int(now) - n) for n in range(120000)))
        quota = StorageManager.metadata_size(c)
        policy = StoragePolicy(metadata_quota_bytes=quota, raw_quota_bytes=settings.raw_quota_bytes)
        c.execute("INSERT INTO storage_policy VALUES (1,?,?)", (policy.model_dump_json(), time.time()))
        return {"quota_bytes": quota, "initial_l2_bytes": quota, "initial_active_bytes": active_page_bytes(c)}


def history_reader(db, done):
    # Hold the 24-hour history snapshot across a rotation.
    reads = []
    while not done.is_set():
        started = time.monotonic()
        with db.read() as c:
            low = time.time() - 86400
            count = c.execute("""SELECT COALESCE(SUM(packet_count),0) FROM monitor_segments
                                 WHERE closed_at>=? AND status='completed'""",(low,)).fetchone()[0]
            done.wait(13)
            c.execute("SELECT COUNT(*) FROM monitor_jobs").fetchone()
        reads.append({"packets": count, "seconds": round(time.monotonic() - started, 3)})
        done.wait(25)
    return reads


def traffic(sink, rate, marker, done):
    sent = 0
    start = time.monotonic()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
        while not done.is_set():
            now = time.monotonic()
            target = rate * (5 if (now - start) % 300 >= 290 else 1)
            for _ in range(max(1, target // 10)):
                sender.sendto(marker + sent.to_bytes(8, "big"), sink.getsockname())
                sink.recv(128)
                sent += 1
            done.wait(max(0, now + .1 - time.monotonic()))
    return sent


def verify_files(db, settings, job, marker, sent):
    from backend.core.pcap import blocks, open_capture

    with db.read() as c:
        files = c.execute("""SELECT capture_id FROM monitor_segments
            WHERE monitor_id=? ORDER BY sequence""", (job,)).fetchall()
    seen = bytearray(sent)
    duplicates = other = missing_files = 0
    for (cid,) in files:
        # Compression may publish a new path after the segment list was read.
        # Acquire the same lease as the packet viewer before resolving each path.
        if not cid:
            missing_files += 1
            continue
        with db.file_lease(cid):
            with db.read() as c:
                row = c.execute("SELECT raw_path FROM captures WHERE id=?", (cid,)).fetchone()
            if not row or not row[0]:
                missing_files += 1
                continue
            raw = row[0]
            with open_capture(settings.data_dir / raw) as stream:
                for endian, kind, body in blocks(stream):
                    if kind != 6:
                        continue
                    length = struct.unpack_from(endian + "I", body, 12)[0]
                    packet = body[20:20 + length]
                    if not packet.endswith(marker + packet[-8:]):
                        other += 1
                        continue
                    seq = int.from_bytes(packet[-8:], "big")
                    if seq >= sent:
                        other += 1
                    else:
                        duplicates += seen[seq]
                        seen[seq] = 1
    return dict(sent=sent, missing=seen.count(0), first_missing=seen.find(0), last_missing=seen.rfind(0),
                duplicates=duplicates, unexpected=other,
                missing_files=missing_files, files=len(files))


def measure(client, app, sink, interface, options, report):
    from backend.storage.capacity import active_page_bytes, ledger_bytes

    db, storage = app.state.database, app.state.storage
    storage._balance("benchmark")
    with db.read() as c:
        report.update(initial_active_bytes=active_page_bytes(c), initial_l2_bytes=ledger_bytes(c),
                      quota_bytes=storage.policy(c).metadata_quota_bytes)
    root = "/api/v1/monitor/jobs"
    job = client.post(root, json={
        "request_id": str(uuid4()), "interface": interface, "profile": "capacity",
        "local_ips": ["127.0.0.1"], "source_label": "Capacity benchmark",
    }).raise_for_status().json()
    jid = job["job_id"]
    path = root + "/" + jid

    def current():
        return client.get(path).raise_for_status().json()

    done = threading.Event()
    observations = []
    marker = uuid4().bytes
    for _ in range(100):
        if current()["status"] == "running":
            break
        time.sleep(.1)
    time.sleep(1)
    report["started"] = time.time()
    started = time.monotonic()
    last_refresh, last_query, previous = -10000, -10000, 0
    try:
        with ThreadPoolExecutor(max_workers=2) as workers:
            sender = workers.submit(traffic, sink, options.rate, marker, done)
            reader = workers.submit(history_reader, db, done)
            try:
                with options.output.with_suffix(".jsonl").open("x", encoding="utf-8") as stream:
                    while time.monotonic() - started < options.seconds:
                        elapsed = time.monotonic() - started
                        row = current()
                        if row["status"] in ("paused", "interrupted", "completed"):
                            break
                        with db.read() as c:
                            reclaimed = c.execute("SELECT COUNT(*) FROM storage_events WHERE reason IN ('metadata_quota','metadata_watermark') AND created_at>=?", (report["started"],)).fetchone()[0]
                            ledger = ledger_bytes(c)
                            active = active_page_bytes(c)
                            free_pages = c.execute("PRAGMA freelist_count").fetchone()[0]
                        o = dict(at=round(elapsed, 2), pending=row["pending_segments"], published=row["processed_segments"],
                                 lag=row["lag_seconds"], reclaimed=reclaimed, ledger=ledger, active=active,
                                 free_pages=free_pages, wal_bytes=wal_bytes(db.path))
                        if elapsed - last_refresh >= options.refresh_seconds:
                            t = time.perf_counter()
                            state = client.get("/api/v1/storage").raise_for_status().json()
                            o["storage_ms"] = round(1000 * (time.perf_counter() - t), 3)
                            o["snapshot"] = state["capacity"]["state"]
                            o["l2_bytes"] = state["usage"]["metadata_bytes"]
                            o["l3_bytes"] = state["usage"]["aggregate_bytes"]
                            last_refresh = elapsed
                        if elapsed - last_query >= 120:
                            t = time.perf_counter()
                            client.get("/api/v1/history").raise_for_status()
                            o["history_ms"] = round(1000 * (time.perf_counter() - t), 3)
                            last_query = elapsed
                        if previous != row["processed_segments"]:
                            previous = row["processed_segments"]
                            o["timings_ms"] = {k: v["latest_ms"] for k, v in row["performance"]["stages"].items()}
                        observations.append(o)
                        print(json.dumps(o), file=stream, flush=True)
                        done.wait(min(2, options.period * .4))
            finally:
                done.set()
            report["sent"] = sender.result()
            report["reads"] = reader.result()
            # Continue capturing for two seconds after the last send so the OS
            # can hand any buffered datagrams to dumpcap before manual stop.
            report["sender_done"] = time.time()
            time.sleep(2)
    finally:
        if current()["status"] in ("running", "queued"):
            client.post(path + "/stop").raise_for_status()
    deadline = time.monotonic() + 45
    while (row := current())["status"] not in ("completed", "paused", "interrupted"):
        if time.monotonic() > deadline:
            raise RuntimeError("Capture drain did not finish")
        time.sleep(.1)
    report["stopped"] = time.time()
    report.update({key: row[key] for key in (
        "status", "pause_reason", "processed_segments", "processed_packets", "pending_segments",
        "queue_pauses", "lost_segments", "failed_segments", "performance", "tool_statistics",
    )})
    with db.read() as c:
        report["runs"] = [dict(r) for r in c.execute(
            "SELECT started_at,ended_at,observed_until,status FROM monitor_capture_runs WHERE monitor_id=?", (jid,))]
        report["gaps"] = c.execute(
            "SELECT COUNT(*) FROM monitor_events WHERE monitor_id=? AND kind='gap'", (jid,)
        ).fetchone()[0]
        report["errors"] = [r[0] for r in c.execute("SELECT error_code FROM captures WHERE monitor_id=? AND status='failed'",(jid,))]
        report["ledger"] = ledger_bytes(c)
        report["reclaimed"] = c.execute("SELECT COUNT(*) FROM storage_events WHERE reason IN ('metadata_quota','metadata_watermark') AND created_at>=?", (report["started"],)).fetchone()[0]
        report["coverage"] = [dict(r) for r in c.execute("""
            SELECT coverage_source,COUNT(*) AS segments,MIN(coverage_start) AS first,MAX(coverage_end) AS last
            FROM monitor_segments WHERE monitor_id=? GROUP BY coverage_source""", (jid,))]
        report["unconfirmed_or_disjoint"] = c.execute("""
            SELECT COUNT(*) FROM (
                SELECT coverage_source,coverage_start,coverage_end,
                       LAG(coverage_end) OVER (ORDER BY sequence) AS previous_end
                FROM monitor_segments WHERE monitor_id=?
            ) WHERE coverage_start IS NULL OR coverage_end IS NULL OR coverage_end<coverage_start
              OR coverage_source NOT IN ('file_birthtime','file_observed')
              OR (previous_end IS NOT NULL AND previous_end<>coverage_start)
        """, (jid,)).fetchone()[0]
    options.output.with_suffix(".capture.json").write_text(json.dumps(report), encoding="utf-8")
    report.update(
        peak_pending=max((o["pending"] for o in observations), default=0),
        peak_lag=max((o["lag"] or 0 for o in observations), default=0),
        over_quota=sum(o["ledger"] is not None and o["ledger"] > report["quota_bytes"] for o in observations),
        whole_db_above_quota=sum(o["active"] > report["quota_bytes"] for o in observations),
        observations=len(observations),
        sequence=verify_files(db, app.state.settings, jid, marker, report["sent"]),
    )


def wal_bytes(path):
    try:
        return path.with_name(path.name + "-wal").stat().st_size
    except FileNotFoundError:
        return 0


def linux_observation(path):
    device = path.stat().st_dev
    stat = Path(f"/sys/dev/block/{os.major(device)}:{os.minor(device)}/stat")
    return {"at": time.time(), "cpu": Path("/proc/stat").read_text().splitlines()[0],
            "disk_stat": list(map(int, stat.read_text().split())) if stat.is_file() else None,
            "process_io": {k: int(v) for k, v in
                           (line.split(":") for line in Path("/proc/self/io").read_text().splitlines())},
            "wal_bytes": wal_bytes(path)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--sqlite-dll", type=Path)
    parser.add_argument("--seconds", type=int, default=180)
    parser.add_argument("--source", type=Path)
    parser.add_argument("--seed-batches", type=int, default=24)
    parser.add_argument("--seed-packets", type=int, default=400)
    parser.add_argument("--compact-seed", action="store_true")
    target = parser.add_mutually_exclusive_group()
    target.add_argument("--pressure", action="store_true", help="start the private copy exactly at L2 quota")
    target.add_argument("--headroom-mib", type=int, help="private L2 quota above measured usage in MiB")
    parser.add_argument("--period", type=int, default=10)
    parser.add_argument("--rate", type=int, default=50)
    parser.add_argument("--refresh-seconds", type=float, default=600,
                        help="Storage query interval. Zero queries once per observation.")
    parser.add_argument("--output", type=Path, required=True)
    options = parser.parse_args()
    if (options.seed_batches < 1 or options.seed_packets < 1
            or options.seed_batches * options.seed_packets > 5_000_000
            or options.source and options.compact_seed):
        parser.error("Expected a bounded seed or a consistent history copy")
    if options.sqlite_dll:
        import ctypes
        ctypes.WinDLL(str(options.sqlite_dll.resolve()))
    import sqlite3  # Load after the optional Windows dbstat DLL.
    sys.path.insert(0, str(options.repo.resolve()))
    from fastapi.testclient import TestClient
    from backend.monitor.capture import capture_interfaces
    from backend.config import Settings
    from backend.main import create_app

    with tempfile.TemporaryDirectory(prefix="ntm-l2-", dir=options.output.parent) as directory, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sink:
        sink.bind(("127.0.0.1", 0))
        sink.settimeout(2)
        token = uuid4().hex
        settings = Settings(data_dir=Path(directory), mode="agent", agent_token=token, web_enabled=False,
                            monitor_segment_seconds=options.period)
        interface = next(item["name"] for item in capture_interfaces(settings) if item["loopback"])
        settings.capture_interfaces = [interface]
        settings.capture_profiles = {"capacity": f"udp and port {sink.getsockname()[1]}"}
        app = create_app(settings)
        if options.source:
            import runpy
            copy = runpy.run_path(str(Path(__file__).with_name("benchmark-capacity-idle.py")))["copy_history"]
            copy(options.source, settings.data_dir)
            with app.state.database.connect() as c:
                c.execute("UPDATE monitor_jobs SET status='completed'")
                c.execute("UPDATE monitor_segments SET status='failed' WHERE status IN ('writing','queued','analyzing','transferring')")
            report = {}
        else:
            report = seed(app.state.database, settings, options.seed_batches, options.seed_packets)
            if options.compact_seed:
                from backend.storage.migrations import migrate_copy
                with app.state.database.connect() as c:
                    report["migration"] = migrate_copy(c)
                    c.execute("UPDATE storage_policy SET configuration=json_set(configuration,'$.metadata_quota_bytes',?)",
                              (max(1024**2, report["migration"]["used"]),))
        with app.state.database.read() as c:
            report["schema"] = c.execute("PRAGMA user_version").fetchone()[0]
        report.update(version=app.version, seconds=options.seconds, period=options.period, target_pps=options.rate)
        if sys.platform == "linux":
            import resource
            report["before"] = linux_observation(app.state.database.path)
        with TestClient(app, headers={"Authorization": "Bearer " + token}) as client:
            if options.pressure or options.headroom_mib is not None:
                storage = app.state.storage
                quota = storage._balance("benchmark") + (options.headroom_mib or 0) * 1024**2
                with app.state.database.connect() as c:
                    policy = storage.policy(c).model_copy(update={"metadata_quota_bytes": quota})
                    c.execute("UPDATE storage_policy SET configuration=?,updated_at=?", (policy.model_dump_json(), time.time()))
            measure(client, app, sink, interface, options, report)
            if sys.platform == "linux":
                report["after"] = linux_observation(app.state.database.path)
                report["peak_rss_kib"] = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
                report["cpu_s"] = time.process_time()
        # Persist capture evidence first. Audit the closed, disposable copy
        # separately from the application's 30 s HTTP read snapshots.
        from backend.storage.capacity import table_bytes
        options.output.with_suffix(".capture.json").write_text(json.dumps(report), encoding="utf-8")
        uri = app.state.database.path.as_uri() + "?mode=ro"
        with closing(sqlite3.connect(uri, uri=True)) as audit:
            audit.execute("BEGIN")
            report["actual"] = table_bytes(audit)
            report["final_flows_bytes"] = table_bytes(audit, ("flows",))
            report["ledger"] = audit.execute("SELECT used_bytes FROM storage_l2_ledger").fetchone()[0]
        options.output.write_text(json.dumps(report, indent=2), encoding="utf-8")
        print({k: v for k, v in report.items() if not isinstance(v, (dict, list))})
        assert report["actual"] == report["ledger"] <= report["quota_bytes"]
        assert report["status"] == "completed"
        assert report["processed_packets"] == report["sent"] > 0
        assert not any(report[k] for k in ("failed_segments", "gaps", "lost_segments", "over_quota", "queue_pauses"))
        assert not any(report["sequence"][k] for k in ("missing", "duplicates", "unexpected", "missing_files"))
        assert report["unconfirmed_or_disjoint"] == 0
        assert len(report["runs"]) == 1 and report["pending_segments"] == 0
        assert report["tool_statistics"]["dropped"] == 0


if __name__ == "__main__":
    main()
