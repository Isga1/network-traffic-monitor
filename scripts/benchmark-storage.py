"""Measure storage state and maintenance on disposable SQLite copies."""

import argparse
import json
import math
import shutil
import statistics
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager, closing, contextmanager
from pathlib import Path
from uuid import uuid4


ROOT = Path(__file__).resolve().parents[1]
LAYERS = {
    "l2": ("packets", "flows"),
    "l3": ("traffic_buckets", "traffic_rollups", "monitor_buckets", "alerts", "capture_insights"),
}


@contextmanager
def copy_database(source):
    import sqlite3

    with tempfile.TemporaryDirectory(prefix="ntm-storage-bench-", ignore_cleanup_errors=True) as directory:
        target = Path(directory) / "monitor.sqlite3"
        wal = source.with_name(source.name + "-wal")
        if wal.is_file() and wal.stat().st_size:
            with closing(sqlite3.connect(source.resolve().as_uri() + "?mode=ro", uri=True)) as input_db, \
                    closing(sqlite3.connect(target)) as output_db:
                input_db.backup(output_db)
        else:
            shutil.copyfile(source, target)
        yield target.parent


def sample(values):
    return {
        "n": len(values),
        "median_ms": round(statistics.median(values), 3),
        "p95_ms": round(sorted(values)[math.ceil(len(values) * .95) - 1], 3),
        "max_ms": round(max(values), 3),
        "samples_ms": [round(value, 3) for value in values],
    }


def eval_dbstat(db):
    import sqlite3

    outcome = {}
    # This runs offline on a disposable database, including the intentionally
    # slow baseline plans. Keep the same snapshot for every comparison.
    with db.connect() as connection:
        connection.execute("BEGIN")
        try:
            connection.execute("SELECT aggregate FROM dbstat LIMIT 0")
        except sqlite3.OperationalError:
            return None
        for layer, tables in LAYERS.items():
            slots = ",".join("?" for _ in tables)
            names = connection.execute(
                f"SELECT name FROM main.sqlite_schema WHERE tbl_name IN ({slots}) AND rootpage>0", tables,
            ).fetchall()
            queries = (
                ("page_in_subquery",
                 f"SELECT SUM(pgsize) FROM dbstat WHERE name IN (SELECT name FROM sqlite_master WHERE tbl_name IN ({slots}))",
                 [tables]),
                ("page_by_name", "SELECT SUM(pgsize) FROM dbstat WHERE name=?", names),
                ("aggregate_by_name", "SELECT pgsize FROM dbstat('main',1) WHERE name=?", names),
                ("aggregate_schema_join", f"""
                    SELECT SUM(stat.pgsize) FROM main.sqlite_schema objects CROSS JOIN dbstat('main',1) AS stat
                    WHERE objects.tbl_name IN ({slots}) AND objects.rootpage>0 AND stat.name=objects.name
                """, [tables]),
            )
            measurements = outcome[layer] = {}
            for name, sql, arguments in queries:
                timeline, cpu_times, sizes = [], [], []
                for _ in range(2):
                    started, cpu = time.perf_counter(), time.process_time()
                    sizes.append(sum(connection.execute(sql, args).fetchone()[0] or 0 for args in arguments))
                    timeline.append((time.perf_counter() - started) * 1000)
                    cpu_times.append(round((time.process_time() - cpu) * 1000, 3))
                assert len(set(sizes)) == 1
                measurements[name] = {
                    **sample(timeline), "cpu_ms": cpu_times, "bytes": sizes[0], "btrees": len(names),
                    "plan": [row[3] for row in connection.execute("EXPLAIN QUERY PLAN " + sql, arguments[0])],
                }
            assert len({record["bytes"] for record in measurements.values()}) == 1
    return outcome


def expires(storage):
    if hasattr(storage, "capacity_layers"):
        storage._invalidate_capacity()
    elif hasattr(storage, "capacity_due"):
        with storage.metadata_lock:
            storage.capacity_due = 0
    else:
        with storage.metadata_lock:
            storage.size_cache.clear()


def wait_sample(storage):
    if task := getattr(storage, "capacity_task", None):
        task.result()


def settings_for(directory, token):
    from backend.config import Settings

    return Settings(data_dir=directory, mode="agent", agent_token=token, web_enabled=False)


@contextmanager
def isolated_app(directory):
    from fastapi.testclient import TestClient
    from backend.main import create_app
    from backend.storage.storage import StorageManager

    token = uuid4().hex
    settings = settings_for(directory, token)
    app = create_app(settings)
    db = app.state.database
    db.initialize()
    with db.connect() as connection:
        connection.execute("INSERT OR REPLACE INTO agent_credentials VALUES (1,?,?)", (token, time.time()))
    storage = app.state.storage = StorageManager(settings, db)

    @asynccontextmanager
    async def isolated(_):
        yield

    app.router.lifespan_context = isolated
    try:
        with TestClient(app, headers={"Authorization": "Bearer " + token}) as client:
            yield client, storage, db
    finally:
        storage.close()


def state_request(client):
    tick = time.perf_counter()
    response = client.get("/api/v1/storage").raise_for_status()
    elapsed = (time.perf_counter() - tick) * 1000
    value = response.json()
    return {
        "ms": round(elapsed, 3),
        "capacity": value.get("capacity"),
        "usage": {key: value["usage"][key] for key in ("metadata_bytes", "aggregate_bytes", "accounted_bytes")},
        "server_timing": response.headers.get("Server-Timing"),
    }


def query_suite(source, out, repeat, plans, pressure):
    import sqlite3

    result = {"sqlite_version": sqlite3.sqlite_version, "source_bytes": source.stat().st_size}
    with copy_database(source) as directory, isolated_app(directory) as (client, storage, db):
        result["cold"] = state_request(client)
        out.write_text(json.dumps(result, indent=2), encoding="utf-8")
        wait_sample(storage)
        warm = [state_request(client) for _ in range(repeat)]
        result["warm"] = {
            **sample([row["ms"] for row in warm]), "latest": warm[-1],
            "slowest": max(warm, key=lambda row: row["ms"]),
        }
        expires(storage)
        result["expired"] = state_request(client)
        wait_sample(storage)
        result["refreshed"] = state_request(client)
        out.write_text(json.dumps(result, indent=2), encoding="utf-8")
        if plans:
            result["dbstat_plans"] = eval_dbstat(db)
            with db.read() as connection:
                result["retention_plans"] = {
                    name: [row[3] for row in connection.execute("EXPLAIN QUERY PLAN " + sql, params)]
                    for name, sql, params in (
                        ("remove_flows", "DELETE FROM flows WHERE capture_id=?", ("",)),
                        ("select_flow_packets", "SELECT packet_id FROM packets WHERE capture_id=? AND flow_id=? ORDER BY packet_id", ("", 0)),
                        ("protected_assets", """SELECT COALESCE(SUM(a.size),0)
                            FROM captures c CROSS JOIN storage_assets a
                            WHERE c.protected_until>0 AND c.protected_until>?
                            AND a.capture_id=c.id AND a.layer='L0'""", (time.time(),)),
                    )
                }
        if pressure:
            result["maintenance_pressure"] = pressure_suite(client, storage, db)
    return result


def pressure_suite(client, storage, db):
    with db.connect() as connection:
        before = storage.metadata_size(connection)
        captures = connection.execute("SELECT COUNT(*) FROM captures WHERE metadata_available=1").fetchone()[0]
        target = min(2 * 1024**3, max(1024**2, before - 3 * 1024**2))
        policy = storage.policy(connection).model_copy(update={"metadata_quota_bytes": target, "metadata_days": 90})
        connection.execute("UPDATE storage_policy SET configuration=? WHERE id=1", (policy.model_dump_json(),))
    entered = threading.Event()
    original = storage.metadata_size
    counts = {"maintenance": 0, "other": 0}
    owner = None

    def size(connection, *args):
        counts["maintenance" if threading.get_ident() == owner else "other"] += 1
        if threading.get_ident() == owner:
            entered.set()
        return original(connection, *args)

    storage.metadata_size = size
    storage.next_reconcile = float("inf")
    storage.schedule_pending = lambda: None
    expires(storage)

    def maintain():
        nonlocal owner
        owner = threading.get_ident()
        started, cpu = time.perf_counter(), time.thread_time()
        safe = storage.maintain()
        return {"elapsed_ms": round((time.perf_counter() - started) * 1000, 3),
                "thread_cpu_ms": round((time.thread_time() - cpu) * 1000, 3), "raw_capacity_safe": safe}

    with ThreadPoolExecutor(max_workers=1) as executor:
        work = executor.submit(maintain)
        entered.wait(5)
        observations = []
        while not work.done() and len(observations) < 30:
            observations.append(state_request(client)["ms"])
            time.sleep(.05)
        maintenance = work.result()
    wait_sample(storage)
    with db.connect() as connection:
        after = original(connection)
        surviving = connection.execute("SELECT COUNT(*) FROM captures WHERE metadata_available=1").fetchone()[0]
    return {
        **maintenance, "l2_before_bytes": before, "l2_after_bytes": after, "quota_bytes": target,
        "captures_reclaimed": captures - surviving, "l2_scan_calls": counts,
        "concurrent_status": sample(observations) if observations else None,
    }


def native_suite(source, seconds):
    import socket
    from fastapi.testclient import TestClient
    from backend.monitor.capture import capture_interfaces
    from backend.main import create_app

    cases = {}
    for reading in (False, True):
        with copy_database(source) as directory, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sink:
            sink.bind(("127.0.0.1", 0))
            sink.setblocking(False)
            port = sink.getsockname()[1]
            token = uuid4().hex
            settings = settings_for(directory, token)
            interface = next(row["name"] for row in capture_interfaces(settings) if row["loopback"])
            settings.capture_interfaces = [interface]
            settings.capture_profiles["p227"] = f"udp and port {port}"
            settings.monitor_segment_seconds = 2
            with TestClient(create_app(settings), headers={"Authorization": "Bearer " + token}) as client:
                identifier = client.post("/api/v1/monitor/jobs", json={
                    "request_id": str(uuid4()), "interface": interface, "profile": "p227",
                    "local_ips": ["127.0.0.1"], "source_label": "Storage benchmark",
                }).raise_for_status().json()["job_id"]
                cases["capture_and_status" if reading else "capture_only"] = capture_sample(client, identifier, sink, seconds, reading)
    return cases


def capture_sample(client, identifier, sink, seconds, reading):
    import socket

    path = "/api/v1/monitor/jobs/" + identifier
    done = threading.Event()
    receiver = sink.getsockname()

    def job():
        return client.get(path).raise_for_status().json()

    def wait(state):
        timeout = time.monotonic() + 35
        while time.monotonic() < timeout:
            row = job()
            if state(row):
                return row
            if row["status"] in ("failed", "interrupted", "paused"):
                raise RuntimeError(f"Capture did not continue: {row['status']}, {row.get('pause_reason')}")
            time.sleep(.15)
        raise RuntimeError("Capture did not reach the expected state")

    def query():
        latencies = []
        while not done.is_set():
            latencies.append(state_request(client)["ms"])
            done.wait(.15)
        return latencies

    counters, sent, observations = [], 0, []
    try:
        before = wait(lambda row: row["status"] == "running")
        with ThreadPoolExecutor(max_workers=1) as executor, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
            statuses = executor.submit(query) if reading else None
            until = time.monotonic() + seconds
            next_check = 0
            try:
                while time.monotonic() < until:
                    sender.sendto(b"storage-state-benchmark", receiver)
                    sent += 1
                    try:
                        sink.recv(1024)
                    except BlockingIOError:
                        pass
                    now = time.monotonic()
                    if now >= next_check:
                        row = job()
                        counters.append(row["pending_segments"])
                        observations.append(row["lag_seconds"] or 0)
                        next_check = now + .35
                    time.sleep(.007)
            finally:
                done.set()
            latencies = statuses.result() if statuses else None
    finally:
        client.post(path + "/stop").raise_for_status()
    final = wait(lambda row: row["status"] == "completed")
    return {
        "sent_udp": sent, "published_packets": final["processed_packets"] - before["processed_packets"],
        "published_segments": final["processed_segments"] - before["processed_segments"],
        "pending_peak": max(counters), "pending_at_end": final["pending_segments"],
        "queue_pauses": final["queue_pauses"], "lost_segments": final["lost_segments"],
        "failed_segments": final["failed_segments"], "max_lag_seconds": max(observations),
        "status": sample(latencies) if latencies else None, "capture_performance": final["performance"],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("database", type=Path)
    parser.add_argument("--repo", type=Path, default=ROOT)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--sqlite-dll", type=Path, help="Load an isolated Windows SQLite build before importing sqlite3")
    parser.add_argument("--samples", type=int, default=30)
    parser.add_argument("--plans", action="store_true")
    parser.add_argument("--pressure", action="store_true")
    parser.add_argument("--native-seconds", type=int)
    args = parser.parse_args()
    if args.sqlite_dll:
        import ctypes

        ctypes.WinDLL(str(args.sqlite_dll.resolve()))
    sys.path.insert(0, str(args.repo.resolve()))
    if args.native_seconds:
        result = native_suite(args.database, args.native_seconds)
    else:
        result = query_suite(args.database, args.output, args.samples, args.plans, args.pressure)
    args.output.write_text(json.dumps(result, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
