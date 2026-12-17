"""Seed an isolated large packet index from a real PCAP and time history via an Agent."""

import argparse
import json
import os
import re
import socket
import statistics
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import urlsplit
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from fastapi.testclient import TestClient

from backend.config import Settings
from backend.main import create_app
from backend.monitor.monitor import publish_segment


def seed(data_dir, sample, jobs, segments):
    if data_dir.exists() and any(data_dir.iterdir()):
        raise ValueError("Use an empty data directory for the benchmark fixture")
    settings = Settings(data_dir=data_dir, mode="panel", web_enabled=False, panel_admin_password_file=None)
    with TestClient(create_app(settings)) as client:
        client.put("/api/v1/storage", json={"metadata_quota_bytes": 2 * 1024**3}).raise_for_status()
        with sample.open("rb") as source:
            accepted = client.post("/api/v1/imports", data={"local_ips": "172.18.19.4"}, files={"file": (sample.name, source)})
        status = accepted.raise_for_status().json()
        deadline = time.monotonic() + 60
        while status["status"] in ("queued", "analyzing") and time.monotonic() < deadline:
            time.sleep(.1)
            status = client.get("/api/v1/imports/" + status["import_id"]).raise_for_status().json()
        if status["status"] != "completed":
            raise RuntimeError(f"PCAP preparation failed: {status['status']}")
        original = status["capture_id"]
        db = client.app.state.database
        with db.connect() as c:
            baseline = c.execute("SELECT * FROM captures WHERE id=?", (original,)).fetchone()
            step = int(baseline["end_time"] - baseline["start_time"]) + 2
        start = int(time.time()) - jobs * segments * step - 300
        for index in range(jobs):
            job = str(uuid4())
            began = start + index * segments * step
            with db.connect() as c:
                c.execute(
                    """INSERT INTO monitor_jobs (id,request_id,parameters,interface,profile,local_ips,source_label,status,
                       created_at,started_at,stopped_at,latest_closed_at) VALUES (?,?,'{}','replay','all',?,?,'completed',?,?,?,?)""",
                    (job, job, baseline["local_ips"], f"Benchmark task {index + 1}", began, began,
                     began + segments * step, began + segments * step),
                )
                for sequence in range(segments):
                    capture = str(uuid4())
                    first = began + sequence * step
                    shift = first - int(baseline["start_time"])
                    c.execute(
                        """INSERT INTO captures (id,import_id,filename,source_type,local_ips,file_size,created_at,completed_at,
                           status,start_time,end_time,total_packet_count,analyzed_packet_count,total_byte_count,
                           analyzed_byte_count,flow_count,packet_index_status,monitor_id,segment_index)
                           SELECT ?,?,?, 'monitor_segment',local_ips,file_size,?,?,'completed',start_time+?,end_time+?,
                                  total_packet_count,analyzed_packet_count,total_byte_count,analyzed_byte_count,
                                  flow_count,'ready',?,? FROM captures WHERE id=?""",
                        (capture, capture, sample.name, first, first + step, shift, shift, job, sequence, original),
                    )
                    flow_offset = c.execute("SELECT COALESCE(MAX(id),0) FROM flows").fetchone()[0]
                    c.execute(
                        """INSERT INTO flows (id,capture_id,protocol,a_ip,a_port,b_ip,b_port,start_time,end_time,
                                              a_to_b_packets,a_to_b_bytes,b_to_a_packets,b_to_a_bytes,direction)
                           SELECT id+?, ?, protocol,a_ip,a_port,b_ip,b_port,start_time+?,end_time+?,
                                  a_to_b_packets,a_to_b_bytes,b_to_a_packets,b_to_a_bytes,direction FROM flows WHERE capture_id=?""",
                        (flow_offset, capture, shift, shift, original),
                    )
                    c.execute(
                        """INSERT INTO packets (capture_id,packet_id,time_seconds,time_nanoseconds,frame_length,captured_length,
                           source,destination,protocol,protocols,info,source_ip,destination_ip,source_port,destination_port,
                           transport_protocol,direction,flow_id,tcp_flags)
                           SELECT ?,packet_id,time_seconds+?,time_nanoseconds,frame_length,captured_length,source,destination,
                                  protocol,protocols,info,source_ip,destination_ip,source_port,destination_port,
                                  transport_protocol,direction,flow_id+?,tcp_flags FROM packets WHERE capture_id=?""",
                        (capture, shift, flow_offset, original),
                    )
                    c.execute(
                        "INSERT INTO traffic_buckets SELECT ?,bucket_start+?,direction,packet_count,byte_count FROM traffic_buckets WHERE capture_id=?",
                        (capture, shift, original),
                    )
                    c.execute(
                        """INSERT INTO monitor_segments (id,monitor_id,sequence,capture_id,source_path,status,closed_at,
                           coverage_start,coverage_end,coverage_source) VALUES (?,?,?,?,?,'analyzing',?,?,?,'file_birthtime')""",
                        (capture, job, sequence, capture, capture, first + step, first, first + step),
                    )
                    publish_segment(c, capture)
        with db.connect() as c:
            c.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        return {"tasks": jobs, "segments": jobs * segments, "monitor_packets": baseline["total_packet_count"] * jobs * segments,
                "distinct_flows_per_task": baseline["flow_count"], "sqlite_bytes": db.path.stat().st_size}


def timings(response):
    return {name: float(duration) for name, duration in re.findall(r"([a-z_]+);dur=([\d.]+)", response.headers.get("server-timing", ""))}


def latency(values):
    p95 = statistics.quantiles(values, n=100, method="inclusive")[94] if len(values) > 1 else values[0]
    return {"median": round(statistics.median(values), 3),
            "p95": round(p95, 3)}


@contextmanager
def benchmark_panel(agent_url, token):
    with tempfile.TemporaryDirectory(prefix="monitor-history-panel-") as directory:
        settings = Settings(data_dir=Path(directory), mode="panel", web_enabled=False, panel_admin_password_file=None)
        with TestClient(create_app(settings)) as client:
            node = client.post("/api/v1/nodes", json={"name":"History benchmark", "base_url":agent_url, "token":token})
            root = "/api/v1/nodes/" + node.raise_for_status().json()["node_id"]
            client.get(root + "/health").raise_for_status()
            yield client, root


def measure_panel(agent_url, token, limit, repeats):
    results = {}
    with benchmark_panel(agent_url, token) as (client, root):
        for name, extra in (("first_page", {}), ("packets_sorted", {"sort": "packet_count", "order": "asc", "offset": 2})):
            params = {"include_monitors": "true", "limit": limit, **extra}
            client.get(root + "/captures", params=params).raise_for_status()
            samples = []
            for _ in range(repeats):
                start = time.perf_counter()
                response = client.get(root + "/captures", params=params).raise_for_status()
                samples.append({"end_to_end": (time.perf_counter() - start) * 1000, **timings(response)})
                page = response.json()
            results[name] = {
                "page_items": len(page["items"]), "total_items": page["total"], "response_bytes": len(response.content),
                "durations_ms": {key: latency([sample[key] for sample in samples]) for key in samples[0]},
            }
    return results


def wait_job(client, path, ready):
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        job = client.get(path).raise_for_status().json()
        if ready(job):
            return job
        time.sleep(.1)
    raise RuntimeError(f"Capture did not reach the expected state (last status: {job['status']})")


def native_case(client, root, interface, profile, port, seconds, read_history):
    started = client.post(root + "/monitor/jobs", json={
        "request_id": str(uuid4()), "interface": interface, "profile": profile, "local_ips": ["127.0.0.1"],
        "source_label": "History benchmark native capture",
    }).raise_for_status().json()
    identifier = started["job_id"]
    path = root + "/monitor/jobs/" + identifier
    done = threading.Event()

    def query_history():
        result, counters = [], []
        while not done.is_set():
            tick = time.perf_counter()
            response = client.get(root + "/captures?include_monitors=true&limit=10").raise_for_status()
            result.append((time.perf_counter() - tick) * 1000)
            current = next(row for row in response.json()["items"] if row["capture_id"] == identifier)
            counters.append(current["total_packet_count"])
            done.wait(.05)
        return result, counters

    latencies, counters = [], []
    try:
        warm = wait_job(client, path, lambda job: job["status"] == "running" and job["processed_segments"] >= 1)
        with ThreadPoolExecutor(max_workers=1) as executor, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
            reader = executor.submit(query_history) if read_history else None
            sent = 0
            deadline = time.monotonic() + seconds
            try:
                while time.monotonic() < deadline:
                    sender.sendto(b"history-benchmark", ("127.0.0.1", port))
                    sent += 1
                    time.sleep(.004)
            finally:
                done.set()
            if reader:
                latencies, counters = reader.result()
    finally:
        client.post(path + "/stop").raise_for_status()
    final = wait_job(client, path, lambda job: job["status"] == "completed")
    capture = {key: final[key] for key in ("pending_segments", "lost_segments", "failed_segments", "queue_pauses")}
    capture.update(sent=sent, published_packets=final["processed_packets"] - warm["processed_packets"],
                   published_segments=final["processed_segments"] - warm["processed_segments"],
                   history_requests=len(latencies), history_observed_increase=max(counters) - min(counters) if counters else None)
    if latencies:
        capture["history_latency_ms"] = latency(latencies)
    return capture


def measure_live(agent_url, token, profile, port, seconds):
    with benchmark_panel(agent_url, token) as (client, root), socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver:
        receiver.bind(("127.0.0.1", port))
        options = client.get(root + "/capture/interfaces").raise_for_status().json()
        interface = next(item["name"] for item in options["items"] if item["loopback"])
        return {
            name: native_case(client, root, interface, profile, port, seconds, active)
            for name, active in (("idle", False), ("history_polling", True))
        }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    prep = commands.add_parser("seed")
    prep.add_argument("data_dir", type=Path)
    prep.add_argument("--sample", type=Path, default=ROOT / "document/testdata/tcp-baseline.pcapng")
    prep.add_argument("--jobs", type=int, default=12)
    prep.add_argument("--segments", type=int, default=128)
    run = commands.add_parser("measure")
    run.add_argument("agent_url")
    run.add_argument("--limit", type=int, default=10)
    run.add_argument("--repeats", type=int, default=7)
    run.add_argument("--output", type=Path)
    live = commands.add_parser("live")
    live.add_argument("agent_url")
    live.add_argument("--profile", default="history-benchmark")
    live.add_argument("--port", type=int, default=18983)
    live.add_argument("--seconds", type=int, default=12)
    live.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.command == "seed":
        if not (1 <= args.jobs <= 100 and 1 <= args.segments <= 1000):
            parser.error("jobs must be 1..100 and segments must be 1..1000")
        result = seed(args.data_dir, args.sample, args.jobs, args.segments)
    else:
        if urlsplit(args.agent_url).hostname not in ("127.0.0.1", "localhost", "::1"):
            parser.error("Use an isolated loopback Agent")
        token = os.environ.get("BENCHMARK_AGENT_TOKEN")
        if not token:
            parser.error("Set BENCHMARK_AGENT_TOKEN for the isolated Agent")
        if args.command == "measure":
            if not 1 <= args.limit <= 200 or not 2 <= args.repeats <= 30:
                parser.error("limit must be 1..200 and repeats must be 2..30")
            result = measure_panel(args.agent_url, token, args.limit, args.repeats)
        else:
            if not 1024 <= args.port <= 65535 or not 5 <= args.seconds <= 30:
                parser.error("port must be 1024..65535 and seconds must be 5..30")
            result = measure_live(args.agent_url, token, args.profile, args.port, args.seconds)
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
