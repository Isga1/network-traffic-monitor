"""Measure repeatable analysis API and real TShark latency on an isolated database."""

import argparse
import ctypes
import json
import math
import os
import statistics
import struct
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from uuid import UUID


def rss():
    if os.name == "nt":
        class Memory(ctypes.Structure):
            _fields_ = [("size", ctypes.c_ulong), ("faults", ctypes.c_ulong),
                        ("peak_working_set", ctypes.c_size_t), ("working_set", ctypes.c_size_t),
                        ("others", ctypes.c_size_t * 6)]

        data = Memory()
        data.size = ctypes.sizeof(data)
        process = ctypes.windll.kernel32.GetCurrentProcess
        process.restype = ctypes.c_void_p
        ctypes.windll.psapi.GetProcessMemoryInfo(ctypes.c_void_p(process()), ctypes.byref(data), data.size)
        return data.peak_working_set // 1024
    import resource
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss


def measure(action, repeats):
    samples = []
    cpu = time.process_time()
    for _ in range(repeats):
        tick = time.perf_counter()
        action()
        samples.append((time.perf_counter() - tick) * 1000)
    return dict(median=round(statistics.median(samples), 2),
                p95=round(sorted(samples)[math.ceil(.95 * len(samples)) - 1], 2),
                cpu_ms=round((time.process_time() - cpu) * 1000, 2), peak_rss_kib=rss())


def seed(database, count, epoch, job):
    with database.connect() as c:
        c.execute(
            """INSERT INTO monitor_jobs(id,request_id,parameters,interface,profile,local_ips,source_label,status,created_at)
               VALUES (?,?,'{}','lo','all','["10.0.0.1"]','','completed',?)""", (job, job, epoch),
        )
        for segment in range(count):
            capture, stamp = str(UUID(int=segment + 3)), epoch + segment * 10
            c.execute(
                """INSERT INTO captures(id,import_id,filename,file_size,created_at,completed_at,status,
                   monitor_id,start_time,end_time,packet_index_status) VALUES (?,?,?,600,?,?,'completed',?,?,?,'ready')""",
                (capture, capture, capture, stamp, stamp, job, stamp, stamp + 7),
            )
            cursor = c.execute(
                """INSERT INTO flows(capture_id,protocol,a_ip,a_port,b_ip,b_port,start_time,end_time,
                   a_to_b_packets,a_to_b_bytes,b_to_a_packets,b_to_a_bytes,direction)
                   VALUES (?,'TCP','10.0.0.1',50000,'10.0.0.2',443,?,?,8,600,0,0,'outbound')""",
                (capture, stamp, stamp + 7),
            )
            key = cursor.lastrowid
            c.executemany(
                """INSERT INTO packets(capture_id,packet_id,time_seconds,time_nanoseconds,frame_length,
                   captured_length,source,destination,protocol,protocols,info,source_ip,destination_ip,
                   source_port,destination_port,transport_protocol,direction,flow_id)
                   VALUES (?,?,?,0,?,54,'10.0.0.1','10.0.0.2','TCP','eth:ip:tcp','','10.0.0.1',
                   '10.0.0.2',50000,443,'TCP','outbound',?)""",
                ((capture, i+1, stamp+i, 71+i, key) for i in range(8)),
            )
            c.execute(
                """INSERT INTO monitor_segments(id,monitor_id,sequence,capture_id,source_path,status,closed_at,
                   start_time,end_time,coverage_start,coverage_end,coverage_source)
                   VALUES (?,?,?,?,?,'completed',?,?,?,?,?,'file_birthtime')""",
                (capture, job, segment, capture, capture, stamp+10, stamp, stamp+7, stamp, stamp+10),
            )
            c.execute("INSERT INTO monitor_statistics VALUES (?,1)", (capture,))


def packets(directory, executable, repeats, dissector_class, large):
    frame = bytes.fromhex("00112233445566778899aabb08004500002800010000400600000a0000010a000002c35001bb00000001000000005002200000000000")
    result = {}
    for count in (1_000, large):
        path = directory / f"sample-{count}.pcap"
        with path.open("wb") as output:
            output.write(struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
            for i in range(count):
                output.write(struct.pack("<IIII", 1700000000 + i // 1000, i % 1000 * 1000, len(frame), len(frame)) + frame)
        cases = {}
        for case, packet_id in (("first", 1), ("middle", count // 2), ("last", count)):
            def pair(dissector):
                assert dissector.protocol_tree(path, packet_id)
                assert dissector.raw_bytes(path, packet_id, len(frame)) == frame
            warm = dissector_class(executable, 60)
            pair(warm)
            cases[case] = {"cold": measure(lambda: pair(dissector_class(executable, 60)), repeats),
                           "repeat": measure(lambda: pair(warm), repeats)}
        result[count] = cases
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--repeats", type=int, default=7)
    parser.add_argument("--large-packets", type=int, default=20_000)
    args = parser.parse_args()
    if not 2 <= args.repeats <= 30 or not 1_001 <= args.large_packets <= 100_000:
        parser.error("repeats must be 2..30 and large-packets 1001..100000")
    sys.path.insert(0, str(args.source.resolve()))
    from fastapi.testclient import TestClient
    from backend.config import Settings
    from backend.core.dissection import PacketDissector
    from backend.main import create_app

    with tempfile.TemporaryDirectory(prefix="p221-benchmark-") as temp:
        root = Path(temp)
        settings = Settings(data_dir=root / "data", web_enabled=False)
        if not settings.tshark_path:
            raise RuntimeError("TShark required")
        report = {}
        for count in (100, 1_000, 10_000):
            options = Settings(data_dir=root / f"history-{count}", web_enabled=False)
            with TestClient(create_app(options)) as client:
                epoch = int(time.time()) - count * 10
                job = str(UUID(int=2))
                seed(client.app.state.database, count, epoch, job)
                endpoint = f"/api/v1/analysis/monitors/{job}"
                start = datetime.fromtimestamp(epoch + count * 10 - 30, timezone.utc).isoformat()
                recent = {"start": start, "limit": 50}
                cases = {
                    "packets_recent": ("/packets", recent),
                    "packets_deep": ("/packets", {"limit": 50, "offset": count*7}),
                    "flows_recent": ("/flows", recent),
                    "packets_recent_sorted": ("/packets", {**recent, "sort": "frame_length", "order": "desc"}),
                }
                measured = {}
                for name, (route, parameters) in cases.items():
                    def fetch():
                        return client.get(endpoint + route, params=parameters).raise_for_status().json()
                    response = fetch()
                    if not parameters.get("sort") or response.get("sort") == parameters.get("sort"):
                        measured[name] = measure(fetch, args.repeats)
                report[count] = measured
        report["detail_and_bytes"] = packets(root, settings.tshark_path, args.repeats, PacketDissector, args.large_packets)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
