"""Shared test helpers importable from any tests subdirectory."""

import socket
import subprocess
import time
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from backend.config import Settings
from backend.main import create_app
from backend.monitor.capture import capture_interfaces
from backend.monitor.monitor import publish_segment
from conftest import frame, import_file, write_pcap

TOKEN = "test-monitor-independent-agent-token-123456"


def wait(client, job_id, statuses=("completed", "paused"), seconds=30):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        value = client.get("/api/v1/monitor/jobs/" + job_id).json()
        if value["status"] in statuses:
            return value
        time.sleep(0.05)
    pytest.fail(str(value))


def session(client, tmp_path, local_ips=("10.0.0.1",)):
    job_id = str(uuid4())
    with client.app.state.database.connect() as c:
        c.execute(
            "INSERT INTO monitor_jobs (id,request_id,parameters,interface,profile,local_ips,source_label,status,created_at) VALUES (?,?,'{}','test0','all','[\"10.0.0.1\"]','Unified','completed',?)",
            (job_id, str(uuid4()), time.time()),
        )
    captures = []
    for i, records in enumerate(
        (
            [(100.0, frame(), None), (101.0, frame(flags=16), None)],
            [
                (110.0, frame(), None),
                (
                    111.0,
                    frame(
                        source="10.0.0.2",
                        destination="10.0.0.1",
                        source_port=443,
                        destination_port=50000,
                        flags=16,
                    ),
                    None,
                ),
            ],
        )
    ):
        capture = import_file(
            client, write_pcap(tmp_path / f"{i}.pcap", records), local_ips=local_ips
        )["capture_id"]
        captures.append(capture)
        with client.app.state.database.connect() as c:
            c.execute(
                "UPDATE captures SET monitor_id=?,segment_index=? WHERE id=?",
                (job_id, i + 1, capture),
            )
            c.execute(
                "INSERT INTO monitor_segments (id,monitor_id,sequence,capture_id,source_path,status,closed_at) VALUES (?,?,?,?,?,'parsing',?)",
                (str(uuid4()), job_id, i + 1, capture, capture, time.time()),
            )
            publish_segment(c, capture)
    return job_id, captures


def run_native_rotation(tmp_path, tshark, rotation, *, before_capture=None):
    settings = Settings(
        data_dir=tmp_path / "native",
        mode="agent",
        agent_token=TOKEN,
        tshark_path=tshark,
        capture_max_seconds=2,
        monitor_segment_seconds=10 if rotation == "size" else 1,
        monitor_segment_bytes=131072 if rotation == "size" else 16 * 1024**2,
    )
    loop = next(v for v in capture_interfaces(settings) if v["loopback"])
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver, socket.socket(
        socket.AF_INET, socket.SOCK_DGRAM
    ) as sender:
        receiver.bind(("127.0.0.1", 0))
        port = receiver.getsockname()[1]
        settings.capture_interfaces = [loop["name"]]
        settings.capture_profiles = {"test": f"udp and port {port}"}
        with TestClient(create_app(settings)) as client:
            client.headers["Authorization"] = "Bearer " + TOKEN
            if before_capture:
                before_capture(client)
            processes = []

            def launch(*args, **kwargs):
                process = subprocess.Popen(*args, **kwargs)
                processes.append(process)
                return process

            client.app.state.monitor.process_factory = launch
            job = client.post(
                "/api/v1/monitor/jobs",
                json={
                    "request_id": str(uuid4()),
                    "interface": loop["name"],
                    "profile": "test",
                },
            ).json()
            job_id = job["job_id"]
            time.sleep(1.8)
            packet_count = 120 if rotation == "size" else 70
            for i in range(packet_count):
                sender.sendto(
                    b"monitor-p21-owned-traffic"
                    + (b"x" * 1500 if rotation == "size" else b""),
                    ("127.0.0.1", port),
                )
                receiver.recv(4096)
                time.sleep(0.03 if rotation == "size" else 0.06)
            live = client.get("/api/v1/monitor/jobs/" + job_id).json()
            assert live["status"] == "running" and live["processed_segments"] >= 1, live
            time.sleep(0.4)
            client.post("/api/v1/monitor/jobs/" + job_id + "/stop")
            final = wait(client, job_id)
            assert (
                final["status"] == "completed"
                and len(processes) == 1
                and final["process_starts"] == 1
            ), final
            assert (
                final["processed_packets"] >= packet_count
                and final["processed_segments"] >= 3
            ), final
            segments = client.get(
                "/api/v1/monitor/jobs/" + job_id + "/segments"
            ).json()["items"]
            assert all(v["status"] == "completed" for v in segments)
            for segment in segments:
                assert (
                    client.get("/api/v1/captures/" + segment["capture_id"]).json()[
                        "file_size"
                    ]
                    <= settings.monitor_segment_bytes
                )
            assert (
                sum(v["packet_count"] for v in segments) == final["processed_packets"]
            )
            points = client.get("/api/v1/monitor/jobs/" + job_id + "/traffic").json()[
                "items"
            ]
            assert sum(v["packet_count"] for v in points) == final["processed_packets"]
            assert (
                client.get("/api/v1/monitor/jobs/" + job_id).json()["processed_packets"]
                == final["processed_packets"]
            )
