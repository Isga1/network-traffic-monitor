import io
import json
import os
import shutil
import socket
import subprocess
import time
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from backend.capture import capture_interfaces
from backend.config import Settings
from backend.main import create_app
from conftest import frame, write_pcap

TOKEN = "test-monitor-independent-agent-token-123456"


def test_restart_replays_owned_segment_without_restarting_capture(tmp_path, tshark):
    settings = Settings(
        data_dir=tmp_path / "recovery",
        mode="agent",
        agent_token=TOKEN,
        tshark_path=tshark,
    )
    job_id = str(uuid4())
    with TestClient(create_app(settings)) as client:
        with client.app.state.database.connect() as c:
            c.execute(
                "INSERT INTO monitor_jobs (id,request_id,parameters,interface,profile,local_ips,source_label,status,created_at,process_starts) VALUES (?,?,'{}','test0','all','[]','','running',?,1)",
                (job_id, str(uuid4()), time.time()),
            )
        root = settings.data_dir / "rings" / job_id
        root.mkdir()
        write_pcap(
            root / "segment_0001.pcapng",
            [(1.0, frame(), None), (2.0, frame(flags=16), None)],
        )
    for _ in range(2):
        with TestClient(create_app(settings)) as client:
            client.headers["Authorization"] = "Bearer " + TOKEN
            result = wait(client, job_id, ("interrupted",))
            deadline = time.monotonic() + 15
            while result["processed_packets"] != 2 and time.monotonic() < deadline:
                time.sleep(0.05)
                result = client.get("/api/v1/monitor/jobs/" + job_id).json()
            assert (
                result["status"] == "interrupted" and result["processed_packets"] == 2
            ), result
            assert result["processed_segments"] == 1 and result["process_starts"] == 1
            assert not list(root.glob("*.pcapng"))


def test_restart_finishes_durable_transfer_when_rename_was_interrupted(tmp_path, tshark, monkeypatch):
    import threading
    from pathlib import Path

    settings = Settings(data_dir=tmp_path / "transfer", mode="agent", agent_token=TOKEN, tshark_path=tshark)
    identifier = str(uuid4())
    with TestClient(create_app(settings)) as client:
        monitor = client.app.state.monitor
        with monitor.database.connect() as connection:
            connection.execute(
                "INSERT INTO monitor_jobs(id,request_id,parameters,interface,profile,local_ips,source_label,status,created_at)"
                " VALUES (?,?,'{}','lo','all','[]','','running',?)",
                (identifier, str(uuid4()), time.time()),
            )
        root = settings.data_dir / "rings" / identifier
        root.mkdir()
        source = write_pcap(root / "segment_1.pcapng", [(1.0, frame(), None)])
        ring_id = "ring-" + identifier
        assert monitor.storage.reserve(ring_id, identifier, "ring", f"rings/{identifier}/", 131072)

        def interrupted_rename(*_):
            raise OSError("simulated crash after transfer intent")

        with monkeypatch.context() as patch:
            patch.setattr(Path, "replace", interrupted_rename)
            with pytest.raises(OSError, match="transfer intent"):
                monitor._closed(identifier, source, ring_id, {"stop": threading.Event(), "reason": None})
        with monitor.database.connect() as connection:
            segment = connection.execute("SELECT capture_id,status FROM monitor_segments").fetchone()
        assert segment["status"] == "transferring"
        capture_id = segment["capture_id"]

    with TestClient(create_app(settings)) as client:
        client.headers["Authorization"] = "Bearer " + TOKEN
        assert client.app.state.monitor.controls[identifier]["done"].wait(15)
        result = client.get(f"/api/v1/monitor/jobs/{identifier}").json()
        assert result["processed_segments"] == result["processed_packets"] == 1
        assert client.get(f"/api/v1/captures/{capture_id}/packets/1/bytes").content == frame()
        assert not source.exists()
        with client.app.state.database.connect() as connection:
            assert not connection.execute("SELECT 1 FROM storage_reservations WHERE id=?", (ring_id,)).fetchone()


def test_quick_resume_keeps_segments_distinct_with_same_dumpcap_timestamp(
    tmp_path, tshark, monkeypatch
):
    from pathlib import Path

    monkeypatch.setattr(
        "backend.monitor.capture_interfaces",
        lambda _: [{"name": "test0", "addresses": []}],
    )
    settings = Settings(
        data_dir=tmp_path / "epochs",
        mode="agent",
        agent_token=TOKEN,
        tshark_path=tshark,
    )
    source = write_pcap(tmp_path / "one.pcap", [(1.0, frame(), None)])

    class Process:
        returncode = 0

        def __init__(self, command, **kwargs):
            base = Path(command[command.index("-w") + 1])
            path = base.with_name(base.stem + "_00001_20261211000000.pcapng")
            shutil.copyfile(source, path)
            self.stdout = io.StringIO(str(path) + "\n")

        def poll(self):
            return 0

    with TestClient(create_app(settings)) as client:
        client.headers["Authorization"] = "Bearer " + TOKEN
        client.app.state.monitor.process_factory = Process
        job = client.post(
            "/api/v1/monitor/jobs",
            json={"request_id": str(uuid4()), "interface": "test0"},
        ).json()
        job_id = job["job_id"]
        first = wait(client, job_id)
        assert first["processed_packets"] == 1
        assert client.app.state.monitor.controls[job_id]["done"].wait(5)
        assert (
            client.post("/api/v1/monitor/jobs/" + job_id + "/resume").status_code == 200
        )
        second = wait(client, job_id)
        assert first["tool_statistics"]["run_id"] != second["tool_statistics"]["run_id"]
        assert second["tool_statistics"]["resume_gap_ms"] >= 0
        assert (
            second["processed_packets"] == 2
            and second["processed_segments"] == 2
            and second["process_starts"] == 2
        ), second
        assert (
            len(
                client.get("/api/v1/monitor/jobs/" + job_id + "/segments").json()[
                    "items"
                ]
            )
            == 2
        )


def wait(client, job_id, statuses=("completed", "paused"), seconds=30):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        value = client.get("/api/v1/monitor/jobs/" + job_id).json()
        if value["status"] in statuses:
            return value
        time.sleep(0.05)
    pytest.fail(str(value))


def test_bounded_queue_pause_exactly_once_and_mutual_exclusion(
    tmp_path, tshark, monkeypatch
):
    monkeypatch.setattr(
        "backend.monitor.capture_interfaces",
        lambda _: [{"name": "test0", "addresses": []}],
    )
    settings = Settings(
        data_dir=tmp_path / "data",
        mode="agent",
        agent_token=TOKEN,
        tshark_path=tshark,
        monitor_queue_size=1,
        monitor_segment_bytes=131072,
    )
    sample = write_pcap(tmp_path / "sample.pcap", [(123.5, frame(), None)])

    class Process:
        returncode = 0

        def __init__(self, command, **kwargs):
            assert "-a" not in command and "files:4" in command
            root = __import__("pathlib").Path(command[command.index("-w") + 1]).parent
            paths = []
            for i in range(4):
                path = root / f"segment_{i:05d}.pcapng"
                shutil.copyfile(sample, path)
                paths.append(str(path))
            self.stdout = io.StringIO("\n".join(paths) + "\n")

        def poll(self):
            return 0

    with TestClient(create_app(settings)) as client:
        client.headers["Authorization"] = "Bearer " + TOKEN
        client.app.state.monitor.process_factory = Process
        payload = {"request_id": str(uuid4()), "interface": "test0"}
        response = client.post("/api/v1/monitor/jobs", json=payload)
        assert response.status_code == 202, response.text
        job_id = response.json()["job_id"]
        result = wait(client, job_id)
        assert (
            result["status"] == "paused" and result["pause_reason"] == "queue_pressure"
        )
        assert (
            result["processed_packets"] == 4
            and result["processed_segments"] == 4
            and result["process_starts"] == 1
        )
        assert result["queue_pauses"] == 1
        stats = result["tool_statistics"]
        assert stats["run_id"] and not stats["available"] and stats["dropped"] is None
        assert stats["process_exited_at"] <= stats["drained_at"] == result["stopped_at"]
        assert stats["drain_ms"] >= 0 and stats["unregistered_at_stop"] <= stats["ring_files_at_stop"]
        assert result["lost_segments"] == result["failed_segments"] == 0
        assert result["performance"]["segments"] == 4
        assert {"receive", "queued", "decode", "stage", "lock_wait", "commit"} <= result["performance"]["stages"].keys()
        version = client.get(f"/api/v1/monitor/jobs/{job_id}?light=true").json()
        assert version["status"] == "paused"
        assert version["data_version"] >= result["data_version"]
        assert (
            client.post("/api/v1/monitor/jobs", json=payload).json()["job_id"] == job_id
        )
        assert (
            client.post(
                "/api/v1/capture/jobs",
                json={
                    "request_id": str(uuid4()),
                    "interface": "test0",
                    "duration_seconds": 1,
                },
            ).status_code
            == 409
        )
        root = "/api/v1/monitor/jobs/" + job_id
        segments = client.get(root + "/segments").json()["items"]
        assert len(segments) == 4
        first = segments[0]["capture_id"]
        with client.app.state.database.connect() as c:
            row = c.execute(
                "SELECT raw_path FROM captures WHERE id=?", (first,)
            ).fetchone()
        client.app.state.imports.submit(first, row["raw_path"], []).result()
        assert client.get(root).json()["processed_packets"] == 4
        assert (
            sum(
                v["packet_count"] for v in client.get(root + "/traffic").json()["items"]
            )
            == 4
        )
        assert client.delete("/api/v1/captures/" + first).status_code == 200
        assert client.get(root + "?light=true").json()["data_version"] > version["data_version"]
        assert client.get(root).json()["processed_packets"] == 4
        assert client.post(root + "/stop").json()["status"] == "completed"


@pytest.mark.skipif(
    os.getenv("RUN_LIVE_CAPTURE_TESTS") != "1", reason="Native dumpcap acceptance"
)
@pytest.mark.parametrize("rotation", ["duration", "size"])
def test_native_continuous_rotation_surpasses_timed_limit(tmp_path, tshark, rotation):
    run_native_rotation(tmp_path, tshark, rotation)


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


def test_replay_retries_a_deferred_calibration_without_losing_files(tmp_path, tshark, monkeypatch):
    import threading
    from backend.http_utils import APIError

    settings = Settings(data_dir=tmp_path / "deferred", mode="agent", agent_token=TOKEN, tshark_path=tshark)
    job_id = str(uuid4())
    with TestClient(create_app(settings)) as client:
        monitor = client.app.state.monitor
        db = monitor.database
        root = settings.data_dir / "rings" / job_id
        root.mkdir()
        source = root / "segment_001.pcapng"
        write_pcap(source, [(1.0, frame(), None)])
        with db.connect() as c:
            c.execute("""INSERT INTO monitor_jobs(id,request_id,parameters,interface,profile,local_ips,
                source_label,status,created_at) VALUES (?,?,'{}','lo','all','[]','','interrupted',?)""",
                      (job_id, str(uuid4()), time.time()))
            c.execute("""INSERT INTO monitor_segments(id,monitor_id,sequence,source_path,status,closed_at)
                         VALUES (?,?,1,?,'writing',?)""",
                      (str(uuid4()), job_id, "rings/" + job_id + "/missing.pcapng", time.time()))
        reservation = monitor._settle_ring(job_id, root)
        control = {"done": threading.Event(), "stop": threading.Event(), "reason": None}
        monitor.controls[job_id] = control

        def block(**kwargs):
            raise APIError(409, "METADATA_CALIBRATING", "等待核算")

        with monkeypatch.context() as patch:
            patch.setattr(monitor.storage, "require_metadata_baseline", block)
            monitor._replay(job_id, root, reservation, control)
            assert control["retry_at"] > time.monotonic()
            assert source.exists()
            assert not monitor._drained(job_id)
            assert monitor.get(job_id)["lost_segments"] == 0
        control["retry_at"] = 0
        monitor.recovery_tick()
        assert control["done"].wait(10)
        assert monitor._drained(job_id)
        row = monitor.get(job_id)
        assert row["lost_segments"] == 1 and row["processed_packets"] == 1
        assert row["process_starts"] == 0 and row["status"] == "interrupted"
        assert not source.exists()
        monitor._replay(job_id, root, reservation, control)
        assert monitor.get(job_id)["lost_segments"] == 1


def test_missing_notification_and_failed_restart_do_not_reuse_tool_counters(tmp_path, tshark, monkeypatch):
    from pathlib import Path

    monkeypatch.setattr("backend.monitor.capture_interfaces", lambda _: [{"name": "test0", "addresses": []}])
    settings = Settings(data_dir=tmp_path / "lost", mode="agent", agent_token=TOKEN, tshark_path=tshark)

    class Process:
        returncode = 0

        def __init__(self, argv, **kwargs):
            base = Path(argv[argv.index("-w") + 1])
            missing = base.with_name(base.stem + "_00001_20261211000000.pcapng")
            self.stdout = io.StringIO(str(missing) + "\n")
            kwargs["stderr"].write(b"Packets received/dropped on interface test0: 73/4\n")

        def poll(self):
            return 0

    def unavailable(*args, **kwargs):
        raise OSError("test launch error")

    with TestClient(create_app(settings)) as client:
        client.headers["Authorization"] = "Bearer " + TOKEN
        monitor = client.app.state.monitor
        monitor.process_factory = Process
        job_id = client.post("/api/v1/monitor/jobs", json={"request_id": str(uuid4()), "interface": "test0"}).json()["job_id"]
        previous = wait(client, job_id)
        assert previous["pause_reason"] == "segment_missing"
        assert previous["lost_segments"] == 1 and previous["failed_segments"] == 0
        assert previous["tool_statistics"]["dropped"] == 4 and previous["tool_statistics"]["received"] == 73
        assert monitor.controls[job_id]["done"].wait(5)
        monitor.process_factory = unavailable
        assert client.post("/api/v1/monitor/jobs/" + job_id + "/resume").status_code == 200
        current = wait(client, job_id)
        assert current["pause_reason"] == "process_failed" and current["tool_statistics"] is None
        assert current["lost_segments"] == 1 and current["failed_segments"] == 0
        assert sum(e["kind"] == "gap" and e["ended_at"] is None for e in current["events"]) == 1
