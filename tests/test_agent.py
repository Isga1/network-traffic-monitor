import os
import shutil
import socket
import threading
import time
from pathlib import Path
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from backend.monitor.capture import capture_interfaces
from backend.config import Settings
from backend.main import create_app
from conftest import frame, import_file, write_pcap

TOKEN = "test-agent-token-with-at-least-32-characters"


@pytest.fixture
def agent_settings(tmp_path, tshark):
    return Settings(data_dir=tmp_path / "agent", tshark_path=tshark, mode="agent", agent_token=TOKEN,
                    capture_max_seconds=5, capture_max_bytes=1024**2)


@pytest.fixture
def agent(agent_settings, monkeypatch):
    monkeypatch.setattr("backend.monitor.capture.capture_interfaces", lambda _: [{"name": "test0", "index": 1, "description": "Test adapter", "addresses": ["10.0.0.2"], "loopback": False}])
    with TestClient(create_app(agent_settings)) as client:
        client.headers["Authorization"] = "Bearer " + TOKEN
        yield client


def body(**changes):
    return {"request_id": str(uuid4()), "interface": "test0", "profile": "all", "duration_seconds": 2, **changes}


def wait_job(client, job_id):
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        job = client.get(f"/api/v1/capture/jobs/{job_id}").json()
        if job["status"] in ("completed", "failed", "cancelled"):
            return job
        time.sleep(.03)
    pytest.fail("采集任务未在 20 秒内结束")


def test_agent_auth_validation_and_no_arbitrary_parameters(agent):
    assert agent.get("/api/v1/health", headers={"Authorization": "Bearer wrong"}).status_code == 401
    assert agent.get("/api/v1/health").json()["mode"] == "agent"
    assert agent.get("/api/v1/nodes").status_code == 404
    for changes in ({"interface": "other"}, {"profile": "arbitrary-filter"}, {"duration_seconds": 6},
                    {"max_bytes": 2 * 1024**2}, {"local_ips": ["bad-ip"]}, {"output_path": "external"}, {"bpf": "tcp"}):
        response = agent.post("/api/v1/capture/jobs", json=body(**changes))
        assert response.status_code == 422, response.text
    assert agent.get("/api/v1/capture/jobs").json()["total"] == 0


def test_request_id_busy_cancel_and_capacity_reservation(agent, monkeypatch, tmp_path):
    release = threading.Event()
    monkeypatch.setattr(agent.app.state.capture, "_run", lambda *_: release.wait(10))
    agent.app.state.settings.raw_quota_bytes = 1024**2
    payload = body()
    try:
        first = agent.post("/api/v1/capture/jobs", json=payload).json()
        assert first["status"] == "queued"
        assert agent.post("/api/v1/capture/jobs", json=payload).json()["job_id"] == first["job_id"]
        assert agent.post("/api/v1/capture/jobs", json={**payload, "duration_seconds": 3}).json()["error"]["code"] == "REQUEST_ID_CONFLICT"
        assert agent.post("/api/v1/capture/jobs", json=body()).json()["error"]["code"] == "CAPTURE_BUSY"
        path = write_pcap(tmp_path / "tiny.pcap", [(1., frame(), None)])
        assert agent.post("/api/v1/imports", files={"file": (path.name, path.read_bytes())}).status_code == 507
        stopped = agent.post(f"/api/v1/capture/jobs/{first['job_id']}/stop").json()
        assert stopped["status"] == "cancelled" and stopped["end_reason"] == "cancelled"
        assert agent.post("/api/v1/capture/jobs", json=payload).json()["status"] == "cancelled"
        assert import_file(agent, path)["status"] == "completed"
    finally:
        release.set()


def test_saved_capture_reuses_analysis_and_hides_unfinished_result(agent, monkeypatch, baseline):
    class FinishedProcess:
        returncode = 0
        def __init__(self, command, **_):
            assert command[command.index("-i") + 1] == "test0"
            assert "-a" in command and "-s" in command
            shutil.copyfile(baseline, command[command.index("-w") + 1])
        def poll(self): return 0
    agent.app.state.capture.process_factory = FinishedProcess
    entered, release = threading.Event(), threading.Event()
    analyze = agent.app.state.imports.analyze_saved
    def pause(*args):
        entered.set()
        assert release.wait(10)
        return analyze(*args)
    monkeypatch.setattr(agent.app.state.imports, "analyze_saved", pause)
    payload = body()
    try:
        first = agent.post("/api/v1/capture/jobs", json=payload).json()
        assert entered.wait(5)
        job = agent.get(f"/api/v1/capture/jobs/{first['job_id']}").json()
        assert job["status"] == "analyzing" and job["capture_id"] is None
        assert agent.get("/api/v1/captures").json()["total"] == 0
        assert agent.post(f"/api/v1/capture/jobs/{first['job_id']}/stop").status_code == 409
    finally:
        release.set()
    completed = wait_job(agent, first["job_id"])
    assert completed["status"] == "completed", completed
    root = f"/api/v1/captures/{completed['capture_id']}"
    capture = agent.get(root).json()
    assert capture["source_type"] == "live" and capture["interface"] == "test0"
    assert capture["total_packet_count"] == 1379 and capture["flow_count"] == 36
    assert agent.get(root + "/packets").json()["total"] == 1379
    assert len(agent.get(root + "/packets/1/bytes").content) == 1570
    assert agent.delete(root).status_code == 200
    deleted = agent.get(f"/api/v1/capture/jobs/{first['job_id']}").json()
    assert deleted['result_deleted'] and deleted['capture_id'] is None
    assert agent.post('/api/v1/capture/jobs', json=payload).json()['job_id'] == first['job_id']


def test_capture_process_failure_is_durable(agent):
    def fail(*_, **__): raise OSError("permission denied")
    agent.app.state.capture.process_factory = fail
    payload = body()
    job = agent.post("/api/v1/capture/jobs", json=payload).json()
    result = wait_job(agent, job["job_id"])
    assert result["status"] == "failed" and result["error"]["code"] == "CAPTURE_FAILED"
    assert agent.get("/api/v1/captures").json()["total"] == 0
    assert agent.post("/api/v1/capture/jobs", json=payload).json()["job_id"] == job["job_id"]


def test_restart_marks_interrupted_jobs(agent_settings, monkeypatch):
    monkeypatch.setattr("backend.monitor.capture.capture_interfaces", lambda _: [])
    job_id, request_id = str(uuid4()), str(uuid4())
    with TestClient(create_app(agent_settings)) as client:
        with client.app.state.database.connect() as connection:
            connection.execute("INSERT INTO capture_jobs (id,request_id,parameters,interface,profile,duration_seconds,max_bytes,local_ips,source_label,created_at,status) "
                               "VALUES (?,?,'{}','test0','all',2,1048576,'[]','',0,'capturing')", (job_id, request_id))
    with TestClient(create_app(agent_settings)) as restarted:
        restarted.headers["Authorization"] = "Bearer " + TOKEN
        job = restarted.get("/api/v1/capture/jobs/" + job_id).json()
        assert job["status"] == "failed" and job["error"]["code"] == "CAPTURE_INTERRUPTED"


@pytest.mark.skipif(os.getenv("RUN_LIVE_CAPTURE_TESTS") != "1", reason="设置 RUN_LIVE_CAPTURE_TESTS=1 启用真实回环采集验收")
def test_real_dumpcap_duration_stop_and_bytes(agent_settings):
    interfaces = capture_interfaces(agent_settings)
    loopback = next((item for item in interfaces if item["loopback"]), None)
    assert loopback, "真实采集验收需要允许的回环网卡"
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
        receiver.bind(("127.0.0.1", 0))
        port = receiver.getsockname()[1]
        agent_settings.capture_interfaces = [loopback["name"]]
        agent_settings.capture_profiles = {"test": f"udp and port {port}"}
        with TestClient(create_app(agent_settings)) as client:
            client.headers["Authorization"] = "Bearer " + TOKEN
            client.post("/api/v1/alert-rules", json={"name": "真实采集阈值", "metric": "packets_per_second", "threshold": 1})
            for early_stop in (False, True):
                payload = body(interface=loopback["name"], profile="test", duration_seconds=4 if early_stop else 2)
                job = client.post("/api/v1/capture/jobs", json=payload).json()
                time.sleep(.6)
                for _ in range(12):
                    sender.sendto(b"monitor-owned-test-traffic", ("127.0.0.1", port))
                    receiver.recv(4096)
                    time.sleep(.04)
                if early_stop:
                    assert client.post(f"/api/v1/capture/jobs/{job['job_id']}/stop").status_code == 200
                result = wait_job(client, job["job_id"])
                assert result["status"] == "completed", result
                assert result["end_reason"] == ("stopped" if early_stop else "duration")
                root = f"/api/v1/captures/{result['capture_id']}"
                capture = client.get(root).json()
                assert capture["total_packet_count"] > 0 and capture["alert_count"] > 0
                assert client.get(root + "/packets").json()["total"] == capture["total_packet_count"]
                assert client.get(root + "/packets/1/bytes").status_code == 200
def test_linux_capture_interfaces_uses_enabled_native_links(monkeypatch, tmp_path):
    import json
    from types import SimpleNamespace

    from backend.monitor import capture
    from backend.http_utils import APIError

    class Platform:
        platform = "linux"

    monkeypatch.setattr(capture, "sys", Platform)
    entries = [{name: {"addrs": [], "loopback": name == "lo"}} for name in
               ("lo", "wg0", "docker0", "vlan.5", "any", "eth-down", "dbus-system")]
    enabled = [{"ifname": name} for name in ("lo", "wg0", "docker0", "vlan.5")]

    def run(args, **kwargs):
        if args == ["ip", "-j", "address", "show", "up"]:
            return SimpleNamespace(stdout=json.dumps(enabled))
        assert args == ["dumpcap", "-D", "-M"]
        return SimpleNamespace(returncode=0, stdout=json.dumps(entries))

    monkeypatch.setattr(capture.subprocess, "run", run)
    settings = Settings(data_dir=tmp_path, dumpcap_path="dumpcap")
    assert [item["name"] for item in capture.capture_interfaces(settings)] == ["lo", "wg0", "docker0", "vlan.5"]
    settings.capture_interfaces = ["wg0", "any"]
    assert [item["name"] for item in capture.capture_interfaces(settings)] == ["wg0"]
    enabled[1]["addr_info"] = [
        {"family": "inet", "local": "192.0.2.4"},
        {"family": "inet6", "local": "2001:db8::5", "tentative": True},
        {"family": "inet6", "local": "fe80::1"},
    ]
    assert capture.capture_interfaces(settings)[0]["addresses"] == ["192.0.2.4", "fe80::1"]
    enabled[:] = ["malformed"]
    with pytest.raises(APIError, match="iproute2"):
        capture.capture_interfaces(settings)
