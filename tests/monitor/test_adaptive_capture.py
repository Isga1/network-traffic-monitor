import socket
import sqlite3
import threading
import sys
import time

import pytest
from fastapi.testclient import TestClient

from backend.monitor.adaptive_capture import AdaptiveCapture
from backend.config import Settings
from backend.monitor.counters import linux_counters
from backend.main import create_app
from conftest import frame, write_pcap
from test_monitor_coverage import run, segment, task


@pytest.fixture
def agent(tmp_path, tshark):
    token = "test-adaptive-capture-agent-token-123456"
    settings = Settings(mode="agent", data_dir=tmp_path / "agent", agent_token=token, tshark_path=tshark)
    with TestClient(create_app(settings), headers={"Authorization": f"Bearer {token}"}) as client:
        yield client


def test_adaptive_queue_hysteresis_and_failed_trial_backoff():
    state = AdaptiveCapture(5, 2)
    base = time.monotonic()
    assert state.choose(base, 4, 0)[0] == "detail"
    assert state.choose(base + .5, 1, 0)[0] == "detail"
    assert state.choose(base + 2, 4, 2.1) == ("summary", "queue_backlog")
    assert state.choose(base + 8, 5, 3)[0] == "lite"

    def finish(offset):
        state.finished(base + offset, 0, .15, {"decode": .09}, True)

    finish(9)
    assert state.choose(base + 40, 1, 0)[0] == "lite"  # No healthy observations since the earlier segment.
    for second in range(41, 76, 2):
        finish(second)
    assert state.choose(base + 76, 1, 0) == ("detail", "healthy_probe")
    state.finished(base + 76.5, 3, 2.1, {"lock_hold": 2}, True)
    assert state.status()["mode"] == "lite"
    assert state.retry_at > base + 100
    state.new_epoch()
    for second in range(77, 109):
        finish(second)
    assert state.choose(base + 109, 1, 0) == ("detail", "healthy_probe")
    for second in range(109, 112):
        finish(second)
    assert state.status()["mode"] == "detail"
    assert not state.status()["probing"]


def test_counters_continue_with_no_job_and_skip_counter_discontinuities(agent):
    from backend.http_utils import utc

    monitor = agent.app.state.monitor
    sampler = monitor.interface_counters
    sampler.close()
    start = float(int(time.time()))
    sampler.sample(start, {"sample0": ("1", (100, 1000, 200, 6000))})
    sampler.sample(start + 5, {"sample0": ("1", (110, 1500, 202, 6200))})
    sampler.sample(start + 10, {"sample0": ("1", (110, 1500, 202, 6200))})
    sampler.sample(start + 15, {"sample0": ("2", (1, 10, 1, 20))})
    sampler.sample(start + 20, {"sample0": ("2", (7, 70, 3, 40))})
    sampler.sample(start + 45, {"sample0": ("2", (8, 80, 3, 40))})
    sampler.sample(start + 50, {"sample0": ("2", (9, 90, 4, 50))})

    # Holding the primary SQLite writer does not block the counter API.
    with monitor.database.connect() as c:
        c.execute("BEGIN IMMEDIATE")
        page = agent.get("/api/v1/monitor/interface-traffic", params={"interface": "sample0"}).raise_for_status().json()
        c.rollback()
    assert page["semantics"] == "unfiltered_interface_rx_tx"
    assert [p["packet_count"] for p in page["items"]] == [12, 0, 8, 2]
    assert [p["connect_prev"] for p in page["items"]] == [False, True, False, False]
    assert page["items"][1]["state"] == "zero"
    assert page["items"][2]["bucket_start"] == utc(start + 15)


@pytest.mark.skipif(sys.platform != "linux", reason="Linux interface backend")
def test_linux_interface_counts_local_traffic():
    before = linux_counters({"lo"})["lo"][1]
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as reader, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
        reader.bind(("127.0.0.1", 0))
        reader.settimeout(2)
        sender.sendto(b"counter regression", reader.getsockname())
        assert reader.recv(128) == b"counter regression"
    after = linux_counters({"lo"})["lo"][1]
    assert all(new > old for old, new in zip(before, after))


@pytest.mark.parametrize("mode", ["summary", "lite"])
def test_summary_publishes_thresholds_without_packet_index_and_retires_raw(agent, mode):
    start = int(time.time()) - 6
    db, job = task(agent, start)
    monitor = agent.app.state.monitor
    epoch = run(db, job, start, start + 3)
    root = monitor.settings.data_dir / "rings" / job
    root.mkdir()
    source = write_pcap(root / "sample.pcapng", (
        (start + 1.1, frame(source=f"2001:db8::{i:x}", destination="2001:db8::ffff", source_port=1000+i), None)
        for i in range(1, 201)
    ))
    assert agent.post("/api/v1/alert-rules", json={
        "name": "Burst", "metric": "packets_per_second", "threshold": 100, "comparison": "gte",
    }).status_code == 201
    with db.connect() as c:
        c.execute("UPDATE monitor_jobs SET adaptive_summary=1,analysis_mode=? WHERE id=?", (mode, job))
    capture_id, elapsed = monitor._closed(job, source, "test-reservation", {}, draining=True)
    with db.connect() as c:
        c.execute("""UPDATE monitor_segments SET capture_run_id=?,coverage_start=?,coverage_end=?,
                     coverage_source='file_birthtime' WHERE capture_id=?""", (epoch, start, start + 3, capture_id))
    control = {"adaptive": monitor._adaptive_state(monitor.get(job))}
    monitor._submit_segment(capture_id, control, elapsed).result(timeout=30)
    assert monitor.get(job)["processed_packets"] == 200
    with db.read() as c:
        assert not c.execute("SELECT 1 FROM packets WHERE capture_id=?", (capture_id,)).fetchone()
        assert not c.execute("SELECT 1 FROM flows WHERE capture_id=?", (capture_id,)).fetchone()
        assert c.execute("SELECT count(*) FROM alerts WHERE capture_id=?", (capture_id,)).fetchone()[0] == 1
    root_api = f"/api/v1/monitor/jobs/{job}"
    sample, = agent.get(root_api + "/summary-samples").raise_for_status().json()["items"]
    assert sample["mode"] == mode and sample["partial"] is True
    assert len(sample["counts"]["source_ip"]) == sample["max_keys_per_dimension"] == 48
    assert sample["overflow"]["source_ip"][0] == 152
    assert sample["counts"]["tcp_flags"]["0x2"][0] == 200
    chart = agent.get(root_api + "/traffic").raise_for_status().json()["items"]
    assert [item["packet_count"] for item in chart] == [0, 200, 0]
    assert chart[1]["capture_modes"] == [mode]
    detection = agent.get(f"/api/v1/analysis/monitors/{job}/events").raise_for_status().json()
    assert detection["evaluation_coverage"]["status"] == "not_evaluable_on_summary_ranges"
    evaluate = agent.post(f"/api/v1/analysis/monitors/{job}/events/evaluate", json={}).raise_for_status().json()
    assert evaluate["evaluation_coverage"]["status"] == "not_evaluable_on_summary_ranges"
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        with db.read() as c:
            if not c.execute("SELECT 1 FROM storage_assets WHERE capture_id=?", (capture_id,)).fetchone():
                break
        time.sleep(.03)
    else:
        pytest.fail("Summary source did not retire by the deadline")
    assert not (monitor.settings.data_dir / "captures" / f"{capture_id}.pcapng").exists()
    assert monitor.get(job)["processed_segments"] == 1



def test_mixed_capture_modes_share_only_packet_aggregates(client):
    start = int(time.time() // 60) * 60 - 120
    db, job = task(client, start)
    epoch = run(db, job, start, start + 60)
    segment(db, job, epoch, start, start + 30, [(start + 10, "inbound", 2, 110)])
    summary_id = segment(db, job, epoch, start + 30, start + 60, [(start + 35, "inbound", 3, 265)])
    with db.connect() as c:
        c.execute("UPDATE monitor_segments SET analysis_mode='lite' WHERE id=?", (summary_id,))
    from backend.monitor.coverage import traffic_window
    point, = traffic_window(db, job, interval=60)["items"]
    assert point["packet_count"] == 5 and point["byte_count"] == 375
    assert set(point["capture_modes"]) == {"detail", "lite"}



def test_busy_summary_keeps_raw_for_idempotent_replay(agent, monkeypatch):
    start = int(time.time()) - 6
    db, job = task(agent, start)
    monitor = agent.app.state.monitor
    root = monitor.settings.data_dir / "rings" / job
    root.mkdir()
    path = write_pcap(root / "waiting.pcapng", [(start + 1, frame(), None)])
    capture_id, elapsed = monitor._closed(job, path, "test-reservation", {}, draining=True)
    with db.connect() as c:
        c.execute("UPDATE monitor_jobs SET adaptive_summary=1,analysis_mode='summary' WHERE id=?", (job,))
    control = {"adaptive": monitor._adaptive_state(monitor.get(job)), "reason": None,
               "stop": threading.Event(), "done": threading.Event()}
    from backend.monitor import summary as monitor_summary

    def busy_writer(*args):
        raise sqlite3.OperationalError("database is locked")

    with monkeypatch.context() as patch:
        patch.setattr(monitor_summary, "summarize_segment", busy_writer)
        with pytest.raises(sqlite3.OperationalError):
            monitor._submit_segment(capture_id, control, elapsed).result(timeout=15)
    assert control["stop"].wait(2)
    assert control["reason"] == "coverage_write_busy" and control["replay_needed"]
    with db.read() as c:
        segment_row = c.execute("SELECT status,analysis_mode FROM monitor_segments WHERE capture_id=?", (capture_id,)).fetchone()
        assert tuple(segment_row) == ("analyzing", "summary")
        assert not c.execute("SELECT 1 FROM monitor_summary_samples WHERE monitor_id=?", (job,)).fetchone()
    assert (monitor.settings.data_dir / "captures" / f"{capture_id}.pcapng").is_file()
    monitor._replay(job, root, "ring-" + job, control)
    monitor._replay(job, root, "ring-" + job, control)
    assert monitor.get(job)["processed_packets"] == 1
    with db.read() as c:
        assert c.execute("SELECT COUNT(*) FROM monitor_summary_samples WHERE monitor_id=?", (job,)).fetchone()[0] == 1
