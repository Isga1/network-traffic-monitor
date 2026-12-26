import time
from uuid import uuid4

from fastapi.testclient import TestClient

from backend.detection.logic import tcp_attempts
from backend.monitor.monitor import publish_segment
from backend.main import create_app
from conftest import frame, import_file, write_pcap


def packet(stamp, port, flags, reverse=False):
    return {
        "time_seconds": stamp, "time_nanoseconds": 0, "tcp_flags": flags, "transport_protocol": "TCP",
        "source_ip": "10.0.0.2" if reverse else "10.0.0.1",
        "destination_ip": "10.0.0.1" if reverse else "10.0.0.2",
        "source_port": 443 if reverse else port, "destination_port": port if reverse else 443,
    }


def test_tcp_retransmission_peer_reset_and_continuous_timeout_evidence():
    packets = [
        packet(100, 50000, 2), packet(101, 50000, 2),
        packet(102, 50000, 18, True), packet(102, 50000, 16),
        packet(104, 50001, 2), packet(105, 50002, 2),
        packet(106, 50002, 4, True), packet(106, 50003, 16),
    ]
    observed = tcp_attempts(packets, [(100, 110)], 110)
    assert [attempt.outcome for attempt in observed] == ["established", "observed_timeout", "peer_reset"]
    with_gap = tcp_attempts(packets, [(100, 105), (106, 110)], 110)
    assert [attempt.outcome for attempt in with_gap] == ["established", "unobserved", "peer_reset"]


def test_rules_and_events_merge_across_segments_with_evidence_and_quota(client, tmp_path):
    db = client.app.state.database
    identifier = str(uuid4())
    with db.connect() as c:
        c.execute("""
            INSERT INTO monitor_jobs(id,request_id,parameters,interface,profile,local_ips,source_label,status,created_at)
            VALUES (?,?,'{}','lo','all','["10.0.0.1"]','','completed',?)
        """, (identifier, str(uuid4()), time.time()))
    batches = []

    def segment(index, start, end, rows):
        cap = import_file(client, write_pcap(tmp_path / f"unit-{index}.pcap", rows))["capture_id"]
        with db.connect() as c:
            c.execute("UPDATE captures SET monitor_id=?,segment_index=? WHERE id=?", (identifier, index, cap))
            c.execute("""
                INSERT INTO monitor_segments(id,monitor_id,sequence,capture_id,source_path,status,closed_at,
                  coverage_start,coverage_end,coverage_source) VALUES (?,?,?,?,?,'queued',?,?,?,'file_birthtime')
            """, (str(uuid4()), identifier, index, cap, cap, time.time(), start, end))
            publish_segment(c, cap)
        batches.append(cap)

    segment(1, 100, 104, [(101, frame(destination_port=80), None), (103, frame(destination_port=80), None)])
    segment(2, 104, 120, [
        (105, frame(destination_port=81), None), (106, frame(destination="10.0.0.3", destination_port=80, protocol="UDP"), None),
        (111, frame(destination_port=90), None), (112, frame(destination_port=91), None),
    ])
    for name, threshold in (("port_scan", 2), ("host_scan", 2), ("syn_burst", 2), ("tcp_failures", 2)):
        response = client.post("/api/v1/detection/rules", json={
            "name": name, "metric": name, "threshold": threshold, "window_seconds": 10,
        })
        assert response.status_code == 201, response.text
    assert client.put("/api/v1/address-book", json={"address": "10.0.0.1", "trust": "trusted"}).status_code == 200
    root = f"/api/v1/analysis/monitors/{identifier}/events"
    scope = {"start": "1970-01-01T00:01:40Z", "end": "1970-01-01T00:02:00Z"}
    first = client.post(root + "/evaluate", json=scope)
    assert first.status_code == 200 and first.json()["changed_windows"] >= 4, first.text
    items = client.get(root).json()["items"]
    assert {item["metric"] for item in items} == {"port_scan", "host_scan", "syn_burst", "tcp_failures"}
    scan = next(item for item in items if item["metric"] == "port_scan")
    assert scan["matched_windows"] == 2 and scan["peak"] == 2 and scan["rule_revision"] == 1
    assert scan["evidence"]["full"] == scan["evidence"]["protected"] == 2
    assert client.post(root + "/evaluate", json=scope).json()["changed_windows"] == 0
    repeated = next(item for item in client.get(root).json()["items"] if item["event_id"] == scan["event_id"])
    assert repeated["protected_until"] == scan["protected_until"]
    segment(3, 102, 103, [(102.5, frame(destination_port=82), None)])
    assert client.post(root + "/evaluate", json=scope).json()["changed_windows"] >= 1
    late = next(item for item in client.get(root).json()["items"] if item["event_id"] == scan["event_id"])
    assert late["peak"] == 3 and late["matched_windows"] == 2
    assert late["protected_until"] == scan["protected_until"] and late["evidence"]["protected"] == 3
    storage = client.app.state.storage
    client.app.state.settings.raw_quota_bytes = 1
    assert not storage.maintain()
    assert all(client.get(f"/api/v1/captures/{cap}").json()["raw_available"] for cap in batches)


def test_capture_detection_queue_publishes_without_manual_eval(client, tmp_path):
    client.post("/api/v1/detection/rules", json={"name": "port", "metric": "port_scan", "threshold": 2, "window_seconds": 10})
    cap = import_file(client, write_pcap(tmp_path / "queued.pcap", [
        (101.0, frame(destination_port=80), None), (102.0, frame(destination_port=443), None),
    ]))["capture_id"]
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        events = client.get(f"/api/v1/captures/{cap}/events").json()
        if events["total"] == 1:
            break
        time.sleep(.05)
    assert events["items"][0]["metric"] == "port_scan"
    normal = import_file(client, write_pcap(tmp_path / "normal.pcap", [
        (101.0, frame(destination_port=80), None), (102.0, frame(destination_port=80, flags=16), None),
    ]))["capture_id"]
    assert client.post(f"/api/v1/captures/{normal}/events/evaluate", json={}).json()["changed_windows"] == 0
    assert client.get(f"/api/v1/captures/{normal}/events").json()["total"] == 0


def test_detection_queue_replays_after_restart(settings, tmp_path):
    with TestClient(create_app(settings)) as client:
        client.app.state.database.detector.close()
        client.post("/api/v1/detection/rules", json={"name": "restart", "metric": "port_scan", "threshold": 2})
        capture = import_file(client, write_pcap(tmp_path / "pending-detection.pcap", [
            (101, frame(destination_port=80), None), (102, frame(destination_port=443), None),
        ]))["capture_id"]
        endpoint = f"/api/v1/captures/{capture}/events"
        assert client.get(endpoint).json()["runtime"]["pending"] == 1
    with TestClient(create_app(settings)) as client:
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            page = client.get(endpoint).json()
            if page["total"] and not page["runtime"]["pending"]:
                break
            time.sleep(.05)
        assert page["total"] == 1 and page["runtime"]["pending"] == 0
