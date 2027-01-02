import struct
import threading
from uuid import uuid4

from fastapi.testclient import TestClient

from backend.config import Settings
from backend.main import create_app
from backend.ingest.service import maintain_storage
from conftest import frame, import_file, write_pcap


def test_baseline_acceptance_filters_and_restart(settings, baseline):
    with TestClient(create_app(settings)) as client:
        assert client.get("/api/v1/health").json()["analysis_ready"]
        job = import_file(client, baseline)
        assert job["status"] == "completed", job
        capture_id = job["capture_id"]
        root = f"/api/v1/captures/{capture_id}"
        capture = client.get(root).json()
        assert capture["total_packet_count"] == capture["analyzed_packet_count"] == 1379
        assert capture["flow_count"] == 36
        assert capture["skipped_packet_count"] == 0
        assert capture["analyzed_byte_count"] == capture["total_byte_count"] == 597372
        assert capture["source_label"] == "验收测试"
        flows = client.get(root + "/flows", params={"limit": 200}).json()
        assert flows["total"] == len(flows["items"]) == 36
        assert sum(flow["packet_count"] for flow in flows["items"]) == 1379
        assert sum(flow["byte_count"] for flow in flows["items"]) == 597372
        traffic = client.get(root + "/traffic").json()
        assert sum(item["packet_count"] for item in traffic["items"]) == 1379
        assert sum(item["byte_count"] for item in traffic["items"]) == 597372
        assert traffic["total"] == len(traffic["items"]) == 60
        assert traffic["items"][0]["bucket_start"] == traffic["coverage_start"]
        for condition in ({"protocol": "TCP"}, {"port": 443}, {"ip": "172.18.19.4"}, {"direction": "inbound"}):
            selected = client.get(root + "/flows", params={**condition, "limit": 200}).json()
            assert selected["items"]
            expected = [flow for flow in flows["items"] if all(
                (value in (flow["a_ip"], flow["b_ip"]) if key == "ip" else
                 value in (flow["a_port"], flow["b_port"]) if key == "port" else flow[key] == value)
                for key, value in condition.items())]
            assert selected["items"] == expected
        assert client.get(root + "/flows?protocol=UDP").json()["total"] == 0
        assert client.get(root + "/flows?ip=192.0.2.1").json()["total"] == 0
        page = client.get(root + "/flows?limit=7&offset=7").json()
        assert page["items"] == flows["items"][7:14]
        assert client.get(root + "/traffic?limit=5&offset=5").json()["items"] == traffic["items"][5:10]
        directions = [client.get(root + f"/traffic?direction={value}").json()["items"] for value in ("inbound", "outbound", "unknown")]
        for index, item in enumerate(traffic["items"]):
            assert sum(series[index]["packet_count"] for series in directions) == item["packet_count"]
            assert sum(series[index]["byte_count"] for series in directions) == item["byte_count"]

    # Recreate application and SQLite connections; no in-memory cache can satisfy these queries.
    with TestClient(create_app(settings)) as restarted:
        assert restarted.get(root).json() == capture
        assert restarted.get(root + "/flows?limit=200").json() == flows
        assert restarted.get(root + "/traffic").json() == traffic
        assert restarted.get(f"/api/v1/imports/{job['import_id']}").json()["status"] == "completed"
        duplicate = import_file(restarted, baseline)
        assert duplicate["capture_id"] != capture_id
        assert restarted.get("/api/v1/captures").json()["total"] == 2
        assert restarted.get(f"/api/v1/captures/{duplicate['capture_id']}").json()["total_packet_count"] == 1379
        assert restarted.get(root).json()["total_packet_count"] == 1379


def test_ipv4_ipv6_udp_frame_lengths_directions_and_zero_fill(client, tmp_path):
    path = write_pcap(tmp_path / "mixed.pcap", [
        (1000.25, frame(), 200),
        (1001.25, frame("10.0.0.2", "10.0.0.1", 443, 50000, flags=18), None),
        (1003.125, frame(flags=16), None),
        (1003.5, frame("2001:db8::2", "2001:db8::1", 50000, 53, "UDP"), None),
        (1004.25, bytes.fromhex("ffffffffffff0011223344550806") + bytes(28), None),
        # A truncated IPv4 header cannot supply complete transport endpoints.
        (1004.5, frame()[:24], 100),
    ])
    job = import_file(client, path, local_ips=("10.0.0.2", "2001:db8::2"))
    assert job["status"] == "completed", job
    root = f"/api/v1/captures/{job['capture_id']}"
    capture = client.get(root).json()
    assert (capture["total_packet_count"], capture["analyzed_packet_count"], capture["skipped_packet_count"]) == (6, 4, 2)
    flows = client.get(root + "/flows").json()["items"]
    tcp, udp = flows
    assert tcp["a_ip"] == "10.0.0.1" and tcp["b_ip"] == "10.0.0.2"
    assert (tcp["a_to_b_packets"], tcp["a_to_b_bytes"], tcp["b_to_a_packets"]) == (2, 254, 1)
    assert tcp["direction"] == "inbound"
    assert udp["protocol"] == "UDP" and udp["direction"] == "unknown"
    assert udp["a_ip"] == "2001:db8::1"
    assert client.get(root + "/flows?ip=2001:0db8:0:0:0:0:0:2&port=53&protocol=UDP").json()["total"] == 1
    traffic = client.get(root + "/traffic").json()
    assert [point["packet_count"] for point in traffic["items"]] == [1, 1, 0, 2, 0]
    assert [p["inbound_packets"] for p in traffic["items"]] == [1, 0, 0, 1, 0]
    assert [p["outbound_packets"] for p in traffic["items"]] == [0, 1, 0, 1, 0]
    assert traffic["items"][0]["inbound_bytes"] == 200
    assert traffic["items"][0]["byte_count"] == 200  # original frame length, not captured length
    assert sum(item["packet_count"] for item in client.get(root + "/traffic?direction=outbound").json()["items"]) == 2
    assert client.get(root + "/flows?direction=outbound").json()["total"] == 0
    assert client.get(root + "/traffic?start=1970-01-01T00:16:41Z&end=1970-01-01T00:16:43Z").json()["items"] == traffic["items"][1:3]
    assert client.get(root + "/traffic?start=1970-01-01T00:00:00Z&end=1970-01-01T00:16:40Z").json()["total"] == 0
    assert client.get(root + "/flows?start=1970-01-01T00:16:44Z").json()["total"] == 0
    assert client.get(root + "/traffic?offset=999").json()["items"] == []


def test_syn_conflicts_and_unknown_local_ips(client, tmp_path):
    path = write_pcap(tmp_path / "conflict.pcap", [
        (1.0, frame(), None),
        (2.0, frame("10.0.0.2", "10.0.0.1", 443, 50000, flags=2), None),
    ])
    job = import_file(client, path, ("10.0.0.2",))
    root = f"/api/v1/captures/{job['capture_id']}"
    assert client.get(root + "/flows").json()["items"][0]["direction"] == "unknown"
    for local_ips in ((), ("10.0.0.1", "10.0.0.2"), ("192.0.2.1",)):
        job = import_file(client, path, local_ips)
        points = client.get(f"/api/v1/captures/{job['capture_id']}/traffic?direction=unknown").json()["items"]
        assert sum(point["packet_count"] for point in points) == 2
        bucket, = client.get(f"/api/v1/captures/{job['capture_id']}/traffic?interval_seconds=60").json()["items"]
        filtered = client.get(f"/api/v1/captures/{job['capture_id']}/traffic?direction=inbound").json()["items"]
        assert all(p["packet_count"] == 0 and p["inbound_packets"] is None for p in filtered)
        assert bucket["unknown_packets"] == 2
        assert bucket["inbound_packets"] is None and bucket["outbound_bytes"] is None


def test_failed_import_is_atomic_and_not_in_history(client, tmp_path):
    path = write_pcap(tmp_path / "corrupt.pcap", [(1000.0, frame(), None)])
    with path.open("ab") as output:
        output.write(struct.pack("<IIII", 1001, 0, 100, 100) + b"broken")
    job = import_file(client, path)
    assert job["status"] == "failed" and job["capture_id"] is None
    assert job["error"]["code"] == "INVALID_CAPTURE"
    assert client.get("/api/v1/captures").json()["total"] == 0
    assert client.get("/api/v1/imports").json()["items"][0]["status"] == "failed"
    with client.app.state.database.connect() as connection:
        capture_id = connection.execute("SELECT id FROM captures").fetchone()[0]
        assert connection.execute("SELECT COUNT(*) FROM flows").fetchone()[0] == 0
        assert connection.execute("SELECT COUNT(*) FROM traffic_buckets").fetchone()[0] == 0
    for suffix in ("", "/flows", "/traffic"):
        assert client.get(f"/api/v1/captures/{capture_id}{suffix}").status_code == 404


def test_empty_capture(client, tmp_path):
    job = import_file(client, write_pcap(tmp_path / "empty.pcap", []))
    assert job["status"] == "completed", job
    root = f"/api/v1/captures/{job['capture_id']}"
    capture = client.get(root).json()
    assert capture["total_packet_count"] == capture["flow_count"] == 0
    assert capture["start_time"] is None
    assert client.get(root + "/traffic").json()["items"] == []


def test_validation_limits_and_unavailable_tool(client, settings, tmp_path, baseline):
    for name, content in (("bad.txt", b"no"), ("fake.pcap", b"not a capture")):
        response = client.post("/api/v1/imports", files={"file": (name, content)})
        assert response.status_code == 422
        assert response.json()["error"]["code"] in ("UNSUPPORTED_FILE", "INVALID_CAPTURE")
    response = client.post("/api/v1/imports", files={"file": ("a.pcap", baseline.read_bytes())}, data={"local_ips": "not-ip"})
    assert response.status_code == 422 and response.json()["error"]["code"] == "INVALID_IP"
    tiny = Settings(data_dir=tmp_path / "tiny", tshark_path=settings.tshark_path, max_upload_bytes=64)
    with TestClient(create_app(tiny)) as limited:
        assert limited.post("/api/v1/imports", files={"file": ("a.pcap", baseline.read_bytes())}).status_code == 413
        large = limited.post("/api/v1/imports", files={"file": ("a.pcap", bytes(2 * 1024**2))})
        assert large.status_code == 413, large.text
        assert large.json()["error"]["code"] == "FILE_TOO_LARGE"
        assert limited.get("/api/v1/imports").json()["total"] == 0
    with TestClient(create_app(Settings(data_dir=tmp_path / "missing", tshark_path="nonexistent-tshark"))) as missing:
        assert not missing.get("/api/v1/health").json()["analysis_ready"]
        assert missing.get("/api/v1/captures").status_code == 200
        assert missing.post("/api/v1/imports", files={"file": ("a.pcap", b"bad")}).status_code == 503
    assert client.get("/api/v1/captures?limit=0").status_code == 422
    assert client.get("/api/v1/imports/missing").status_code == 404


def test_time_and_filter_validation(client, tmp_path):
    job = import_file(client, write_pcap(tmp_path / "one.pcap", [(1.25, frame(), None)]))
    root = f"/api/v1/captures/{job['capture_id']}"
    for suffix in ("/traffic?direction=invalid", "/flows?port=65536", "/flows?protocol=TLS", "/flows?ip=bad",
                   "/traffic?start=1970-01-01T00:00:01", "/traffic?start=1970-01-01T00:00:01.500Z",
                   "/traffic?start=1970-01-01T00:00:02Z&end=1970-01-01T00:00:01Z", "/flows?offset=-1"):
        response = client.get(root + suffix)
        assert response.status_code == 422, (suffix, response.text)
        assert "error" in response.json()


def test_retention_quota_and_restart_recovery(settings, baseline):
    with TestClient(create_app(settings)) as client:
        job = import_file(client, baseline)
        root = f"/api/v1/captures/{job['capture_id']}"
        before = client.get(root).json()
        settings.raw_quota_bytes = 1
        assert maintain_storage(settings, client.app.state.database)
        assert not client.get(root).json()["raw_available"]
        assert client.get(root + "/flows").json()["total"] == 36
        assert sum(p["packet_count"] for p in client.get(root + "/traffic").json()["items"]) == 1379
        assert not list((settings.data_dir / "captures").iterdir())
        settings.raw_quota_bytes = 1024**3
        # A hard shutdown could leave a persisted analyzing row; seed exactly that state.
        with client.app.state.database.connect() as connection:
            connection.execute("INSERT INTO captures (id, import_id, filename, file_size, created_at, status) "
                               "VALUES ('interrupted','interrupted-job','old.pcap',24,0,'analyzing')")
        orphan = settings.data_dir / "captures" / f"{uuid4()}.pcap"
        orphan.write_bytes(b"interrupted upload")
    with TestClient(create_app(settings)) as restarted:
        assert not orphan.exists()
        assert restarted.get(root).json()["total_packet_count"] == before["total_packet_count"]
        interrupted = restarted.get("/api/v1/imports/interrupted-job").json()
        assert interrupted["status"] == "failed" and interrupted["error"]["code"] == "IMPORT_INTERRUPTED"
        assert restarted.get("/api/v1/captures").json()["total"] == 1
        job = import_file(restarted, baseline)
        with restarted.app.state.database.connect() as connection:
            connection.execute("UPDATE captures SET created_at=0 WHERE id=?", (job["capture_id"],))
            connection.execute('UPDATE storage_assets SET created_at=0,expires_at=0 WHERE capture_id=?',(job['capture_id'],))
        maintain_storage(settings, restarted.app.state.database)
        assert not restarted.get(f"/api/v1/captures/{job['capture_id']}").json()["raw_available"]


def test_async_status_hides_uncommitted_capture(client, baseline, monkeypatch):
    from backend.ingest import offline_import
    analyze = offline_import.analyze_capture
    entered, release = threading.Event(), threading.Event()

    def blocked(*args, **kwargs):
        entered.set()
        assert release.wait(10)
        return analyze(*args, **kwargs)

    monkeypatch.setattr(offline_import, "analyze_capture", blocked)
    try:
        response = client.post("/api/v1/imports", files={"file": (baseline.name, baseline.read_bytes())})
        assert response.status_code == 202
        assert entered.wait(5)
        job = client.get(f"/api/v1/imports/{response.json()['import_id']}").json()
        assert job["status"] == "analyzing"
        assert client.get("/api/v1/captures").json()["total"] == 0
        with client.app.state.database.connect() as connection:
            capture_id = connection.execute("SELECT id FROM captures").fetchone()[0]
        assert client.get(f"/api/v1/captures/{capture_id}/flows").status_code == 404
    finally:
        release.set()


def test_analysis_timeout_and_storage_refusal(settings, baseline, tmp_path):
    settings.analysis_timeout_seconds = .000001
    with TestClient(create_app(settings)) as client:
        job = import_file(client, baseline)
        assert job["status"] == "failed", job
        assert job["error"]["code"] == "ANALYSIS_TIMEOUT"
        assert client.get("/api/v1/captures").json()["total"] == 0
    small = Settings(data_dir=tmp_path / "quota", tshark_path=settings.tshark_path, raw_quota_bytes=100)
    with TestClient(create_app(small)) as client:
        response = client.post("/api/v1/imports", files={"file": (baseline.name, baseline.read_bytes())})
        assert response.status_code == 507
        assert response.json()["error"]["code"] == "STORAGE_QUOTA_EXCEEDED"
        assert client.get("/api/v1/imports").json()["total"] == 0
        assert not list((small.data_dir / "captures").iterdir())


def test_nanosecond_timestamps_do_not_round_into_the_next_bucket(client, tmp_path):
    path = tmp_path / "nanoseconds.pcap"
    packet = frame()
    with path.open("wb") as output:
        output.write(struct.pack("<IHHIIII", 0xA1B23C4D, 2, 4, 0, 0, 65535, 1))
        for seconds, nanoseconds in ((1700000000, 999999999), (1700000001, 1)):
            output.write(struct.pack("<IIII", seconds, nanoseconds, len(packet), len(packet)))
            output.write(packet)
    job = import_file(client, path)
    assert job["status"] == "completed", job
    result = client.get(f"/api/v1/captures/{job['capture_id']}/traffic").json()
    assert result["total"] == 2
    assert [point["packet_count"] for point in result["items"]] == [1, 1]
    assert result["items"][0]["bucket_start"] == "2023-11-14T22:13:20Z"
