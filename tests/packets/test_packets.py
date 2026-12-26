import ipaddress
import struct
import time
from collections import Counter

from fastapi.testclient import TestClient

from backend.main import create_app
from backend.ingest.service import maintain_storage
from conftest import frame, import_file, write_pcap


def flatten(nodes):
    for node in nodes:
        yield node
        yield from flatten(node["children"])


def first_epb(path):
    data, offset = path.read_bytes(), 0
    while offset < len(data):
        kind, length = struct.unpack_from("<II", data, offset)
        if kind == 6:
            captured, original = struct.unpack_from("<II", data, offset + 20)
            return data[offset + 28:offset + 28 + captured], original
        offset += length
    raise AssertionError("Fixture contains no enhanced packet block")


def test_sample_packet_index_filters_tree_and_exact_bytes(client, baseline):
    job = import_file(client, baseline)
    root = f"/api/v1/captures/{job['capture_id']}"
    assert client.get(root).json()["packet_index_status"] == "ready"
    first = client.get(root + "/packets").json()
    assert first["total"] == 1379 and len(first["items"]) == 50
    packets = []
    for offset in range(0, 1379, 200):
        page = client.get(root + "/packets", params={"limit": 200, "offset": offset}).json()
        packets.extend(page["items"])
    assert [packet["packet_id"] for packet in packets] == list(range(1, 1380))
    assert sum(packet["frame_length"] for packet in packets) == 597372
    flows = client.get(root + "/flows?limit=200").json()["items"]
    counts = Counter(packet["flow_id"] for packet in packets)
    assert counts == Counter({flow["flow_id"]: flow["packet_count"] for flow in flows})
    for condition, expected in (({"ip": "172.18.19.4", "port": 443, "protocol": "TCP"}, 1379),
                                ({"protocol": "UDP"}, 0), ({"ip": "192.0.2.1"}, 0)):
        assert client.get(root + "/packets", params=condition).json()["total"] == expected
    assert client.get(root + "/packets?protocol=TLS").json()["total"] > 0
    chosen = flows[0]
    selected = client.get(root + f"/packets?flow_id={chosen['flow_id']}").json()
    assert selected["total"] == chosen["packet_count"]
    assert all(packet["flow_id"] == chosen["flow_id"] for packet in selected["items"])
    detail = client.get(root + "/packets/1").json()
    assert detail["packet_id"] == 1 and detail["frame_length"] == detail["captured_length"] == 1570
    nodes = list(flatten(detail["protocol_tree"]))
    assert {"frame", "eth", "ip", "tcp", "tls"} <= {node["name"] for node in detail["protocol_tree"]}
    assert sum(node["name"] == "tls.record" for node in nodes) >= 2
    source = next(node for node in nodes if node["name"] == "ip.src")
    assert source["display_value"] == detail["source_ip"]
    raw = client.get(root + "/packets/1/bytes")
    expected_bytes, original_length = first_epb(baseline)
    assert raw.status_code == 200 and raw.headers["content-type"] == "application/octet-stream"
    assert raw.content == expected_bytes
    assert int(raw.headers["x-captured-length"]) == len(expected_bytes)
    assert int(raw.headers["x-frame-length"]) == original_length
    assert raw.content[source["position"]:source["position"] + source["length"]] == ipaddress.ip_address(detail["source_ip"]).packed
    assert client.get(root + "/packets?offset=99999").json()["items"] == []


def test_truncated_non_ip_ipv6_and_scoped_queries(client, tmp_path):
    arp = bytes.fromhex("ffffffffffff0011223344550806") + struct.pack("!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, 1,
        bytes.fromhex("001122334455"), ipaddress.ip_address("10.0.0.1").packed, bytes(6), ipaddress.ip_address("10.0.0.2").packed)
    tcp = frame()
    udp = frame("2001:db8::2", "2001:db8::1", 50000, 12345, "UDP")
    path = write_pcap(tmp_path / "mixed.pcap", [(1000.1, tcp, 200), (1001.2, arp, None), (1002.3, udp, None)])
    job = import_file(client, path, ("10.0.0.2", "2001:db8::2"))
    root = f"/api/v1/captures/{job['capture_id']}"
    packets = client.get(root + "/packets").json()["items"]
    assert len(packets) == 3 and packets[1]["protocol"] == "ARP" and packets[1]["flow_id"] is None
    assert client.get(root + "/packets?protocol=ARP").json()["total"] == 1
    assert client.get(root + "/packets", params={"ip": "2001:0db8::2", "protocol": "UDP", "port": 12345}).json()["total"] == 1
    assert client.get(root + "/packets?direction=outbound").json()["total"] == 1
    assert packets[0]["frame_length"] == 200 and packets[0]["captured_length"] == len(tcp)
    assert client.get(root + "/packets/1/bytes").content == tcp
    assert client.get(root + "/packets/2/bytes").content == arp
    detail = client.get(root + "/packets/1").json()
    assert detail["frame_length"] == 200 and detail["captured_length"] == len(tcp)
    foreign = import_file(client, path)
    foreign_flow = client.get(f"/api/v1/captures/{foreign['capture_id']}/flows").json()["items"][0]["flow_id"]
    assert client.get(root + f"/packets?flow_id={foreign_flow}").status_code == 404
    for suffix in ("/packets/99999", "/packets/99999/bytes"):
        assert client.get(root + suffix).status_code == 404


def test_nanosecond_exclusive_bounds_and_frame_order(client, tmp_path):
    path, packet = tmp_path / "nanos.pcap", frame()
    with path.open("wb") as output:
        output.write(struct.pack("<IHHIIII", 0xA1B23C4D, 2, 4, 0, 0, 65535, 1))
        for second, nanos in ((1700000000, 999999999), (1700000001, 1), (1700000000, 500000000)):
            output.write(struct.pack("<IIII", second, nanos, len(packet), len(packet)) + packet)
    job = import_file(client, path)
    root = f"/api/v1/captures/{job['capture_id']}/packets"
    assert [item["packet_id"] for item in client.get(root).json()["items"]] == [1, 2, 3]
    query = {"start": "2023-11-14T22:13:20.999999999Z", "end": "2023-11-14T22:13:21.000000001Z"}
    selected = client.get(root, params=query).json()
    assert [item["packet_id"] for item in selected["items"]] == [1]
    assert selected["items"][0]["timestamp_epoch"] == "1700000000.999999999"
    query["start"] = "2023-11-15T06:13:20.999999999+08:00"
    assert client.get(root, params=query).json() == selected


def test_raw_retention_preserves_metadata_and_aggregates(client, tmp_path, settings):
    job = import_file(client, write_pcap(tmp_path / "retention.pcap", [(1.25, frame(), None)]))
    capture_id = job["capture_id"]
    root = f"/api/v1/captures/{capture_id}"
    with client.app.state.database.connect() as connection:
        connection.execute("UPDATE captures SET created_at=0 WHERE id=?", (capture_id,))
        connection.execute('UPDATE storage_assets SET created_at=0,expires_at=0 WHERE capture_id=?',(capture_id,))
    with client.app.state.database.file_lease(capture_id):
        maintain_storage(settings, client.app.state.database)
        assert client.get(root + "/packets").status_code == 200
    maintain_storage(settings, client.app.state.database)
    capture = client.get(root).json()
    assert capture["packet_index_status"] == "ready" and capture["total_packet_count"] == 1
    assert not capture['raw_available']
    assert client.get(root + "/flows").json()["total"] == 1
    assert client.get(root + "/traffic").json()["items"][0]["packet_count"] == 1
    with client.app.state.database.connect() as connection:
        assert connection.execute("SELECT COUNT(*) FROM packets WHERE capture_id=?", (capture_id,)).fetchone()[0] == 1
    assert client.get(root+'/packets').json()['total']==1
    for suffix in ("/packets/1", "/packets/1/bytes"):
        response = client.get(root + suffix)
        assert response.status_code == 410 and response.json()["error"]["code"] == "RAW_CAPTURE_EXPIRED"


def test_packet_index_publication_is_atomic(client, tmp_path):
    path = write_pcap(tmp_path / "broken.pcap", [(float(i), frame(), None) for i in range(510)])
    with path.open("ab") as output:
        output.write(struct.pack("<IIII", 600, 0, 100, 100) + b"broken")
    job = import_file(client, path)
    assert job["status"] == "failed"
    with client.app.state.database.connect() as connection:
        assert connection.execute("SELECT COUNT(*) FROM packets").fetchone()[0] == 0
        capture_id = connection.execute("SELECT id FROM captures").fetchone()[0]
    assert client.get(f"/api/v1/captures/{capture_id}/packets").status_code == 404
    assert not list(client.app.state.settings.data_dir.glob(".packet-index-*"))


def test_packet_validation_and_index_status(client, tmp_path):
    job = import_file(client, write_pcap(tmp_path / "one.pcap", [(1.25, frame(), None)]))
    root = f"/api/v1/captures/{job['capture_id']}"
    for suffix in ("/packets/0", "/packets?port=-1", "/packets?flow_id=0", "/packets?limit=201", "/packets?offset=-1",
                   "/packets?ip=invalid", "/packets?protocol=tcp%20or%20udp", "/packets?start=2026-01-01T00:00:00",
                   "/packets?start=2026-99-01T00:00:00Z", "/packets?start=2026-01-02T00:00:00Z&end=2026-01-01T00:00:00Z"):
        response = client.get(root + suffix)
        assert response.status_code == 422, (suffix, response.text)
    for state, code, status in (("indexing", "PACKET_INDEX_NOT_READY", 409), ("failed", "PACKET_INDEX_FAILED", 503)):
        with client.app.state.database.connect() as connection:
            connection.execute("UPDATE captures SET packet_index_status=? WHERE id=?", (state, job["capture_id"]))
        response = client.get(root + "/packets")
        assert response.status_code == status and response.json()["error"]["code"] == code
        assert client.get(root + "/flows").status_code == 200


def test_legacy_database_upgrade_backfills_without_changing_flows(settings, baseline):
    with TestClient(create_app(settings)) as client:
        job = import_file(client, baseline)
        root = f"/api/v1/captures/{job['capture_id']}"
        before = client.get(root + "/flows?limit=200").json()
    # Recreate the actual v1 database shape, not just a pending flag.
    with client.app.state.database.connect() as connection:
        connection.execute("DROP INDEX IF EXISTS captures_retire_packets")
        connection.execute("DROP INDEX IF EXISTS captures_retire_flows")
        connection.execute("DROP TRIGGER IF EXISTS monitor_capture_revision")
        connection.execute("DROP TRIGGER IF EXISTS captures_packet_index_changed")
        connection.execute("ALTER TABLE captures DROP COLUMN packet_index_changed_at")
        connection.execute("DROP TABLE packets")
        connection.execute("ALTER TABLE captures DROP COLUMN packet_index_status")
        connection.execute("ALTER TABLE captures DROP COLUMN packet_index_error")
        connection.execute("PRAGMA user_version=1")
    with TestClient(create_app(settings)) as upgraded:
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            response = upgraded.get(root + "/packets")
            if response.status_code == 200:
                break
            assert response.status_code == 409, response.text
            assert upgraded.get(root + "/flows?limit=200").json() == before
            time.sleep(.03)
        assert response.status_code == 200 and response.json()["total"] == 1379
        assert upgraded.get(root + "/flows?limit=200").json() == before
        assert upgraded.get(root + "/packets/1/bytes").content == first_epb(baseline)[0]
        with upgraded.app.state.database.connect() as connection:
            assert connection.execute("PRAGMA user_version").fetchone()[0] == 14


def test_packet_query_timeout(settings, tmp_path):
    settings.packet_query_timeout_seconds = .000001
    with TestClient(create_app(settings)) as client:
        job = import_file(client, write_pcap(tmp_path / "timeout.pcap", [(1.25, frame(), None)]))
        root = f"/api/v1/captures/{job['capture_id']}"
        assert client.get(root + "/packets").status_code == 200
        for suffix in ("/packets/1", "/packets/1/bytes"):
            response = client.get(root + suffix)
            assert response.status_code == 504 and response.json()["error"]["code"] == "PACKET_QUERY_TIMEOUT"


def test_windowed_flow_counts_and_numeric_packet_sort(client, tmp_path):
    payload = frame()
    other = frame(source="10.0.0.10")
    job = import_file(client, write_pcap(tmp_path / "window-sort.pcap", [
        (1.25, other, None), (2.5, payload, None), (2.75, payload, None),
    ]))
    root = f"/api/v1/captures/{job['capture_id']}"
    params = {"start": "1970-01-01T00:00:02.75Z", "end": "1970-01-01T00:00:03Z"}
    old = client.get(root + "/flows", params=params).json()["items"]
    new = client.get(root + "/flows", params={**params, "windowed": True}).json()
    assert old[0]["packet_count"] == 2
    assert new["count_scope"] == "window"
    assert new["items"][0]["packet_count"] == 1 and new["items"][0]["byte_count"] == len(payload)
    page = client.get(root + "/packets?sort=source_ip&order=asc&limit=1").json()
    assert page["total"] == 3 and page["items"][0]["packet_id"] == 2
    page = client.get(root + "/packets?sort=source_ip&order=asc&limit=1&offset=1").json()
    assert page["items"][0]["packet_id"] == 3
    assert client.get(root + "/packets?sort=unsupported&order=asc").status_code == 422


def test_legacy_tshark_streams_retained_capture(tmp_path, baseline, tshark, monkeypatch):
    from backend.core.analyzer import analyze_capture
    from backend.core.dissection import PacketDissector
    from backend.core.pcap import compress_capture

    compressed = tmp_path / "sample.pcapng.zst"
    compress_capture(baseline, compressed)
    data, _ = first_epb(baseline)
    monkeypatch.setenv("MONITOR_STREAM_ZSTD", "1")
    decoder = PacketDissector(tshark, 15)
    assert decoder.raw_bytes(compressed, 1, len(data)) == data
    assert decoder.protocol_tree(compressed, 1)
    result = analyze_capture(compressed, tshark, set())
    assert result.total_packets == 1379
    assert analyze_capture(compressed, tshark, set(), only_frame=2).total_packets == 1
