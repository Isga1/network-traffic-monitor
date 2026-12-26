import time
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from backend.ingest import offline_import
from backend.http_utils import utc
from backend.main import create_app
from backend.packets.index import PacketStage
from backend.storage.capacity import MetadataPressure
from conftest import frame, write_pcap


def upload(client, path, **options):
    with path.open("rb") as source:
        response = client.post("/api/v1/imports", data=options, files={"file": (path.name, source)})
    assert response.status_code == 202, response.text
    identifier = response.json()["import_id"]
    deadline = time.monotonic() + 12
    while time.monotonic() < deadline:
        job = client.get(f"/api/v1/imports/{identifier}").raise_for_status().json()
        if job["status"] in ("completed", "failed"):
            assert job["status"] == "completed", job
            return job
        time.sleep(.03)
    pytest.fail("offline analysis did not complete")


def test_summary_uses_cidr_threshold_statistics_and_bounded_replay(client, tmp_path, monkeypatch):
    stamp = int(time.time()) - 30
    pcap = write_pcap(tmp_path / "networks.pcap", [
        (stamp, frame(source="192.0.2.8", destination="203.0.113.1"), None),
        (stamp + 1, frame(source="2001:db8:2::8", destination="2001:db8:1::9"), None),
        (stamp + 2, frame(), None),
    ])

    def must_not_write(*args, **kwargs):
        pytest.fail("summary mode must not stage packets or reclaim history")

    monkeypatch.setattr(offline_import, "PacketStage", must_not_write)
    monkeypatch.setattr(client.app.state.storage, "wait_for_metadata", must_not_write)
    assert client.post("/api/v1/alert-rules", json={
        "name": "Every inbound frame", "metric": "packets_per_second", "direction": "inbound",
        "threshold": 1, "comparison": "gte",
    }).status_code == 201
    job = upload(client, pcap, analysis_mode="summary", local_networks=["192.0.2.0/24", "2001:db8:1::/64"])
    root = "/api/v1/captures/" + job["capture_id"]
    report = client.get(root).raise_for_status().json()
    assert report["local_ips"] == [] and report["local_networks"] == ["192.0.2.0/24", "2001:db8:1::/64"]
    assert report["offline_analysis"]["published"] == "summary"
    assert report["direction_statistics"]["unknown_packets"] == 1
    assert client.get(root + "/alerts").raise_for_status().json()["total"] == 1
    insights = client.get(root + "/insights").raise_for_status().json()
    assert {item["name"] for item in insights["remote_hosts"]} == {"203.0.113.1", "2001:db8:2::8"}
    assert client.get(root + "/packets").status_code == 410
    assert client.get(root + "/flows").status_code == 410

    page = client.get(root + "/packets", params={
        "replay": "true", "start": utc(stamp + 1), "end": utc(stamp + 2),
        "ip": "2001:db8:2::8", "ip_side": "remote",
    }).raise_for_status().json()
    assert [(item["packet_id"], item["direction"], item["replay"]) for item in page["items"]] == [(2, "inbound", True)]
    assert client.get(root + "/packets/2/bytes", params={"replay": "true"}).raise_for_status().headers["X-Packet-Source"] == "replay-L0"
    assert client.get(root + "/packets", params={"replay": "true", "start": utc(stamp), "end": utc(stamp + 301)}).status_code == 422
    assert client.post(root + "/events/evaluate", json={}).raise_for_status().json()["evaluation_coverage"]["status"] == "not_evaluable_on_capture"
    assert client.get(root + "/events").raise_for_status().json()["evaluation_coverage"]["status"] == "not_evaluable_on_capture"
    with client.app.state.database.read() as c:
        assert c.execute("SELECT COUNT(*) FROM packets").fetchone()[0] == 0
        assert c.execute("SELECT COUNT(*) FROM flows").fetchone()[0] == 0


@pytest.mark.parametrize("mode,level", [("auto", "flows"), ("full", "summary")])
def test_l2_packet_rollback_preserves_aggregates(client, tmp_path, monkeypatch, mode, level):
    pcap = write_pcap(tmp_path / "pressure.pcap", [(time.time(), frame(), None)])
    calls = []
    original_publish = PacketStage.publish

    def exceed(self, connection, capture_id, mapping):
        calls.append(capture_id)
        original_publish(self, connection, capture_id, mapping)
        raise MetadataPressure(8192)

    monkeypatch.setattr(PacketStage, "publish", exceed)
    job = upload(client, pcap, analysis_mode=mode)
    root = "/api/v1/captures/" + job["capture_id"]
    assert job["offline_analysis"]["published"] == level
    assert job["offline_analysis"]["reason"] == "l2_quota"
    assert job["offline_analysis"]["retained"]["flows"] == (level == "flows")
    assert calls == [job["capture_id"]]
    assert client.get(root + "/insights").raise_for_status().json()["total_packet_count"] == 1
    with client.app.state.database.read() as c:
        assert c.execute("SELECT COUNT(*) FROM packets").fetchone()[0] == 0
        assert c.execute("SELECT COUNT(*) FROM flows").fetchone()[0] == (level == "flows")


@pytest.mark.parametrize("reclaim", [False, True])
def test_capacity_estimate_skips_trial_write_and_reclaim_is_opt_in(client, tmp_path, monkeypatch, reclaim):
    pcap = write_pcap(tmp_path / "admission.pcap", [(time.time(), frame(), None)])
    calls = []
    released = False

    def estimate_budget(db, connection):
        return 4 * 1024**2, (256 * 1024 if released else 4096)

    def reclaim_history(amount, phases):
        nonlocal released
        calls.append(amount)
        released = True
        return True

    monkeypatch.setattr(offline_import, "budget", estimate_budget)
    monkeypatch.setattr(client.app.state.storage, "wait_for_metadata", reclaim_history)
    job = upload(client, pcap, reclaim_metadata=str(reclaim).lower())
    assert bool(calls) == reclaim
    assert job["offline_analysis"]["published"] == ("full" if reclaim else "summary")
    with client.app.state.database.read() as c:
        assert c.execute("SELECT COUNT(*) FROM packets").fetchone()[0] == int(reclaim)


def test_offline_upload_respects_raw_quota_without_evicting_history(client, baseline, monkeypatch):
    storage = client.app.state.storage
    monkeypatch.setattr(storage, "has_capacity", lambda _: False)

    def unexpected_raw_reclaim(*args):
        pytest.fail("raw admission cannot evict existing captures")

    monkeypatch.setattr(storage, "reclaim_capacity", unexpected_raw_reclaim)
    response = client.post("/api/v1/imports", data={"reclaim_metadata": "true"},
                           files={"file": ("blocked.pcapng", baseline.read_bytes())})
    assert response.status_code == 507



def test_stage_capacity_exhaustion_keeps_flow_and_aggregate_results(client, tmp_path, monkeypatch):
    stamp = time.time()
    pcap = write_pcap(tmp_path / "stage.pcap", ((stamp, frame(), None) for _ in range(2400)))
    monkeypatch.setattr(offline_import, "MAX_STAGE_BYTES", 64 * 1024)
    job = upload(client, pcap, local_ips=["10.0.0.1"])
    assert job["offline_analysis"]["published"] == "flows"
    assert job["offline_analysis"]["reason"] == "stage_limit"
    batch = client.get("/api/v1/captures/" + job["capture_id"]).raise_for_status().json()
    assert batch["total_packet_count"] == 2400 and batch["flow_count"] == 1
    stats = client.get(f"/api/v1/captures/{job['capture_id']}/insights").raise_for_status().json()
    assert stats["remote_hosts"][0]["packet_count"] == stats["remote_ports"][0]["packet_count"] == 2400
    assert not list(client.app.state.settings.data_dir.glob(".packet-index-*.sqlite"))


def test_restart_recovers_an_offline_result_with_committed_aggregates(settings, tmp_path):
    pcap = write_pcap(tmp_path / "resume.pcap", [(time.time(), frame(), None)])
    with TestClient(create_app(settings)) as first:
        job = upload(first, pcap, analysis_mode="summary")
        with first.app.state.database.connect() as c:
            c.execute("UPDATE captures SET status='analyzing',completed_at=NULL WHERE id=?", (job["capture_id"],))
    with TestClient(create_app(settings)) as second:
        recovered = second.get("/api/v1/imports/" + job["import_id"]).raise_for_status().json()
        assert recovered["status"] == "completed"
        assert recovered["offline_analysis"]["published"] == "summary"
        assert recovered["offline_analysis"]["reason"] == "publication_interrupted"
        root = "/api/v1/captures/" + job["capture_id"]
        assert second.get(root + "/insights").raise_for_status().json()["total_packet_count"] == 1



def test_realtime_queued_segment_has_priority_over_offline_detail(client, tmp_path):
    stamp = time.time()
    pcap = write_pcap(tmp_path / "priority.pcap", [(stamp, frame(), None)])
    with client.app.state.database.connect() as c:
        job_id = str(uuid4())
        c.execute("""INSERT INTO monitor_jobs(id,request_id,parameters,interface,profile,local_ips,source_label,status,created_at)
                     VALUES (?,?,'{}','lo','all','[]','','running',?)""", (job_id, str(uuid4()), stamp))
        c.execute("""INSERT INTO monitor_segments(id,monitor_id,sequence,source_path,status,closed_at)
                     VALUES (?,?,1,'protected-ring-file','queued',?)""", (str(uuid4()), job_id, stamp))
    job = upload(client, pcap)
    assert job["offline_analysis"]["published"] == "summary"
    assert job["offline_analysis"]["reason"] == "live_backlog"
    with client.app.state.database.read() as c:
        assert c.execute("SELECT status FROM monitor_segments WHERE monitor_id=?", (job_id,)).fetchone()[0] == "queued"
