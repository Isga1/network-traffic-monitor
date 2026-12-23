import json
import threading
import time
from collections import namedtuple
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from backend.main import create_app
from conftest import frame, import_file, write_pcap


def test_metadata_quota_counts_large_overflow_rows_and_rolls_back(client, tmp_path):
    from backend.core.analyzer import AnalysisError

    capture_id = import_file(
        client, write_pcap(tmp_path / "large-info.pcap", [(1.0, frame(), None)])
    )["capture_id"]
    storage = client.app.state.storage
    db = client.app.state.database
    policy = client.get("/api/v1/storage").json()["policy"]
    assert (
        client.put(
            "/api/v1/storage", json={**policy, "metadata_quota_bytes": 1024**2}
        ).status_code
        == 200
    )
    with pytest.raises(AnalysisError, match="逐包元数据容量不足"):
        with db.connect() as c:
            c.execute(
                "UPDATE packets SET info=? WHERE capture_id=?",
                ("x" * (2 * 1024**2), capture_id),
            )
            assert storage.metadata_size(c) >= 2 * 1024**2
            storage.check_metadata(c)
    assert storage.metadata_bytes() < 1024**2
    with db.connect() as c:
        assert (
            len(
                c.execute(
                    "SELECT info FROM packets WHERE capture_id=?", (capture_id,)
                ).fetchone()[0]
            )
            < 1024
        )


def test_compression_truncation_and_metadata_layers(client, baseline):
    job = import_file(client, baseline)
    capture_id = job["capture_id"]
    root = "/api/v1/captures/" + capture_id
    storage = client.app.state.storage
    db = client.app.state.database
    original = client.get(root + "/packets/1/bytes").content
    assert storage.convert(capture_id, "compress")
    assert client.get(root + "/packets/1/bytes").content == original
    assert storage.convert(capture_id, "truncate")
    with db.connect() as c:
        asset = c.execute(
            "SELECT * FROM storage_assets WHERE capture_id=? AND layer='L0'",
            (capture_id,),
        ).fetchone()
    assert storage._delete(asset, "test")
    capture = client.get(root).json()
    assert capture["raw_layer"] == "L1"
    detail = client.get(root + "/packets/1").json()
    assert (
        detail["captured_length"] == 256 and detail["original_captured_length"] == 1570
    )
    assert client.get(root + "/packets/1/bytes").content == original[:256]
    with db.connect() as c:
        asset = c.execute(
            "SELECT * FROM storage_assets WHERE capture_id=?", (capture_id,)
        ).fetchone()
    assert storage._delete(asset, "test")
    assert client.get(root + "/packets").json()["total"] == 1379
    assert client.get(root + "/packets/1").status_code == 410
    assert client.get(root + "/flows").json()["total"] == 36
    for interval in (1, 60, 3600):
        assert (
            sum(
                p["packet_count"]
                for p in client.get(
                    root + "/traffic", params={"interval_seconds": interval}
                ).json()["items"]
            )
            == 1379
        )
    assert storage.usage()["accounted_bytes"] == 0


def test_quota_protection_reservations_and_watermarks(client, tmp_path):
    first = import_file(
        client, write_pcap(tmp_path / "first.pcap", [(1.0, frame(), None)])
    )["capture_id"]
    second = import_file(client, tmp_path / "first.pcap")["capture_id"]
    storage = client.app.state.storage
    db = client.app.state.database
    with db.connect() as c:
        c.execute(
            "UPDATE captures SET protected_until=? WHERE id=?",
            (time.time() + 3600, first),
        )
    assert storage.status()["usage"]["protected_bytes"] > 0
    client.app.state.settings.raw_quota_bytes = 50
    assert not storage.maintain()
    assert client.get("/api/v1/captures/" + first).json()["raw_available"]
    assert not client.get("/api/v1/captures/" + second).json()["raw_available"]
    client.app.state.settings.raw_quota_bytes = 1024**2
    assert storage.reserve("writer", "test", "ring", "rings/test/", 500000)
    assert not storage.reserve("other", "test", "ring", "rings/other/", 600000)
    assert storage.usage()["reserved_bytes"] == 500000
    storage.release("writer")
    Usage = namedtuple("Usage", "total used free")
    storage.disk_usage = lambda _: Usage(10 * 1024**3, 9 * 1024**3, 1024**3)
    assert not storage.disk()["safe"] and not storage.reserve(
        "low", "test", "ring", None, 1
    )


def test_raw_ledger_tracks_publication_and_needs_no_directory_scan(client, tmp_path, monkeypatch):
    from pathlib import Path

    storage = client.app.state.storage
    db = client.app.state.database
    sample = write_pcap(tmp_path / "ledger.pcap", [(1.0, frame(), None)])
    expected = sample.stat().st_size
    monkeypatch.setattr(Path, "rglob", lambda *_: pytest.fail("Scanned raw directories"))
    assert storage.reserve("ledger-budget", "test", "ring", None, 1000)
    identifier = import_file(client, sample)["capture_id"]
    assert storage.usage() == {
        "used_bytes": expected, "reserved_bytes": 1000, "accounted_bytes": expected + 1000,
    }
    # A SQLite cascade and its ledger adjustment roll back together.
    with pytest.raises(RuntimeError), db.connect() as connection:
        connection.execute("DELETE FROM captures WHERE id=?", (identifier,))
        raise RuntimeError("abort")
    assert storage.usage()["used_bytes"] == expected
    assert client.delete(f"/api/v1/captures/{identifier}").status_code == 200
    storage.release("ledger-budget")
    assert storage.usage()["accounted_bytes"] == 0


def test_independent_retention_rollups_and_policy_validation(client, tmp_path):
    capture_id = import_file(
        client, write_pcap(tmp_path / "ages.pcap", [(123.5, frame(), None)])
    )["capture_id"]
    root = "/api/v1/captures/" + capture_id
    db = client.app.state.database
    policy = client.get("/api/v1/storage").json()["policy"]
    client.app.state.storage.capacity_task.result(timeout=10)
    assert client.get("/api/v1/storage").json()["usage"]["aggregate_bytes"] > 0
    assert client.app.state.storage.reserve(
        "test-reserve", "test", "ring", "rings/test/", 200000
    )
    assert (
        client.put(
            "/api/v1/storage", json={**policy, "raw_quota_bytes": 131072}
        ).status_code
        == 409
    )
    assert client.get("/api/v1/storage").json()["policy"] == policy
    client.app.state.storage.release("test-reserve")
    assert (
        client.put(
            "/api/v1/storage", json={**policy, "raw_quota_bytes": 6 * 1024**3}
        ).status_code
        == 422
    )
    assert (
        client.put(
            "/api/v1/storage", json={**policy, "truncate_bytes": 2049}
        ).status_code
        == 422
    )
    assert (
        client.put(
            "/api/v1/storage", json={**policy, "full_hours": 168, "truncated_days": 1}
        ).status_code
        == 422
    )
    assert (
        client.put(
            "/api/v1/storage", json={**policy, "raw_quota_bytes": 4 * 1024**2}
        ).status_code
        == 200
    )
    with db.connect() as c:
        c.execute(
            "UPDATE captures SET completed_at=? WHERE id=?",
            (time.time() - 31 * 86400, capture_id),
        )
    client.app.state.storage.maintain()
    assert client.get(root + "/packets").status_code == 410
    assert client.get(root + "/flows").status_code == 410
    assert client.get(root + "/traffic").status_code == 410
    assert client.get(root + "/traffic?interval_seconds=60").status_code == 410
    assert (
        client.get(root + "/traffic?interval_seconds=3600").json()["items"][0][
            "packet_count"
        ]
        == 1
    )
    assert client.get(root).json()["total_packet_count"] == 1


def test_storage_snapshot_refresh_is_single_flight_and_survives_failure(client, monkeypatch):
    storage = client.app.state.storage
    entered, release = threading.Event(), threading.Event()
    refresh = storage._refresh_capacity
    first_calls = []

    def slow_refresh(generation):
        first_calls.append(generation)
        entered.set()
        assert release.wait(10)
        refresh(generation)

    with monkeypatch.context() as patch:
        patch.setattr(storage, "_refresh_capacity", slow_refresh)
        try:
            response = client.get("/api/v1/storage").raise_for_status()
            assert entered.wait(5)
            assert response.json()["capacity"]["state"] == "refreshing"
            assert response.json()["usage"]["metadata_bytes"] is None
            assert all(
                name + ";dur=" in response.headers["Server-Timing"]
                for name in ("policy", "ledger", "disk", "l2", "l3", "metadata_lock", "assets", "serialize")
            )
            for _ in range(4):
                assert client.get("/api/v1/storage").json()["capacity"]["state"] == "refreshing"
            assert first_calls == [0]
        finally:
            release.set()
            storage.capacity_task.result(timeout=10)
    saved = client.get("/api/v1/storage").json()
    assert saved["capacity"]["measured_at"] and saved["capacity"]["state"] == "fresh"
    assert saved["usage"]["metadata_bytes"] > 0

    def failing_measurement(*_args):
        assert storage.metadata_lock.acquire(blocking=False)
        storage.metadata_lock.release()
        raise RuntimeError("capacity unavailable")

    with monkeypatch.context() as patch:
        patch.setattr(storage, "dbstat_available", True)
        patch.setattr(storage, "metadata_size", failing_measurement)
        storage._invalidate_capacity()
        stale = client.get("/api/v1/storage").raise_for_status().json()
        assert stale["capacity"]["stale"] and stale["usage"]["metadata_bytes"] == saved["usage"]["metadata_bytes"]
        storage.capacity_task.result(timeout=10)
        failed_sample = storage.capacity_task
        failed = client.get("/api/v1/storage").json()
        assert failed["capacity"]["state"] == "failed"
        assert failed["capacity"]["error"]["code"] == "CAPACITY_SAMPLE_FAILED"
        assert failed["capacity"]["layers"]["l3"]["state"] == "failed"
        # Enabling dbstat also requests a precision upgrade on hosts that
        # originally sampled only a conservative L2 bound.
        expected_l2 = "fresh" if saved["capacity"]["metadata_exact"] else "failed"
        assert failed["capacity"]["layers"]["l2"]["state"] == expected_l2
        assert storage.capacity_task is failed_sample
    with storage.metadata_lock:
        for layer in storage.capacity_layers.values():
            layer.retry_at = 0
    client.get("/api/v1/storage").raise_for_status()
    storage.capacity_task.result(timeout=10)
    recovered = client.get("/api/v1/storage").json()
    assert recovered["capacity"]["state"] == "fresh" and recovered["capacity"]["error"] is None


def test_policy_save_and_manual_maintenance_do_not_wait_for_work(client, monkeypatch):
    storage = client.app.state.storage
    if storage.maintenance_task:
        storage.maintenance_task.result(timeout=10)
    entered, release = threading.Event(), threading.Event()
    phases = []

    def maintain(reserve_bytes=0, progress=None):
        if progress:
            progress("metadata_retention")
            phases.append("metadata_retention")
        entered.set()
        assert release.wait(10)
        return True

    monkeypatch.setattr(storage, "maintain", maintain)
    try:
        policy = client.get("/api/v1/storage").json()["policy"]
        policy["full_hours"] = 12
        saved = client.put("/api/v1/storage", json=policy).raise_for_status().json()
        assert saved["policy"]["full_hours"] == 12 and entered.wait(5)
        request_id = str(uuid4())
        response = client.post("/api/v1/storage/maintenance", json={"request_id": request_id})
        assert response.status_code == 202 and response.json()["task_id"] == request_id
        route = "/api/v1/storage/maintenance/" + request_id
        assert client.get(route).json()["state"] == "queued"
        assert client.post("/api/v1/storage/maintenance", json={"request_id": request_id}).json()["task_id"] == request_id
        assert client.post("/api/v1/storage/maintenance", json={"request_id": str(uuid4())}).status_code == 409
    finally:
        release.set()
        storage.maintenance_task.result(timeout=10)
    finished = client.get(route).raise_for_status().json()
    assert finished["state"] == "completed" and finished["capacity_safe"]
    assert client.post("/api/v1/storage/maintenance", json={"request_id": request_id}).json() == finished
    assert phases == ["metadata_retention"]
    assert client.get("/api/v1/storage").json()["maintenance"] == finished


def test_pressure_reclaims_using_batched_page_checks_and_keeps_leases(client, monkeypatch):
    storage = client.app.state.storage
    db = client.app.state.database
    if storage.maintenance_task:
        storage.maintenance_task.result(timeout=10)
    captures = [str(uuid4()) for _ in range(12)]
    now = time.time()
    with db.connect() as c:
        c.executemany("""
            INSERT INTO captures(id,import_id,filename,file_size,created_at,completed_at,status,packet_index_status)
            VALUES (?,?,'test.pcap',0,?,?,'completed','ready')
        """, ((cid, cid, now - 60 + i, now - 60 + i) for i, cid in enumerate(captures)))
        c.executemany("""
            INSERT INTO packets(capture_id,packet_id,time_seconds,time_nanoseconds,frame_length,captured_length,
                source,destination,protocol,protocols,info,direction)
            VALUES (?,1,1,0,60,60,'a','b','DATA','data',?,'unknown')
        """, ((cid, "x" * (512 * 1024)) for cid in captures))
        starting = storage.metadata_size(c)
        quota = starting - 3 * 1024**2
        policy = storage.policy(c).model_copy(update={"metadata_quota_bytes": quota})
        c.execute("UPDATE storage_policy SET configuration=? WHERE id=1", (policy.model_dump_json(),))
    measured = storage.metadata_size
    calls = []

    def count_scan(connection):
        # The executor can start this worker before submit() returns to the
        # scheduler. While the scan is paused here the lock must become free,
        # even though the scheduler has not received the scan result yet.
        assert storage.metadata_lock.acquire(timeout=1)
        storage.metadata_lock.release()
        calls.append(1)
        return measured(connection)

    monkeypatch.setattr(storage, "metadata_size", count_scan)
    with db.file_lease(captures[0]):
        assert storage.expire_metadata(1)
    with db.read() as c:
        assert c.execute("SELECT metadata_available FROM captures WHERE id=?", (captures[0],)).fetchone()[0]
        assert measured(c) + 1 <= quota
        removed = c.execute("SELECT COUNT(*) FROM captures WHERE metadata_available=0").fetchone()[0]
        assert removed >= 6 and len(calls) < removed
        assert c.execute("SELECT COUNT(*) FROM storage_events WHERE reason='metadata_quota'").fetchone()[0] == removed


def test_restart_marks_unfinished_maintenance_interrupted(settings):
    task_id = str(uuid4())
    with TestClient(create_app(settings)) as client:
        with client.app.state.database.connect() as c:
            c.execute("""
                INSERT INTO storage_maintenance_tasks(id,state,phase,created_at)
                VALUES (?,'running','file_operations',?)
            """, (task_id, time.time()))
    with TestClient(create_app(settings)) as client:
        previous = client.get("/api/v1/storage/maintenance/" + task_id).raise_for_status().json()
        assert previous["state"] == "interrupted"
        assert previous["finished_at"] and previous["error"]
        assert client.post("/api/v1/storage/maintenance", json={"request_id": task_id}).json() == previous


def test_conversion_recovery_after_reader_releases(client, baseline):
    capture_id = import_file(client, baseline)["capture_id"]
    storage = client.app.state.storage
    db = client.app.state.database
    # Force the copy to finish while a reader has the old path open.
    original = storage._execute

    def delayed(op):
        with db.file_lease(capture_id):
            assert not original(op)
        return False

    storage._execute = delayed
    assert not storage.convert(capture_id, "compress")
    storage._execute = original
    storage.recover()
    with db.connect() as c:
        assert (
            c.execute(
                "SELECT COUNT(*) FROM storage_operations WHERE state!='completed'"
            ).fetchone()[0]
            == 0
        )
        path = c.execute(
            "SELECT raw_path FROM captures WHERE id=?", (capture_id,)
        ).fetchone()[0]
    assert path.endswith(".zst")
    assert storage.usage()["reserved_bytes"] == 0
    assert (
        client.get("/api/v1/captures/" + capture_id + "/packets/1/bytes").status_code
        == 200
    )


def test_anomaly_window_future_segment_and_fixed_protection_horizon(client, tmp_path):
    from backend.storage.storage import protect_alerts

    db = client.app.state.database
    monitor_id = "window-test"
    first = import_file(
        client, write_pcap(tmp_path / "first.pcap", [(20.0, frame(), None)])
    )["capture_id"]
    with db.connect() as c:
        c.execute("UPDATE captures SET monitor_id=? WHERE id=?", (monitor_id, first))
    rule = client.post(
        "/api/v1/alert-rules",
        json={
            "name": "Window",
            "metric": "packets_per_second",
            "threshold": 1,
            "comparison": "gte",
        },
    ).json()
    assert (
        client.post("/api/v1/captures/" + first + "/alerts/evaluate").json()[
            "new_alerts"
        ]
        == 1
    )
    client.delete("/api/v1/alert-rules/" + rule["rule_id"])
    future = import_file(
        client, write_pcap(tmp_path / "future.pcap", [(49.0, frame(), None)])
    )["capture_id"]
    outside = import_file(
        client, write_pcap(tmp_path / "outside.pcap", [(60.0, frame(), None)])
    )["capture_id"]
    with db.connect() as c:
        c.execute(
            "UPDATE captures SET monitor_id=? WHERE id IN (?,?)",
            (monitor_id, future, outside),
        )
        protect_alerts(c, future)
        protect_alerts(c, outside)
        rows = {
            r["id"]: r
            for r in c.execute("SELECT id,created_at,protected_until FROM captures")
        }
        assert rows[first]["protected_until"] == rows[first]["created_at"] + 86400
        assert rows[future]["protected_until"] == rows[future]["created_at"] + 86400
        assert rows[outside]["protected_until"] == 0
        original = rows[first]["protected_until"]
        protect_alerts(c, future)
        assert (
            c.execute(
                "SELECT protected_until FROM captures WHERE id=?", (first,)
            ).fetchone()[0]
            == original
        )
