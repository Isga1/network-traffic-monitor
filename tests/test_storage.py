import json
import time
import pytest
from collections import namedtuple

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
    from backend.storage import protect_alerts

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
