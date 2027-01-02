import json
import math
import os
import socket
import time
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from backend.monitor.capture import capture_interfaces
from backend.config import Settings
from backend.storage.db import Database, SCHEMA
from backend.main import create_app
from backend.monitor.coverage import CoverageRecorder, traffic_window


def task(client, base):
    db = client.app.state.database
    identifier = str(uuid4())
    with db.connect() as c:
        c.execute(
            "INSERT INTO monitor_jobs(id,request_id,parameters,interface,profile,local_ips,source_label,status,created_at,started_at) VALUES (?,?,'{}','lo','all','[]','Coverage','completed',?,?)",
            (identifier, str(uuid4()), base, base),
        )
    return db, identifier


def run(db, job, start, end):
    identifier = str(uuid4())
    with db.connect() as c:
        c.execute(
            "INSERT INTO monitor_capture_runs VALUES (?,?,?,?,?,'ended')",
            (identifier, job, start, end, end),
        )
    return identifier


def segment(db, job, epoch, start, end, events=(), status="completed", closed_at=None):
    identifier = str(uuid4())
    with db.connect() as c:
        seq = c.execute(
            "SELECT COUNT(*)+1 FROM monitor_segments WHERE monitor_id=?", (job,)
        ).fetchone()[0]
        c.execute(
            "INSERT INTO monitor_segments(id,monitor_id,sequence,source_path,status,closed_at,capture_run_id,coverage_start,coverage_end,coverage_source) VALUES (?,?,?,?,?,?,?,?,?,'file_birthtime')",
            (
                identifier,
                job,
                seq,
                identifier,
                status,
                closed_at or time.time(),
                epoch,
                start,
                end,
            ),
        )
        if status == "completed":
            for grain in (1, 60, 3600):
                c.execute(
                    "INSERT INTO monitor_statistics VALUES (?,?)", (identifier, grain)
                )
                sums = {}
                for timestamp, direction, packets, size in events:
                    key = (math.floor(timestamp / grain) * grain, direction)
                    old = sums.get(key, (0, 0))
                    sums[key] = (old[0] + packets, old[1] + size)
                for (bucket, direction), (packets, size) in sums.items():
                    c.execute(
                        "INSERT INTO monitor_buckets VALUES (?,?,?,?,?,?,?)",
                        (identifier, job, grain, bucket, direction, packets, size),
                    )
    return identifier


@pytest.mark.parametrize("grain", [1, 60, 3600])
@pytest.mark.parametrize("direction", [None, "inbound", "outbound", "unknown"])
def test_low_traffic_and_entire_empty_segments_fill_at_query_time(
    client, grain, direction
):
    base = int(time.time() // 3600) * 3600 - 86400
    db, job = task(client, base)
    epoch = run(db, job, base, base + 6 * grain)
    segment(
        db,
        job,
        epoch,
        base,
        base + 2.5 * grain,
        [(base + 0.25 * grain, "inbound", 1, 100)],
    )
    segment(
        db,
        job,
        epoch,
        base + 2.5 * grain,
        base + 6 * grain,
        [(base + 4.5 * grain, "outbound", 2, 200)],
    )
    result = traffic_window(db, job, interval=grain, direction=direction)
    expected = [0] * 6
    if direction in (None, "inbound"):
        expected[0] = 1
    if direction in (None, "outbound"):
        expected[4] = 2
    assert [p["packet_count"] for p in result["items"]] == expected
    if direction is None:
        assert [p["inbound_packets"] for p in result["items"]] == [1, 0, 0, 0, 0, 0]
        assert [p["outbound_bytes"] for p in result["items"]] == [0, 0, 0, 0, 200, 0]
    assert all(p["connect_prev"] for p in result["items"][1:])
    assert [p["state"] for p in result["items"]] == [
        "observed" if v else "zero" for v in expected
    ]
    # Hours of idle capture still store only the six nonzero aggregate rows.
    with db.connect() as c:
        assert (
            c.execute(
                "SELECT COUNT(*) FROM monitor_buckets WHERE monitor_id=?", (job,)
            ).fetchone()[0]
            == 6
        )
    empty_db, empty = task(client, base)
    empty_epoch = run(empty_db, empty, base, base + 6 * grain)
    segment(db, empty, empty_epoch, base, base + 2 * grain)
    segment(db, empty, empty_epoch, base + 2 * grain, base + 6 * grain)
    zeros = traffic_window(db, empty, interval=grain, direction=direction)
    assert len(zeros["items"]) == 6 and all(
        p["state"] == "zero" and p["packet_count"] == p["byte_count"] == 0
        for p in zeros["items"]
    )
    with db.connect() as c:
        assert (
            c.execute(
                "SELECT COUNT(*) FROM monitor_buckets WHERE monitor_id=?", (empty,)
            ).fetchone()[0]
            == 0
        )


@pytest.mark.parametrize("grain", [1, 60, 3600])
@pytest.mark.parametrize("direction", [None, "inbound", "outbound"])
def test_pause_resume_partial_buckets_stay_disconnected(client, grain, direction):
    base = int(time.time() // 3600) * 3600 - 86400
    db, job = task(client, base)
    first = run(db, job, base, base + 2.5 * grain)
    second = run(db, job, base + 3.25 * grain, base + 6 * grain)
    segment(db, job, first, base, base + 2.5 * grain)
    segment(db, job, second, base + 3.25 * grain, base + 6 * grain)
    result = traffic_window(db, job, interval=grain, direction=direction)
    assert [p["state"] for p in result["items"]] == [
        "zero",
        "zero",
        "gap",
        "gap",
        "zero",
        "zero",
    ]
    assert [p["packet_count"] for p in result["items"]] == [0, 0, None, None, 0, 0]
    assert [p["connect_prev"] for p in result["items"]] == [
        False,
        True,
        False,
        False,
        False,
        True,
    ]


def test_cross_segment_same_second_waits_for_all_parsers_then_sums_once(client):
    base = int(time.time()) - 30
    db, job = task(client, base)
    epoch = run(db, job, base, base + 2)
    segment(db, job, epoch, base, base + 0.4, [(base + 0.1, "inbound", 1, 100)])
    second = segment(db, job, epoch, base + 0.4, base + 2, status="queued")
    pending = traffic_window(db, job)
    assert all(
        p["state"] == "pending" and p["packet_count"] is None for p in pending["items"]
    )
    assert pending["items"][0]["partial_packet_count"] == 1
    assert pending["items"][0]["inbound_packets"] is None
    assert pending["items"][0]["outbound_bytes"] is None
    with db.connect() as c:
        c.execute(
            "UPDATE monitor_segments SET status='completed' WHERE id=?", (second,)
        )
        c.execute("INSERT INTO monitor_statistics VALUES (?,1)", (second,))
        c.execute(
            "INSERT INTO monitor_buckets VALUES (?,?,1,?,'inbound',2,200)",
            (second, job, base),
        )
    published = traffic_window(db, job, direction="inbound")
    assert [p["packet_count"] for p in published["items"]] == [3, 0]
    assert [p["byte_count"] for p in published["items"]] == [300, 0]
    assert traffic_window(db, job, direction="outbound")["items"][0]["state"] == "zero"


@pytest.mark.parametrize("grain,days", [(1, 7), (60, 30), (3600, 365)])
def test_expired_statistics_including_empty_files_never_regenerate_zeros(
    client, grain, days
):
    base = int(time.time() // 3600) * 3600 - 86400
    db, job = task(client, base)
    epoch = run(db, job, base, base + 4 * grain)
    old = segment(
        db,
        job,
        epoch,
        base,
        base + 2 * grain,
        closed_at=time.time() - (days + 1) * 86400,
    )
    segment(db, job, epoch, base + 2 * grain, base + 4 * grain)
    result = traffic_window(db, job, interval=grain)
    assert [p["state"] for p in result["items"]] == [
        "expired",
        "expired",
        "zero",
        "zero",
    ]
    # After cleanup or increasing a retention target, absent statistics remain
    # expired even if capture lifecycle evidence and original counts survive.
    with db.connect() as c:
        c.execute(
            "DELETE FROM monitor_statistics WHERE segment_id=? AND interval_seconds=?",
            (old, grain),
        )
        c.execute(
            "UPDATE monitor_segments SET closed_at=? WHERE id=?", (time.time(), old)
        )
    after = traffic_window(db, job, interval=grain, direction="inbound")
    assert [p["packet_count"] for p in after["items"]] == [None, None, 0, 0]


def test_writing_and_failed_segments_are_not_idle_buckets_and_pagination_is_bounded(
    client,
):
    base = int(time.time()) - 30
    db, job = task(client, base)
    epoch = run(db, job, base, base + 6)
    segment(db, job, epoch, base, base + 2)
    segment(db, job, epoch, base + 2, base + 4, status="writing")
    segment(db, job, epoch, base + 4, None, status="failed")
    result = traffic_window(db, job, limit=3, offset=1)
    assert result["total"] == 6 and result["offset"] == 1
    assert [p["state"] for p in result["items"]] == ["zero", "pending", "pending"]
    latest = traffic_window(db, job, limit=2, latest=True)
    assert latest["offset"] == 4 and all(
        p["state"] == "unavailable" for p in latest["items"]
    )


def test_legacy_idle_times_are_unknown_not_a_claimed_capture_interruption(client):
    base = int(time.time()) - 100
    db, job = task(client, base)
    old = segment(db, job, None, None, None)
    with db.connect() as c:
        c.execute(
            "UPDATE monitor_segments SET start_time=?,end_time=? WHERE id=?",
            (base, base + 10, old),
        )
        c.execute(
            "INSERT INTO monitor_buckets VALUES (?,?,1,?,'inbound',1,75)",
            (old, job, base),
        )
    epoch = run(db, job, base + 20, base + 25)
    segment(db, job, epoch, base + 20, base + 25)
    result = traffic_window(db, job)
    assert result["items"][0]["state"] == "observed_partial"
    assert result["items"][0]["inbound_bytes"] == 75
    assert result["items"][0]["outbound_packets"] is None
    assert all(p["state"] == "unavailable" for p in result["items"][1:20])
    assert all(p["state"] == "zero" for p in result["items"][20:])


def test_file_lifecycle_is_persistent_even_without_any_packet(
    client, tmp_path, monkeypatch
):
    base = time.time() - 10
    db, job = task(client, base)
    root = client.app.state.settings.data_dir / "rings" / job
    root.mkdir(parents=True)
    epoch = uuid4()
    prefix = "segment_" + epoch.hex
    first = root / (prefix + "_00001_20261211000000.pcapng")
    first.write_bytes(b"empty capture")
    monkeypatch.setattr(
        "backend.monitor.coverage.birthtime", lambda p: base if p == first else base + 2
    )
    recorder = CoverageRecorder(db, job, root, prefix, str(epoch), base - 1)
    recorder.poll()
    recorder.closed(first)
    second = root / (prefix + "_00002_20261211000002.pcapng")
    second.write_bytes(b"empty capture")
    recorder.poll()
    recorder.closed(second)
    recorder.finish(True, ended_at=base + 4)
    with db.connect() as c:
        rows = c.execute(
            "SELECT * FROM monitor_segments WHERE monitor_id=? ORDER BY sequence",
            (job,),
        ).fetchall()
        assert (
            len(rows) == 2
            and rows[0]["coverage_start"] == base
            and rows[0]["coverage_end"] == rows[1]["coverage_start"] == base + 2
        )
        assert all(r["start_time"] is None and r["end_time"] is None for r in rows)
        assert (
            rows[-1]["coverage_end"] == base + 4
        )  # Parser/queue delay is not capture time.
    recorder.finish(True)
    db.initialize()
    with db.connect() as c:
        assert (
            c.execute(
                "SELECT COUNT(*) FROM monitor_segments WHERE monitor_id=?", (job,)
            ).fetchone()[0]
            == 2
        )


def test_unclean_restart_does_not_certify_unclosed_empty_file(client, monkeypatch):
    base = time.time() - 10
    db, job = task(client, base)
    root = client.app.state.settings.data_dir / "rings" / job
    root.mkdir(parents=True)
    epoch = uuid4()
    prefix = "segment_" + epoch.hex
    (root / (prefix + "_00001_20261211000000.pcapng")).write_bytes(b"empty")
    monkeypatch.setattr("backend.monitor.coverage.birthtime", lambda _: base)
    recorder = CoverageRecorder(db, job, root, prefix, str(epoch), base - 1)
    recorder.poll()
    db.recover_interrupted()
    with db.connect() as c:
        s = c.execute(
            "SELECT * FROM monitor_segments WHERE monitor_id=?", (job,)
        ).fetchone()
        assert s["coverage_source"] == "unconfirmed" and s["coverage_end"] is None
        c.execute(
            "UPDATE monitor_segments SET status='completed' WHERE id=?", (s["id"],)
        )
        c.execute("INSERT INTO monitor_statistics VALUES (?,1)", (s["id"],))
    result = traffic_window(db, job)
    assert result["items"] and all(p["packet_count"] is None for p in result["items"])


def test_missing_native_file_birth_time_never_certifies_idle_coverage(
    client, monkeypatch
):
    base = time.time() - 10
    db, job = task(client, base)
    root = client.app.state.settings.data_dir / "rings" / job
    root.mkdir(parents=True)
    epoch = uuid4()
    prefix = "segment_" + epoch.hex
    path = root / (prefix + "_00001_20261211000000.pcapng")
    path.write_bytes(b"empty")
    monkeypatch.setattr("backend.monitor.coverage.birthtime", lambda _: None)
    recorder = CoverageRecorder(db, job, root, prefix, str(epoch), base)
    recorder.poll()
    recorder.closed(path)
    recorder.finish(True)
    with db.connect() as c:
        s = c.execute(
            "SELECT id FROM monitor_segments WHERE monitor_id=?", (job,)
        ).fetchone()
        c.execute(
            "UPDATE monitor_segments SET status='completed' WHERE id=?", (s["id"],)
        )
        c.execute("INSERT INTO monitor_statistics VALUES (?,1)", (s["id"],))
    assert all(
        p["state"] == "unavailable" and p["packet_count"] is None
        for p in traffic_window(db, job)["items"]
    )


def test_v6_migration_does_not_infer_coverage_from_packet_times(tmp_path):
    db = Database(tmp_path / "legacy.sqlite3")
    old = (
        SCHEMA[: SCHEMA.index("CREATE TABLE IF NOT EXISTS monitor_capture_runs")]
        + SCHEMA[SCHEMA.index("CREATE TABLE IF NOT EXISTS monitor_events") :]
    )
    with db.connect() as c:
        c.executescript(old + "PRAGMA user_version = 6;")
        job = str(uuid4())
        identifier = str(uuid4())
        c.execute(
            "INSERT INTO monitor_jobs(id,request_id,parameters,interface,profile,local_ips,source_label,status,created_at) VALUES (?,?,'{}','lo','all','[]','','completed',?)",
            (job, str(uuid4()), time.time()),
        )
        c.execute(
            "INSERT INTO monitor_segments(id,monitor_id,sequence,source_path,status,closed_at,start_time,end_time) VALUES (?,?,1,'old','completed',?,100,110)",
            (identifier, job, time.time()),
        )
        c.execute(
            "INSERT INTO monitor_buckets VALUES (?,?,1,100,'inbound',1,75)",
            (identifier, job),
        )
    db.initialize()
    db.initialize()
    with db.connect() as c:
        r = c.execute("SELECT * FROM monitor_segments").fetchone()
        assert r["coverage_start"] is r["coverage_end"] is None
        assert c.execute("PRAGMA user_version").fetchone()[0] == 14
    observed = traffic_window(db, job)["items"]
    assert (
        len(observed) == 1
        and observed[0]["state"] == "observed_partial"
        and not observed[0]["connect_prev"]
    )


@pytest.mark.skipif(
    os.getenv("RUN_LIVE_CAPTURE_TESTS") != "1", reason="Native dumpcap acceptance"
)
def test_native_idle_rotation_and_pause_resume_share_workspace_curve(tmp_path, tshark):
    settings = Settings(
        data_dir=tmp_path / "native",
        mode="agent",
        agent_token="native-coverage-test-token-1234567890",
        tshark_path=tshark,
        monitor_segment_seconds=1,
    )
    loop = next(v for v in capture_interfaces(settings) if v["loopback"])
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver:
        receiver.bind(("127.0.0.1", 0))
        settings.capture_interfaces = [loop["name"]]
        settings.capture_profiles = {"idle": f"udp port {receiver.getsockname()[1]}"}
        with TestClient(create_app(settings)) as client:
            client.headers["Authorization"] = "Bearer " + settings.agent_token
            job = client.post(
                "/api/v1/monitor/jobs",
                json={
                    "request_id": str(uuid4()),
                    "interface": loop["name"],
                    "profile": "idle",
                },
            ).json()["job_id"]
            root = "/api/v1/monitor/jobs/" + job
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline:
                data = client.get(
                    "/api/v1/analysis/monitors/" + job + "/traffic"
                ).json()
                if sum(p["state"] == "zero" for p in data["items"]) >= 3:
                    break
                time.sleep(0.1)
            assert sum(p["state"] == "zero" for p in data["items"]) >= 3, data
            assert client.post(root + "/pause").status_code == 200
            while client.get(root).json()["status"] != "paused":
                time.sleep(0.05)
            with client.app.state.database.connect() as c:
                assert (
                    c.execute(
                        "SELECT COUNT(*) FROM monitor_buckets WHERE monitor_id=?",
                        (job,),
                    ).fetchone()[0]
                    == 0
                )
                assert (
                    c.execute(
                        "SELECT COUNT(*) FROM monitor_statistics m JOIN monitor_segments s ON s.id=m.segment_id WHERE s.monitor_id=?",
                        (job,),
                    ).fetchone()[0]
                    >= 6
                )
            time.sleep(1.2)
            assert client.post(root + "/resume").status_code == 200
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline:
                data = client.get(
                    "/api/v1/analysis/monitors/" + job + "/traffic"
                ).json()
                if (
                    any(p["state"] == "gap" for p in data["items"])
                    and data["items"][-2]["state"] == "zero"
                ):
                    break
                time.sleep(0.1)
            assert any(
                p["state"] == "gap" and p["packet_count"] is None for p in data["items"]
            )
            client.post(root + "/stop")
            while client.get(root).json()["status"] != "completed":
                time.sleep(0.05)
            shared = client.get("/api/v1/analysis/monitors/" + job + "/traffic").json()[
                "items"
            ]
            control = client.get(root + "/traffic").json()["items"]
            assert shared == control and all(
                p["state"] in ("zero", "gap") for p in shared
            ), shared


def test_contended_heartbeat_is_bounded_and_never_advances_unwritten_coverage(client):
    import sqlite3
    from contextlib import closing
    from backend.monitor.coverage import CoverageBusy

    base = time.time() - 20
    db, job = task(client, base)
    root = client.app.state.settings.data_dir / "rings" / job
    root.mkdir(parents=True)
    recorder = CoverageRecorder(db, job, root, "segment", str(uuid4()), base)
    (root / "segment_00001_20261211000000.pcapng").write_bytes(b"example")
    recorder.poll()
    with db.read() as r:
        observed = r.execute("SELECT observed_until FROM monitor_capture_runs WHERE id=?", (recorder.run_id,)).fetchone()[0]
    recorder.last_tick = 0
    with closing(sqlite3.connect(db.path)) as other:
        other.execute("BEGIN IMMEDIATE")
        started = time.monotonic()
        recorder.poll()
        assert time.monotonic() - started < 1
        assert recorder.busy_count == 1
        assert other.execute("SELECT observed_until FROM monitor_capture_runs WHERE id=?", (recorder.run_id,)).fetchone()[0] == observed
        recorder.busy_since -= recorder.busy_budget
        with pytest.raises(CoverageBusy):
            recorder.poll()
        other.rollback()
    with db.connect() as c:
        c.execute("BEGIN IMMEDIATE")
        assert c.execute("PRAGMA busy_timeout").fetchone()[0] == 30000
    recorder.poll()
    assert recorder.busy_since is None
    assert recorder.last_tick > observed
    recorder.finish(False)
    with db.read() as r:
        assert r.execute("SELECT coverage_source FROM monitor_segments WHERE capture_run_id=?", (recorder.run_id,)).fetchone()[0] == "unconfirmed"
