import json
import time
from types import SimpleNamespace
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from backend.config import Settings
from backend.http_utils import APIError
from backend.main import create_app
from backend.storage.storage import GIB, MIB


@pytest.mark.parametrize("manual_pause", [False, True])
def test_disk_recovery_reclaims_to_resume_level_in_the_safe_band(tmp_path, tshark, monkeypatch, manual_pause):
    settings = Settings(data_dir=tmp_path / "agent", mode="agent", tshark_path=tshark,
                        agent_token="independent-test-recovery-token-123456")
    with TestClient(create_app(settings)) as client:
        monitor = client.app.state.monitor
        store = monitor.storage
        store.maintenance_task.result(timeout=5)
        # A paused monitor on a 10 GiB volume is above the 15% stop threshold
        # but below the 18% restart threshold. Raw quota alone is not binding.
        disk = SimpleNamespace(total=10 * GIB, free=1750 * MIB)
        monkeypatch.setattr(store, "disk_usage", lambda _: disk)
        calls = []
        monkeypatch.setattr(monitor, "action", lambda *args, **kwargs: calls.append(args))
        job = str(uuid4())
        now = time.time()
        with monitor.database.connect() as c:
            c.execute("""INSERT INTO monitor_jobs(id,request_id,parameters,interface,profile,local_ips,source_label,
                status,pause_reason,created_at,recovery_policy)
                VALUES (?,?,'{}','lo','all','[]','','paused','disk_watermark',?,'{"on_pressure":true}')""",
                (job, str(uuid4()), now))
            for i, cid in enumerate(("leased", "protected", "old", "next", "recent")):
                path = "captures/" + cid + ".pcap"
                store.path(path).touch()
                c.execute("""INSERT INTO captures(id,import_id,filename,file_size,created_at,completed_at,
                    status,packet_index_status,raw_path,raw_layer,protected_until)
                    VALUES (?,?,?,?,?,?,'completed','ready',?,'L0',?)""",
                    (cid, cid, cid, 64 * MIB, now - 100 + i, now, path, now + 600 if cid == "protected" else 0))
                store.register_asset(c, cid, 64 * MIB)
        deleted = []
        delete = store._delete

        def account_deletion(asset, reason, **kwargs):
            result = delete(asset, reason, **kwargs)
            if not result:
                return result
            deleted.append((asset["capture_id"], reason))
            disk.free += asset["size"]
            if manual_pause:
                with monitor.database.connect() as c:
                    c.execute("UPDATE monitor_jobs SET pause_reason='user_pause' WHERE id=?", (job,))
            return True

        monkeypatch.setattr(store, "_delete", account_deletion)
        assert store.disk()["safe"]
        with monitor.database.file_lease("leased"):
            monitor.recovery_tick(now)
            assert not calls
            monitor.recovery_tick(now + 5)
        if manual_pause:
            assert deleted == [("old", "disk_watermark")] and not calls
            assert store.path("captures/next.pcap").exists()
            return
        assert deleted == [("old", "disk_watermark"), ("next", "disk_watermark")]
        assert calls == [(job, "resume")]
        assert store.usage()["used_bytes"] == 3 * 64 * MIB
        assert store.path("captures/recent.pcap").exists()


def test_small_disk_can_recover_without_sacrificing_reserved_space(client, monkeypatch):
    store = client.app.state.storage
    disk = SimpleNamespace(total=5073162240, free=1132617728)
    monkeypatch.setattr(store, "disk_usage", lambda _: disk)
    state = client.get("/api/v1/storage").json()["disk"]
    assert state["safe"] and state["resume_safe"]
    assert state["min_free_bytes"] < state["resume_free_bytes"] <= disk.free
    disk.free = state["min_free_bytes"] + 1
    assert store.disk()["safe"] and not store.disk()["resume_safe"]
    assert not store.has_capacity(2)
    disk.free -= 2
    assert not store.disk()["safe"]
    disk.total = 1024 * MIB
    assert store.disk()["min_free_bytes"] >= 256 * MIB
    assert store.disk()["resume_free_bytes"] < disk.total


@pytest.mark.parametrize(
    "status,reason,policy,eligible",
    [
        ("interrupted", "service_restart", {"on_restart": True}, True),
        ("paused", "storage_pressure", {"on_pressure": True}, True),
        ("paused", "process_failed", {"on_pressure": True}, False),
        ("paused", "coverage_write_busy", {"on_pressure": True}, True),
        ("paused", "user_pause", {"on_pressure": True, "on_restart": True}, False),
        ("completed", "user_stop", {"on_pressure": True, "on_restart": True}, False),
        ("interrupted", "service_restart", {}, False),
    ],
)
def test_recovery_opt_in_hysteresis_backoff_and_manual_intent(
    tmp_path, tshark, monkeypatch, status, reason, policy, eligible
):
    settings = Settings(
        data_dir=tmp_path / "agent",
        mode="agent",
        agent_token="independent-test-recovery-token-123456",
        tshark_path=tshark,
    )
    with TestClient(create_app(settings)) as client:
        service = client.app.state.monitor
        safe = [True]
        calls = []
        monkeypatch.setattr(service.storage, "maintain", lambda *_: None)
        monkeypatch.setattr(
            service.storage,
            "disk_usage",
            lambda _: SimpleNamespace(total=20 * GIB, free=(10 if safe[0] else 3) * GIB),
        )
        monkeypatch.setattr(service.storage, "usage", lambda: {"accounted_bytes": 0})
        monkeypatch.setattr(service.storage, "recovery_metadata_fits", lambda _: True)

        def resume(identifier, action, **kwargs):
            calls.append((identifier, action))
            raise APIError(409, "STORAGE_PRESSURE", "Still unavailable")

        monkeypatch.setattr(service, "action", resume)
        identifier = str(uuid4())
        with service.database.connect() as c:
            c.execute(
                "INSERT INTO monitor_jobs(id,request_id,parameters,interface,profile,local_ips,source_label,status,pause_reason,created_at,recovery_policy) VALUES (?,?,'{}','lo','all','[]','',?,?,?,?)",
                (
                    identifier,
                    str(uuid4()),
                    status,
                    reason,
                    time.time(),
                    json.dumps(policy),
                ),
            )
        now = time.time()
        service.recovery_tick(now)
        assert not calls
        safe[0] = False
        service.recovery_tick(now + 5)
        assert not calls
        safe[0] = True
        service.recovery_tick(now + 10)
        assert not calls
        service.recovery_tick(now + 15)
        assert len(calls) == int(eligible)
        service.recovery_tick(now + 16)
        service.recovery_tick(now + 20)
        assert len(calls) == int(eligible)
        service.recovery_tick(now + 26)
        service.recovery_tick(now + 31)
        assert len(calls) == 2 * int(eligible)
        if eligible:
            with service.database.connect() as c:
                row = c.execute(
                    "SELECT * FROM monitor_jobs WHERE id=?", (identifier,)
                ).fetchone()
                assert row["resume_attempts"] == 2 and row["next_resume_at"] == now + 51
            monkeypatch.setattr(service, "action", lambda *_, **kwargs: None)
            service.recovery_tick(now + 60)
            service.recovery_tick(now + 65)
            with service.database.connect() as c:
                event = c.execute(
                    "SELECT * FROM monitor_events WHERE kind='auto_resume'"
                ).fetchone()
                assert event and event["ended_at"] >= event["started_at"]

def test_auto_resume_breaks_health_streak_on_busy_writer_and_remaining_ring(tmp_path, tshark, monkeypatch):
    settings = Settings(data_dir=tmp_path / "agent", mode="agent", tshark_path=tshark,
                        agent_token="independent-test-recovery-token-123456")
    with TestClient(create_app(settings)) as client:
        monitor = client.app.state.monitor
        job = str(uuid4())
        calls = []
        monkeypatch.setattr(monitor, "action", lambda *args, **kwargs: calls.append(args))
        monkeypatch.setattr(monitor.storage, "disk_usage", lambda _: SimpleNamespace(total=8 * GIB, free=4 * GIB))
        with monitor.database.connect() as c:
            c.execute("""INSERT INTO monitor_jobs(id,request_id,parameters,interface,profile,local_ips,
                source_label,status,pause_reason,created_at,recovery_policy)
                VALUES (?,?,'{}','lo','all','[]','','paused','queue_pressure',?,?)""",
                      (job, str(uuid4()), time.time(), json.dumps({"on_pressure": True})))
        root = settings.data_dir / "rings" / job
        root.mkdir()
        waiting = root / "pending.pcapng"
        waiting.touch()
        monitor.recovery_tick()
        monitor.recovery_tick()
        assert not calls
        waiting.unlink()
        monitor.recovery_tick()
        with monitor.database.writer.lock:
            started = time.monotonic()
            monitor.recovery_tick()
            assert time.monotonic() - started < 1
        monitor.recovery_tick()
        assert not calls
        monitor.recovery_tick()
        assert calls == [(job, "resume")]
        assert monitor.storage.performance.summary()["capacity_counters"]["recovery.busy"] == 1


@pytest.mark.parametrize("reason", ["metadata_pressure", "disk_watermark", "storage_pressure"])
def test_metadata_recovery_requires_headroom_before_counting_healthy_ticks(tmp_path, tshark, monkeypatch, reason):
    settings = Settings(data_dir=tmp_path / "agent", mode="agent", tshark_path=tshark,
                        agent_token="independent-test-recovery-token-123456")
    with TestClient(create_app(settings)) as client:
        monitor = client.app.state.monitor
        store = monitor.storage
        monkeypatch.setattr(store, "disk_usage", lambda _: SimpleNamespace(total=8 * GIB, free=4 * GIB))
        monkeypatch.setattr(store, "usage", lambda: {"accounted_bytes": 0})
        requested = []
        calls = []
        monkeypatch.setattr(store, "request_recovery_reclaim", lambda *args: requested.append(args))
        monkeypatch.setattr(monitor, "action", lambda *args, **kwargs: calls.append(args))
        quota = store.policy().metadata_quota_bytes
        used = [quota - 65536]
        monkeypatch.setattr(store, "recovery_metadata_fits", lambda target: used[0] <= target)
        job = str(uuid4())
        with monitor.database.connect() as c:
            c.execute("""INSERT INTO monitor_jobs(id,request_id,parameters,interface,profile,local_ips,source_label,
                status,pause_reason,created_at,recovery_policy,metadata_required_bytes)
                VALUES (?,?,'{}','lo','all','[]','','paused',?,?,'{"on_pressure":true}',131072)""",
                (job, str(uuid4()), reason, time.time()))
        now = time.time()
        monitor.recovery_tick(now)
        monitor.recovery_tick(now + 5)
        assert requested and requested[-1][1] > quota * .8
        assert not calls and monitor.get(job)["recovery_blocker"] == "metadata_headroom"
        used[0] = requested[-1][1]
        monitor.recovery_tick(now + 10)
        assert not calls
        monitor.recovery_tick(now + 15)
        assert calls == [(job, "resume")]
