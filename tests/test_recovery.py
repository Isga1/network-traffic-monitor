import json
import time
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from backend.config import Settings
from backend.http_utils import APIError
from backend.main import create_app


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
            "disk",
            lambda: {
                "free_ratio": 0.5 if safe[0] else 0.15,
                "free_bytes": 10 * 1024**3,
                "safe": True,
            },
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
        monkeypatch.setattr(monitor.storage, "disk", lambda: dict(safe=True, free_bytes=4 * 1024**3, free_ratio=.5))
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


def test_metadata_recovery_requires_headroom_before_counting_healthy_ticks(tmp_path, tshark, monkeypatch):
    settings = Settings(data_dir=tmp_path / "agent", mode="agent", tshark_path=tshark,
                        agent_token="independent-test-recovery-token-123456")
    with TestClient(create_app(settings)) as client:
        monitor = client.app.state.monitor
        store = monitor.storage
        monkeypatch.setattr(store, "disk", lambda: dict(safe=True, free_bytes=4 * 1024**3, free_ratio=.5))
        monkeypatch.setattr(store, "has_capacity", lambda _: True)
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
                VALUES (?,?,'{}','lo','all','[]','','paused','metadata_pressure',?,'{"on_pressure":true}',131072)""",
                (job, str(uuid4()), time.time()))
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
