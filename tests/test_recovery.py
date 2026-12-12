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

        def resume(identifier, action):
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
            monkeypatch.setattr(service, "action", lambda *_: None)
            service.recovery_tick(now + 60)
            service.recovery_tick(now + 65)
            with service.database.connect() as c:
                event = c.execute(
                    "SELECT * FROM monitor_events WHERE kind='auto_resume'"
                ).fetchone()
                assert event and event["ended_at"] >= event["started_at"]
