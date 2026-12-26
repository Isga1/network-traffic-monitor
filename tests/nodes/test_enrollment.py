import hashlib
import time
from uuid import uuid4

from fastapi.testclient import TestClient

from backend.config import Settings
from backend.main import create_app
from conftest import frame, import_file, write_pcap
from test_nodes import network


def test_one_use_expired_enrollment_and_hash_only(client):
    response = client.post("/api/v1/enrollments", json={"name": "New Linux"})
    assert response.status_code == 201
    token = response.json()["enrollment_token"]
    with client.app.state.database.connect() as c:
        row = c.execute("SELECT * FROM enrollment_tokens").fetchone()
        assert row["token_hash"] == hashlib.sha256(
            token.encode()
        ).hexdigest() and token not in str(dict(row))
    body = {"enrollment_token": token, "base_url": "http://127.0.0.1:9877"}
    exchanged = client.post("/api/v1/enrollments/exchange", json=body)
    assert exchanged.status_code == 201
    permanent = exchanged.json()["agent_token"]
    assert permanent not in client.get("/api/v1/nodes").text
    assert client.post("/api/v1/enrollments/exchange", json=body).status_code == 401
    expired = client.post("/api/v1/enrollments", json={"name": "Expired"}).json()[
        "enrollment_token"
    ]
    with client.app.state.database.connect() as c:
        c.execute("UPDATE enrollment_tokens SET expires_at=0 WHERE used_at IS NULL")
    assert (
        client.post(
            "/api/v1/enrollments/exchange", json={**body, "enrollment_token": expired}
        ).status_code
        == 401
    )


def test_panel_rotates_without_browser_secret_and_recovers_lost_response(
    network, monkeypatch
):
    panel, agent, _, nodes, old_token, *_ = network
    node_id = nodes[0]["node_id"]
    root = "/api/v1/nodes/" + node_id
    original = panel.app.state.gateway.request
    lost = [True]

    async def request(node, method, path, **kwargs):
        result = await original(node, method, path, **kwargs)
        if path == "/credentials/rotate" and lost[0]:
            lost[0] = False
            from backend.http_utils import APIError

            raise APIError(504, "NODE_TIMEOUT", "Simulated response loss after commit")
        return result

    monkeypatch.setattr(panel.app.state.gateway, "request", request)
    rotated = panel.post(root + "/credentials/rotate")
    assert rotated.status_code == 200, rotated.text
    with agent.app.state.database.connect() as c:
        token = c.execute("SELECT token FROM agent_credentials").fetchone()[0]
    assert token != old_token and token not in rotated.text
    assert agent.get("/api/v1/health").status_code == 401
    assert panel.get(root + "/health").status_code == 200
    agent.headers["Authorization"] = "Bearer " + token
    assert agent.get("/api/v1/health").status_code == 200


def test_rotated_credential_survives_restart(tmp_path, tshark):
    original = "original-test-agent-token-long-enough"
    new = "new-test-agent-token-long-enough-12345"
    settings = Settings(
        data_dir=tmp_path / "agent",
        mode="agent",
        tshark_path=tshark,
        agent_token=original,
    )
    with TestClient(create_app(settings)) as agent:
        agent.headers["Authorization"] = "Bearer " + original
        assert (
            agent.post(
                "/api/v1/credentials/rotate",
                json={"rotation_id": str(uuid4()), "token": new},
            ).status_code
            == 200
        )
    with TestClient(create_app(settings)) as agent:
        assert (
            agent.get(
                "/api/v1/health", headers={"Authorization": "Bearer " + original}
            ).status_code
            == 401
        )
        assert (
            agent.get(
                "/api/v1/health", headers={"Authorization": "Bearer " + new}
            ).status_code
            == 200
        )


def test_repeated_tcp_connections_keep_defined_batch_five_tuple(client, tmp_path):
    records = [
        (1.0 + i, frame(flags=flags), None)
        for i, flags in enumerate((2, 18, 16, 1, 2, 18, 16, 1))
    ]
    capture_id = import_file(client, write_pcap(tmp_path / "repeated.pcap", records))[
        "capture_id"
    ]
    root = "/api/v1/captures/" + capture_id
    assert client.get(root).json()["flow_identity"] == "batch_bidirectional_five_tuple"
    flows = client.get(root + "/flows").json()
    assert flows["total"] == 1 and flows["items"][0]["packet_count"] == 8
    assert [v["tcp_flags"] for v in client.get(root + "/packets").json()["items"]] == [
        2,
        18,
        16,
        1,
        2,
        18,
        16,
        1,
    ]
