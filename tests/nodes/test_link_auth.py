import asyncio
import json
import time
from uuid import uuid4

import httpx
import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from backend.config import Settings
from backend.http_utils import APIError
from backend.nodes.link import RPCPeer, allowed, decode_response, encode_response
from backend.main import create_app


def test_panel_browser_auth_separate_from_machine_and_sessions(tmp_path, tshark):
    password = "private-test-administrator-password"
    file = tmp_path / "password"
    file.write_text(password)
    settings = Settings(
        data_dir=tmp_path / "panel",
        tshark_path=tshark,
        panel_admin_password_file=str(file),
    )
    with TestClient(create_app(settings), base_url="https://testserver") as client:
        assert client.get("/api/v1/health").status_code == 401
        assert client.get("/api/v1/detection/rules").status_code == 401
        assert client.get(f"/api/v1/captures/{uuid4()}/events").status_code == 401
        assert client.get("/api/v1/auth/status").json()["configured"]
        assert (
            client.get(
                "/api/v1/nodes", headers={"Authorization": "Bearer " + password}
            ).status_code
            == 401
        )
        login = client.post("/api/v1/auth/login", json={"password": password})
        assert (
            login.status_code == 200
            and "HttpOnly" in login.headers["set-cookie"]
            and "Secure" in login.headers["set-cookie"]
        )
        assert client.get("/api/v1/nodes").status_code == 200
        assert client.get("/api/v1/detection/rules").status_code == 200
        assert client.post("/api/v1/auth/logout").status_code == 200
        assert client.get("/api/v1/health").status_code == 401
        for _ in range(5):
            assert (
                client.post(
                    "/api/v1/auth/login", json={"password": "wrong"}
                ).status_code
                == 401
            )
        assert (
            client.post("/api/v1/auth/login", json={"password": password}).status_code
            == 429
        )
    # Even loopback must log in after a configured administrator persists.
    settings.panel_admin_password_file = None
    with TestClient(create_app(settings)) as client:
        assert client.get("/api/v1/health").status_code == 401


def test_unconfigured_panel_refuses_nonloopback(tmp_path, tshark):
    app = create_app(Settings(data_dir=tmp_path / "remote", tshark_path=tshark))
    with TestClient(app, client=("198.51.100.10", 1234)) as client:
        assert client.get("/api/v1/health").status_code == 503
        assert client.get("/api/v1/nodes").status_code == 503


def test_rpc_correlates_concurrent_binary_timeout_disconnect_and_whitelist():
    async def run():
        async def handler(item):
            await asyncio.sleep(0.005 if item["path"] == "/first" else 0)
            return httpx.Response(
                200,
                content=b"\x00\xff" + item["path"].encode(),
                headers={
                    "content-type": "application/octet-stream",
                    "set-cookie": "forbidden",
                },
            )

        async def noop(item):
            return httpx.Response(204)

        async def to_b(data):
            await b.incoming(data)

        async def to_a(data):
            await a.incoming(data)

        a = RPCPeer(to_b, to_b, noop)
        b = RPCPeer(to_a, to_a, handler)
        responses = await asyncio.gather(
            a.request("GET", "/first"), a.request("GET", "/second")
        )
        assert [r.content for r in responses] == [b"\x00\xff/first", b"\x00\xff/second"]
        assert all("set-cookie" not in r.headers for r in responses)

        async def blackhole(data):
            pass

        c = RPCPeer(blackhole, blackhole, noop)
        with pytest.raises(APIError) as caught:
            await c.request("GET", "/health", timeout=0.01)
        assert caught.value.code == "NODE_TIMEOUT" and not c.pending
        task = asyncio.create_task(c.request("GET", "/health"))
        await asyncio.sleep(0)
        await c.close()
        with pytest.raises(APIError) as caught:
            await task
        assert caught.value.code == "NODE_UNAVAILABLE"
        await a.close()
        await b.close()

    asyncio.run(run())
    assert allowed("GET", "/captures/" + str(uuid4()) + "/packets/1/bytes")
    assert not allowed("POST", "/enrollments") and not allowed("GET", "/nodes")
    with pytest.raises(ValueError):
        decode_response(b"\x00\x00\xff\xffbad")


def test_wss_disconnected_analysis_releases_agent_work():
    async def run():
        started, stopped = asyncio.Event(), asyncio.Event()

        async def handle(_):
            started.set()
            try:
                await asyncio.Future()
            finally:
                stopped.set()

        async def outbound(data):
            await agent.incoming(data)

        async def inbound(data):
            await panel.incoming(data)

        panel = RPCPeer(outbound, outbound, handle)
        agent = RPCPeer(inbound, inbound, handle)
        panel.cancel_supported = True
        request = asyncio.create_task(panel.request("POST", f"/analysis/monitors/{uuid4()}/ips/query"))
        await asyncio.wait_for(started.wait(), 1)
        request.cancel()
        with pytest.raises(asyncio.CancelledError):
            await request
        await asyncio.wait_for(stopped.wait(), 1)
        await panel.close()
        await agent.close()
        assert not panel.pending and not agent.analysis_tasks

    asyncio.run(run())


def test_wss_machine_auth_origin_and_admin_boundary(client):
    job = str(uuid4())
    token = "machine-only-credential-1234567890"
    with client.app.state.database.connect() as c:
        c.execute(
            "INSERT INTO nodes(id,name,base_url,token,created_at,transport) VALUES (?,'Machine',?,?,?,'wss')",
            (job, "wss://channel/" + job, token, time.time()),
        )
    url = "/api/v1/link/agents/" + job
    for headers in (
        {},
        {"Authorization": "Bearer " + token, "Origin": "https://testserver"},
    ):
        with pytest.raises(WebSocketDisconnect):
            with client.websocket_connect(url, headers=headers):
                pass
    with client.websocket_connect(
        url, headers={"Authorization": "Bearer " + token}
    ) as ws:
        request_id = str(uuid4())
        ws.send_json(
            {"type": "request", "id": request_id, "method": "GET", "path": "/nodes"}
        )
        identifier, response = decode_response(ws.receive_bytes())
        assert identifier == request_id and response.status_code == 403
        ws.send_json(
            {
                "type": "request",
                "id": str(uuid4()),
                "method": "GET",
                "path": "/link/status",
                "body": {"version": "0.6.0"},
            }
        )
        _, response = decode_response(ws.receive_bytes())
        assert response.status_code == 200
    assert (
        client.get("/api/v1/nodes?refresh=false").json()["items"][0]["agent_version"]
        == "0.6.0"
    )
