import asyncio
import gzip
import json
from contextlib import ExitStack
from pathlib import Path
from uuid import uuid4

import httpx
import pytest
from fastapi.testclient import TestClient

from backend.config import Settings
from backend.main import create_app
from conftest import frame, import_file, write_pcap


@pytest.fixture
def network(tmp_path, tshark, monkeypatch):
    monkeypatch.setattr("backend.capture.capture_interfaces", lambda _: [{"name": "test0", "index": 1, "description": "Test", "addresses": [], "loopback": True}])
    with ExitStack() as stack:
        token_a, token_b = "agent-a-" + "a" * 32, "agent-b-" + "b" * 32
        a = stack.enter_context(TestClient(create_app(Settings(data_dir=tmp_path / "a", tshark_path=tshark, mode="agent", agent_token=token_a))))
        b = stack.enter_context(TestClient(create_app(Settings(data_dir=tmp_path / "b", tshark_path=tshark, mode="agent", agent_token=token_b))))
        a.headers["Authorization"], b.headers["Authorization"] = "Bearer " + token_a, "Bearer " + token_b
        panel = stack.enter_context(TestClient(create_app(Settings(data_dir=tmp_path / "panel", tshark_path=tshark))))
        apps = {"a.test": a.app, "b.test": b.app}

        class Transport(httpx.AsyncBaseTransport):
            async def handle_async_request(self, request):
                app = apps.get(request.url.host)
                if app is None:
                    raise httpx.ConnectError("offline", request=request)
                return await httpx.ASGITransport(app=app).handle_async_request(request)

        asyncio.run(panel.app.state.gateway.client.aclose())
        panel.app.state.gateway.client = httpx.AsyncClient(transport=Transport(), trust_env=False)
        nodes = []
        for name, token in (("a", token_a), ("b", token_b)):
            response = panel.post("/api/v1/nodes", json={"name": name, "base_url": f"https://{name}.test", "token": token})
            assert response.status_code == 201, response.text
            assert token not in response.text
            nodes.append(response.json())
        yield panel, a, b, nodes, token_a, token_b


def test_two_node_isolation_queries_packets_and_local_availability(network, baseline, tmp_path):
    panel, a, b, nodes, *_ = network
    a.post("/api/v1/alert-rules", json={"name": "节点 A 阈值", "metric": "packets_per_second", "threshold": 1})
    ca = import_file(a, baseline)
    cb = import_file(b, write_pcap(tmp_path / "one.pcap", [(1.25, frame(), None)]))
    local = import_file(panel, baseline)
    listing = panel.get("/api/v1/nodes").json()
    assert {node["reachability"] for node in listing["items"]} == {"online"}
    roots = [f"/api/v1/nodes/{node['node_id']}" for node in nodes]
    assert panel.get(roots[0] + "/captures").json()["items"][0]["total_packet_count"] == 1379
    assert panel.get(roots[1] + "/captures").json()["items"][0]["total_packet_count"] == 1
    assert panel.get(roots[1] + f"/captures/{ca['capture_id']}").status_code == 404
    assert panel.get(roots[0] + f"/captures/{ca['capture_id']}/flows").json()["total"] == 36
    assert panel.get(roots[0] + f"/captures/{ca['capture_id']}/packets").json()["total"] == 1379
    assert panel.get(roots[0] + f"/captures/{ca['capture_id']}/packets/1").json()["captured_length"] == 1570
    raw = panel.get(roots[0] + f"/captures/{ca['capture_id']}/packets/1/bytes")
    assert raw.content == a.get(f"/api/v1/captures/{ca['capture_id']}/packets/1/bytes").content
    assert raw.headers["content-type"] == "application/octet-stream"
    assert panel.get(roots[0] + f"/captures/{ca['capture_id']}/alerts").json()["total"] > 0
    assert panel.get(roots[1] + f"/captures/{cb['capture_id']}/alerts").json()["total"] == 0
    ia = panel.get(roots[0] + f"/captures/{ca['capture_id']}/insights").json()
    ib = panel.get(roots[1] + f"/captures/{cb['capture_id']}/insights").json()
    assert ia['total_packet_count'] == 1379 and ib['total_packet_count'] == 1
    assert sum(row['packet_count'] for row in ia['distribution']) == 1379
    assert panel.get(f"/api/v1/captures/{local['capture_id']}").status_code == 200
    node = panel.post("/api/v1/nodes", json={"name": "offline", "base_url": "https://offline.test", "token": "z" * 32}).json()
    assert panel.get(f"/api/v1/nodes/{node['node_id']}/health").status_code == 503
    assert panel.get("/api/v1/captures").json()["total"] == 1
    assert panel.get(roots[0] + "/captures").json()["total"] == 1


def test_node_credentials_rotation_and_safe_registry(network):
    panel, a, _, nodes, token_a, token_b = network
    node = nodes[0]
    root = "/api/v1/nodes/" + node["node_id"]
    response = panel.put(root, json={"name": "renamed", "base_url": "https://a.test"})
    assert response.status_code == 200 and token_a not in response.text
    assert panel.get(root + "/health").status_code == 200
    panel.put(root, json={"name": "renamed", "base_url": "https://a.test", "token": token_b})
    assert panel.get(root + "/health").json()["error"]["code"] == "NODE_AUTH_FAILED"
    listing = panel.get("/api/v1/nodes").json()
    assert listing["items"][0]["reachability"] == "unauthorized"
    assert token_a not in json.dumps(listing) and token_b not in json.dumps(listing)
    panel.delete(root)
    assert panel.get(root + "/health").status_code == 404
    assert a.get("/api/v1/captures").status_code == 200


def test_node_raw_and_batch_removal_are_scoped_and_idempotent(network, baseline):
    panel, a, b, nodes, *_ = network
    job_a, job_b = import_file(a, baseline), import_file(b, baseline)
    root = f"/api/v1/nodes/{nodes[0]['node_id']}/captures/{job_a['capture_id']}"
    assert panel.delete(root + '/raw').json()['status'] == 'completed'
    assert not panel.get(root).json()['raw_available']
    assert panel.get(root + '/flows').json()['total'] == 36
    assert panel.get(root + '/packets').status_code == 410
    assert panel.delete(root).json()['status'] == 'completed'
    assert panel.delete(root).json()['already_completed']
    assert panel.get(root).status_code == 404
    assert b.get(f"/api/v1/captures/{job_b['capture_id']}/packets").json()['total'] == 1379


def test_node_registration_validation(client):
    for url in ("http://192.0.2.1:8766", "https://user:password@a.test", "https://a.test/api", "https://a.test?q=1"):
        response = client.post("/api/v1/nodes", json={"name": "test", "base_url": url, "token": "a" * 32})
        assert response.status_code == 422, response.text
    valid = {"name": "local", "base_url": "http://127.0.0.1:18766", "token": "a" * 32}
    assert client.post("/api/v1/nodes", json=valid).status_code == 201
    assert client.post("/api/v1/nodes", json=valid).status_code == 409
    assert client.post("/api/v1/nodes", json={**valid, "token": "short"}).status_code == 422


def test_proxy_timeout_redirect_and_compressed_response(client):
    body = {"name": "transport", "base_url": "https://transport.test", "token": "x" * 32}
    node = client.post("/api/v1/nodes", json=body).json()
    root = "/api/v1/nodes/" + node["node_id"]
    gateway = client.app.state.gateway
    asyncio.run(gateway.client.aclose())
    mode = "timeout"

    async def handle(request):
        if mode == "timeout":
            raise httpx.ReadTimeout("slow", request=request)
        if mode == "redirect":
            return httpx.Response(307, headers={"Location": "https://other.test"})
        if mode == "panel":
            return httpx.Response(200, json={"mode":"panel","analysis_ready":True})
        return httpx.Response(200, content=gzip.compress(b'{"mode":"agent","analysis_ready":true,"capture_ready":true}'),
                              headers={"Content-Encoding": "gzip", "Content-Type": "application/json"})

    gateway.client = httpx.AsyncClient(transport=httpx.MockTransport(handle))
    assert client.get(root + "/health").json()["error"]["code"] == "NODE_TIMEOUT"
    mode = "redirect"
    assert client.get(root + "/health").json()["error"]["code"] == "NODE_REDIRECT_REFUSED"
    mode = "gzip"
    assert client.get(root + "/health").json()["mode"] == "agent"
    mode = "panel"
    assert client.get(root + "/health").json()["error"]["code"] == "INVALID_AGENT"
    assert client.get(root + "/captures").json()["error"]["code"] == "INVALID_AGENT"
    assert client.get("/api/v1/health").status_code == 200
