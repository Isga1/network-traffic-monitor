from conftest import frame, import_file, write_pcap
from backend.ingest.service import maintain_storage


def add_rule(client, **changes):
    body = {"name": "基础流量阈值", "metric": "packets_per_second", "threshold": 1, **changes}
    response = client.post("/api/v1/alert-rules", json=body)
    assert response.status_code == 201, response.text
    return response.json()


def test_automatic_alerts_directions_thresholds_and_snapshots(client, tmp_path):
    packets = add_rule(client, comparison="gte", threshold=2)
    inbound = add_rule(client, name="入站字节", metric="bytes_per_second", direction="inbound", threshold=150)
    add_rule(client, name="出站未触发", direction="outbound", threshold=1)
    add_rule(client, name="已停用", threshold=.1, enabled=False)
    path = write_pcap(tmp_path / "alerts.pcap", [(1000.25, frame(), 200),
        (1000.5, frame("10.0.0.2", "10.0.0.1", 443, 50000, flags=18), None), (1001.25, frame(flags=16), None)])
    job = import_file(client, path, ("10.0.0.2",))
    root = f"/api/v1/captures/{job['capture_id']}"
    result = client.get(root + "/alerts").json()
    assert result["total"] == 2 and client.get(root).json()["alert_count"] == 2
    matches = {item["rule_id"]: item for item in result["items"]}
    assert matches[packets["rule_id"]]["observed_value"] == 2
    assert matches[inbound["rule_id"]]["observed_value"] == 200
    assert all(item["window_start"] == "1970-01-01T00:16:40Z" and item["window_end"] == "1970-01-01T00:16:41Z" for item in result["items"])
    assert client.get(root + "/alerts?limit=1&offset=1").json()["items"] == result["items"][1:]
    assert client.post(root + "/alerts/evaluate").json()["new_alerts"] == 0


def test_rule_revisions_delete_retention_and_manual_evaluation(client, tmp_path):
    path = write_pcap(tmp_path / "historical.pcap", [(1.1, frame(), None), (2.1, frame(flags=16), None)])
    job = import_file(client, path)
    root = f"/api/v1/captures/{job['capture_id']}"
    assert client.get(root + "/alerts").json()["total"] == 0
    rule = add_rule(client, comparison="gte")
    assert client.post(root + "/alerts/evaluate").json()["new_alerts"] == 2
    body = {"name": "更新后规则", "metric": "bytes_per_second", "threshold": 1, "severity": "critical"}
    updated = client.put("/api/v1/alert-rules/" + rule["rule_id"], json=body).json()
    assert updated["revision"] == 2
    assert client.post(root + "/alerts/evaluate").json()["new_alerts"] == 2
    alerts = client.get(root + "/alerts").json()["items"]
    assert {item["rule_name"] for item in alerts} == {"基础流量阈值", "更新后规则"}
    assert {item["rule_revision"] for item in alerts} == {1, 2}
    client.delete("/api/v1/alert-rules/" + rule["rule_id"])
    assert client.get(root + "/alerts").json()["total"] == 4
    settings = client.app.state.settings
    settings.raw_quota_bytes = 1
    assert not maintain_storage(settings, client.app.state.database)
    assert client.get(root).json()['raw_available']
    with client.app.state.database.connect() as connection:
        connection.execute('UPDATE captures SET protected_until=0 WHERE id=?',(job['capture_id'],))
    maintain_storage(settings, client.app.state.database)
    assert not client.get(root).json()["raw_available"]
    assert client.post(root + "/alerts/evaluate").json()["new_alerts"] == 0
    assert client.get(root + "/alerts").json()["total"] == 4


def test_rule_validation_and_missing_capture(client):
    response = client.post("/api/v1/alert-rules", json={"name":"test","metric":"packets_per_second","threshold":1},
                           headers={"Origin":"https://untrusted.example"})
    assert response.status_code == 403 and response.json()["error"]["code"] == "ORIGIN_NOT_ALLOWED"
    for changes in ({"threshold": 0}, {"metric": "http"}, {"direction": "both"}, {"comparison": "lt"},
                    {"name": "   "}, {"command": "ignored"}, {"threshold": 1e20}):
        response = client.post("/api/v1/alert-rules", json={"name": "test", "metric": "packets_per_second", "threshold": 1, **changes})
        assert response.status_code == 422, response.text
    assert client.get("/api/v1/captures/missing/alerts").status_code == 404
    assert client.post("/api/v1/captures/missing/alerts/evaluate").status_code == 404
    assert client.delete("/api/v1/alert-rules/missing").status_code == 404


def test_rules_survive_restart(settings):
    from fastapi.testclient import TestClient
    from backend.main import create_app
    with TestClient(create_app(settings)) as client:
        rule = add_rule(client)
    with TestClient(create_app(settings)) as restarted:
        assert restarted.get("/api/v1/alert-rules").json()["items"][0] == rule
