import hashlib
import time
from pathlib import Path

from fastapi.testclient import TestClient

from backend import VERSION
from backend.config import Settings
from backend.main import create_app


def test_versioned_download_install_command_and_wss_enrollment(tmp_path, tshark):
    releases = tmp_path / "releases"
    releases.mkdir()
    for name in (
        "bootstrap-agent.sh",
        f"monitor-agent-{VERSION}.tar.gz",
        f"monitor-agent-{VERSION}.tar.gz.sha256",
    ):
        (releases / name).write_bytes(b"fixture-" + name.encode())
    settings = Settings(
        data_dir=tmp_path / "data",
        tshark_path=tshark,
        panel_public_url="https://panel.example.test",
        release_dir=releases,
    )
    with TestClient(create_app(settings)) as client:
        info = client.get("/api/v1/agent-release").json()
        assert info["version"] == VERSION and "--upgrade" in info["update_command"]
        assert "--enrollment" not in info["update_command"]
        result = client.post(
            "/api/v1/enrollments", json={"name": "Outbound", "transport": "wss"}
        )
        assert result.status_code == 201, result.text
        body = result.json()
        assert (
            "--enrollment" in body["install_command"]
            and "--advertise" not in body["install_command"]
        )
        assert body["enrollment_token"] in body["install_command"]
        exchange = client.post(
            "/api/v1/enrollments/exchange",
            json={"enrollment_token": body["enrollment_token"]},
        )
        assert exchange.status_code == 201, exchange.text
        permanent = exchange.json()["agent_token"]
        node_id = exchange.json()["node_id"]
        nodes = client.get("/api/v1/nodes?refresh=false")
        assert permanent not in nodes.text
        assert nodes.json()["items"][0]["transport"] == "wss"
        assert (
            client.put("/api/v1/nodes/" + node_id, json={"name": "Renamed"}).status_code
            == 200
        )
        assert (
            client.put(
                "/api/v1/nodes/" + node_id,
                json={"name": "Invalid", "base_url": "http://127.0.0.1:22"},
            ).status_code
            == 422
        )
        for filename in ("agent.env", "tls.key", "../config.py"):
            assert client.get(f"/api/v1/releases/{VERSION}/" + filename).status_code == 404
        assert (
            client.get("/api/v1/releases/0.5.0/bootstrap-agent.sh").status_code == 404
        )
        assert (
            client.get(f"/api/v1/releases/{VERSION}/bootstrap-agent.sh").content
            == b"fixture-bootstrap-agent.sh"
        )
        assert client.delete("/api/v1/nodes/" + node_id).status_code == 200


def test_release_templates_and_package_share_version(tmp_path):
    import json
    import runpy
    import tarfile

    root = Path(__file__).resolve().parents[1]
    for name in ("package.json", "package-lock.json"):
        assert json.loads((root / "frontend" / name).read_text(encoding="utf8"))["version"] == VERSION
    build = runpy.run_path(str(root / "scripts/build-agent-release.py"))["build"]
    build(tmp_path)
    path = tmp_path / f"monitor-agent-{VERSION}.tar.gz"
    data = path.read_bytes()
    with tarfile.open(path) as archive:
        assert archive.extractfile("VERSION").read().decode().strip() == VERSION
        for name in ("bootstrap-agent", "install-agent"):
            script = archive.extractfile(f"scripts/{name}.sh").read()
            assert b"@VERSION@" not in script and VERSION.encode() in script
    build(tmp_path)
    assert data == path.read_bytes()
