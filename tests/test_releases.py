import hashlib
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend import VERSION
from backend.config import Settings
from backend.main import create_app


@pytest.mark.parametrize("onefile", [False, True])
def test_versioned_download_install_command_and_wss_enrollment(tmp_path, tshark, onefile):
    releases = tmp_path / "releases"
    releases.mkdir()
    for name in (
        "bootstrap-agent.sh",
        f"monitor-agent-{VERSION}-linux-amd64.tar.gz",
        f"monitor-agent-{VERSION}-linux-arm64.tar.gz",
        f"monitor-agent-{VERSION}.tar.gz",
        f"monitor-agent-{VERSION}.tar.gz.sha256",
    ):
        (releases / name).write_bytes(b"fixture-" + name.encode())
    if onefile:
        for arch in ("amd64", "arm64"):
            (releases / f"monitor-agent-linux-{arch}").write_bytes(arch.encode())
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
        if onefile:
            assert info["format"] == "onefile"
            assert "--uninstall" in info["uninstall_command"]
            assert "github.com" not in info["update_command"]
        for arch in ("amd64", "arm64"):
            item = info["architectures"][arch]
            assert f"--{arch}-sha256" in info["update_command"]
            assert item["sha256"] in info["update_command"]
            if onefile:
                assert item["package"] == f"monitor-agent-linux-{arch}"
            response = client.get(f"/api/v1/releases/{VERSION}/" + item["package"])
            assert response.status_code == 200
            assert hashlib.sha256(response.content).hexdigest() == item["sha256"]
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


def test_native_panel_package_and_role_guard(tmp_path):
    import json
    import runpy
    import subprocess
    import sys
    import tarfile

    root = Path(__file__).resolve().parents[1]
    build = runpy.run_path(str(root / "scripts/build-agent-release.py"))["build"]
    # Supply an isolated mock web build, even in backend-only CI.
    import shutil
    for name in ("scripts", "backend"):
        shutil.copytree(root / name, tmp_path / name, ignore=shutil.ignore_patterns("__pycache__"))
    shutil.copy2(root / "requirements.txt", tmp_path)
    dist = tmp_path / "frontend/dist"
    dist.mkdir(parents=True)
    (dist / "index.html").write_text("panel")
    build.__globals__["ROOT"] = tmp_path
    out = tmp_path / "packages"
    build(out)
    build(out, panel=True)
    script = (out / "install.sh").read_text()
    snippets = [part.split("\nPY\n")[0] for part in script.split("<<'PY'\n")[1:]]
    assert len(snippets) == 3
    for code in snippets:
        compile(code, "<installer>", "exec")
    for role in ("panel", "agent"):
        pkg = out / f"monitor-{role}-{VERSION}.tar.gz"
        with tarfile.open(pkg) as t:
            manifest = json.load(t.extractfile("MANIFEST.json"))
            assert manifest["role"] == role
            assert ("frontend/dist/index.html" in t.getnames()) == (role == "panel")
            if role == "panel":
                name = f"monitor-agent-{VERSION}.tar.gz"
                assert t.extractfile("artifacts/releases/" + name).read() == (out / name).read_bytes()
        cmd = [sys.executable, "-c", snippets[0], str(pkg)]
        subprocess.run([*cmd, str(tmp_path / ("valid-" + role)), role, "amd64"], check=True)
        invalid = subprocess.run([*cmd, str(tmp_path / ("invalid-" + role)), "other", "amd64"], capture_output=True)
        assert invalid.returncode != 0 and b"Incorrect package role" in invalid.stderr

    for arch, wrong in (("amd64", "arm64"), ("arm64", "amd64")):
        pkg = out / f"monitor-agent-{VERSION}-linux-{arch}.tar.gz"
        cmd = [sys.executable, "-c", snippets[0], str(pkg)]
        subprocess.run([*cmd, str(tmp_path / arch), "agent", arch], check=True)
        result = subprocess.run([*cmd, str(tmp_path / ("wrong-" + arch)), "agent", wrong], capture_output=True)
        assert result.returncode and b"Incorrect package architecture" in result.stderr


def test_runtime_panel_without_local_analyzer(settings, monkeypatch):
    from backend.main import create_app
    from fastapi.testclient import TestClient
    settings.tshark_path = None
    monkeypatch.setattr("backend.config.find_tshark", lambda: None)
    with TestClient(create_app(settings)) as client:
        assert not client.get("/api/v1/health").json()["analysis_ready"]
        status = client.get("/api/v1/runtime").raise_for_status().json()
        assert status["version"] == VERSION and status["writable"]
        assert not status["tshark"]["available"]
        assert client.get("/api/v1/nodes").status_code == 200


def test_native_local_enrollment_without_public_origin(tmp_path):
    root = tmp_path / "releases"
    root.mkdir()
    for name in ("bootstrap-agent.sh", "monitor-agent-linux-amd64", "monitor-agent-linux-arm64"):
        (root / name).write_bytes(name.encode())
    settings = Settings(data_dir=tmp_path / "data", release_dir=root,
                        panel_local_url="http://127.0.0.1:8765", panel_public_url="")
    with TestClient(create_app(settings), base_url=settings.panel_local_url) as client:
        release = client.get("/api/v1/agent-release").raise_for_status().json()
        assert release["local_available"] and not release["remote_available"]
        assert not release["update_command"] and "127.0.0.1:8765" in release["local_update_command"]
        body = {"name": "native", "transport": "wss"}
        assert client.post("/api/v1/enrollments", json=body).status_code == 422
        issued = client.post("/api/v1/enrollments", json={**body, "local": True}).raise_for_status().json()
        exchange = {"enrollment_token": issued["enrollment_token"]}
        status = "/api/v1/enrollments/" + issued["enrollment_id"]
        for headers in ({"Host": "remote.example"}, {"X-Forwarded-For": "127.0.0.1"}):
            assert client.post("/api/v1/enrollments/exchange", json=exchange, headers=headers).status_code == 403
        registration = client.post("/api/v1/enrollments/exchange", json=exchange).raise_for_status().json()
        assert client.get(status).json()["state"] == "enrolled"
        assert "agent_token" not in client.get(status).json()
        assert client.post("/api/v1/enrollments/exchange", json=exchange).status_code == 401
        assert client.delete(status).json()["revoked"]
        assert client.get("/api/v1/nodes").json()["items"] == []


def test_proof_requires_configured_origin_and_never_returns_agent_token(tmp_path):
    from backend.enrollment import identity_proof

    settings = Settings(data_dir=tmp_path, panel_public_url="https://panel.example.org")
    with TestClient(create_app(settings)) as client:
        enrollment = client.post("/api/v1/enrollments", json={"name": "proof"}).raise_for_status().json()
        status = "/api/v1/enrollments/" + enrollment["enrollment_id"]
        assert client.get(status).json()["state"] == "pending"
        client.delete(status).raise_for_status()
        assert client.get(status).status_code == 404
        from uuid import uuid4
        node = str(uuid4())
        token = "temporary-example-credential-not-a-secret"
        with client.app.state.database.connect() as c:
            c.execute("""INSERT INTO nodes(id,name,base_url,token,created_at,transport,installation_status)
                VALUES(?,?,?,?,?,'wss','online')""", (node, "identity", "wss://channel/" + node, token, time.time()))
        proof = {"node_id": node, "origin": settings.panel_public_url, "nonce": "a" * 64}
        response = client.post("/api/v1/enrollments/identity", json=proof).raise_for_status().json()
        assert response == {"proof": identity_proof(token, node, proof["origin"], proof["nonce"])}
        assert token not in str(response)
        assert client.post("/api/v1/enrollments/identity", json={**proof, "origin": "https://other.example.org"}).status_code == 403


def test_embedded_manifest_build_identity(tmp_path):
    import json
    from backend.releases import BINARIES, release_info

    manifest = {}
    (tmp_path / "bootstrap-agent.sh").write_bytes(b"bootstrap")
    for arch, name in BINARIES.items():
        data = arch.encode()
        (tmp_path / name).write_bytes(data)
        manifest[arch] = {"sha256": hashlib.sha256(data).hexdigest(), "build": "a" * 40}
    (tmp_path / "build-manifest.json").write_text(json.dumps(manifest))
    info = release_info(Settings(release_dir=tmp_path))
    assert info["architectures"]["arm64"]["build"] == "a" * 40
    assert info["sha256"] == manifest["amd64"]["sha256"]
