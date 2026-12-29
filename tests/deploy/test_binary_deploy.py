from contextlib import closing
from types import SimpleNamespace
import os
import sqlite3
import subprocess

import pytest

from scripts.deploy import binary_deploy as binary


@pytest.mark.parametrize("url", ["http://example.org", "https://host/path", "https://a:b@host", "http://localhost:0"])
def test_origin_validation(url):
    with pytest.raises(ValueError):
        binary.origin(url)


@pytest.mark.parametrize("legacy", [True, False])
@pytest.mark.parametrize("failure", ["none", "health", "interrupted"])
def test_binary_transaction(tmp_path, monkeypatch, legacy, failure):
    d = binary.BinaryDeployment("agent", tmp_path)
    for folder in (d.binary.parent, d.unit.parent, d.backups, d.credentials, d.data):
        folder.mkdir(parents=True)
    if os.name == "nt":
        # Windows lacks fd chmod and directory fsync.
        import shutil
        monkeypatch.setattr(binary, "replace_file", lambda path, source, mode: shutil.copyfile(source, path))
    if legacy:
        old = d.app / "releases/0.8.0"
        old.mkdir(parents=True)
        (old / "VERSION").write_text("0.8.0")
        d.switch(old)
    else:
        d.binary.write_bytes(b"old")
        monkeypatch.setattr(subprocess, "check_output", lambda *a, **k: "monitor-agent 0.8.1")
    monkeypatch.setattr(binary.shutil, "which", lambda *a: None)
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: SimpleNamespace(returncode=0))
    monkeypatch.setattr(d, "system", lambda *args: "active")
    candidate = tmp_path / "candidate"
    candidate.write_bytes(b"candidate")
    monkeypatch.setattr(binary.sys, "executable", str(candidate))
    d.env.write_text("AGENT_NODE_ID=example\n")
    token = d.credentials / "token.env"
    token.write_bytes(b"original")
    d.unit.write_bytes(b"original")
    unit = tmp_path / "service"
    unit.write_bytes(b"replacement")
    db = d.data / "monitor.sqlite3"
    with closing(sqlite3.connect(db)) as conn:
        conn.execute("PRAGMA user_version=14")
    opts = SimpleNamespace(unit=unit, enrollment_file=None)

    def health(version):
        assert d.pending.exists() and d.binary.read_bytes() == b"candidate"
        assert d.unit.read_bytes() == b"replacement"
        if failure != "none":
            token.unlink()
            db.write_bytes(b"bad")
            raise RuntimeError("unhealthy")

    monkeypatch.setattr(d, "health", health)
    if failure == "none":
        d.install(opts)
        assert d.binary.read_bytes() == b"candidate"
        assert (d.config / "binary-version").read_text().strip() == binary.VERSION
    else:
        recover = d.recover
        if failure == "interrupted":
            monkeypatch.setattr(d, "recover", lambda: None)
        with pytest.raises(RuntimeError, match="unhealthy"):
            d.install(opts)
        if failure == "interrupted":
            assert d.pending.is_file()
            with pytest.raises(RuntimeError, match="Recover"):
                d.install(opts)
            recover()
        assert d.unit.read_bytes() == b"original"
        if legacy:
            assert not d.binary.exists() and d.current.resolve() == old
        else:
            assert d.binary.read_bytes() == b"old"
    assert not d.pending.exists()
    assert token.read_bytes() == b"original"
    assert "AGENT_NODE_ID=example" in d.env.read_text()
    with closing(sqlite3.connect(db)) as conn:
        assert conn.execute("PRAGMA user_version").fetchone() == (14,)


def test_downgrade_rejected_before_stop(monkeypatch, tmp_path):
    d = binary.BinaryDeployment("panel", tmp_path)
    monkeypatch.setattr(d, "current_version", lambda: "999.0.0")
    monkeypatch.setattr(d, "system", lambda *a: pytest.fail("unexpected service interruption"))
    with pytest.raises(ValueError, match="Downgrade"):
        d.install(None)


def test_config_only_failure_restores_auth_without_copying_captures(monkeypatch, tmp_path):
    from contextlib import closing
    from types import SimpleNamespace
    from scripts.deploy.binary_deploy import BinaryDeployment

    deployment = BinaryDeployment("panel", tmp_path)
    for directory in (deployment.config, deployment.data, deployment.backups,
                      deployment.unit.parent, deployment.binary.parent):
        directory.mkdir(parents=True, exist_ok=True)
    deployment.binary.write_text("program")
    deployment.unit.write_text("unit")
    deployment.env.write_text("original")
    raw = deployment.data / "raw.pcapng"
    raw.write_bytes(b"original-capture")
    with closing(sqlite3.connect(deployment.database_file)) as db, db:
        db.execute("CREATE TABLE panel_admin(id INTEGER PRIMARY KEY,password_hash TEXT)")
        db.execute("INSERT INTO panel_admin VALUES(1,'original-hash')")
        db.execute("CREATE TABLE panel_sessions(token_hash TEXT PRIMARY KEY,expires_at REAL)")
        db.execute("INSERT INTO panel_sessions VALUES('original-session',1)")
    monkeypatch.setattr(deployment, "system", lambda *_: "active")
    monkeypatch.setattr(deployment, "current_version", lambda: "0.9.2")
    monkeypatch.setattr(subprocess, "run", lambda *args, **kwargs: SimpleNamespace(returncode=0))
    def configure(opts):
        deployment.env.write_text("changed")
        with closing(deployment.sqlite()) as db, db:
            db.execute("UPDATE panel_admin SET password_hash='changed'")
            db.execute("DELETE FROM panel_sessions")
    def failed(_):
        raise RuntimeError("injected readiness failure")
    monkeypatch.setattr(deployment, "configure", configure)
    monkeypatch.setattr(deployment, "health", failed)
    with pytest.raises(RuntimeError, match="injected readiness"):
        deployment.configure_installed(SimpleNamespace(password_file=tmp_path / "password"))
    assert raw.read_bytes() == b"original-capture"
    assert deployment.env.read_text() == "original"
    assert not deployment.pending.exists()
    assert not list(deployment.backups.glob("*/data"))
    with closing(deployment.sqlite(readonly=True)) as db:
        assert db.execute("SELECT password_hash FROM panel_admin").fetchone()[0] == "original-hash"
        assert db.execute("SELECT token_hash FROM panel_sessions").fetchone()[0] == "original-session"


def test_enrollment_diagnostics_do_not_read_credential_bearing_response(monkeypatch):
    import io
    from email.message import Message
    from urllib.error import HTTPError
    from scripts.deploy import binary_deploy as deploy

    headers = Message()
    headers["Content-Type"] = "text/html"
    headers["CF-Ray"] = "aabbccddeeff1234-LAX"
    class Forbidden:
        def open(self, request, timeout):
            assert request.full_url.endswith("/api/v1/enrollments/exchange")
            raise HTTPError(request.full_url, 403, "Forbidden", headers,
                            io.BytesIO(b"arbitrary sensitive response bytes"))
    monkeypatch.setattr(deploy.urllib.request, "build_opener", lambda *a: Forbidden())
    with pytest.raises(deploy.DeploymentError, match="HTTP 403") as caught:
        deploy.exchange("https://panel.example.org", None, "example-one-time-credential")
    assert "CF-Ray aabbccddeeff1234-LAX" in str(caught.value)
    assert "sensitive" not in str(caught.value) and "credential" not in str(caught.value)


@pytest.mark.parametrize("kind,expected", [
    ("dns", "DNS resolution failed"),
    ("tls", "TLS validation failed"),
    ("tcp", "TCP connection"),
    ("timeout", "timed out"),
])
def test_enrollment_network_diagnostics_are_sanitized(monkeypatch, kind, expected):
    import socket
    import ssl
    from urllib.error import URLError
    from scripts.deploy import binary_deploy as deploy
    errors = {"dns": socket.gaierror("private failure detail"),
              "tls": ssl.SSLCertVerificationError("private failure detail"),
              "tcp": ConnectionRefusedError("private failure detail"),
              "timeout": TimeoutError("private failure detail")}

    class Failing:
        def open(self, request, timeout):
            assert request.full_url.endswith("/api/v1/enrollments/exchange")
            assert request.data == b"{}"
            raise URLError(errors[kind])

    monkeypatch.setattr(deploy.urllib.request, "build_opener", lambda *a: Failing())
    with pytest.raises(deploy.DeploymentError, match=expected) as error:
        deploy.exchange("https://panel.example.org", None)
    assert "private failure detail" not in str(error.value)


def test_backup_prune_keeps_latest_per_kind_and_pending_transaction(tmp_path):
    from scripts.deploy.binary_deploy import BinaryDeployment, DeploymentError

    deployment = BinaryDeployment("agent", tmp_path)
    deployment.backups.mkdir(parents=True)
    old, recent, config = ["a" * 32, "b" * 32, "c" * 32]
    for index, (identifier, kind) in enumerate(((old, "deployment"), (recent, "deployment"), (config, "configuration"))):
        entry = deployment.backups / identifier
        entry.mkdir()
        (entry / "result").write_text('{"kind":"' + kind + '","current":"0.9.2"}')
        os.utime(entry, (10000 + index, 10000 + index))
    opts = SimpleNamespace(confirm=True, backup_id=recent, keep=1)
    with pytest.raises(DeploymentError, match="protected"):
        deployment.prune_backups(opts)
    deployment.pending.write_text("{}")
    opts.backup_id = old
    with pytest.raises(DeploymentError, match="pending"):
        deployment.prune_backups(opts)
    deployment.pending.unlink()
    opts.backup_id = None
    deployment.prune_backups(opts)
    assert {entry["id"] for entry in deployment.backup_list()} == {recent, config}


def test_enrollment_identifies_client_and_reports_cloudflare_challenge(monkeypatch):
    import io
    from email.message import Message
    from urllib.error import HTTPError
    from backend.agent_daemon import link_failure
    from websockets.datastructures import Headers
    from websockets.exceptions import InvalidStatus
    from websockets.http11 import Response

    headers = Message()
    headers["CF-Mitigated"] = "challenge"
    headers["CF-Ray"] = "aabbccddeeff1234-SJC"

    class Challenged:
        def open(self, request, timeout):
            assert request.get_header("User-agent") == f"NetworkTrafficMonitor/{binary.VERSION} (Agent)"
            assert request.data == b"{}"
            raise HTTPError(request.full_url, 403, "Forbidden", headers, io.BytesIO(b"<html>challenge</html>"))

    monkeypatch.setattr(binary.urllib.request, "build_opener", lambda *a: Challenged())
    with pytest.raises(binary.DeploymentError, match=r"Cloudflare challenge \(CF-Ray aabbccddeeff1234-SJC\)"):
        binary.exchange("https://panel.example.org", None)
    response = Response(403, "Forbidden", Headers(headers.items()))
    assert "Cloudflare challenge (CF-Ray aabbccddeeff1234-SJC)" in link_failure(InvalidStatus(response))


def test_tls_prefers_rocky_system_store_and_respects_explicit_ca(tmp_path, monkeypatch):
    from backend.auth import client as client_http

    host_ca = tmp_path / "ca-bundle.crt"
    host_ca.touch()
    monkeypatch.setattr(client_http, "sys", SimpleNamespace(platform="linux"))
    monkeypatch.setattr(client_http, "LINUX_CA_FILES", (tmp_path / "build-host.pem", host_ca))
    monkeypatch.delenv("SSL_CERT_FILE", raising=False)
    monkeypatch.delenv("SSL_CERT_DIR", raising=False)
    monkeypatch.setattr(client_http.ssl, "create_default_context", lambda **kwargs: kwargs)
    assert client_http.tls_context() == {"cafile": host_ca}

    monkeypatch.setenv("SSL_CERT_FILE", "/administrator/ca.pem")
    assert client_http.tls_context()["cafile"] == "/administrator/ca.pem"
    assert client_http.tls_context("/agent/private-ca.pem") == {"cafile": "/agent/private-ca.pem"}
