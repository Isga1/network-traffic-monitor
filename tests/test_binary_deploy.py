from contextlib import closing
from types import SimpleNamespace
import os
import sqlite3
import subprocess

import pytest

from scripts import binary_deploy as binary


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
