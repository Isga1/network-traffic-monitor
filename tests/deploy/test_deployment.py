from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parents[2] / "scripts"
DEPLOY = SCRIPTS / "deploy"


@pytest.mark.parametrize("role", ["agent", "panel"])
def test_native_service_paths(role):
    name = "monitor-" + role
    unit = (DEPLOY / f"{name}.service").read_text()
    assert f"User={name}\n" in unit
    assert f"WorkingDirectory=/opt/{name}/current\n" in unit
    assert f"EnvironmentFile=/etc/{name}/{role}.env\n" in unit
    assert f"ReadWritePaths=/var/lib/{name}\n" in unit
    assert "ProtectSystem=strict" in unit
    assert "TOKEN=" not in unit
    installer = (SCRIPTS / "legacy" / "install-agent.sh").read_text()
    assert "SERVICE_NAME=monitor-$ROLE" in installer and "$NAME" not in installer
    if role == "agent":
        assert "EnvironmentFile=-/etc/monitor-agent/credentials/token.env" in unit
    else:
        assert "CAP_NET" not in unit
        assert "--host 127.0.0.1" in unit
        assert "PANEL_ADMIN_PASSWORD_FILE=/etc/monitor-panel/credentials/" in (DEPLOY / "panel.env.example").read_text()


import os
import sqlite3
from scripts.deploy.deployment import Deployment


@pytest.fixture
def installed(tmp_path, monkeypatch):
    d = Deployment("agent", tmp_path)
    for path in (d.config, d.data, d.unit.parent, d.app / "releases/0.7.10", d.app / "releases/0.8.0"):
        path.mkdir(parents=True)
    if os.name == "nt":
        # Windows emulates POSIX mode bits and cannot replace directory symlinks.
        replace = os.replace
        def emulate_replace(source, dest):
            if dest == d.current and dest.is_symlink():
                dest.unlink()
            replace(source, dest)
        monkeypatch.setattr(os, "replace", emulate_replace)
        monkeypatch.setattr(Deployment, "private_backups", lambda self: True)
    d.switch(d.app / "releases/0.7.10")
    (d.app / "releases/0.8.0/VERSION").write_text("0.8.0")
    d.unit.write_text("old")
    (tmp_path / "unit").write_text("new")
    (d.config / "agent.env").write_text("original")
    (d.data / "capture").write_bytes(b"original")
    from contextlib import closing
    with closing(sqlite3.connect(d.data / "monitor.sqlite3")) as c:
        c.execute("PRAGMA user_version=14")
        c.execute("CREATE TABLE record (id INTEGER)")
    monkeypatch.setattr(d, "system", lambda *args: "active")
    return d


@pytest.mark.parametrize("failure", [False, True])
@pytest.mark.parametrize("openrc", [False, True])
def test_upgrade_transaction(installed, tmp_path, monkeypatch, failure, openrc):
    d = installed
    if openrc:
        (tmp_path / "etc/alpine-release").write_text("3.23.0")
        d.openrc = True
        d.unit = Deployment("agent", tmp_path).unit
        assert d.unit == tmp_path / "etc/init.d/monitor-agent"
        d.unit.parent.mkdir(parents=True)
        d.unit.write_text("old")
        d.unit.chmod(0o755)
    def health(version):
        assert version == "0.8.0"
        assert d.pending.exists() and d.unit.read_text() == "new"
        if os.name != "nt":
            assert bool(d.unit.stat().st_mode & 0o111) == openrc
        if failure:
            (d.config / "agent.env").write_text("changed")
            (d.data / "capture").unlink()
            (d.data / "monitor.sqlite3").write_bytes(b"broken")
            raise RuntimeError("unhealthy")
    monkeypatch.setattr(d, "health", health)
    target = d.app / "releases/0.8.0"
    if failure:
        with pytest.raises(RuntimeError, match="unhealthy"):
            d.upgrade(target, tmp_path / "unit")
        assert d.unit.read_text() == "old"
        assert d.current.resolve().name == "0.7.10"
    else:
        saved = d.upgrade(target, tmp_path / "unit")
        assert d.current.resolve() == target
        assert (saved / "schema").read_text() == "14"
    assert not d.pending.exists()
    assert (d.config / "agent.env").read_text() == "original"
    assert (d.data / "capture").read_bytes() == b"original"
    from scripts.deploy.deployment import checked_database
    assert checked_database(d.data / "monitor.sqlite3") == 14


def test_refuse_low_space_before_service_stop(installed, tmp_path, monkeypatch):
    import shutil
    from types import SimpleNamespace
    monkeypatch.setattr(shutil, "disk_usage", lambda _: SimpleNamespace(total=10**10, free=1000))
    monkeypatch.setattr(installed, "system", lambda *args: pytest.fail("service interrupted"))
    with pytest.raises(OSError):
        installed.upgrade(installed.app / "releases/0.8.0", tmp_path / "unit")


def test_restart_recovery_after_restoring_data_before_config(installed, tmp_path):
    import json

    d = installed
    state = dict(id="a" * 32, snapshot=True, previous=str(d.current.resolve()), active=True)
    d.backups.mkdir()
    saved = d.backups / state["id"]
    d.snapshot(saved)
    d.pending.write_text(json.dumps(state))
    d.switch(d.app / "releases/0.8.0")
    (d.config / "agent.env").write_text("new")
    (d.data / "capture").unlink()
    os.replace(d.data, saved / "failed-data")
    os.replace(saved / "data", d.data)
    os.replace(d.config, saved / "failed-config")
    d.recover()
    assert not d.pending.exists() and d.current.resolve().name == "0.7.10"
    assert (d.config / "agent.env").read_text() == "original"
    assert (d.data / "capture").read_bytes() == b"original"
