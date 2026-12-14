"""Stop, snapshot, switch and recover one native systemd deployment."""
import argparse
import json
import os
import re
import shutil
import sqlite3
import subprocess
import time
import uuid
from contextlib import closing
from pathlib import Path


def checked_database(path):
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        if db.execute("PRAGMA quick_check").fetchone()[0] != "ok":
            raise RuntimeError("SQLite integrity check failed")
        if db.execute("PRAGMA foreign_key_check").fetchone():
            raise RuntimeError("Foreign key check failed")
        return db.execute("PRAGMA user_version").fetchone()[0]


def atomic(target, text):
    temp = target.with_name("." + uuid.uuid4().hex)
    with temp.open("x", encoding="utf8") as fp:
        fp.write(text)
        fp.flush()
        os.fsync(fp.fileno())
    os.replace(temp, target)


def validate_tree(root):
    size = 0
    for path in [root, *root.rglob("*")]:
        if path.is_symlink() or not (path.is_dir() or path.is_file()):
            raise ValueError("Unexpected link or special file: " + str(path))
        size += path.stat().st_size
    return size


def clone(source, target):
    shutil.copytree(source, target, symlinks=True)
    validate_tree(target)
    if hasattr(os, "chown"):
        for path in [target, *target.rglob("*")]:
            info = (source / path.relative_to(target)).stat()
            os.chown(path, info.st_uid, info.st_gid)


class Deployment:
    def __init__(self, role, root=Path("/")):
        if role not in ("panel", "agent"):
            raise ValueError("Unknown service")
        self.name = "monitor-" + role
        self.app = root / "opt" / self.name
        self.config = root / "etc" / self.name
        self.data = root / "var/lib" / self.name
        self.unit = root / "etc/systemd/system" / (self.name + ".service")
        self.openrc = (root / "etc/alpine-release").is_file()
        if self.openrc:
            self.unit = root / "etc/init.d" / self.name
        self.ready = root / "run" / self.name / "ready"
        self.pending = self.app / "pending.json"
        self.current = self.app / "current"
        self.backups = self.data.parent / (self.name + "-backups")

    def system(self, *args):
        if not self.openrc:
            return subprocess.check_output(["systemctl", *args], text=True).strip()
        action = args[0]
        if action == "daemon-reload":
            return ""
        if action == "show":
            live = subprocess.run(["rc-service", self.name, "status"], capture_output=True)
            if "ActiveState" in args:
                return {0: "active", 3: "inactive"}.get(live.returncode, "failed")
            if live.returncode or not self.ready.is_file():
                return "0"
            pid = self.ready.read_text().split(" ", 1)[0]
            if pid.isdecimal():
                import pwd
                try:
                    proc = Path("/proc") / pid
                    if proc.stat().st_uid == pwd.getpwnam(self.name).pw_uid and (
                        proc / "cmdline"
                    ).read_bytes().split(bytes(1), 1)[0] == os.fsencode(self.current / ".venv/bin/python"):
                        return pid
                except FileNotFoundError:
                    pass
            return "0"
        if action == "stop" and subprocess.run(["rc-service", self.name, "stopped"], capture_output=True).returncode == 0:
            return ""
        command = "status" if action == "is-active" else action
        subprocess.run(["rc-service", self.name, command], stdout=subprocess.DEVNULL, check=True)
        return ""

    def launch(self):
        # OpenRC has no EnvironmentFile. Never evaluate config as shell code.
        import pwd
        import shlex

        if not self.openrc:
            raise RuntimeError("OpenRC only")
        role = self.name.removeprefix("monitor-")
        user = pwd.getpwnam(self.name)
        if user.pw_uid == 0 or user.pw_gid == 0:
            raise RuntimeError("Expected dedicated service account")
        env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": str(self.data),
               "PYTHONDONTWRITEBYTECODE": "1", "MONITOR_READY_DIR": str(self.ready.parent)}
        files = [self.config / (role + ".env")]
        secret = self.config / "credentials/token.env"
        if role == "agent" and secret.exists():
            files.append(secret)
        for path in files:
            for line in path.read_text().splitlines():
                if not line.strip() or line.lstrip().startswith("#"):
                    continue
                key, sep, value = line.partition("=")
                if not sep or not re.fullmatch(r"[A-Za-z_][A-Za-z_0-9]*", key):
                    raise ValueError("Invalid environment file")
                env[key] = " ".join(shlex.split(value))
        os.umask(0o077)
        os.initgroups(self.name, user.pw_gid)
        os.setgid(user.pw_gid)
        os.setuid(user.pw_uid)
        os.chdir(self.current)
        exe = str(self.current / ".venv/bin/python")
        args = ["backend.agent_daemon"] if role == "agent" else [
            "uvicorn", "backend.main:app", "--host", "127.0.0.1", "--port", "8765",
            "--workers", "1", "--timeout-graceful-shutdown", "330", "--ws-max-size", "33570816"]
        os.execve(exe, [exe, "-m", *args], env)

    def check_space(self):
        size = validate_tree(self.data) + validate_tree(self.config)
        disk = shutil.disk_usage(self.data.parent)
        if disk.free < 2 * size + max(1024**3, disk.total * .15):
            raise OSError("Insufficient space for backup, recovery and disk safety margin")

    def snapshot(self, dest):
        self.check_space()
        dest.mkdir(mode=0o700)
        clone(self.config, dest / "config")
        clone(self.data, dest / "data")
        if self.unit.is_file():
            shutil.copy2(self.unit, dest / "service")
        path = dest / "data/monitor.sqlite3"
        if path.exists():
            # Reopen only the stopped copy. Include any committed WAL frames.
            with closing(sqlite3.connect(path)) as db:
                if db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()[0]:
                    raise RuntimeError("Checkpoint busy")
            schema = checked_database(path)
            if schema > 15:
                raise ValueError("Newer database schema")
            atomic(dest / "schema", str(schema))

    def switch(self, release):
        link = self.app / (".current-" + uuid.uuid4().hex)
        link.symlink_to(release, target_is_directory=True)
        os.replace(link, self.current)

    def health(self, version):
        deadline = time.monotonic() + 45
        while time.monotonic() < deadline:
            pid = self.system("show", "-p", "MainPID", "--value", self.name)
            if pid != "0" and self.ready.is_file() and self.ready.read_text().strip() == f"{pid} {version}":
                time.sleep(2)
                if self.system("show", "-p", "MainPID", "--value", self.name) == pid:
                    self.system("is-active", self.name)
                    return
            time.sleep(1)
        raise RuntimeError("Service did not become ready")

    def recover(self):
        state = json.loads(self.pending.read_text())
        dest = self.backups / state["id"]
        if not re.fullmatch("[0-9a-f]{32}", state["id"]):
            raise ValueError("Invalid recovery identifier")
        if state["snapshot"]:
            self.system("stop", self.name)
            for name, target in (("data", self.data), ("config", self.config)):
                saved = dest / name
                failed = dest / ("failed-" + name)
                if not saved.exists() and failed.is_dir() and target.is_dir():
                    # This directory has already been restored on a prior attempt.
                    continue
                validate_tree(saved)
                if failed.exists() and target.exists():
                    raise RuntimeError("Conflicting rollback directories")
                # A previous recovery may have been interrupted between renames.
                if not failed.exists():
                    os.replace(target, failed)
                if not target.exists():
                    os.replace(saved, target)
            self.switch(Path(state["previous"]))
            shutil.copy2(dest / "service", self.unit)
            self.system("daemon-reload")
        if state["active"]:
            self.system("start", self.name)
            self.system("is-active", self.name)
        self.pending.unlink()

    def private_backups(self):
        info = self.backups.stat()
        return not self.backups.is_symlink() and info.st_uid == os.geteuid() and not info.st_mode & 0o077

    def upgrade(self, release, unit):
        if self.pending.exists():
            raise RuntimeError("Pending recovery. Run recover first.")
        if not self.current.is_symlink() or not self.unit.is_file():
            raise RuntimeError("Missing existing installation")
        prev = self.current.resolve(strict=True)
        if self.unit.is_symlink():
            raise ValueError("Managed unit must be a regular file")
        if prev.parent != self.app / "releases" or release.parent != prev.parent:
            raise ValueError("Unexpected deployment path")
        if not re.fullmatch(r"[0-9]+[.][0-9]+[.][0-9]+", release.name):
            raise ValueError("Unexpected release name")
        if (release / "VERSION").read_text().strip() != release.name or release.is_symlink():
            raise ValueError("Invalid release")
        if not re.fullmatch(r"[0-9]+[.][0-9]+[.][0-9]+", prev.name) or (
            tuple(map(int, release.name.split("."))) <= tuple(map(int, prev.name.split(".")))
        ):
            raise ValueError("Upgrade requires a newer release")
        self.check_space()
        self.backups.mkdir(mode=0o700, exist_ok=True)
        if not self.private_backups():
            raise ValueError("Backup directory must be private")
        for target in (self.config, self.data):
            if target.stat().st_dev != self.backups.stat().st_dev or os.path.ismount(target):
                raise ValueError("Automatic rollback requires renameable directories on the backup filesystem")
        status = self.system("show", "-p", "ActiveState", "--value", self.name)
        if status not in ("active", "inactive"):
            raise RuntimeError("Service must be active or stopped before upgrading")
        state = dict(id=uuid.uuid4().hex, previous=str(prev), snapshot=False, active=status == "active")
        dest = self.backups / state["id"]
        atomic(self.pending, json.dumps(state))
        try:
            self.system("stop", self.name)
            self.snapshot(dest)
            state["snapshot"] = True
            atomic(self.pending, json.dumps(state))
            self.switch(release)
            shutil.copy2(unit, self.unit)
            self.unit.chmod(0o755 if self.openrc else 0o644)
            self.system("daemon-reload")
            # Database.initialize runs as the service user before the ready marker.
            self.system("start", self.name)
            self.health(release.name)
            if (dest / "schema").exists():
                path = self.data / "monitor.sqlite3"
                if not path.exists():
                    raise RuntimeError("Database disappeared")
                with closing(sqlite3.connect(path.as_uri()+"?mode=ro", uri=True)) as db:
                    actual = db.execute("PRAGMA user_version").fetchone()[0]
                if actual != max(14, int((dest / "schema").read_text())):
                    raise RuntimeError("Unexpected schema after migration")
            if not state["active"]:
                self.system("stop", self.name)
            atomic(dest / "result", json.dumps(dict(previous=prev.name, current=release.name)))
            self.pending.unlink()
        except BaseException:
            self.recover()
            raise
        return dest


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("role", choices=("panel", "agent"))
    parser.add_argument("action", choices=("upgrade", "recover", "health", "launch"))
    parser.add_argument("release", type=Path, nargs="?")
    parser.add_argument("unit", type=Path, nargs="?")
    args = parser.parse_args()
    deployment = Deployment(args.role)
    if args.action == "launch":
        deployment.launch()
    elif args.action == "recover":
        deployment.recover()
    elif args.action == "health":
        deployment.health(args.release.name)
    else:
        print("Backup", deployment.upgrade(args.release, args.unit))
