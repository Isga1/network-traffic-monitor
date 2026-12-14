"""Operations invoked locally by the verified executable, never by HTTP."""
import argparse
import json
import os
import re
import shutil
import socket
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import urllib.parse
import urllib.request
import uuid
from contextlib import closing
from pathlib import Path

from backend import VERSION
from scripts.deployment import Deployment, atomic, validate_tree


def replace_file(path, source, mode):
    """Stage on the destination filesystem even if /var is a separate mount."""
    fd, name = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as out, source.open("rb") as inp:
            shutil.copyfileobj(inp, out)
            os.fchmod(out.fileno(), mode)
            out.flush()
            os.fsync(out.fileno())
        os.replace(name, path)
        directory = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        Path(name).unlink(missing_ok=True)


def version(value):
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", value):
        raise ValueError("Invalid deployment version")
    return tuple(map(int, value.split(".")))


def origin(value):
    value = value.rstrip("/")
    parsed = urllib.parse.urlsplit(value)
    if (not parsed.hostname or parsed.path or parsed.query or parsed.fragment or parsed.username is not None
            or not re.fullmatch(r"https?://[a-zA-Z0-9.\[\]:_-]+", value)
            or parsed.scheme != "https" and parsed.hostname not in ("localhost", "127.0.0.1", "::1")):
        raise ValueError("Expected an HTTPS origin (HTTP allowed only on loopback)")
    if parsed.port == 0:
        raise ValueError("Invalid port")
    return value


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def private_text(path):
    if path.is_symlink() or not path.is_file() or path.stat().st_uid or path.stat().st_mode & 0o077:
        raise ValueError("Credentials must be root-owned private files")
    return path.read_text().strip()


class BinaryDeployment(Deployment):
    def __init__(self, role, root=Path("/")):
        super().__init__(role, root)
        self.role = role
        self.binary = root / "usr/local/bin" / self.name
        self.legacy_pending = self.pending
        self.pending = self.backups / "binary-pending.json"
        self.env = self.config / (role + ".env")
        self.credentials = self.config / "credentials"

    def current_version(self):
        marker = self.config / "binary-version"
        if marker.is_file():
            number = private_text(marker)
            version(number)
            return number
        if self.binary.exists():
            label, number = subprocess.check_output([self.binary, "--version"], text=True).split()
            if label != self.name:
                raise ValueError("Unexpected installed executable")
            version(number)
            return number
        if self.current.is_symlink() and self.unit.exists():
            return (self.current / "VERSION").read_text().strip()
        return None

    def recover(self):
        state = json.loads(self.pending.read_text())
        if not re.fullmatch("[0-9a-f]{32}", state["id"]):
            raise ValueError("Invalid recovery ID")
        dest = self.backups / state["id"]
        if state["snapshot"]:
            if self.unit.exists():
                self.system("stop", self.name)
                if not state["enabled"]:
                    self.system("disable", self.name)
            for name, folder in (("data", self.data), ("config", self.config)):
                saved, failed = dest / name, dest / ("failed-" + name)
                if saved.is_dir():
                    validate_tree(saved)
                    if folder.exists():
                        if failed.exists():
                            raise ValueError("Conflicting recovery directories")
                        os.replace(folder, failed)
                    os.replace(saved, folder)
                elif not (failed.is_dir() and folder.is_dir()):
                    raise ValueError("Incomplete recovery snapshot")
            for name, target, mode in (("program", self.binary, 0o755), ("service", self.unit, 0o644)):
                if (dest / name).exists():
                    replace_file(target, dest / name, mode)
                else:
                    target.unlink(missing_ok=True)
            self.system("daemon-reload")
            if state["enabled"]:
                self.system("enable", self.name)
        if state["active"]:
            self.system("start", self.name)
            self.system("is-active", self.name)
        self.pending.unlink()

    def configure(self, opts):
        fresh = not self.env.exists()
        values = self.env.read_text().splitlines() if not fresh else []
        changes = {"MONITOR_MODE": self.role, "MONITOR_DATA_DIR": str(self.data)}
        if self.role == "panel":
            if fresh and not (opts.password_file and opts.panel):
                raise ValueError("Panel origin and password file required")
            if opts.password_file:
                password = private_text(opts.password_file)
                if not 12 <= len(password) <= 1024 or "\n" in password:
                    raise ValueError("Invalid password length or newline")
                password_path = self.credentials / "admin-password"
                atomic(password_path, password + "\n")
                shutil.chown(password_path, "root", self.name)
                password_path.chmod(0o640)
                changes["PANEL_ADMIN_PASSWORD_FILE"] = str(password_path)
            if opts.panel:
                changes["PANEL_PUBLIC_URL"] = origin(opts.panel)
            if opts.host or opts.port is not None or fresh:
                import ipaddress
                old = dict(line.split("=", 1) for line in values if "=" in line)
                host = str(ipaddress.ip_address(opts.host or old.get("MONITOR_HOST", "127.0.0.1")))
                port = opts.port if opts.port is not None else int(old.get("MONITOR_PORT", 8765))
                if not 1 <= port <= 65535:
                    raise ValueError("Invalid port")
                with socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET) as probe:
                    probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    probe.bind((host, port))
                changes.update(MONITOR_HOST=host, MONITOR_PORT=str(port))
        elif fresh:
            if not opts.enrollment_file or not opts.panel:
                raise ValueError("New agent requires an enrollment file and Panel origin")
            url = origin(opts.panel)
            token = private_text(opts.enrollment_file)
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect(),
                urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=opts.ca_file)))
            req = urllib.request.Request(url + "/api/v1/enrollments/exchange",
                data=json.dumps({"enrollment_token": token}).encode(), headers={"Content-Type": "application/json"})
            with opener.open(req, timeout=30) as response:
                result = json.load(response)
            if result["transport"] != "wss" or not re.fullmatch(r"[A-Za-z0-9._~-]+", result["agent_token"]):
                raise ValueError("Expected WSS enrollment")
            atomic(self.credentials / "token.env", "AGENT_TOKEN=" + result["agent_token"] + "\n")
            changes.update(AGENT_PANEL_URL="ws" + url[4:], AGENT_NODE_ID=str(uuid.UUID(result["node_id"])))
            if opts.ca_file:
                ca = self.config / "panel-ca.pem"
                replace_file(ca, opts.ca_file, 0o640)
                shutil.chown(ca, "root", self.name)
                changes["NODE_CA_BUNDLE"] = str(ca)
        lines = [v for v in values if v.partition("=")[0] not in changes]
        lines.extend(f"{k}={v}" for k, v in changes.items())
        atomic(self.env, "\n".join(lines) + "\n")
        self.env.chmod(0o600)
        atomic(self.config / "binary-version", VERSION + "\n")

    def install(self, opts):
        if self.pending.exists() or self.legacy_pending.exists():
            raise RuntimeError("Recover the interrupted deployment first")
        current = self.current_version()
        if current and version(current) > version(VERSION):
            raise ValueError("Downgrade refused")
        if self.unit.exists() and not current:
            raise ValueError("Refusing to adopt unknown service")
        if current and not self.env.is_file():
            raise ValueError("Missing existing service configuration")
        if self.env.exists() and opts.enrollment_file:
            raise ValueError("Existing identity found. Omit enrollment for reinstall")
        if self.env.exists():
            for line in self.env.read_text().splitlines():
                if line.startswith("MONITOR_DATA_DIR=") and line.split("=", 1)[1] != str(self.data):
                    raise ValueError("Custom persistent directory requires manual migration")
        for folder in (self.config, self.data):
            if folder.stat().st_dev != self.backups.stat().st_dev or os.path.ismount(folder):
                raise ValueError("Recovery requires renameable configuration and data on backup filesystem")
        self.check_space()
        if self.binary.is_file() and shutil.disk_usage(self.backups).free < self.binary.stat().st_size + 1024**3:
            raise OSError("Insufficient backup space")
        status = self.system("show", "-p", "ActiveState", "--value", self.name) if self.unit.exists() else "inactive"
        if status not in ("inactive", "active", "failed"):
            raise RuntimeError("Service is transitioning")
        enabled = self.unit.exists() and subprocess.run(["systemctl", "is-enabled", "--quiet", self.name]).returncode == 0
        state = dict(id=uuid.uuid4().hex, active=status == "active", enabled=enabled, snapshot=False)
        dest = self.backups / state["id"]
        atomic(self.pending, json.dumps(state))
        try:
            if self.unit.exists():
                self.system("stop", self.name)
            self.snapshot(dest)
            if self.binary.is_file():
                shutil.copy2(self.binary, dest / "program")
            state["snapshot"] = True
            atomic(self.pending, json.dumps(state))
            self.configure(opts)
            replace_file(self.binary, Path(sys.executable), 0o755)
            replace_file(self.unit, opts.unit, 0o644)
            if shutil.which("restorecon"):
                subprocess.run(["restorecon", str(self.binary), str(self.unit)], check=True)
            self.system("daemon-reload")
            self.system("enable", self.name)
            self.system("start", self.name)
            self.health(VERSION)
            with closing(sqlite3.connect((self.data / "monitor.sqlite3").as_uri() + "?mode=ro", uri=True)) as db:
                old_schema = int((dest / "schema").read_text()) if (dest / "schema").exists() else 0
                if db.execute("PRAGMA user_version").fetchone()[0] != max(14, old_schema):
                    raise ValueError("Unexpected schema after deployment")
            if current and status == "inactive" and (dest / "service").exists():
                self.system("stop", self.name)
            atomic(dest / "result", json.dumps(dict(previous=current, current=VERSION)))
            self.pending.unlink()
        except BaseException:
            self.recover()
            raise
        print("Backup", dest)


def manage(role):
    if os.geteuid() or not getattr(sys, "frozen", False):
        raise SystemExit("Requires the verified executable and root")
    os.umask(0o077)
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=["install", "recover"])
    for flag in ("unit", "password-file", "enrollment-file", "ca-file"):
        parser.add_argument("--" + flag, type=Path)
    parser.add_argument("--host")
    parser.add_argument("--port", type=int)
    parser.add_argument("--panel")
    opts = parser.parse_args(sys.argv[2:])
    d = BinaryDeployment(role)
    for path in (d.config, d.data, d.binary, d.unit, d.backups, d.credentials):
        if path.is_symlink():
            raise ValueError("Unexpected symbolic link")
    d.backups.mkdir(mode=0o700, exist_ok=True)
    if not d.private_backups():
        raise ValueError("Unsafe backup directory")
    if opts.action == "recover":
        d.recover()
    else:
        d.install(opts)
