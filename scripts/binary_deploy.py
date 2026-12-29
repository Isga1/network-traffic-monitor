"""Operations invoked locally by the verified executable, never by HTTP."""
import argparse
import hashlib
import hmac
import secrets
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
import time
import urllib.parse
import urllib.request
from urllib.error import HTTPError, URLError
import uuid
from contextlib import closing
from pathlib import Path

from backend import BUILD_ID, VERSION
from backend.auth.client import challenge_message, tls_context, user_agent
from backend.listeners import listen_host, listeners
from scripts.deployment import Deployment, atomic, checked_database, clone, validate_tree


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


class DeploymentError(RuntimeError):
    pass


def panel_post(url, path, payload, ca):
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), NoRedirect(),
        urllib.request.HTTPSHandler(context=tls_context(ca)),
    )
    request = urllib.request.Request(
        url + path, data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json", "Accept": "application/json", "User-Agent": user_agent("Agent")},
    )
    response = opener.open(request, timeout=12)
    if challenge := challenge_message(response.headers):
        response.close()
        raise DeploymentError(challenge)
    return response


def exchange(url, ca, token=None):
    path = "/api/v1/enrollments/exchange"
    try:
        payload = {"enrollment_token": token} if token else {}
        with panel_post(url, path, payload, ca) as response:
            if token is None or response.status != 201:
                raise DeploymentError("Unexpected response during enrollment preflight")
            data = json.loads(response.read(4097))
            if (data["transport"] != "wss" or not isinstance(data["agent_token"], str)
                    or not re.fullmatch("[A-Za-z0-9_-]{32,128}", data["agent_token"])):
                raise ValueError("Invalid response")
            return str(uuid.UUID(data["node_id"])), data["agent_token"]
    except HTTPError as error:
        with error:
            if challenge := challenge_message(error.headers):
                raise DeploymentError(f"Enrollment {path}. {challenge}") from None
            ray = error.headers.get("CF-Ray", "")
            ray_id = " CF-Ray " + ray if re.fullmatch("[0-9a-fA-F-]{8,48}[A-Za-z]{0,8}", ray) else ""
            if token is None and error.code == 422 and error.headers.get_content_type() == "application/json":
                # The schema rejected an empty request without consuming a token.
                return None
            advice = {
                401: " Generate a fresh one-time credential in Panel.",
                403: " Check proxy/WAF logs for this path, or use Panel's local installer on the same host.",
                404: " Verify the Panel origin and reverse proxy route.",
                409: " Check registration status and node limits in Panel.",
            }.get(error.code, "")
            raise DeploymentError(f"Enrollment {path} returned HTTP {error.code}.{ray_id}{advice}") from None
    except (URLError, TimeoutError, OSError) as error:
        cause = error.reason if isinstance(error, URLError) else error
        if isinstance(cause, ssl.SSLError) or isinstance(error, ssl.SSLError):
            kind = "TLS validation failed. Verify hostname, certificate chain and the trusted CA."
        elif isinstance(cause, socket.gaierror):
            kind = "DNS resolution failed."
        elif isinstance(cause, TimeoutError):
            kind = "Connection or response timed out."
        else:
            kind = "TCP connection or CA file could not be opened."
        raise DeploymentError(f"Enrollment {path}. {kind}") from None
    except (TypeError, KeyError, ValueError):
        raise DeploymentError(f"Enrollment {path} returned an invalid response.") from None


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

    @property
    def database_file(self):
        return self.data / "monitor.sqlite3"

    def sqlite(self, *, readonly=False):
        if self.database_file.is_symlink() or not self.database_file.is_file():
            raise DeploymentError("Expected the protected installed SQLite database")
        suffix = "?mode=ro" if readonly else "?mode=rw"
        return sqlite3.connect(self.database_file.as_uri() + suffix, uri=True, timeout=5)

    def check_connection_origin(self, opts):
        url = origin(opts.panel)
        with closing(self.sqlite(readonly=True)) as connection:
            row = connection.execute("SELECT token FROM agent_credentials WHERE id=1").fetchone()
        if not row:
            raise DeploymentError("Agent identity is missing")
        values = dict(line.split("=", 1) for line in self.env.read_text().splitlines() if "=" in line)
        ca = opts.ca_file or values.get("NODE_CA_BUNDLE")
        nonce = secrets.token_hex(32)
        identifier = str(uuid.UUID(values["AGENT_NODE_ID"]))
        from backend.nodes.enrollment import identity_proof
        expected = identity_proof(row[0], identifier, url, nonce)
        try:
            payload = {"node_id": identifier, "origin": url, "nonce": nonce}
            with panel_post(url, "/api/v1/enrollments/identity", payload, ca) as response:
                proof = json.loads(response.read(4097))["proof"]
            if not isinstance(proof, str) or not hmac.compare_digest(proof, expected):
                raise ValueError("Identity proof failed")
        except HTTPError as error:
            with error:
                if challenge := challenge_message(error.headers):
                    raise DeploymentError(challenge) from None
            raise DeploymentError(f"Target Panel identity check returned HTTP {error.code}. Check its configured origin and credentials.") from None
        except (OSError, TypeError, KeyError, ValueError):
            raise DeploymentError("Target Panel could not prove the existing node identity. Check its configured origin, TLS and current credentials.") from None

    def current_state(self):
        if self.pending.exists() or self.legacy_pending.exists():
            raise DeploymentError("Recover the interrupted deployment first")
        if not self.binary.is_file() or not self.unit.is_file() or not self.env.is_file():
            raise DeploymentError("This command requires an installed OneFile service")
        for folder in (self.config, self.data):
            if folder.stat().st_dev != self.backups.stat().st_dev or os.path.ismount(folder):
                raise DeploymentError("Recovery requires renameable configuration and data on the backup filesystem")
        status = self.system("show", "-p", "ActiveState", "--value", self.name)
        if status not in ("inactive", "active", "failed"):
            raise DeploymentError("Service is transitioning")
        enabled = subprocess.run(["systemctl", "is-enabled", "--quiet", self.name]).returncode == 0
        return dict(id=uuid.uuid4().hex, active=status == "active", enabled=enabled, snapshot=False)

    def configure_installed(self, opts):
        state = self.current_state()
        if not state["active"]:
            raise DeploymentError("Start the installed service before changing its configuration")
        if self.role == "agent":
            if not opts.panel:
                raise DeploymentError("Supply the new Panel origin")
            self.check_connection_origin(opts)
        space = shutil.disk_usage(self.backups)
        if space.free < max(256*1024**2, space.total // 50) + validate_tree(self.config):
            raise DeploymentError("Insufficient space for a configuration backup")
        state["config_only"] = True
        dest = self.backups / state["id"]
        atomic(self.pending, json.dumps(state))
        try:
            self.system("stop", self.name)
            dest.mkdir(mode=0o700)
            clone(self.config, dest / "config")
            if self.role == "panel" and opts.password_file:
                with closing(self.sqlite(readonly=True)) as connection:
                    auth = [connection.execute("SELECT * FROM " + table).fetchall()
                            for table in ("panel_admin", "panel_sessions")]
                atomic(dest / "auth.json", json.dumps(auth))
            state["snapshot"] = True
            atomic(self.pending, json.dumps(state))
            self.configure(opts)
            self.system("start", self.name)
            self.health(self.current_version())
            if self.role == "agent":
                self.verify_link()
            atomic(dest / "result", json.dumps({"kind": "configuration", "current": self.current_version()}))
            self.pending.unlink()
        except BaseException:
            self.recover()
            raise
        print("Configuration backup", dest)

    def validate_assets(self, database, data):
        with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as db:
            for path, size in db.execute("SELECT path,size FROM storage_assets"):
                asset = data / path
                if not asset.resolve().is_relative_to(data.resolve()) or not asset.is_file() or asset.stat().st_size != size:
                    raise DeploymentError("Backup has missing or inconsistent capture assets")

    def backup_entry(self, identifier):
        if not re.fullmatch("[0-9a-f]{32}", identifier or ""):
            raise DeploymentError("Expected a backup ID from --manage backups")
        path = self.backups / identifier
        validate_tree(path)
        return path

    def backup_list(self):
        entries = []
        for path in self.backups.iterdir():
            if not re.fullmatch("[0-9a-f]{32}", path.name) or not path.is_dir() or path.is_symlink():
                continue
            result = path / "result"
            info = json.loads(result.read_text()) if result.is_file() else {}
            schema = path / "schema"
            entries.append({"id": path.name, "created_at": path.stat().st_mtime,
                            "bytes": validate_tree(path), "kind": info.get("kind", "deployment"),
                            "version": info.get("previous") or info.get("current"),
                            "schema": int(schema.read_text()) if schema.is_file() else None})
        return sorted(entries, key=lambda entry: entry["created_at"], reverse=True)

    def prune_backups(self, opts):
        if not opts.confirm:
            raise DeploymentError("Specify --confirm to delete selected backups")
        if self.pending.exists() or self.legacy_pending.exists():
            raise DeploymentError("A rollback transaction is pending")
        entries = self.backup_list()
        latest = {}
        for entry in entries:
            latest.setdefault(entry["kind"], entry["id"])
        ids = [opts.backup_id] if opts.backup_id else [entry["id"] for entry in entries[opts.keep:]
                                                     if entry["id"] not in latest.values()]
        for identifier in ids:
            if identifier in latest.values():
                raise DeploymentError("Latest backup of each operation type is protected")
            path = self.backup_entry(identifier)
            size = validate_tree(path)
            shutil.rmtree(path)
            print(identifier, size, "bytes removed")

    def check_space(self):
        size = validate_tree(self.data) + validate_tree(self.config)
        disk = shutil.disk_usage(self.data.parent)
        need = 2 * size + max(1024**3, disk.total * .15)
        if disk.free < need:
            raise DeploymentError(f"Rollback needs {int(need)} free bytes; {disk.free} available. Review --manage backups.")

    def snapshot_for_change(self, state, dest):
        self.check_space()
        self.snapshot(dest)
        shutil.copy2(self.binary, dest / "program")
        atomic(dest / "owner", self.role + "\n" + Path("/etc/machine-id").read_text().strip() + "\n")
        state["snapshot"] = True
        atomic(self.pending, json.dumps(state))

    def restore_snapshot(self, opts):
        if not opts.confirm:
            raise DeploymentError("Restore replaces live configuration and history. Specify --confirm.")
        target = self.backup_entry(opts.backup_id)
        owner = self.role + "\n" + Path("/etc/machine-id").read_text().strip() + "\n"
        if not (target / "owner").is_file() or (target / "owner").read_text() != owner:
            raise DeploymentError("Snapshot identity cannot be verified for this machine and role")
        for name in ("config", "data"):
            validate_tree(target / name)
        old_db = target / "data/monitor.sqlite3"
        schema = checked_database(old_db)
        if schema not in (14, 15) or not (target / "program").is_file() or not (target / "service").is_file():
            raise DeploymentError("Expected a complete OneFile snapshot")
        self.validate_assets(old_db, target / "data")
        if self.role == "agent":
            saved_env = target / "config" / self.env.name
            node_line = next((v for v in self.env.read_text().splitlines() if v.startswith("AGENT_NODE_ID=")), None)
            if not node_line or node_line not in saved_env.read_text().splitlines():
                raise DeploymentError("Snapshot belongs to a different Agent identity")
        if shutil.disk_usage(self.backups).free < (2 * validate_tree(self.data) + validate_tree(target) + 1024**3):
            raise DeploymentError("Insufficient space to retain both current and restored data")
        state = self.current_state()
        dest = self.backups / state["id"]
        atomic(self.pending, json.dumps(state))
        try:
            self.system("stop", self.name)
            self.snapshot_for_change(state, dest)
            for name, current in (("config", self.config), ("data", self.data)):
                staging = dest / ("restoring-" + name)
                clone(target / name, staging)
                os.replace(current, dest / ("displaced-" + name))
                os.replace(staging, current)
            replace_file(self.binary, target / "program", 0o755)
            replace_file(self.unit, target / "service", 0o644)
            self.system("daemon-reload")
            self.system("start", self.name)
            self.health(self.current_version())
            if not state["active"]:
                self.system("stop", self.name)
            atomic(dest / "result", json.dumps({"kind": "restore", "current": self.current_version()}))
            self.pending.unlink()
        except BaseException:
            self.recover()
            raise
        print("Restored snapshot; backup of displaced state", dest)

    def migrate_database(self, opts):
        from backend.storage.migrations import migrate_copy
        from backend.storage.capacity import offline_counter
        if not opts.confirm:
            raise DeploymentError("Migration stops capture and creates a full backup. Specify --confirm.")
        state = self.current_state()
        size = self.database_file.stat().st_size
        free = shutil.disk_usage(self.data).free
        needed = validate_tree(self.data) + validate_tree(self.config) + 4 * size + max(1024**3, shutil.disk_usage(self.data).total * .15)
        if free < needed:
            raise DeploymentError(f"Migration needs {int(needed)} free bytes. Available {free}.")
        with closing(self.sqlite(readonly=True)) as db:
            if db.execute("PRAGMA user_version").fetchone()[0] != 14:
                raise DeploymentError("Offline conversion requires schema v14")
        dest = self.backups / state["id"]
        atomic(self.pending, json.dumps(state))
        try:
            print("Stopping service and taking a consistent backup", flush=True)
            self.system("stop", self.name)
            self.snapshot_for_change(state, dest)
            old_db = dest / "data/monitor.sqlite3"
            self.validate_assets(old_db, dest / "data")
            candidate = dest / "compact.sqlite3"
            shutil.copy2(old_db, candidate)
            print("Converting and comparing all packet rows on the isolated copy", flush=True)
            with closing(sqlite3.connect(candidate)) as db:
                db.execute("PRAGMA journal_mode=DELETE")
                db.execute("PRAGMA foreign_keys=ON")
                with candidate.open("rb") as stream:
                    results = migrate_copy(db, change_counter=offline_counter(stream))
            if checked_database(candidate) != 15 or not self.database_file.is_file():
                raise DeploymentError("Candidate integrity check failed")
            self.validate_assets(candidate, self.data)
            info = self.database_file.stat()
            for suffix in ("-wal", "-shm"):
                Path(str(self.database_file) + suffix).unlink(missing_ok=True)
            os.chown(candidate, info.st_uid, info.st_gid)
            candidate.chmod(info.st_mode & 0o777)
            os.replace(candidate, self.database_file)
            fd = os.open(self.data, os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
            self.system("start", self.name)
            self.health(self.current_version())
            if checked_database(self.database_file) != 15:
                raise DeploymentError("Migrated service did not retain schema 15")
            if not state["active"]:
                self.system("stop", self.name)
            atomic(dest / "result", json.dumps({"kind": "migration", "current": self.current_version(), **results}))
            self.pending.unlink()
        except BaseException:
            self.recover()
            raise
        print("Schema v15 ready. L2 pages, independent of SQLite file size:", results["used"])
        print("Backup", dest)

    def verify_link(self):
        linked = self.ready.with_name("linked")
        pid = self.system("show", "-p", "MainPID", "--value", self.name)
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            if linked.is_file() and linked.read_text().strip() == pid:
                return
            time.sleep(.25)
        raise DeploymentError("Agent did not complete the Panel handshake. Run journalctl -u monitor-agent; check registration status in Panel.")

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
            folders = [("config", self.config)]
            if not state.get("config_only"):
                folders.insert(0, ("data", self.data))
            for name, folder in folders:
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
            if (dest / "auth.json").is_file() and state.get("config_only"):
                auth = json.loads((dest / "auth.json").read_text())
                with closing(self.sqlite()) as db, db:
                    db.execute("BEGIN IMMEDIATE")
                    for table, rows in zip(("panel_admin", "panel_sessions"), auth):
                        db.execute("DELETE FROM " + table)
                        db.executemany("INSERT INTO " + table + " VALUES (?,?)", rows)
            files = () if state.get("config_only") else (("program", self.binary, 0o755), ("service", self.unit, 0o644))
            for name, target, mode in files:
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
            if fresh and not opts.password_file:
                raise ValueError("Panel password file required")
            if opts.password_file:
                password = private_text(opts.password_file)
                if not 12 <= len(password) <= 1024 or "\n" in password:
                    raise ValueError("Invalid password length or newline")
                password_path = self.credentials / "admin-password"
                atomic(password_path, password + "\n")
                shutil.chown(password_path, "root", self.name)
                password_path.chmod(0o640)
                changes["PANEL_ADMIN_PASSWORD_FILE"] = str(password_path)
            if opts.panel is not None:
                changes["PANEL_PUBLIC_URL"] = origin(opts.panel) if opts.panel else ""
            if opts.host or opts.port is not None or fresh or not any(v.startswith("MONITOR_LOCAL_PANEL_URL=") for v in values):
                old = dict(line.split("=", 1) for line in values if "=" in line)
                host = listen_host(opts.host or old.get("MONITOR_HOST", "127.0.0.1"))
                port = opts.port if opts.port is not None else int(old.get("MONITOR_PORT", 8765))
                if not 1 <= port <= 65535:
                    raise ValueError("Invalid port")
                try:
                    with listeners(host, port):
                        pass
                except OSError as error:
                    raise DeploymentError(f"Cannot listen on {host}:{port} ({error.strerror})") from None
                changes.update(MONITOR_HOST=host, MONITOR_PORT=str(port))
                loopback = {
                    "127.0.0.1": "127.0.0.1", "0.0.0.0": "127.0.0.1", "::": "[::1]", "::1": "[::1]",
                    "dual": "127.0.0.1", "dual-any": "127.0.0.1",
                }.get(host)
                changes["MONITOR_LOCAL_PANEL_URL"] = f"http://{loopback}:{port}" if loopback else ""
        elif fresh:
            if not opts.enrollment_file or not opts.panel:
                raise ValueError("New agent requires an enrollment file and Panel origin")
            url = origin(opts.panel)
            token = private_text(opts.enrollment_file)
            node_id, agent_token = exchange(url, opts.ca_file, token)
            atomic(self.credentials / "token.env", "AGENT_TOKEN=" + agent_token + "\n")
            changes.update(AGENT_PANEL_URL="ws" + url[4:], AGENT_NODE_ID=node_id)
            if opts.ca_file:
                ca = self.config / "panel-ca.pem"
                replace_file(ca, opts.ca_file, 0o640)
                shutil.chown(ca, "root", self.name)
                changes["NODE_CA_BUNDLE"] = str(ca)
        if self.role == "agent" and not fresh and getattr(opts, "action", None) == "configure":
            url = origin(opts.panel)
            changes["AGENT_PANEL_URL"] = "ws" + url[4:]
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
        atomic(self.config / "binary-build", BUILD_ID + "\n")

    def install(self, opts):
        if self.pending.exists() or self.legacy_pending.exists():
            raise RuntimeError("Recover the interrupted deployment first")
        current = self.current_version()
        if self.role == "agent" and not self.env.exists() and opts.panel and opts.enrollment_file:
            exchange(origin(opts.panel), opts.ca_file)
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
            if Path("/etc/machine-id").is_file():
                atomic(dest / "owner", self.role + "\n" + Path("/etc/machine-id").read_text().strip() + "\n")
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
            if self.role == "agent" and opts.enrollment_file:
                self.verify_link()
            with closing(sqlite3.connect((self.data / "monitor.sqlite3").as_uri() + "?mode=ro", uri=True)) as db:
                old_schema = int((dest / "schema").read_text()) if (dest / "schema").exists() else 0
                expected_schema = max(14, old_schema) if old_schema else 15
                if db.execute("PRAGMA user_version").fetchone()[0] != expected_schema:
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
    parser.add_argument("action", choices=["install", "recover", "preflight", "validate", "configure", "migrate", "backups", "prune", "restore"])
    for flag in ("unit", "password-file", "enrollment-file", "ca-file"):
        parser.add_argument("--" + flag, type=Path)
    parser.add_argument("--host")
    parser.add_argument("--port", type=int)
    parser.add_argument("--panel")
    parser.add_argument("--backup-id")
    parser.add_argument("--keep", type=int, default=3)
    parser.add_argument("--confirm", action="store_true")
    opts = parser.parse_args(sys.argv[2:])
    if opts.keep < 1:
        parser.error("--keep must be at least 1")
    if opts.action == "preflight" and not opts.panel:
        parser.error("--panel is required for enrollment preflight")
    if opts.action == "install" and opts.unit is None:
        parser.error("--unit is required for installation")
    if opts.action == "validate":
        if opts.host:
            listen_host(opts.host)
        if opts.port is not None and not 1 <= opts.port <= 65535:
            raise DeploymentError("Port must be in 1–65535")
        if opts.panel:
            origin(opts.panel)
        if opts.password_file:
            password = private_text(opts.password_file)
            if not 12 <= len(password) <= 1024 or "\n" in password:
                raise DeploymentError("Password must be a single line of 12–1024 characters")
        return
    if opts.action == "preflight":
        exchange(origin(opts.panel), opts.ca_file)
        return
    import fcntl
    lock = Path(f"/run/lock/monitor-{role}-install.lock")
    fd = os.open(lock, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        try:
            inherited = os.fstat(8)
            target = os.fstat(fd)
            same = (inherited.st_dev, inherited.st_ino) == (target.st_dev, target.st_ino)
        except OSError:
            same = False
        try:
            fcntl.flock(8 if same else fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise DeploymentError("Another deployment operation is running") from None
        run_management(role, opts)
    finally:
        os.close(fd)


def run_management(role, opts):
    d = BinaryDeployment(role)
    for path in (d.config, d.data, d.binary, d.unit, d.backups, d.credentials):
        if path.is_symlink():
            raise ValueError("Unexpected symbolic link")
    d.backups.mkdir(mode=0o700, exist_ok=True)
    if not d.private_backups():
        raise ValueError("Unsafe backup directory")
    if opts.action == "recover":
        d.recover()
    elif opts.action == "configure":
        d.configure_installed(opts)
    elif opts.action == "migrate":
        d.migrate_database(opts)
    elif opts.action == "backups":
        print(json.dumps({"free_bytes": shutil.disk_usage(d.backups).free, "backups": d.backup_list()}, indent=2))
    elif opts.action == "prune":
        d.prune_backups(opts)
    elif opts.action == "restore":
        d.restore_snapshot(opts)
    else:
        d.install(opts)
