"""Frozen entry point. The build fixes the role, independent of argv[0]."""
import os
import sqlite3
import subprocess
import sys
from pathlib import Path

from backend import BUILD_ID, VERSION


def main(role):
    # PyInstaller injects a library directory which must not leak into host tools.
    if getattr(sys, "frozen", False):
        original = os.environ.pop("LD_LIBRARY_PATH_ORIG", None)
        os.environ.pop("LD_LIBRARY_PATH", None)
        if original:
            os.environ["LD_LIBRARY_PATH"] = original
    os.environ["PYINSTALLER_RESET_ENVIRONMENT"] = "1"
    if sys.argv[1:2] == ["--manage"]:
        from scripts.deploy.binary_deploy import manage
        try:
            manage(role)
        except (ValueError, OSError, RuntimeError, subprocess.CalledProcessError,
                sqlite3.Error) as error:
            from scripts.deploy.binary_deploy import DeploymentError
            # Child command errors may contain credential arguments. Use only
            # the explicit diagnostics and a class name for other failures.
            detail = str(error) if isinstance(error, (DeploymentError, ValueError)) else type(error).__name__
            print(f"Deployment failed ({detail}). Check systemd service logs.", file=sys.stderr)
            raise SystemExit(1) from None
        return
    if sys.argv[1:] == ["--build-info"]:
        import json
        import platform

        print(json.dumps({"role": role, "version": VERSION, "build": BUILD_ID,
                          "architecture": {"x86_64": "amd64", "aarch64": "arm64"}.get(platform.machine(), platform.machine())}))
        return
    if sys.argv[1:] == ["--version"]:
        print(f"monitor-{role} {VERSION}")
        return
    os.environ["MONITOR_MODE"] = role
    if role == "panel":
        os.environ.pop("MONITOR_RELEASE_DIR", None)
    os.environ["MONITOR_BOOT_PID"] = str(os.getppid())
    os.environ.setdefault("MONITOR_DATA_DIR", f"/var/lib/monitor-{role}")
    if role == "panel":
        for kind in ("country", "asn"):
            os.environ.setdefault("GEOIP_" + kind.upper() + "_DB",
                                  str(Path(os.environ["MONITOR_DATA_DIR"]) / "geoip" / (kind + ".mmdb")))
        if sys.argv[1:2] == ["--geoip"]:
            import argparse
            from backend.geo.update import download, install, update, MAX_DATASET_BYTES

            parser = argparse.ArgumentParser()
            parser.add_argument("kind", choices=["country", "asn"])
            group = parser.add_mutually_exclusive_group()
            group.add_argument("--import-file", type=Path)
            group.add_argument("--mirror")
            parser.add_argument("--sha256")
            args = parser.parse_args(sys.argv[2:])
            target = os.environ["GEOIP_" + args.kind.upper() + "_DB"]
            try:
                if args.import_file:
                    with args.import_file.open("rb") as source:
                        payload = source.read(MAX_DATASET_BYTES + 1)
                    print(install(args.kind, target, payload, sha256=args.sha256))
                elif args.mirror:
                    import re
                    if not args.mirror.startswith("https://") or not re.fullmatch("[0-9a-fA-F]{64}", args.sha256 or ""):
                        raise ValueError("Mirrors need HTTPS and an independently trusted unpacked SHA-256")
                    print(install(args.kind, target, download(args.mirror, MAX_DATASET_BYTES), sha256=args.sha256))
                else:
                    print(update(args.kind, target))
            except Exception as error:
                print(f"GeoIP update failed ({type(error).__name__}). Check source, checksum, file and permissions.", file=sys.stderr)
                raise SystemExit(1) from None
            return
    if role == "agent":
        os.environ["MONITOR_NO_WEB"] = "1"
    from backend.config import Settings
    os.environ.setdefault("MONITOR_NEW_DB_SCHEMA", "15")
    settings = Settings()
    if settings.data_dir.is_relative_to(Path(sys._MEIPASS)):
        raise SystemExit("Persistent data must be outside the extraction directory")
    if role == "agent" and settings.agent_panel_url and settings.agent_node_id:
        from backend.agent_daemon import run
        import asyncio
        asyncio.run(run(settings))
    else:
        from backend.main import app
        import uvicorn
        host = os.getenv("MONITOR_HOST", "127.0.0.1")
        port = int(os.getenv("MONITOR_PORT", "8765" if role == "panel" else "8766"))
        config = uvicorn.Config(app, host=host, port=port, timeout_graceful_shutdown=330, ws_max_size=33570816)
        from backend.listeners import DUAL_STACK, listeners

        server = uvicorn.Server(config)
        if host in DUAL_STACK:
            with listeners(host, port) as sockets:
                server.run(sockets=sockets)
        else:
            server.run()
