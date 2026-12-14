"""Frozen entry point. The build fixes the role, independent of argv[0]."""
import os
import sys
from pathlib import Path

from backend import VERSION


def main(role):
    # PyInstaller injects a library directory which must not leak into host tools.
    if getattr(sys, "frozen", False):
        original = os.environ.pop("LD_LIBRARY_PATH_ORIG", None)
        os.environ.pop("LD_LIBRARY_PATH", None)
        if original:
            os.environ["LD_LIBRARY_PATH"] = original
    os.environ["PYINSTALLER_RESET_ENVIRONMENT"] = "1"
    if sys.argv[1:2] == ["--manage"]:
        from scripts.binary_deploy import manage
        manage(role)
        return
    if sys.argv[1:] == ["--version"]:
        print(f"monitor-{role} {VERSION}")
        return
    os.environ["MONITOR_MODE"] = role
    if role == "panel":
        os.environ.pop("MONITOR_RELEASE_DIR", None)
    os.environ["MONITOR_BOOT_PID"] = str(os.getppid())
    os.environ.setdefault("MONITOR_DATA_DIR", f"/var/lib/monitor-{role}")
    if role == "agent":
        os.environ["MONITOR_NO_WEB"] = "1"
    from backend.config import Settings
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
        uvicorn.run(app, host=os.getenv("MONITOR_HOST", "127.0.0.1"),
                    port=int(os.getenv("MONITOR_PORT", "8765" if role == "panel" else "8766")),
                    timeout_graceful_shutdown=330, ws_max_size=33570816)
