"""Process-level health and runtime capability endpoints."""

import os

from fastapi import APIRouter

from . import BUILD_ID, VERSION
from .core.analyzer import check_tshark
from .http_utils import APIError
from .monitor.capture import capture_interfaces, dumpcap_health


def create_system_router(app):
    settings = app.state.settings
    router = APIRouter(prefix="/api/v1", tags=["系统"])

    if settings.mode == "panel":
        @router.get("/runtime")
        def runtime_status():
            import platform
            import sqlite3
            from dataclasses import replace
            from .config import find_dumpcap, find_tshark

            detected = replace(settings, tshark_path=find_tshark(), dumpcap_path=find_dumpcap())
            shark = check_tshark(detected.tshark_path)
            os_info = {}
            try:
                os_info = platform.freedesktop_os_release()
            except OSError:
                pass
            distro = os_info.get("ID", "")
            command = None
            if distro in ("ubuntu", "debian"):
                command = "sudo apt-get update && sudo apt-get install tshark"
            elif distro in ("rocky", "almalinux", "alinux", "fedora"):
                command = "sudo dnf install wireshark-cli"
            elif distro == "alpine":
                command = "apk add tshark"
            return dict(version=VERSION, build=BUILD_ID, architecture=platform.machine(), sqlite=sqlite3.sqlite_version,
                        system=os_info.get("PRETTY_NAME", platform.system()), tshark=shark,
                        dumpcap=dumpcap_health(detected), data_dir=str(settings.data_dir),
                        writable=settings.data_dir.is_dir() and os.access(settings.data_dir, os.W_OK | os.X_OK),
                        install_command=command, restart_required=shark["available"] and (
                            not app.state.tshark["available"] or detected.tshark_path != settings.tshark_path))

    @router.get("/health")
    def health():
        tool = app.state.tshark
        capture_ready, capture_error = False, None
        if settings.mode == "agent":
            try:
                capture_ready = (
                    tool["available"]
                    and app.state.dumpcap["available"]
                    and bool(capture_interfaces(settings))
                )
            except APIError as error:
                capture_error = error.message
        return {
            "mode": settings.mode,
            "status": "ok" if tool["available"] else "degraded",
            "analysis_ready": tool["available"],
            "capture_ready": capture_ready,
            "capture_error": capture_error,
            "dumpcap": app.state.dumpcap if settings.mode == "agent" else None,
            "tshark": tool,
            "limits": {
                "max_upload_bytes": settings.max_upload_bytes,
                "raw_quota_bytes": settings.raw_quota_bytes,
                "raw_retention_days": app.state.storage.policy().truncated_days,
                "capture_max_seconds": settings.capture_max_seconds,
                "capture_max_bytes": settings.capture_max_bytes,
            },
        }

    return router
