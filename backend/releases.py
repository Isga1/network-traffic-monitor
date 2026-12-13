"""Public immutable downloads; authenticated commands contain only one-use tokens."""

import hashlib
import json
import shlex
from pathlib import Path
from urllib.parse import urlsplit

from fastapi import APIRouter
from fastapi.responses import FileResponse

from . import VERSION
from .http_utils import APIError

FILES = (
    "bootstrap-agent.sh",
    f"monitor-agent-{VERSION}.tar.gz",
    f"monitor-agent-{VERSION}.tar.gz.sha256",
)


def release_info(settings):
    root = settings.release_dir
    if not all((root / name).is_file() for name in FILES):
        raise APIError(
            503,
            "RELEASE_NOT_BUILT",
            "请先运行 scripts/build-agent-release.py 构建安装包",
        )
    return {
        "version": VERSION,
        "package": FILES[1],
        "sha256": hashlib.sha256((root / FILES[1]).read_bytes()).hexdigest(),
        "bootstrap_sha256": hashlib.sha256((root / FILES[0]).read_bytes()).hexdigest(),
    }


def install_command(settings, info, enrollment=None):
    url = settings.panel_public_url
    if not url:
        raise APIError(
            422, "PUBLIC_URL_REQUIRED", "请配置可从 Agent 访问的 PANEL_PUBLIC_URL"
        )
    pin = settings.panel_tls_pin
    curl = "curl --fail --silent --show-error --connect-timeout 15 --max-time 120 "
    if pin:
        curl += "--insecure --pinnedpubkey " + shlex.quote(pin) + " "
    args = ["--panel", url, "--sha256", info["sha256"]]
    if pin:
        args += ["--pin", pin]
    args += ["--enrollment", enrollment] if enrollment else ["--upgrade"]
    shell = (
        "set -Eeuo pipefail; umask 077; "
        "command -v curl >/dev/null || { apt-get update -qq; apt-get install -y -qq curl ca-certificates; }; "
        "W=$(mktemp -d); trap 'rm -rf -- \"$W\"' EXIT; "
        + curl
        + shlex.quote(url + "/api/v1/releases/" + VERSION + "/bootstrap-agent.sh")
        + ' -o "$W/bootstrap.sh"; printf "%s  %s\\n" '
        + shlex.quote(info["bootstrap_sha256"])
        + ' "$W/bootstrap.sh" | sha256sum -c - >/dev/null; '
        + 'bash "$W/bootstrap.sh" '
        + shlex.join(args)
    )
    return "sudo bash -c " + shlex.quote(shell)


def create_release_router(app):
    router = APIRouter(prefix="/api/v1", tags=["Agent 发行版"])
    settings = app.state.settings

    @router.get("/releases/{version}/{filename}")
    def download(version: str, filename: str):
        if version != VERSION or filename not in FILES + ("panel-ca.pem",):
            raise APIError(404, "RELEASE_NOT_FOUND", "未找到发行文件")
        path = (
            Path(settings.panel_tls_cert)
            if filename == "panel-ca.pem" and settings.panel_tls_cert
            else settings.release_dir / filename
        )
        if (
            filename == "panel-ca.pem"
            and not settings.panel_tls_cert
            or not path.is_file()
        ):
            raise APIError(404, "RELEASE_NOT_FOUND", "未找到发行文件")
        return FileResponse(
            path,
            filename=filename,
            headers={
                "Cache-Control": (
                    "no-store" if filename == "panel-ca.pem" else "public, max-age=3600"
                )
            },
        )

    @router.get("/agent-release")
    def release():
        info = release_info(settings)
        return {
            **info,
            "update_command": install_command(settings, info),
            "uninstall_command": "sudo /opt/monitor-agent/uninstall-agent.sh",
            "uninstall_data": "默认保留 /var/lib/monitor-agent；加 --purge-data 同时删除本机采集数据",
        }

    return router
