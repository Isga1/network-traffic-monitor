"""GitHub OneFile releases and compatibility with historical source installers."""

import hashlib
import ipaddress
import shlex
import sys
from pathlib import Path
from urllib.parse import urlsplit

from fastapi import APIRouter
from fastapi.responses import FileResponse

from .. import BUILD_ID, VERSION
from ..http_utils import APIError
from ..client_http import user_agent

PACKAGES = {arch: f"monitor-agent-{VERSION}-linux-{arch}.tar.gz" for arch in ("amd64", "arm64")}
REPOSITORY = "Isga1/network-traffic-monitor"
RELEASE_BASE = f"https://github.com/{REPOSITORY}/releases"
SOURCE_BASE = f"https://raw.githubusercontent.com/{REPOSITORY}/v{VERSION}/scripts"
BINARIES = {arch: f"monitor-agent-linux-{arch}" for arch in PACKAGES}
DOWNLOADS = tuple(name + suffix for name in PACKAGES.values() for suffix in ("", ".sha256"))
FILES = (
    "bootstrap-agent.sh",
    f"monitor-agent-{VERSION}.tar.gz",
    f"monitor-agent-{VERSION}.tar.gz.sha256",
)


def legacy_release(settings):
    return not getattr(sys, "frozen", False) and all((settings.release_dir / name).is_file() for name in FILES)


def release_info(settings):
    if not legacy_release(settings):
        return {
            "architectures": {
                arch: {"package": name, "url": f"{RELEASE_BASE}/download/v{VERSION}/{name}"}
                for arch, name in BINARIES.items()
            },
            "version": VERSION,
            "build": BUILD_ID,
            "format": "onefile",
            "source": "github",
            "release_url": f"{RELEASE_BASE}/tag/v{VERSION}",
        }
    root = settings.release_dir
    packages = {}
    for arch, name in PACKAGES.items():
        if (root / name).is_file():
            packages[arch] = {"package": name, "sha256": hashlib.sha256((root / name).read_bytes()).hexdigest()}
    return {
        "architectures": packages,
        "version": VERSION,
        "package": FILES[1],
        "sha256": hashlib.sha256((root / FILES[1]).read_bytes()).hexdigest(),
        "bootstrap_sha256": hashlib.sha256((root / FILES[0]).read_bytes()).hexdigest(),
    }


def remote_origin(settings):
    address = settings.panel_agent_url or settings.panel_public_url
    target = urlsplit(address)
    if target.scheme != "https" or not target.hostname or target.hostname.rstrip(".") == "localhost":
        return None
    try:
        if ipaddress.ip_address(target.hostname).is_loopback:
            return None
    except ValueError:
        pass
    return address


def github_command(enrollment=None, *, url=None, pin=None):
    script = "install.sh" if enrollment else "update.sh"
    args = ["--role", "agent", "--version", VERSION, "--yes"]
    if enrollment:
        args += ["--panel", url]
        if pin:
            args += ["--pin", pin]
    shell = (
        "set -Eeuo pipefail; umask 077; "
        "W=$(mktemp -d); trap 'rm -rf -- \"$W\"' EXIT; "
        + ('IFS= read -r token; printf "%s" "$token" > "$W/token"; unset token; ' if enrollment else "")
        + "curl -q --user-agent " + shlex.quote(user_agent("Installer")) + " --proto '=https' --proto-redir '=https' -fsSL --retry 3 --connect-timeout 15 --max-time 120 "
        + shlex.quote(f"{SOURCE_BASE}/{script}")
        + ' -o "$W/entry.sh" || { gh api --hostname github.com -H "Accept: application/vnd.github.raw+json" '
        + shlex.quote(f"repos/{REPOSITORY}/contents/scripts/{script}?ref=v{VERSION}")
        + ' > "$W/entry.sh" || { echo "GitHub access failed. For a private repository, authenticate gh for sudo or use the tagged source and a local package." >&2; exit 1; }; }; '
        + 'bash "$W/entry.sh" '
        + shlex.join(args)
        + (' --enrollment-file "$W/token"' if enrollment else "")
    )
    if enrollment:
        return "printf '%s\\n' " + shlex.quote(enrollment) + " | sudo bash -c " + shlex.quote(shell)
    return "sudo bash -c " + shlex.quote(shell)


def install_command(settings, info, enrollment=None, *, uninstall=False, local=False):
    if info.get("source") == "github":
        if uninstall:
            return "sudo monitorctl --role agent uninstall"
        if not enrollment:
            return github_command()
    url = settings.panel_local_url if local else remote_origin(settings)
    if local and (not url or info.get("format") != "onefile"):
        raise APIError(422, "LOCAL_PANEL_UNAVAILABLE", "本机命令需要支持回环部署的原生 Panel")
    if not url:
        raise APIError(
            422, "PUBLIC_URL_REQUIRED", "请配置可从 Agent 访问的 PANEL_PUBLIC_URL"
        )
    pin = settings.panel_tls_pin if not local and url == settings.panel_public_url else ""
    if info.get("source") == "github":
        return github_command(enrollment, url=url, pin=pin)
    curl = "curl --retry 3 --fail --silent --show-error --connect-timeout 15 --max-time 120 "
    if local:
        curl += "--noproxy '*' "
    if pin:
        curl += "--insecure --pinnedpubkey " + shlex.quote(pin) + " "
    args = ["--panel", url, "--sha256", info["sha256"]]
    for arch, package in info.get("architectures", {}).items():
        args += [f"--{arch}-sha256", package["sha256"]]
    if pin:
        args += ["--pin", pin]
    args += ["--enrollment", enrollment] if enrollment else ["--upgrade"]
    if uninstall:
        args = ["--uninstall"]
    shell = (
        "set -Eeuo pipefail; umask 077; "
        "command -v curl >/dev/null || { echo \'Install curl and ca-certificates first\' >&2; exit 1; }; "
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
        if version != VERSION or (
            filename != "panel-ca.pem" and (filename not in FILES + DOWNLOADS or not legacy_release(settings))
        ):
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
        local = bool(settings.panel_local_url and info.get("format") == "onefile")
        remote = bool(remote_origin(settings))
        return {
            **info, "local_available": local, "remote_available": remote,
            "update_command": install_command(settings, info) if remote else None,
            "local_update_command": install_command(settings, info, local=True) if local else None,
            "uninstall_command": ("sudo /opt/monitor-agent/uninstall-agent.sh" if info.get("format") != "onefile"
                else install_command(settings, info, uninstall=True, local=not remote)),
            "uninstall_data": "默认保留配置与数据，--purge-data 删除两者，独立备份仍保留",
        }

    return router
