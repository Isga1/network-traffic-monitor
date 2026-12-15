"""Public immutable downloads; authenticated commands contain only one-use tokens."""

from functools import lru_cache
import hashlib
import ipaddress
import json
import shlex
from pathlib import Path
from urllib.parse import urlsplit

from fastapi import APIRouter
from fastapi.responses import FileResponse

from . import BUILD_ID, VERSION
from .http_utils import APIError

PACKAGES = {arch: f"monitor-agent-{VERSION}-linux-{arch}.tar.gz" for arch in ("amd64", "arm64")}
BINARIES = {arch: f"monitor-agent-linux-{arch}" for arch in PACKAGES}
DOWNLOADS = tuple(name + suffix for name in PACKAGES.values() for suffix in ("", ".sha256"))
FILES = (
    "bootstrap-agent.sh",
    f"monitor-agent-{VERSION}.tar.gz",
    f"monitor-agent-{VERSION}.tar.gz.sha256",
)


def binary_release(root):
    files = [root / f for f in (*BINARIES.values(), FILES[0])]
    manifest = root / "build-manifest.json"
    if manifest.is_file():
        files.append(manifest)
    return _binary_info(root, tuple(path.stat().st_mtime_ns for path in files))


@lru_cache(maxsize=4)
def _binary_info(root, stamps):
    packages = {}
    for arch, name in BINARIES.items():
        with (root / name).open("rb") as stream:
            digest = hashlib.sha256()
            while chunk := stream.read(1024 * 1024):
                digest.update(chunk)
        packages[arch] = dict(package=name, sha256=digest.hexdigest())
    manifest = root / "build-manifest.json"
    if manifest.is_file():
        for cpu, item in json.loads(manifest.read_text()).items():
            if cpu not in packages or item["sha256"] != packages[cpu]["sha256"]:
                raise APIError(503, "RELEASE_MISMATCH", "Agent 构建与校验清单不一致")
            packages[cpu]["build"] = item["build"]
    return dict(architectures=packages, version=VERSION, build=BUILD_ID, format="onefile",
                package=packages["amd64"]["package"], sha256=packages["amd64"]["sha256"], bootstrap_sha256=hashlib.sha256((root / FILES[0]).read_bytes()).hexdigest())


def release_info(settings):
    root = settings.release_dir
    if (root / FILES[0]).is_file() and all((root / name).is_file() for name in BINARIES.values()):
        return binary_release(root)
    if not all((root / name).is_file() for name in FILES):
        raise APIError(
            503,
            "RELEASE_NOT_BUILT",
            "请先运行 scripts/build-agent-release.py 构建安装包",
        )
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
    target = urlsplit(settings.panel_public_url)
    if target.scheme != "https" or not target.hostname or target.hostname.rstrip(".") == "localhost":
        return None
    try:
        if ipaddress.ip_address(target.hostname).is_loopback:
            return None
    except ValueError:
        pass
    return settings.panel_public_url


def install_command(settings, info, enrollment=None, *, uninstall=False, local=False):
    url = settings.panel_local_url if local else remote_origin(settings)
    if local and (not url or info.get("format") != "onefile"):
        raise APIError(422, "LOCAL_PANEL_UNAVAILABLE", "本机命令需要支持回环部署的原生 Panel")
    if not url:
        raise APIError(
            422, "PUBLIC_URL_REQUIRED", "请配置可从 Agent 访问的 PANEL_PUBLIC_URL"
        )
    pin = "" if local else settings.panel_tls_pin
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
    private_file = bool(enrollment and info.get("format") == "onefile")
    if not private_file:
        args += ["--enrollment", enrollment] if enrollment else ["--upgrade"]
    if uninstall:
        args = ["--uninstall"]
    shell = (
        "set -Eeuo pipefail; umask 077; "
        "command -v curl >/dev/null || { echo \'Install curl and ca-certificates first\' >&2; exit 1; }; "
        "W=$(mktemp -d); trap 'rm -rf -- \"$W\"' EXIT; "
        + ('IFS= read -r token; printf "%s" "$token" > "$W/token"; unset token; ' if private_file else "")
        + curl
        + shlex.quote(url + "/api/v1/releases/" + VERSION + "/bootstrap-agent.sh")
        + ' -o "$W/bootstrap.sh"; printf "%s  %s\\n" '
        + shlex.quote(info["bootstrap_sha256"])
        + ' "$W/bootstrap.sh" | sha256sum -c - >/dev/null; '
        + 'bash "$W/bootstrap.sh" '
        + shlex.join(args)
        + (' --enrollment-file "$W/token"' if private_file else "")
    )
    if private_file:
        # Pass the secret on stdin. It is never a sudo argument or a
        # bootstrap process argument. The generated command itself is secret.
        return "printf '%s\\n' " + shlex.quote(enrollment) + " | sudo bash -c " + shlex.quote(shell)
    return "sudo bash -c " + shlex.quote(shell)


def create_release_router(app):
    router = APIRouter(prefix="/api/v1", tags=["Agent 发行版"])
    settings = app.state.settings

    @router.get("/releases/{version}/{filename}")
    def download(version: str, filename: str):
        if version != VERSION or filename not in FILES + DOWNLOADS + tuple(BINARIES.values()) + ("panel-ca.pem",):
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
                else install_command(settings, info, uninstall=True, local=not remote) if remote or local else None),
            "uninstall_data": "默认保留配置与数据，--purge-data 删除两者，独立备份仍保留",
        }

    return router
