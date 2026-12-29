"""Build a deterministic, reviewable release; never include data or credentials."""

import argparse
import gzip
import hashlib
import io
import json
import re
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
VERSION = (ROOT / "VERSION").read_text(encoding="ascii").strip()
if not re.fullmatch(r"[0-9]+[.][0-9]+[.][0-9]+", VERSION):
    raise ValueError("Invalid release version")


ARCHES = ("amd64", "arm64")


def build(destination, panel=False, arch=None):
    if arch and (arch not in ARCHES or panel):
        raise ValueError("Invalid architecture")
    if not panel and not arch:
        for target_arch in ARCHES:
            build(destination, arch=target_arch)
    destination.mkdir(parents=True, exist_ok=True)
    files = {
        str(p.relative_to(ROOT)).replace("\\", "/"): p.read_bytes()
        for p in (ROOT / "backend").rglob("*.py")
        if "__pycache__" not in p.parts
    }
    archive_sources = {
        "scripts/deployment.py": "scripts/deploy/deployment.py",
        "scripts/private_sqlite.py": "scripts/deploy/private_sqlite.py",
        "scripts/install-agent.sh": "scripts/legacy/install-agent.sh",
        "scripts/bootstrap-agent.sh": "scripts/legacy/bootstrap-agent.sh",
        "scripts/uninstall-agent.sh": "scripts/legacy/uninstall-agent.sh",
        "scripts/monitor-agent.service": "scripts/deploy/monitor-agent.service",
        "scripts/monitor.openrc": "scripts/deploy/monitor.openrc",
    }
    files["requirements.txt"] = (ROOT / "requirements.txt").read_bytes().replace(b"\r\n", b"\n")
    for name, source_name in archive_sources.items():
        files[name] = (ROOT / source_name).read_bytes().replace(b"\r\n", b"\n")
    for name, data in files.items():
        if name.endswith(".sh"):
            files[name] = data.replace(b"@VERSION@", VERSION.encode("ascii"))
    files["VERSION"] = (VERSION + "\n").encode()
    role = "panel" if panel else "agent"
    if panel:
        dist = ROOT / "frontend/dist"
        if not (dist / "index.html").is_file():
            raise FileNotFoundError("Run the frontend production build before building Panel")
        for path in sorted(dist.rglob("*")):
            if path.is_file():
                files[path.relative_to(ROOT).as_posix()] = path.read_bytes()
        for name in ("panel.env.example", "monitor-panel.service"):
            files["scripts/" + name] = (ROOT / "scripts/deploy" / name).read_bytes().replace(b"\r\n", b"\n")
        names = ["bootstrap-agent.sh"]
        for suffix in ("", "-linux-amd64", "-linux-arm64"):
            package = f"monitor-agent-{VERSION}{suffix}.tar.gz"
            names.extend((package, package + ".sha256"))
        for name in names:
            files["artifacts/releases/" + name] = (destination / name).read_bytes()
    files["MANIFEST.json"] = (
        json.dumps(
            {
                "version": VERSION,
                "role": role,
                "architecture": arch or "any",
                "sha256": {
                    name: hashlib.sha256(data).hexdigest()
                    for name, data in sorted(files.items())
                },
            },
            indent=2,
            sort_keys=True,
        ).encode()
        + b"\n"
    )
    suffix = f"-linux-{arch}" if arch else ""
    target = destination / f"monitor-{role}-{VERSION}{suffix}.tar.gz"
    with target.open("wb") as raw, gzip.GzipFile(
        fileobj=raw, mode="wb", mtime=0, filename=""
    ) as compressed, tarfile.open(fileobj=compressed, mode="w") as archive:
        for name, data in sorted(files.items()):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mtime = 0
            info.mode = 0o755 if name.endswith(".sh") else 0o644
            archive.addfile(info, io.BytesIO(data))
    digest = hashlib.sha256(target.read_bytes()).hexdigest()
    (destination / (target.name + ".sha256")).write_text(
        f"{digest}  {target.name}\n", encoding="ascii"
    )
    (destination / "install.sh").write_bytes(files["scripts/install-agent.sh"])
    (destination / "bootstrap-agent.sh").write_bytes(
        files["scripts/bootstrap-agent.sh"]
    )
    print(json.dumps({"package": str(target), "sha256": digest, "version": VERSION}))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, default=ROOT / "artifacts/releases")
    parser.add_argument("--with-panel", action="store_true")
    args = parser.parse_args()
    build(args.output)
    if args.with_panel:
        build(args.output, panel=True)
