"""Build on the target CPU, using a clean virtual environment."""
import argparse
import hashlib
import json
import os
import re
import shutil
import platform
import subprocess
import sys
from pathlib import Path

root = Path(__file__).resolve().parents[1]
parser = argparse.ArgumentParser()
parser.add_argument("role", choices=("agent", "panel"))
parser.add_argument("--resources", type=Path)
args = parser.parse_args()
arch = {"x86_64": "amd64", "aarch64": "arm64"}[platform.machine()]
work = root / "build" / args.role
work.mkdir(exist_ok=True, parents=True)
build_id = os.getenv("MONITOR_BUILD_ID") or os.getenv("GITHUB_SHA")
if not build_id:
    proc = subprocess.run(["git", "rev-parse", "HEAD"], cwd=root, capture_output=True, text=True) if shutil.which("git") else None
    build_id = proc.stdout.strip() if proc and proc.returncode == 0 else "untracked"
if not re.fullmatch("[0-9a-f]{40}|untracked", build_id):
    raise ValueError("Invalid build identity")
stamp = work / "BUILD_ID"
stamp.write_text(build_id + "\n", encoding="ascii")
entry = work / "entry.py"
entry.write_text(f"from scripts.onefile import main\nmain({args.role!r})\n")
cmd = [sys.executable, "-m", "PyInstaller", "--onefile", "--noconfirm", "--clean",
       "--name", f"monitor-{args.role}-linux-{arch}", "--paths", str(root),
       "--specpath", str(work), "--workpath", str(work / "temp"),
       "--distpath", str(root / "dist"), "--add-data", f"{root / 'VERSION'}:.",
       "--add-data", f"{stamp}:.",
       "--collect-submodules", "uvicorn", "--collect-submodules", "websockets",
       "--collect-all", "python_multipart", "--collect-all", "multipart",
       "--hidden-import", "backend.main", "--hidden-import", "backend.agent_daemon"]
if args.role == "panel":
    cmd += ["--add-data", f"{root / 'frontend/dist'}:frontend/dist"]
    resources = work / "releases"
    resources.mkdir(exist_ok=True)
    if args.resources:
        version = (root / "VERSION").read_text().strip()
        manifest = {}
        for cpu in ("amd64", "arm64"):
            name = f"monitor-agent-linux-{cpu}"
            shutil.copyfile(args.resources / name, resources / name)
            info = json.loads((args.resources / f"agent-build-{cpu}.json").read_text())
            expected = {"role": "agent", "architecture": cpu, "version": version, "build": build_id,
                        "sha256": hashlib.sha256((resources / name).read_bytes()).hexdigest()}
            if info != expected:
                raise ValueError(f"Embedded Agent {cpu} does not match this build")
            manifest[cpu] = info
        (resources / "build-manifest.json").write_text(json.dumps(manifest), encoding="ascii")
        script = (root / "scripts/install-panel.sh").read_text()
        script = script.replace("role=panel\nbound=\n", f"role=agent\nbound={version}\n")
        (resources / "bootstrap-agent.sh").write_text(script)
        cmd += ["--add-data", f"{resources}:artifacts/releases"]
subprocess.run([*cmd, str(entry)], check=True)

if args.role == "agent":
    binary = root / "dist" / f"monitor-agent-linux-{arch}"
    info = {"role": "agent", "architecture": arch, "version": (root / "VERSION").read_text().strip(),
            "build": build_id, "sha256": hashlib.sha256(binary.read_bytes()).hexdigest()}
    (binary.parent / f"agent-build-{arch}.json").write_text(json.dumps(info), encoding="ascii")
