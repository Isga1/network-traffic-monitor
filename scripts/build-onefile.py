"""Build on the target CPU, using a clean virtual environment."""
import argparse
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
entry = work / "entry.py"
entry.write_text(f"from scripts.onefile import main\nmain({args.role!r})\n")
cmd = [sys.executable, "-m", "PyInstaller", "--onefile", "--noconfirm", "--clean",
       "--name", f"monitor-{args.role}-linux-{arch}", "--paths", str(root),
       "--specpath", str(work), "--workpath", str(work / "temp"),
       "--distpath", str(root / "dist"), "--add-data", f"{root / 'VERSION'}:.",
       "--collect-submodules", "uvicorn", "--collect-submodules", "websockets",
       "--collect-all", "python_multipart", "--collect-all", "multipart",
       "--hidden-import", "backend.main", "--hidden-import", "backend.agent_daemon"]
if args.role == "panel":
    cmd += ["--add-data", f"{root / 'frontend/dist'}:frontend/dist"]
    resources = work / "releases"
    resources.mkdir(exist_ok=True)
    if args.resources:
        import shutil
        version = (root / "VERSION").read_text().strip()
        for cpu in ("amd64", "arm64"):
            name = f"monitor-agent-linux-{cpu}"
            shutil.copyfile(args.resources / name, resources / name)
        script = (root / "scripts/install-panel.sh").read_text()
        script = script.replace("role=panel\nbound=\n", f"role=agent\nbound={version}\n")
        (resources / "bootstrap-agent.sh").write_text(script)
        cmd += ["--add-data", f"{resources}:artifacts/releases"]
subprocess.run([*cmd, str(entry)], check=True)
