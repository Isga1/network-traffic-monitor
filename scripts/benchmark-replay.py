"""Compare fresh TShark processes and the existing detail LRU. No packet contents logged."""
import json
import shutil
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from backend.config import Settings
from backend.core.dissection import PacketDissector


def measure(call):
    start = time.perf_counter()
    call()
    return round((time.perf_counter()-start)*1000, 3)


if __name__ == "__main__":
    path = Path("document/testdata/tcp-baseline.pcapng")
    exe = Settings().tshark_path
    decoder = PacketDissector(exe, 10)
    command = [exe, "-n", "-r", str(path), "-T", "fields", "-e", "frame.cap_len"]
    sizes = list(map(int,subprocess.check_output(command).splitlines()))
    report = {"frames":len(sizes), "bytes":path.stat().st_size, "sharkd":bool(shutil.which("sharkd"))}
    for i in [1,len(sizes)]:
        cmd = [*command, "-Y", f"frame.number == {i}"]
        report[i] = {}
        for key,action in (
            ("filter", lambda:subprocess.check_output(cmd)),
            ("bounded", lambda:subprocess.check_output([*cmd, "-c", str(i)])),
            ("tree", lambda:decoder.protocol_tree(path,i)),
            ("bytes", lambda:decoder.raw_bytes(path,i,sizes[i-1])),
        ):
            report[i][key] = [measure(action) for _ in range(5)]
    print(json.dumps(report,indent=2))
