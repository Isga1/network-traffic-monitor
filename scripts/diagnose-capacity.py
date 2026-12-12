"""Read-only Linux disk and Python stack sampler for the continuous capture investigation.

Run locally on an Agent host using Python 3.14. The report contains no packet
contents, SQL parameter values, command lines, environment or frame locals.
"""

import argparse
import gzip
import json
import os
import re
import sqlite3
import struct
import subprocess
import tempfile
import time
from pathlib import Path

import _remote_debugging


def read(path):
    return Path(path).read_text().strip()


def io_counts(path):
    return {name: int(value) for name, value in
            (line.split(":") for line in read(path / "io").splitlines())}


def process_counts():
    counts = {}
    for proc in Path("/proc").glob("[0-9]*"):
        try:
            counts[proc.name] = {"name": read(proc / "comm"), **io_counts(proc)}
        except (OSError, ValueError):
            continue
    return counts


def process_delta(first, last):
    rows = []
    for pid in first.keys() & last.keys():
        if first[pid]["name"] != last[pid]["name"]:
            continue
        delta = {k: last[pid][k] - first[pid][k] for k in first[pid] if k != "name"}
        rows.append(dict(pid=int(pid), name=first[pid]["name"], **delta))
    return sorted(rows, key=lambda row: row["read_bytes"], reverse=True)[:20]


def stacks(unwinder):
    result = {}
    try:
        for thread in unwinder.get_stack_trace():
            frames = [
                f"{os.path.basename(frame.filename)}:{frame.lineno} {frame.funcname}"
                for frame in thread.frame_info if "/backend/" in frame.filename
            ]
            if frames:
                result[thread.thread_id] = frames
    except (OSError, RuntimeError, ValueError, MemoryError):
        pass
    return result


def spy_stacks(executable, pid):
    """Fallback for frames which exceed the Python 3.14 unwinder's size limit."""
    result = {}
    try:
        data = subprocess.run(
            [executable, "dump", "--nonblocking", "-p", str(pid)],
            capture_output=True, text=True, timeout=1, check=True,
        )
    except (subprocess.SubprocessError, OSError):
        return result
    tid = None
    for line in data.stdout.splitlines():
        if thread := re.match(r"Thread (\d+)\b", line):
            tid = int(thread[1])
        elif tid and (frame := re.search(r"(\S+) \((?:.*?/)?backend/([^/()]+)\)", line)):
            result.setdefault(tid, []).append(f"{frame[2]} {frame[1]}")
    return result


def sample_thread(task, frames):
    stat = read(task / "stat").rsplit(")", 1)[1].split()
    row = dict(tid=int(task.name), name=read(task / "comm"), state=stat[0],
               ticks=int(stat[11]) + int(stat[12]), io=io_counts(task))
    if row["state"] == "D":
        row["wchan"] = read(task / "wchan")
    if row["tid"] in frames:
        row["stack"] = frames[row["tid"]]
    # x86-64 pread64: FD, buffer, length, byte offset. No buffer contents.
    call = read(task / "syscall").split()
    if call and call[0] == "17":
        try:
            path = os.readlink(task / "fd" / str(int(call[1], 0)))
            if path.startswith("/var/lib/monitor-"):
                row["pread"] = [path, int(call[3], 0), int(call[4], 0)]
        except OSError:
            pass
    return row


def system_sample(disk):
    return {
        "ticks": list(map(int, read("/proc/stat").splitlines()[0].split()[1:9])),
        "disk": list(map(int, read(f"/sys/block/{disk}/stat").split())),
        "load": read("/proc/loadavg"),
        "mem_kib": {line.split(":")[0]: int(line.split()[1]) for line in read("/proc/meminfo").splitlines()
                    if line.split(":")[0] in ("Cached", "MemAvailable", "Active(file)", "Inactive(file)", "Dirty")},
    }


def db_files(db):
    files = {}
    for suffix in ("", "-wal", "-shm"):
        try:
            path = Path(str(db) + suffix)
            files[suffix or "main"] = path.stat().st_size
            if suffix == "-shm":
                with path.open("rb") as stream:
                    header = stream.read(100)
                if len(header) == 100 and header[:48] == header[48:96]:
                    files["mxFrame"] = struct.unpack_from("<I", header, 16)[0]
                    files["nBackfill"] = struct.unpack_from("<I", header, 96)[0]
        except OSError:
            pass
    return files


def job_sample(path):
    db = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=.05)
    try:
        db.row_factory = sqlite3.Row
        row = db.execute("""SELECT id,status,queue_pauses,pause_reason,processed_segments,
            failed_segments,lost_segments,latest_closed_at,latest_analyzed_at,epoch_started_at
            FROM monitor_jobs ORDER BY created_at DESC LIMIT 1""").fetchone()
        if row:
            pending = db.execute("""SELECT sequence,status,closed_at,id FROM monitor_segments
                WHERE monitor_id=? AND status IN ('transferring','queued','analyzing')
                ORDER BY sequence LIMIT 12""", (row["id"],))
            return dict(row, pending=[dict(item) for item in pending])
    except sqlite3.Error as error:
        return {"error": str(error)}
    finally:
        db.close()


def dumpcap_pids():
    pids = []
    for path in Path("/proc").glob("[0-9]*/comm"):
        try:
            if read(path) == "dumpcap":
                pids.append(int(path.parent.name))
        except OSError:
            continue
    return pids


def sample(args):
    services = {}
    for unit in ("monitor-agent", "monitor-panel"):
        pid = int(subprocess.check_output(["systemctl", "show", unit, "-p", "MainPID", "--value"]))
        if pid:
            services[unit] = pid
    profilers = {key: _remote_debugging.RemoteUnwinder(pid, all_threads=True) for key, pid in services.items()}
    pids = ",".join(map(str, services.values()))
    commands = [
        ["iostat", "-xz", "-y", "1", str(args.seconds)],
        ["vmstat", "-w", "1", str(args.seconds + 1)],
        ["pidstat", "-d", "-t", "-p", pids, "1", str(args.seconds)],
        ["pidstat", "-u", "-r", "-t", "-p", pids, "1", str(args.seconds)],
    ]
    # Stream sysstat output to tmpfs so blocked pipes cannot skew the runs.
    logs = []
    for cmd in commands:
        file = tempfile.TemporaryFile(mode="w+", dir=args.output.parent, encoding="utf-8", errors="replace")
        proc = subprocess.Popen(cmd, stdout=file, stderr=subprocess.STDOUT, env={**os.environ, "LC_ALL": "C"})
        logs.append((cmd, proc, file))
    db = Path("/var/lib/monitor-agent/monitor.sqlite3")
    first = process_counts()
    start = time.monotonic()
    result = {"services": services, "started": time.time(), "hz": os.sysconf("SC_CLK_TCK"), "samples": [], "logs": {}}
    for index in range(args.seconds * args.hz + 1):
        time.sleep(max(0, start + index / args.hz - time.monotonic()))
        item = {"t": round(time.monotonic() - start, 4), "threads": []}
        for key, pid in services.items():
            frames = stacks(profilers[key])
            if args.spy and key == "monitor-agent":
                frames.update(spy_stacks(args.spy, pid))
            for task in Path(f"/proc/{pid}/task").glob("[0-9]*"):
                try:
                    item["threads"].append(dict(unit=key, **sample_thread(task, frames)))
                except (OSError, IndexError, ValueError):
                    continue
        if index % args.hz == 0:
            item["system"] = system_sample(args.disk)
            item["files"] = db_files(db)
            if args.job and "monitor-agent" in services:
                item["job"] = job_sample(db)
                item["dumpcap"] = dumpcap_pids()
                item["locks"] = [line for line in read("/proc/locks").splitlines()
                                 if f" {services['monitor-agent']} " in line]
                if args.live:
                    with args.live.open("a", encoding="utf-8") as stream:
                        json.dump({k: v for k, v in item.items() if k != "threads"} |
                                  {"stacks": {t["name"]: t["stack"] for t in item["threads"]
                                              if t.get("stack")}}, stream)
                        stream.write("\n")
        result["samples"].append(item)
    result["top_processes"] = process_delta(first, process_counts())
    result["ended"] = time.time()
    for cmd, proc, file in logs:
        proc.wait(timeout=20)
        file.seek(0)
        result["logs"][" ".join(cmd)] = file.read()
        file.close()
    with gzip.open(args.output, "wt", encoding="utf-8") as stream:
        json.dump(result, stream, ensure_ascii=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seconds", type=int, default=45)
    parser.add_argument("--hz", type=int, default=5)
    parser.add_argument("--disk", default="vda")
    parser.add_argument("--job", action="store_true")
    parser.add_argument("--live", type=Path, help="also stream 1 Hz job samples as JSONL with --job")
    parser.add_argument("--spy", type=Path, help="absolute path to an optional py-spy executable")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.seconds <= 0 or args.hz <= 0:
        parser.error("seconds and hz must be positive")
    if args.live and (not args.job or args.live.resolve() == args.output.resolve()):
        parser.error("--live requires --job and a separate output file")
    sample(args)
