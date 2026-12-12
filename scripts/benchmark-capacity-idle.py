"""Exercise the real Agent lifespan on a private database backup under Linux."""

import argparse
import json
import os
import sqlite3
import sys
import tempfile
import time
from contextlib import closing
from pathlib import Path
from uuid import uuid4

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from backend.config import Settings
from backend.main import create_app


def copy_history(source, directory):
    """Copy only the database. Never resolve live pcap paths or run old jobs."""
    target = directory / "monitor.sqlite3"
    if target.exists():
        raise FileExistsError(target)
    with closing(sqlite3.connect(source.resolve().as_uri() + "?mode=ro", uri=True)) as src, \
            closing(sqlite3.connect(target)) as dst:
        src.execute("BEGIN")
        src.backup(dst, pages=2048)
        src.rollback()
        with dst:
            dst.execute("DELETE FROM agent_credentials")
            dst.execute("UPDATE monitor_jobs SET recovery_policy='{}'")
            dst.execute("UPDATE captures SET raw_path=NULL,raw_layer=NULL WHERE raw_path IS NOT NULL")
            for table in ("storage_assets", "storage_operations", "storage_reservations", "capture_removals"):
                dst.execute(f"DELETE FROM {table}")
            dst.execute("UPDATE storage_ledger SET assets=0,reservations=0,untracked=0")


def sample():
    def fields(path):
        return list(map(int, Path(path).read_text().splitlines()[0].split()[1:9]))

    threads = {}
    for task in Path("/proc/self/task").iterdir():
        try:
            io = dict(line.split(": ") for line in (task / "io").read_text().splitlines())
            threads[task.name] = [(task / "comm").read_text().strip(), int(io["read_bytes"])]
        except FileNotFoundError:
            pass
    return dict(at=time.time(), cpu=fields("/proc/stat"), load=os.getloadavg(),
                disk=list(map(int, Path("/sys/block/vda/stat").read_text().split())), threads=threads)


def run(directory, seconds):
    token = uuid4().hex
    settings = Settings(mode="agent", agent_token=token, web_enabled=False, data_dir=directory)
    app = create_app(settings)
    calls = []
    with TestClient(app, headers={"Authorization": "Bearer " + token}) as client:
        storage = app.state.storage

        def status():
            start = time.monotonic()
            result = client.get("/api/v1/storage").raise_for_status().json()
            calls.append(round((time.monotonic() - start) * 1000, 3))
            return {k: result[k] for k in ("capacity", "usage")}

        status()
        storage.capacity_task.result()
        if storage.maintenance_task:
            storage.maintenance_task.result()
        start = status()
        before = storage.performance.summary()
        samples = [sample()]
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            time.sleep(min(1, max(0, deadline - time.monotonic())))
            samples.append(sample())
        for _ in range(20):
            end = status()
        storage.capacity_task.result()
        after = storage.performance.summary()
        return dict(before=before, after=after, samples=samples, start=start, end=end, storage_ms=calls)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("--seconds", type=int, default=305)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=args.output.parent) as folder:
        copy_history(args.source, Path(folder))
        report = run(Path(folder), args.seconds)
        with args.output.open("x") as out:
            json.dump(report, out)
