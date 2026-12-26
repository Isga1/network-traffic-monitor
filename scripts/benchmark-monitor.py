"""Linux benchmark. Run this script with PYTHONPATH set to each source tree."""

import argparse
import json
import resource
import shutil
import statistics
import tempfile
import threading
import time
from contextlib import contextmanager
from pathlib import Path

from backend.config import Settings
from backend.storage.db import Database
from backend.ingest.service import ImportService
from backend.storage.storage import StorageManager


class MeteredDatabase(Database):
    def __init__(self, path):
        super().__init__(path)
        self.statements = 0
        self.lock_seconds = 0
        self.storage_lock = self.timed_lock(self.storage_lock)

    def timed_lock(self, lock):
        class TimedLock:
            local = threading.local()

            def __enter__(inner):
                lock.acquire()
                inner.local.depth = getattr(inner.local, "depth", 0) + 1
                if inner.local.depth == 1:
                    inner.local.start = time.monotonic()

            def __exit__(inner, *_):
                inner.local.depth -= 1
                if not inner.local.depth:
                    self.lock_seconds += time.monotonic() - inner.local.start
                lock.release()

        return TimedLock()

    @contextmanager
    def connect(self):
        with super().connect() as connection:
            connection.set_trace_callback(self.statement)
            yield connection

    def statement(self, _):
        self.statements += 1


def io():
    return {
        key: int(value)
        for key, value in (line.split(":") for line in Path("/proc/self/io").read_text().splitlines())
    }


def measure(database, action, count):
    before = io()
    cpu, sql, locks = time.process_time(), database.statements, database.lock_seconds
    elapsed = []
    for _ in range(count):
        start = time.monotonic()
        action()
        elapsed.append(time.monotonic() - start)
    after = io()
    return {
        "calls": count,
        "median_ms": round(statistics.median(elapsed) * 1000, 3),
        "cpu_ms_total": round((time.process_time() - cpu) * 1000, 3),
        "peak_rss_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
        "sqlite_statements_including_triggers": database.statements - sql,
        "storage_lock_ms_total": round((database.lock_seconds - locks) * 1000, 3),
        "io": {key: after[key] - before[key] for key in before},
    }


def setup(path, count):
    settings = Settings(data_dir=path)
    (path / "captures").mkdir(parents=True)
    database = MeteredDatabase(path / "bench.sqlite3")
    database.initialize()
    closed_at = time.time() - 3600
    with database.connect() as connection:
        connection.execute(
            "INSERT INTO monitor_jobs(id,request_id,parameters,interface,profile,local_ips,source_label,status,created_at)"
            " VALUES ('benchmark','benchmark','{}','lo','all','[]','','completed',?)",
            (closed_at,),
        )
        for index in range(count):
            identifier = f"history-{index}"
            relative = f"captures/{identifier}.pcapng.zst"
            (path / relative).write_bytes(bytes(4096))
            connection.execute("""
                INSERT INTO captures (id,import_id,filename,local_ips,raw_path,file_size,
                    created_at,completed_at,status,monitor_id,segment_index,packet_index_status)
                VALUES (?,?,?,'[]',?,4096,?,?,'completed','benchmark',?,'ready')
            """, (identifier, identifier, relative, relative, closed_at, closed_at, index))
            connection.execute("""
                INSERT INTO storage_assets VALUES (?,?, 'L0', ?,4096,'zstd',NULL,?,?)
            """, (identifier, identifier, relative, closed_at, closed_at + 86400))
            connection.execute("""
                INSERT INTO monitor_segments (id,monitor_id,sequence,capture_id,source_path,status,closed_at)
                VALUES (?,'benchmark',?,?,?,'completed',?)
            """, (identifier, index, identifier, relative, closed_at))
    return settings, database, StorageManager(settings, database)


def storage_benchmark(path, count):
    _, database, storage = setup(path, count)
    try:
        storage.maintain()
        return {
            "segments": count,
            "capacity": measure(database, storage.usage, 21),
            "maintenance": measure(database, storage.maintain, 3),
        }
    finally:
        storage.close()


def parser_benchmark(path, sample):
    settings, database, storage = setup(path, 0)
    imports = ImportService(settings, database)
    identifiers = iter(range(7))
    packets = []
    phases = []

    def parse():
        cid = f"parse-{next(identifiers)}"
        filename = f"captures/{cid}.pcapng"
        shutil.copyfile(sample, path / filename)
        with database.connect() as c:
            c.execute("""
                INSERT INTO captures(id,import_id,filename,local_ips,raw_path,file_size,created_at,status,monitor_id,segment_index)
                VALUES (?,?,?,'[]',?,?,?,'queued','benchmark',?)
            """, (cid, cid, filename, filename, sample.stat().st_size, time.time(), len(packets)))
            c.execute("""
                INSERT INTO monitor_segments(id,monitor_id,sequence,capture_id,source_path,status,closed_at)
                VALUES (?,'benchmark',?,?,?,'queued',?)
            """, (cid, len(packets), cid, filename, time.time()))
        started = time.monotonic()
        phase = {}
        if hasattr(storage, "performance"):
            imports.analyze_saved(cid, filename, [], phase)
        else:
            imports.analyze_saved(cid, filename, [])
        elapsed = time.monotonic() - started
        with database.connect() as c:
            status, count, byte_count = c.execute(
                "SELECT status,total_packet_count,total_byte_count FROM captures WHERE id=?", (cid,)
            ).fetchone()
        assert (status, count, byte_count) == ("completed", 1379, 597372)
        packets.append(count / elapsed)
        phases.append(phase)

    try:
        parse()
        results = measure(database, parse, 6)
        results["median_packets_per_second"] = round(statistics.median(packets[1:]), 1)
        results["median_phases_ms"] = {
            name: round(statistics.median(row[name] for row in phases[1:]) * 1000, 3)
            for name in phases[0]
        }
        return results
    finally:
        imports.close()
        storage.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sample", type=Path)
    parser.add_argument("--work-dir", type=Path, default=Path("/var/tmp"))
    options = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="monitor-bench-", dir=options.work_dir) as work:
        root = Path(work)
        report = {"parser": parser_benchmark(root / "parse", options.sample)}
        report["history"] = [storage_benchmark(root / str(count), count) for count in (100, 1000, 10000)]
        print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
