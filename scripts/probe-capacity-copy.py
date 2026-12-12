"""Measure SQLite progress callbacks on a quiescent backup, never a live DB."""

import argparse
import json
import sqlite3
import sys
import time
from contextlib import closing, nullcontext
from pathlib import Path
from types import SimpleNamespace


def io():
    return {k: int(v) for k, v in
            (line.split(":") for line in Path("/proc/self/io").read_text().splitlines())}


def measure(op, call, conn, interval=5000, timeout=30):
    before, cpu, start = io(), time.process_time(), time.monotonic()
    ticks = []

    def callback():
        ticks.append(time.monotonic() - start)
        return int(ticks[-1] >= timeout)

    result = {"operation": op, "interval": interval, "timeout": timeout}
    conn.set_progress_handler(callback, interval)
    try:
        result["value"] = call()
    except sqlite3.OperationalError as exc:
        result["error"] = str(exc)
    finally:
        conn.set_progress_handler(None, 0)
    elapsed = time.monotonic() - start
    result.update(seconds=elapsed, cpu=time.process_time() - cpu, callbacks=len(ticks),
                  max_delay=max(b - a for a, b in zip([0] + ticks, ticks + [elapsed])),
                  io={k: v - before[k] for k, v in io().items()})
    return result


def run(path):
    from backend.history import history_response
    from backend.storage_capacity import (
        AGGREGATE_TABLES, METADATA_TABLES, active_page_bytes, table_bytes, table_size_query,
    )

    if path.name != "copy.sqlite" or Path(str(path) + "-wal").exists():
        raise ValueError("Use a completed, standalone SQLite backup named copy.sqlite")
    report = {"started": time.time(), "sqlite": sqlite3.sqlite_version, "tests": []}
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro&immutable=1", uri=True)) as conn:
        conn.row_factory = sqlite3.Row
        conn.execute("BEGIN")
        report["plan"] = [list(row) for row in conn.execute(
            "EXPLAIN QUERY PLAN " + table_size_query(METADATA_TABLES), METADATA_TABLES)]
        tests = report["tests"]
        tests.append(measure("page_count", lambda: active_page_bytes(conn), conn))
        db = SimpleNamespace(read=lambda: nullcontext(conn))
        tests.append(measure("history_page", lambda: history_response(
            db, 20, 0, None, "desc").headers["server-timing"], conn))
        tests.append(measure("l2", lambda: table_bytes(conn), conn))
        tests.append(measure("l3", lambda: table_bytes(conn, AGGREGATE_TABLES), conn))
        tests.append(measure("one_tree", lambda: conn.execute(
            "SELECT pgsize FROM dbstat('main',1) WHERE name='packets'").fetchone()[0],
            conn, interval=1, timeout=.01))
    report["ended"] = time.time()
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("backup", type=Path)
    parser.add_argument("--source", type=Path, default=Path(__file__).resolve().parents[1])
    args = parser.parse_args()
    sys.path.insert(0, str(args.source.resolve()))
    print(json.dumps(run(args.backup.resolve())))
