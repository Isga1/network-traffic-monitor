"""Run exact 24 h workspace reads against a running benchmark-capacity.py copy."""

import argparse
import json
import sqlite3
import sys
import time
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from backend.analysis.query import AnalysisCache
from backend.http_utils import APIError, utc
from backend.analysis.workspace import MonitorScope


def query(path):
    # Use a separate cache for each run so we also exercise cold application reads.
    db = SimpleNamespace(analysis_cache=AnalysisCache())
    uri = path.resolve().as_uri() + "?mode=ro"
    deadline = time.monotonic() + 30
    with closing(sqlite3.connect(uri, uri=True)) as c:
        c.row_factory = sqlite3.Row
        c.set_progress_handler(lambda: time.monotonic() >= deadline, 5000)
        c.execute("BEGIN")
        owner = c.execute("""SELECT id FROM monitor_jobs WHERE status='completed'
            AND processed_segments>0 ORDER BY processed_segments DESC LIMIT 1""").fetchone()
        if not owner:
            raise RuntimeError("No historical monitor on the isolated copy")
        end = c.execute("""SELECT MAX(closed_at) FROM monitor_segments
            WHERE monitor_id=? AND status='completed'""", owner).fetchone()[0] + 1
        window = MonitorScope(db, owner[0], utc(end - 86400), utc(end), c)
        result = window.summary()
        return dict(segments=len(window.segments), packets=result["total_packet_count"],
                    flows=result["flow_count"], complete=result["metadata_available"],
                    ms=window.timing.durations)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, required=True, help="Parent of the benchmark result file")
    parser.add_argument("--repeat", type=int, default=1)
    parser.add_argument("--interval", type=float, default=480)
    options = parser.parse_args()
    path, = options.directory.glob("ntm-l2-*/monitor.sqlite3")
    for n in range(options.repeat):
        if n:
            time.sleep(options.interval)
        if not path.exists():
            return
        record = dict(at=time.time())
        started = time.monotonic()
        try:
            record.update(query(path))
        except (sqlite3.Error, APIError) as error:
            record["error"] = getattr(error, "code", getattr(error, "sqlite_errorname", "SQLITE_ERROR"))
        record["elapsed_ms"] = round(1000 * (time.monotonic() - started), 2)
        print(json.dumps(record), flush=True)


if __name__ == "__main__":
    main()
