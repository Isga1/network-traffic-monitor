"""File lifecycle evidence and bounded, retention-aware traffic windows.

Packet times describe traffic, never the coverage of an idle capture file.
"""

import bisect
import ctypes
import json
import math
import os
import re
import sqlite3
import struct
import threading
import time
from contextlib import nullcontext
from pathlib import Path
from uuid import uuid4

from ..http_utils import APIError, utc
from ..packets.api import packet_boundary
from ..storage.sqlite_writer import busy
from ..traffic_counts import TRAFFIC_SUMS, direction_counts, filtered_totals


def birthtime(path):
    """Creation time survives rename; POSIX ctime is deliberately not used."""
    stat = path.stat()
    if hasattr(stat, "st_birthtime"):
        return stat.st_birthtime
    if os.name == "nt":
        return stat.st_ctime  # Python 3.10: Windows file creation time.
    try:
        call = ctypes.CDLL(None, use_errno=True).statx
        call.argtypes = [
            ctypes.c_int,
            ctypes.c_char_p,
            ctypes.c_int,
            ctypes.c_uint,
            ctypes.c_void_p,
        ]
        call.restype = ctypes.c_int
        buffer = ctypes.create_string_buffer(256)
        if (
            call(-100, os.fsencode(path), 0x100, 0x800, buffer) == 0
            and struct.unpack_from("=I", buffer)[0] & 0x800
        ):
            seconds, nanos = struct.unpack_from("=qI", buffer, 80)
            return seconds + nanos / 1e9
    except (AttributeError, OSError):
        pass
    return None


class CoverageBusy(RuntimeError):
    """No heartbeat could be recorded within the capture safety budget."""


class CoverageRecorder:
    """One record per file, never per idle second; independent of parser latency."""

    def __init__(self, database, monitor_id, root, prefix, run_id, launched_at, *, unfiltered=None):
        self.db, self.monitor_id, self.root = database, monitor_id, root
        self.prefix, self.run_id, self.launched_at = prefix, run_id, launched_at
        self.lock = threading.RLock()
        self.current = None
        self.seen = set()
        self.notified = set()
        self.last_tick = 0
        self.busy_since = None
        self.busy_count = 0
        period = database.storage.settings.monitor_segment_seconds if hasattr(database, "storage") else 10
        self.heartbeat = min(3, max(1, period / 3))
        self.busy_budget = min(5, max(1, period / 2))
        self.finished = False
        with self.db.connect() as c:
            c.execute(
                "INSERT INTO monitor_capture_runs VALUES (?,?,NULL,NULL,?,'running')",
                (run_id, monitor_id, launched_at),
            )
            if unfiltered is not None:
                c.execute("INSERT INTO detection_capture_runs VALUES (?,?)", (run_id, unfiltered))

    def poll(self, *, heartbeat=True):
        with self.lock:
            if self.finished:
                return
            now = time.time()
            paths = list(self.root.glob(self.prefix + "_*.pcapng"))

            def order(path):
                match = re.search(r"_(\d+)_\d{14}\.pcapng$", path.name)
                return int(match[1]) if match else 0

            for path in sorted(paths, key=order):
                if path.name in self.seen:
                    continue
                relative = path.relative_to(self.root.parents[1]).as_posix()
                with self.db.connect() as c:
                    existing = c.execute(
                        "SELECT id FROM monitor_segments WHERE monitor_id=? AND source_path=?",
                        (self.monitor_id, relative),
                    ).fetchone()
                if existing:
                    self.seen.add(path.name)
                    continue
                try:
                    created = birthtime(path)
                except FileNotFoundError:
                    continue
                native = created is not None and self.launched_at <= created <= now
                started = created if native else now
                source = "file_birthtime" if native else "file_observed"
                with self.db.connect(write_timeout=self.busy_budget) as c:
                    c.execute("BEGIN IMMEDIATE")
                    if self.current:
                        previous_id, previous_start, _ = self.current
                        if started < previous_start:
                            source = "clock_uncertain"
                            c.execute(
                                "UPDATE monitor_segments SET coverage_source='clock_uncertain' WHERE capture_run_id=?",
                                (self.run_id,),
                            )
                        else:
                            c.execute(
                                "UPDATE monitor_segments SET coverage_end=? WHERE id=?",
                                (started, previous_id),
                            )
                    else:
                        # Only the first observed file is evidence of a restart.
                        c.execute("""UPDATE monitor_events SET ended_at=MAX(started_at,?)
                            WHERE monitor_id=? AND kind='gap' AND ended_at IS NULL""",
                                  (started, self.monitor_id))
                    sequence = c.execute(
                        "SELECT COALESCE(MAX(sequence),0)+1 FROM monitor_segments WHERE monitor_id=?",
                        (self.monitor_id,),
                    ).fetchone()[0]
                    identifier = str(uuid4())
                    c.execute(
                        """INSERT INTO monitor_segments (id,monitor_id,sequence,source_path,status,closed_at,capture_run_id,
                                                         coverage_start,coverage_source,local_ips,local_ip_status)
                           SELECT ?,id,?,?,'writing',?,?,?,?,local_ips,local_ip_status FROM monitor_jobs WHERE id=?""",
                        (identifier, sequence, relative, now, self.run_id, started, source, self.monitor_id),
                    )
                    c.execute(
                        "UPDATE monitor_capture_runs SET started_at=COALESCE(started_at,?),observed_until=? WHERE id=?",
                        (started, now, self.run_id),
                    )
                self.current = (identifier, started, path.name)
                self.seen.add(path.name)
                self.last_tick = now
                self.busy_since = None
            # A ring has bounded paths. Do not retain every filename for an
            # indefinitely running capture in Python memory.
            self.seen.intersection_update(
                {p.name for p in paths} | ({self.current[2]} if self.current else set())
            )
            self.notified.intersection_update(self.seen)
            if heartbeat and self.current and now - self.last_tick >= self.heartbeat:
                try:
                    with self.db.connect(write_timeout=.05) as c:
                        c.execute(
                            "UPDATE monitor_capture_runs SET observed_until=? WHERE id=?",
                            (now, self.run_id),
                        )
                except sqlite3.OperationalError as error:
                    if not busy(error):
                        raise
                    self.busy_count += 1
                    if self.busy_since is None:
                        self.busy_since = time.monotonic()
                    if time.monotonic() - self.busy_since >= self.busy_budget:
                        raise CoverageBusy() from error
                    # Leave observed_until unchanged and retry on the next poll.
                    return
                self.busy_since = None
                self.last_tick = now

    def closed(self, path):
        with self.lock:
            self.poll(heartbeat=False)
            relative = path.relative_to(self.root.parents[1]).as_posix()
            with self.db.connect() as c:
                c.execute(
                    "UPDATE monitor_segments SET closed_at=? WHERE monitor_id=? AND source_path=?",
                    (time.time(), self.monitor_id, relative),
                )
            self.notified.add(path.name)

    def finish(self, confirmed, ended_at=None):
        with self.lock:
            if self.finished:
                return
            self.poll(heartbeat=False)
            ended = time.time() if ended_at is None else ended_at
            with self.db.connect() as c:
                if self.current:
                    identifier, started, name = self.current
                    if confirmed and name in self.notified and ended >= started:
                        c.execute(
                            "UPDATE monitor_segments SET coverage_end=? WHERE id=?",
                            (ended, identifier),
                        )
                    else:
                        c.execute(
                            "UPDATE monitor_segments SET coverage_source='unconfirmed' WHERE id=?",
                            (identifier,),
                        )
                    ended = max(ended, started)
                c.execute(
                    "UPDATE monitor_capture_runs SET ended_at=?,observed_until=?,status='ended' WHERE id=?",
                    (ended, ended, self.run_id),
                )
            self.finished = True


def merge_ranges(ranges):
    result = []
    for low, high in sorted(ranges):
        if high <= low:
            continue
        if result and low <= result[-1][1]:
            result[-1] = (result[-1][0], max(result[-1][1], high))
        else:
            result.append((low, high))
    return result


def contains(ranges, starts, low, high):
    i = bisect.bisect_right(starts, low) - 1
    return i >= 0 and ranges[i][1] >= high


def intersects(ranges, low, high):
    i = bisect.bisect_left(ranges, (high,)) - 1
    return i >= 0 and ranges[i][1] > low


def traffic_window(
    database,
    job_id,
    start=None,
    end=None,
    interval=1,
    direction=None,
    limit=3600,
    offset=0,
    latest=False,
    now=None,
    connection=None,
    job=None,
    timing=None,
):
    if interval not in (1, 60, 3600) or direction not in (
        None,
        "inbound",
        "outbound",
        "unknown",
    ):
        raise APIError(422, "INVALID_PARAMETER", "粒度或方向无效")
    now = time.time() if now is None else now
    low_pair, high_pair = packet_boundary(start), packet_boundary(end)
    low = low_pair[0] + low_pair[1] / 1e9 if low_pair else None
    high = high_pair[0] + high_pair[1] / 1e9 if high_pair else None
    if low_pair is not None and high_pair is not None and low_pair >= high_pair:
        raise APIError(422, "INVALID_TIME_RANGE", "开始时间必须早于结束时间")
    measure = timing.measure if timing else lambda _: nullcontext()
    with (nullcontext(connection) if connection is not None else database.read()) as c:
        with measure("segments"):
            if job is None:
                job = c.execute("SELECT * FROM monitor_jobs WHERE id=?", (str(job_id),)).fetchone()
            if not job:
                raise APIError(404, "MONITOR_NOT_FOUND", "未找到持续任务")
            policy_row = c.execute("SELECT configuration FROM storage_policy WHERE id=1").fetchone()
            policy = json.loads(policy_row[0]) if policy_row else {}
            days = policy.get(
                {1: "seconds_days", 60: "minutes_days", 3600: "hours_days"}[interval],
                {1: 7, 60: 30, 3600: 365}[interval],
            )
            cutoff = now - days * 86400
            runs = c.execute(
                "SELECT * FROM monitor_capture_runs WHERE monitor_id=? AND started_at IS NOT NULL ORDER BY started_at",
                (str(job_id),),
            ).fetchall()
        # A legacy capture contains observations, but no evidence about its idle
        # seconds. Keep its measured points without inventing capture coverage.
        if not runs:
            where = "b.monitor_id=? AND b.interval_seconds=? AND s.closed_at>=?"
            args = [str(job_id), interval, cutoff]
            if direction:
                where += " AND b.direction=?"
                args.append(direction)
            for bound, op in ((low, ">="), (high, "<")):
                if bound is not None:
                    where += f" AND b.bucket_start{op}?"
                    args.append(bound)
            sql = (
                " FROM monitor_buckets b JOIN monitor_segments s ON s.id=b.segment_id WHERE "
                + where
                + " GROUP BY b.bucket_start"
            )
            with measure("aggregate"):
                c.execute(
                    "CREATE TEMP TABLE legacy_traffic AS "
                    f"SELECT b.bucket_start,{TRAFFIC_SUMS}" + sql,
                    args,
                )
            with measure("count"):
                total = c.execute("SELECT COUNT(*) FROM legacy_traffic").fetchone()[0]
            if latest:
                offset = max(0, total - limit)
            with measure("sort"):
                rows = c.execute(
                    "SELECT * FROM legacy_traffic ORDER BY bucket_start LIMIT ? OFFSET ?", (limit, offset)
                ).fetchall()
            return {
                "items": [
                    {
                        **dict(r),
                        "bucket_start": utc(r["bucket_start"]),
                        "state": "observed_partial",
                        "reason": "legacy_coverage_unknown",
                        "connect_prev": False,
                    }
                    for r in rows
                ],
                "total": total,
                "limit": limit,
                "offset": offset,
                "interval_seconds": interval,
                "direction": direction,
                "coverage_start": utc(low),
                "coverage_end": utc(high),
                "semantics": "confirmed_capture_coverage",
                "legacy_coverage": True,
            }
        with measure("segments"):
            legacy = c.execute(
                "SELECT MIN(start_time),MAX(end_time),COUNT(*) FROM monitor_segments WHERE monitor_id=? AND coverage_start IS NULL AND status='completed'",
                (str(job_id),),
            ).fetchone()
        first = min(
            [r["started_at"] for r in runs]
            + ([legacy[0]] if legacy[0] is not None else [])
        )
        if legacy[2]:
            first = min(first, job["started_at"] or job["created_at"])
        running = job["status"] in (
            "queued",
            "running",
            "paused",
            "interrupted",
            "stopping",
        )
        last = (
            now
            if running
            else max(
                [r["ended_at"] or r["observed_until"] for r in runs]
                + ([legacy[1] + 1e-6] if legacy[1] is not None else [])
            )
        )
        low = max(first, low) if low is not None else first
        high = min(last, high) if high is not None else last
        origin = math.floor(low / interval) * interval
        with measure("count"):
            total = max(0, math.ceil((high - origin) / interval)) if high > low else 0
        if latest:
            offset = max(0, total - limit)
        page_start = origin + offset * interval
        page_end = min(high, page_start + limit * interval)
        with measure("segments"):
            segments = c.execute("""
                WITH candidates AS (
                    SELECT id FROM monitor_segments WHERE monitor_id=? AND coverage_end>? AND coverage_start<?
                    UNION ALL
                    SELECT id FROM monitor_segments WHERE monitor_id=? AND coverage_end IS NULL
                        AND coverage_start IS NOT NULL AND coverage_start<?
                    UNION ALL
                    SELECT id FROM monitor_segments WHERE monitor_id=? AND coverage_start IS NULL
                        AND start_time<? AND end_time>=?
                )
                SELECT s.coverage_start,s.coverage_end,s.coverage_source,s.start_time,s.end_time,s.status,s.capture_run_id,s.analysis_mode,
                       (m.segment_id IS NOT NULL AND s.closed_at>=?) AS retained
                FROM candidates x JOIN monitor_segments s ON s.id=x.id
                LEFT JOIN monitor_statistics m ON m.segment_id=s.id AND m.interval_seconds=?
            """, (str(job_id), page_start, page_end, str(job_id), page_end, str(job_id), page_end, page_start, cutoff, interval)).fetchall()
        sql = "b.monitor_id=? AND b.interval_seconds=? AND b.bucket_start>=? AND b.bucket_start<? AND s.closed_at>=?"
        args = [str(job_id), interval, page_start, page_end, cutoff]
        with measure("aggregate"):
            rows = c.execute(
                f"SELECT b.bucket_start,{TRAFFIC_SUMS} FROM monitor_buckets b JOIN monitor_segments s ON s.id=b.segment_id WHERE "
                + sql
                + " GROUP BY b.bucket_start",
                args,
            ).fetchall()
    with measure("coverage"):
        return traffic_points(rows, runs, segments, low, high, interval, direction, limit, offset, total, page_start, page_end, now)


def traffic_points(rows, runs, segments, low, high, interval, direction, limit, offset, total, page_start, page_end, now):
    counts = {r["bucket_start"]: r for r in rows}
    run_map = {r["id"]: r for r in runs}
    evidence = {"good": [], "pending": [], "expired": [], "unavailable": []}
    legacy_buckets = set()
    mode_ranges = {}
    for s in segments:
        a = s["coverage_start"]
        b = s["coverage_end"]
        if a is None or s["coverage_source"] != "file_birthtime":
            if s["start_time"] is not None and s["end_time"] is not None:
                evidence["unavailable"].append((s["start_time"], s["end_time"] + 1e-6))
                if s["coverage_start"] is None:
                    legacy_buckets.update(
                        range(
                            int(
                                max(
                                    page_start,
                                    math.floor(s["start_time"] / interval) * interval,
                                )
                            ),
                            int(
                                min(
                                    page_end,
                                    math.floor(s["end_time"] / interval) * interval
                                    + interval,
                                )
                            ),
                            interval,
                        )
                    )
            elif a is not None:
                r = run_map.get(s["capture_run_id"])
                evidence["unavailable"].append(
                    (a, b or (r["ended_at"] or r["observed_until"] if r else now))
                )
            continue
        if b is None:
            r = run_map.get(s["capture_run_id"])
            b = (r["ended_at"] or now) if r else now
            kind = "unavailable" if s["status"] == "failed" else "pending"
        elif s["status"] == "completed":
            kind = "good" if s["retained"] else "expired"
        elif s["status"] in (
            "writing",
            "queued",
            "transferring",
            "analyzing",
            "parsing",
        ):
            kind = "pending"
        else:
            kind = "unavailable"
        evidence[kind].append((a, b))
        if kind == "good":
            mode = (s["analysis_mode"] if "analysis_mode" in s.keys() else None) or "detail"
            mode_ranges.setdefault(mode, []).append((a, b))
    mode_ranges = {mode: merge_ranges(ranges) for mode, ranges in mode_ranges.items()}
    evidence = {k: merge_ranges(v) for k, v in evidence.items()}
    good = evidence["good"]
    good_starts = [a for a, _ in good]
    run_ranges = merge_ranges((r["started_at"], r["ended_at"] or now) for r in runs)
    run_starts = [a for a, _ in run_ranges]
    gaps = []
    for i, r in enumerate(runs):
        until = runs[i + 1]["started_at"] if i + 1 < len(runs) else high
        if (
            r["ended_at"] is not None
            and r["status"] == "ended"
            and until > r["ended_at"]
        ):
            gaps.append((r["ended_at"], until))
    gaps = merge_ranges(gaps)
    items = []
    for bucket in range(
        int(page_start),
        int(page_start) + max(0, min(limit, total - offset)) * interval,
        interval,
    ):
        a, b = max(low, bucket), min(high, bucket + interval)
        row = counts.get(bucket)
        packets, size = filtered_totals(row, direction)
        if contains(good, good_starts, a, b):
            state = "observed" if packets else "zero"
            reason = None
            item = {"packet_count": packets, "byte_count": size}
        else:
            if intersects(gaps, a, b):
                state, reason = "gap", "capture_interrupted"
            elif intersects(evidence["expired"], a, b):
                state, reason = "expired", "statistics_retention"
            elif intersects(evidence["pending"], a, b):
                state, reason = "pending", "segment_not_published"
            else:
                state, reason = "unavailable", "capture_coverage_unconfirmed"
            item = {
                "packet_count": None,
                "byte_count": None,
                "partial_packet_count": packets,
                "partial_byte_count": size,
            }
            if bucket in legacy_buckets and packets:
                state, reason = "observed_partial", "legacy_coverage_unknown"
                item = {"packet_count": packets, "byte_count": size}
        sources = [mode for mode, bounds in mode_ranges.items() if intersects(bounds, a, b)]
        items.append(
            {
                **item,
                **direction_counts(
                    row if item["packet_count"] is not None else None,
                    direction, complete=state in ("observed", "zero"),
                ),
                "capture_modes": sources,
                "bucket_start": utc(bucket),
                "state": state,
                "reason": reason,
                "connect_prev": bool(
                    items
                    and state in ("zero", "observed")
                    and items[-1]["state"] in ("zero", "observed")
                ),
            }
        )
    return {
        "items": items,
        "total": total,
        "limit": limit,
        "offset": offset,
        "interval_seconds": interval,
        "direction": direction,
        "coverage_start": utc(low),
        "coverage_end": utc(high),
        "semantics": "confirmed_capture_coverage",
        "legacy_coverage": False,
    }
