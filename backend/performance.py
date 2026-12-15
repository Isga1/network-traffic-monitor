"""Bounded, process-local timings with exclusive phase durations."""

import math
import threading
import time
from collections import defaultdict, deque

from .http_utils import utc


class Performance:
    def __init__(self, segment_seconds=10):
        self.segment_seconds = segment_seconds
        self.lock = threading.Lock()
        self.samples = defaultdict(lambda: deque(maxlen=128))
        self.segments = deque(maxlen=128)
        self.counters = defaultdict(int)
        self.slow_operations = deque(maxlen=64)

    def count(self, source, operation, amount=1):
        with self.lock:
            self.counters[f"{source}.{operation}"] += amount

    def _diagnose(self, name, elapsed, job_id=None, sequence=None, context=None):
        if elapsed > self.segment_seconds:
            self.slow_operations.append((job_id, {
                "at": utc(time.time()), "stage": name,
                "scope": "segment" if job_id else "background",
                "job_id": job_id, "thread": threading.current_thread().name,
                "sequence": sequence, "duration_ms": round(elapsed * 1000, 3),
                **(context or {}),
            }))

    def record(self, name, started, **context):
        elapsed = time.monotonic() - started
        with self.lock:
            self.samples[name].append(elapsed)
            self._diagnose(name, elapsed, context=context)

    def segment(self, job_id, phases, packets, byte_count, sequence=None, context=None):
        # capacity_* is a breakdown of capacity, not additional work.
        processing = sum(duration for name, duration in phases.items()
                         if name not in ("receive", "queued", "lock_hold") and not name.startswith("capacity_"))
        with self.lock:
            self.segments.append((job_id, dict(phases), packets, byte_count, processing))
            for name, elapsed in phases.items():
                self._diagnose(name, elapsed, job_id, sequence, context)
            if processing > self.segment_seconds and all(v <= self.segment_seconds for v in phases.values()):
                self._diagnose("processing", processing, job_id, sequence, context)

    def distribution(self, values):
        ordered = sorted(values)
        if not ordered:
            return None
        return {
            "samples": len(values),
            "latest_ms": round(values[-1] * 1000, 3),
            "average_ms": round(sum(values) * 1000 / len(values), 3),
            "p50_ms": round(ordered[math.ceil(len(values) * 0.50) - 1] * 1000, 3),
            "p95_ms": round(ordered[math.ceil(len(values) * 0.95) - 1] * 1000, 3),
            "p99_ms": round(ordered[math.ceil(len(values) * 0.99) - 1] * 1000, 3),
            "max_ms": round(ordered[-1] * 1000, 3),
            "over_period": sum(value > self.segment_seconds for value in values),
        }

    def reclamation(self):
        with self.lock:
            released = self.counters.get("reclaim.released_bytes", 0)
            elapsed = self.counters.get("reclaim.elapsed_seconds", 0)
            retries = self.counters.get("publication.rolled_back", 0)
            attempts = self.counters.get("publication.attempts", 0)
            return {
                "batches": self.counters.get("reclaim.batches", 0),
                "released_bytes": released,
                "bytes_per_second": released / elapsed if elapsed else None,
                "delete_ms": self.distribution(self.samples.get("capacity_reclaim_delete", ())),
                "rollbacks": retries, "attempts": attempts,
                "rollback_ratio": retries / attempts if attempts else None,
            }

    def summary(self, job_id=None):
        with self.lock:
            counters = dict(self.counters)
            background = {name: list(values) for name, values in self.samples.items()}
            segments = [sample for sample in self.segments if sample[0] == job_id]
            slow = [event for owner, event in reversed(self.slow_operations) if owner is None or owner == job_id]
        stages = defaultdict(list)
        for _, phases, _, _, _ in segments:
            for name, duration in phases.items():
                stages[name].append(duration)
        durations = [sample[4] for sample in segments]
        processing = sum(durations)
        return {
            "segments": len(segments),
            "capacity_counters": counters,
            "segment_seconds": self.segment_seconds,
            "processing": self.distribution(durations),
            "slow_operations": slow[:20],
            "stages": {name: self.distribution(values) for name, values in stages.items()},
            "background": {name: self.distribution(values) for name, values in background.items()},
            "packets_per_second": round(sum(sample[2] for sample in segments) / processing, 2) if processing else None,
            "bytes_per_second": round(sum(sample[3] for sample in segments) / processing, 2) if processing else None,
        }
