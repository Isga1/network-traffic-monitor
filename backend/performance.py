"""Bounded, process-local timings with exclusive phase durations."""

import math
import threading
import time
from collections import defaultdict, deque


class Performance:
    def __init__(self):
        self.lock = threading.Lock()
        self.samples = defaultdict(lambda: deque(maxlen=128))
        self.segments = deque(maxlen=128)

    def record(self, name, started):
        with self.lock:
            self.samples[name].append(time.monotonic() - started)

    def segment(self, job_id, phases, packets, byte_count):
        with self.lock:
            self.segments.append((job_id, dict(phases), packets, byte_count))

    @staticmethod
    def distribution(values):
        ordered = sorted(values)
        if not ordered:
            return None
        return {
            "samples": len(values),
            "latest_ms": round(values[-1] * 1000, 3),
            "average_ms": round(sum(values) * 1000 / len(values), 3),
            "p95_ms": round(ordered[math.ceil(len(values) * 0.95) - 1] * 1000, 3),
        }

    def summary(self, job_id=None):
        with self.lock:
            background = {name: list(values) for name, values in self.samples.items()}
            segments = [sample for sample in self.segments if sample[0] == job_id]
        stages = defaultdict(list)
        for _, phases, _, _ in segments:
            for name, duration in phases.items():
                stages[name].append(duration)
        processing = sum(
            sum(duration for name, duration in phases.items() if name not in ("receive", "queued"))
            for _, phases, _, _ in segments
        )
        return {
            "segments": len(segments),
            "stages": {name: self.distribution(values) for name, values in stages.items()},
            "background": {name: self.distribution(values) for name, values in background.items()},
            "packets_per_second": round(sum(sample[2] for sample in segments) / processing, 2) if processing else None,
            "bytes_per_second": round(sum(sample[3] for sample in segments) / processing, 2) if processing else None,
        }
