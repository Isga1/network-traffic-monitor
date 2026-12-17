"""Segment-boundary policy for continuous monitor overload."""
import math
import threading
import time

MODES = ("detail", "summary", "lite")
SUMMARY_MODES = MODES[1:]


class AdaptiveCapture:
    def __init__(self, capacity, period, mode="detail", reason=None):
        self.capacity, self.period = capacity, period
        self.mode, self.reason = mode, reason
        self.lock = threading.Lock()
        self.pressure_since = self.healthy_since = None
        self.last_good = None
        self.good_segments = 0
        self.probe_from = None
        self.probe_good = self.failures = 0
        self.retry_at = 0.0
        self.last_switch = time.monotonic()
        self.previous_pending = 0
        self.arrival_period = period
        self.last_arrival = None
        self.last_processing = None
        self.last_bottleneck = None

    def _reset_health(self):
        self.healthy_since = self.last_good = None
        self.good_segments = 0

    def new_epoch(self):
        with self.lock:
            self._reset_health()
            self.pressure_since = self.last_arrival = None
            self.previous_pending = 0
            if self.probe_from:
                self.mode, self.probe_from = self.probe_from, None
                self.reason = "interrupted_probe"

    def arrival(self, now):
        with self.lock:
            if self.last_arrival is not None and now > self.last_arrival:
                self.arrival_period = .75 * self.arrival_period + .25 * min(self.period, now - self.last_arrival)
            self.last_arrival = now

    def _pressure(self, reason, now, severe=False):
        self._reset_health()
        if self.probe_from:
            self.mode, self.probe_from = self.probe_from, None
            self.failures += 1
            self.retry_at = now + min(300, 15 * 2 ** min(self.failures, 5))
        elif self.mode == "detail":
            self.mode = "summary"
        elif self.mode == "summary" and reason in ("decode_throughput", "queue_backlog", "queue_pressure") and (
            now - self.last_switch >= max(2 * self.period, 3) or severe
        ):
            self.mode = "lite"
        else:
            return
        self.last_switch, self.reason = now, reason
        self.pressure_since = None

    def pressure(self, reason, *, severe=False, now=None):
        with self.lock:
            self._pressure(reason, time.monotonic() if now is None else now, severe)

    def choose(self, now, pending, queued_for):
        with self.lock:
            growing = pending > self.previous_pending
            self.previous_pending = pending
            threshold = max(1, math.ceil(.75 * self.capacity))
            busy = pending >= threshold and (growing or queued_for >= self.arrival_period)
            if busy:
                self._reset_health()
                if self.pressure_since is None:
                    self.pressure_since = now
                if queued_for >= self.period or now - self.pressure_since >= self.arrival_period:
                    self._pressure(self.last_bottleneck or "queue_backlog", now)
            else:
                self.pressure_since = None
            if (self.mode != "detail" and self.good_segments >= 3 and now >= self.retry_at
                and now - self.last_good <= max(5, 3 * self.period)
                and now - self.healthy_since >= max(30, 4 * self.period)
                and pending <= max(1, self.capacity // 4)):
                self.probe_from, self.mode = self.mode, "detail"
                self.probe_good = 0
                self.reason = "healthy_probe"
                self._reset_health()
            return self.mode, self.reason

    def finished(self, now, pending, elapsed, phases, ok, *, healthy_resources=True):
        with self.lock:
            self.last_processing = elapsed
            groups = {
                "decode_throughput": phases.get("decode", 0),
                "database_pressure": sum(phases.get(p, 0) for p in ("lock_wait", "lock_hold", "commit", "stage")),
                "metadata_pressure": phases.get("capacity", 0),
            }
            self.last_bottleneck = max(groups, key=groups.get) if max(groups.values()) else None
            fast = elapsed < self.arrival_period * .75
            low_queue = pending <= max(1, self.capacity // 4)
            if ok and healthy_resources and low_queue and fast:
                if self.last_good is None or now - self.last_good > max(5, 3 * self.period):
                    self._reset_health()
                    self.healthy_since = now
                self.last_good = now
                self.good_segments += 1
            else:
                self._reset_health()
            if self.probe_from:
                if not (ok and healthy_resources and low_queue and fast):
                    self._pressure(self.last_bottleneck or "probe_overload", now)
                else:
                    self.probe_good += 1
                    if self.probe_good >= 3:
                        self.probe_from = self.reason = None
                        self.failures = 0

    def status(self):
        with self.lock:
            return dict(mode=self.mode, reason=self.reason, probing=self.probe_from is not None,
                        retry_seconds=round(max(0, self.retry_at-time.monotonic()), 1),
                        observed_arrival_seconds=round(self.arrival_period, 3),
                        latest_processing_seconds=self.last_processing)
