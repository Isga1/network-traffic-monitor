"""Bounded, database-independent Linux interface counter history."""
import logging
import threading
import time
from collections import deque
from pathlib import Path

from ..http_utils import utc

logger = logging.getLogger(__name__)
SAMPLE_SECONDS = 5
MAX_INTERFACES = 32
SHORT_POINTS = 720
MINUTE_POINTS = 1440


def linux_counters(allowed):
    result = {}
    for line in Path("/proc/net/dev").read_text(encoding="utf-8", errors="surrogateescape").splitlines()[2:]:
        name, sep, values = line.rpartition(":")
        name = name.strip()
        if not sep or not name or "/" in name or name in (".", "..") or (allowed and name not in allowed):
            continue
        fields = values.split()
        if len(fields) != 16 or len(result) >= MAX_INTERFACES:
            continue
        try:
            index = Path("/sys/class/net", name, "ifindex").read_text(encoding="ascii").strip()
            # Receive packets/bytes, then transmit packets/bytes.
            result[name] = (index, tuple(int(fields[i]) for i in (1, 0, 9, 8)))
        except (OSError, ValueError):
            continue
    return result


class InterfaceCounters:
    def __init__(self, allowed, *, read=linux_counters):
        self.allowed = set(allowed or ())
        self.read = read
        self.lock = threading.Lock()
        self.stop = threading.Event()
        self.previous = {}
        self.samples = {}
        self.minutes = {}
        self.last_sample = None
        self.revision = 0
        self.error = "starting"
        self.thread = threading.Thread(target=self.run, name="interface-counters", daemon=True)

    def run(self):
        while not self.stop.is_set():
            try:
                self.sample(time.time(), self.read(self.allowed))
            except FileNotFoundError:
                with self.lock:
                    self.error = "unsupported_platform"
                    self.previous.clear()
                return
            except (OSError, UnicodeError):
                with self.lock:
                    self.error = "counter_read_failed"
                    self.previous.clear()
                logger.debug("Interface counters are unavailable", exc_info=True)
            self.stop.wait(SAMPLE_SECONDS)

    def sample(self, now, current):
        with self.lock:
            self.revision += 1
            self.error = None
            if self.last_sample is not None and now <= self.last_sample:
                self.previous.clear()
                for history in (self.samples, self.minutes):
                    for spans in history.values():
                        while spans and spans[-1][1] > now:
                            spans.pop()
            self.last_sample = now
            for name, (index, counters) in current.items():
                old = self.previous.get(name)
                if not old:
                    continue
                start, old_index, values = old
                if not 0 < now - start <= SAMPLE_SECONDS * 2 or old_index != index:
                    continue
                delta = tuple(a - b for a, b in zip(counters, values))
                if min(delta) < 0:
                    continue
                if name not in self.samples:
                    if len(self.samples) >= MAX_INTERFACES:
                        oldest = min(self.samples, key=lambda key: self.samples[key][-1][1] if self.samples[key] else 0)
                        del self.samples[oldest], self.minutes[oldest]
                    self.samples[name] = deque(maxlen=SHORT_POINTS)
                    self.minutes[name] = deque(maxlen=MINUTE_POINTS)
                self.samples[name].append((start, now, delta))
                minutes = self.minutes[name]
                # Keep whole measured deltas in their end minute. Record actual bounds
                # and don't merge across reset/missing periods.
                if minutes and minutes[-1][1] == start and int(minutes[-1][1] // 60) == int(now // 60):
                    first, _, totals = minutes.pop()
                    minutes.append((first, now, tuple(a + b for a, b in zip(totals, delta))))
                else:
                    minutes.append((start, now, delta))
            self.previous = {name: (now, id_, counts) for name, (id_, counts) in current.items()}

    def describe(self, interface):
        with self.lock:
            return dict(source="interface_counters", revision=self.revision,
                        available=bool(self.samples.get(interface)), reason=self.error or
                        (None if interface in self.previous else "interface_unavailable"))

    def window(self, interface, *, start=None, end=None, interval=5, limit=300):
        with self.lock:
            history = self.minutes if interval >= 60 else self.samples
            entries = list(history.get(interface, ()))
            reason = self.error or (None if interface in self.previous else "interface_unavailable")
            revision = self.revision
        rows = [(a, b, counts) for a, b, counts in entries
                if (start is None or a >= start) and (end is None or b <= end)][-limit:]
        items = []
        previous = None
        for a, b, (rx_packets, rx_bytes, tx_packets, tx_bytes) in rows:
            items.append(dict(bucket_start=utc(a), coverage_end=utc(b), duration_seconds=b-a,
                              packet_count=rx_packets+tx_packets, byte_count=rx_bytes+tx_bytes,
                              rx_packets=rx_packets, rx_bytes=rx_bytes, tx_packets=tx_packets, tx_bytes=tx_bytes,
                              source="interface_counters", state="observed" if rx_packets + tx_packets else "zero", connect_prev=previous == a))
            previous = b
        return dict(interface=interface, source="interface_counters", semantics="unfiltered_interface_rx_tx",
                    available=bool(entries), reason=reason, revision=revision, items=items,
                    coverage_start=items[0]["bucket_start"] if items else None,
                    coverage_end=items[-1]["coverage_end"] if items else None,
                    interval_seconds=60 if interval >= 60 else SAMPLE_SECONDS)

    def close(self):
        self.stop.set()
        if self.thread.is_alive():
            self.thread.join()
