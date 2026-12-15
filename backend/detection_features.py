"""Bounded features collected while decoding, before L2 retention decisions."""
import hashlib
import json
import time
import zlib
from collections import defaultdict
from urllib.parse import urlsplit

from .detection_logic import HANDSHAKE_SECONDS

HTTP_FIELDS = ("http.request.uri", "http.response.code", "http.request_in")
MAX_BYTES = 64 * 1024
MAX_DECODED = 768 * 1024
MAX_CAPSULES = 1024
CAPS = {"tcp": 4096, "udp": 1024, "http": 1024, "rates": 4096, "scoped": 2048}


class Features:
    def __init__(self, *, http=True, confirm_timeouts=False):
        self.rows = {kind: [] if kind in ("tcp", "udp", "http") else {} for kind in CAPS}
        self.missing = set() if http else {"http"}
        self.visibility = {"http_requests": 0, "http_responses": 0, "encrypted_web": 0, "tcp_without_flags": 0}
        self.first_second = None
        self.boundary_acks = set()
        self.pending_acks = {}
        self.http_requests = {}
        self.confirm_timeouts = confirm_timeouts

    def append(self, family, row):
        rows = self.rows[family]
        if family in self.missing:
            return
        if len(rows) >= CAPS[family]:
            self.missing.add(family)
            rows.clear()
        else:
            rows.append(row)

    def rate(self, family, key, size):
        rows = self.rows[family]
        if family in self.missing:
            return
        if key not in rows and len(rows) >= CAPS[family]:
            self.missing.add(family)
            rows.clear()
            return
        total = rows.setdefault(key, [0, 0])
        total[0] += 1
        total[1] += size

    def observe(self, packet, fields):
        second = packet.time_seconds
        ep = (packet.source_ip, packet.destination_ip, packet.source_port, packet.destination_port, packet.direction)
        self.rate("rates", (second, packet.direction), packet.frame_length)
        self.rate("scoped", (second, *ep, packet.transport_protocol), packet.frame_length)
        stamp = second + packet.time_nanoseconds / 10**9
        flags = packet.tcp_flags
        if packet.transport_protocol == "TCP":
            if flags is None:
                self.visibility["tcp_without_flags"] += 1
            elif "tcp" not in self.missing and None not in ep[:4]:
                self.observe_tcp(stamp, ep, flags)
        elif packet.transport_protocol == "UDP" and None not in ep[:4]:
            self.append("udp", (stamp, *ep))

        if ":tls:" in f":{packet.protocols}:" or ":quic:" in f":{packet.protocols}:":
            self.visibility["encrypted_web"] += 1
        if "http" in self.missing or None in ep[:4]:
            return
        path = fields.get("http.request.uri", "")
        if path:
            try:
                path = urlsplit(path[:2048]).path or "/"
            except ValueError:
                return
            fingerprint = hashlib.sha256(path.encode()).hexdigest()[:20]
            self.visibility["http_requests"] += 1
            self.append("http", (stamp, *ep, fingerprint, None, stamp))
            if "http" not in self.missing:
                self.http_requests[str(packet.packet_id)] = (stamp, ep)
        code = fields.get("http.response.code", "")
        if code.isascii() and code.isdecimal() and len(code) == 3 and code[0] in "2345":
            self.visibility["http_responses"] += 1
            request = self.http_requests.pop(fields.get("http.request_in"), None)
            if request:
                # Attribute the correlated final response to the request's window.
                request_stamp, origin = request
                self.append("http", (request_stamp, *origin, None, int(code), stamp))

    def observe_tcp(self, stamp, endpoint, flags):
        if self.first_second is None:
            self.first_second = stamp
        source, peer, sport, port, _ = endpoint
        key = (source, peer, sport, port)
        reverse = (peer, source, port, sport)
        if flags & 6:
            self.append("tcp", (stamp, *endpoint, flags))
            if "tcp" in self.missing:
                self.pending_acks.clear()
                self.boundary_acks.clear()
            elif flags & 4:
                self.pending_acks.pop(key, None)
                self.pending_acks.pop(reverse, None)
            else:
                if flags & 16:
                    self.pending_acks[reverse] = stamp + HANDSHAKE_SECONDS
                else:
                    self.pending_acks.pop(key, None)
            return
        if not flags & 16:
            return
        if stamp < self.pending_acks.pop(key, -1):
            self.append("tcp", (stamp, *endpoint, flags))
        elif stamp < self.first_second + HANDSHAKE_SECONDS:
            # The SYN/ACK may have been observed in the preceding segment.
            boundary = (int(stamp), key)
            if boundary not in self.boundary_acks:
                self.append("tcp", (stamp, *endpoint, flags))
                if "tcp" not in self.missing:
                    self.boundary_acks.add(boundary)

    def pack(self):
        rows = {kind: [(*key, *totals) for key, totals in value.items()] if isinstance(value, dict) else value
                for kind, value in self.rows.items()}
        missing = set(self.missing)
        for discard in ("scoped", "http", "udp", "tcp", "rates", None):
            raw = json.dumps({"rows": rows, "missing": sorted(missing), "visibility": self.visibility,
                              "confirm_timeouts": self.confirm_timeouts},
                             ensure_ascii=True, separators=(",", ":")).encode()
            payload = zlib.compress(raw, 1)
            if len(raw) <= MAX_DECODED and len(payload) <= MAX_BYTES:
                return payload
            if discard is not None:
                rows[discard] = []
                missing.add(discard)
        raise ValueError("Detection feature header exceeded its budget")


def for_capture(database, capture_id, *, http=True):
    with database.read() as connection:
        row = connection.execute("""
            SELECT r.unfiltered FROM captures c
            JOIN monitor_segments s ON s.monitor_id=c.monitor_id AND s.sequence=c.segment_index AND s.capture_id=c.id
            JOIN detection_capture_runs r ON r.run_id=s.capture_run_id
            WHERE c.id=?
        """, (capture_id,)).fetchone()
    # Preserve the filter actually used by dumpcap, including segments
    # decoded after a restart with different profile settings.
    return Features(http=http, confirm_timeouts=bool(row and row[0] == 1))


def store_features(connection, capture_id, payload):
    seq = connection.execute("INSERT INTO detection_features(capture_id,created_at,payload) VALUES (?,?,?)",
                             (capture_id, time.time(), payload)).lastrowid
    connection.execute("DELETE FROM detection_features WHERE id<=?", (seq-MAX_CAPSULES,))


def unpack(payload):
    decoder = zlib.decompressobj()
    raw = decoder.decompress(payload, MAX_DECODED + 1)
    if len(raw) > MAX_DECODED or not decoder.eof:
        raise ValueError("Invalid detection feature capsule")
    return json.loads(raw)
