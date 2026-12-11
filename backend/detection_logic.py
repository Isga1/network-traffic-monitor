"""Fixed UTC windows and TCP attempt evidence from captured packet metadata."""

from collections import defaultdict
from dataclasses import dataclass


HANDSHAKE_SECONDS = 3


@dataclass
class Attempt:
    key: tuple
    started: float
    answered: bool = False
    outcome: str = "unobserved"


def covers(ranges, start, end):
    return any(low <= start and end <= high for low, high in ranges)


def tcp_attempts(packets, coverage, observed_until, complete=True):
    active = {}
    attempts = []
    for packet in packets:
        if packet["transport_protocol"] != "TCP" or packet["tcp_flags"] is None:
            continue
        source = (packet["source_ip"], packet["source_port"])
        destination = (packet["destination_ip"], packet["destination_port"])
        if None in source or None in destination:
            continue
        stamp = packet["time_seconds"] + packet["time_nanoseconds"] / 1e9
        flags = packet["tcp_flags"]
        key = (*source, *destination)
        reverse = (*destination, *source)
        expected = active.get(reverse)
        origin = active.get(key)
        if flags & 0x04 and expected and expected.outcome == "unobserved" and stamp < expected.started + HANDSHAKE_SECONDS:
            expected.outcome = "peer_reset"
        elif flags & 0x12 == 0x12 and expected and expected.outcome == "unobserved" and stamp < expected.started + HANDSHAKE_SECONDS:
            expected.answered = True
        elif flags & 0x12 == 0x02 and not flags & 0x04:
            # The same tuple's SYNs within the attempt interval are retransmissions.
            if origin and origin.outcome == "unobserved" and stamp < origin.started + HANDSHAKE_SECONDS:
                continue
            origin = Attempt(key, stamp)
            active[key] = origin
            attempts.append(origin)
        elif flags & 0x10 and origin and origin.outcome == "unobserved" and origin.answered and stamp < origin.started + HANDSHAKE_SECONDS:
            origin.outcome = "established"
    if complete:
        for attempt in attempts:
            deadline = attempt.started + HANDSHAKE_SECONDS
            if attempt.outcome == "unobserved" and deadline <= observed_until and covers(coverage, attempt.started, deadline):
                attempt.outcome = "observed_timeout"
    return attempts


def hits(rule, packets, attempts, first, end, coverage, limited):
    metric = rule["metric"]
    grain = rule["window_seconds"]
    observed = defaultdict(set) if metric in ("port_scan", "host_scan") else defaultdict(int)
    scan = metric in ("port_scan", "host_scan")
    if scan:
        for packet in packets:
            source, peer, port = packet["source_ip"], packet["destination_ip"], packet["destination_port"]
            protocol, flags = packet["transport_protocol"], packet["tcp_flags"]
            if not source or not peer or source == peer or port is None:
                continue
            if protocol != "UDP" and (protocol != "TCP" or flags is None or flags & 0x16 != 0x02):
                continue
            window = packet["time_seconds"] // grain * grain
            entity = (source, peer, None) if metric == "port_scan" else (source, None, port)
            if first <= window < end:
                observed[(window, *entity)].add(port if metric == "port_scan" else peer)
    else:
        for attempt in attempts:
            if metric == "tcp_failures" and attempt.outcome not in ("peer_reset", "observed_timeout"):
                continue
            window = int(attempt.started // grain) * grain
            if first <= window < end:
                observed[(window, attempt.key[0], attempt.key[2], None)] += 1
    for (window, source, peer, port), value in observed.items():
        count = len(value) if scan else value
        if count >= rule["threshold"]:
            yield {
                "window": window, "end": window + grain, "source": source, "peer": peer, "port": port,
                "observed": count, "partial": limited or not covers(coverage, window, window + grain),
            }
