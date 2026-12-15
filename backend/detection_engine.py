"""Evaluate policies from retained feature capsules in packet-time windows."""
import ipaddress
import json
import math
import statistics
import time
import zlib
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from functools import lru_cache
from uuid import NAMESPACE_URL, uuid5

from .detection_features import unpack
from .detection_logic import HANDSHAKE_SECONDS, covers, tcp_attempts
from .detection_policy import RulePolicy, SEVERITIES
from .http_utils import APIError, utc
from .monitor_coverage import intersects, merge_ranges

MAX_CAPSULES = 96
MAX_ROWS = 50_000
MAX_FEATURE_ROWS = 100_000
MAX_GROUPS = 4096
MAX_UNIQUE = 2048
MAX_STATES = 4096
MAX_STATES_PER_RULE = 256
MAX_EVENTS = 2000
MAX_PREVIEW = 100
MAX_SPAN = 3600
DEFAULT_SPAN = 600
RATE_METRICS = {"bytes_spike", "pps_spike"}
SCAN_METRICS = {"port_scan", "host_scan"}


class StateLimit(Exception):
    pass


@dataclass
class Observation:
    count: int = 0
    samples: int = 0
    failures: int = 0
    confirmed: int = 0
    distinct: set = field(default_factory=set)
    baseline: float | None = None

    def unique(self, value):
        if len(self.distinct) >= MAX_UNIQUE and value not in self.distinct:
            raise StateLimit
        self.distinct.add(value)

    def snapshot(self):
        return {"observed": self.count, "samples": self.samples, "failures": self.failures,
                "confirmed": self.confirmed, "baseline": self.baseline,
                "failure_ratio": self.failures / self.samples if self.samples else None,
                "examples": sorted(self.distinct)[:5]}


def scoped_filter(policy):
    scope = policy.scope
    sources, destinations, whitelist = [
        tuple(ipaddress.ip_network(value) for value in values)
        for values in (scope.sources, scope.destinations, policy.whitelist)
    ]

    @lru_cache(maxsize=4096)
    def matches(source, dest, port, direction):
        if scope.direction != "all" and direction != scope.direction:
            return False
        if scope.ports and port not in scope.ports:
            return False
        if not (sources or destinations or whitelist):
            return True
        a = ipaddress.ip_address(source) if source else None
        b = ipaddress.ip_address(dest) if dest else None
        if any((a is not None and a in net) or (b is not None and b in net) for net in whitelist):
            return False
        return ((not sources or any(a is not None and a in net for net in sources))
                and (not destinations or any(b is not None and b in net for net in destinations)))

    return matches


def scope_exists(c, kind, identifier):
    table = "captures" if kind == "capture" else "monitor_jobs"
    return c.execute(f"SELECT 1 FROM {table} WHERE id=?", (identifier,)).fetchone() is not None


def scope_extent(c, kind, identifier):
    if kind == "capture":
        row = c.execute("SELECT start_time,end_time FROM captures WHERE id=? AND status='completed'", (identifier,)).fetchone()
    else:
        if not scope_exists(c, kind, identifier):
            raise APIError(404, "MONITOR_NOT_FOUND", "未找到持续监控任务")
        row = c.execute("""SELECT MIN(COALESCE(coverage_start,start_time)),MAX(COALESCE(coverage_end,end_time))
                           FROM monitor_segments WHERE monitor_id=? AND status='completed'""", (identifier,)).fetchone()
    if row is None:
        raise APIError(404, "CAPTURE_NOT_FOUND", "未找到已完成的分析批次")
    return tuple(row)


@dataclass
class FeatureWindow:
    rows: dict = field(default_factory=lambda: defaultdict(list))
    unavailable: dict = field(default_factory=lambda: defaultdict(list))
    visibility: Counter = field(default_factory=Counter)
    coverage: list = field(default_factory=list)
    timeout_coverage: list = field(default_factory=list)
    evidence: list = field(default_factory=list)
    limited: bool = False
    attempts: list | None = None
    capsule_limit: bool = False


def read_features(c, kind, identifier, low, high):
    window = FeatureWindow()
    if kind == "monitor":
        rows = c.execute("""
            SELECT c.id,c.start_time,c.end_time,s.coverage_start,s.coverage_end,s.coverage_source,c.local_ips,c.local_networks,f.payload
            FROM monitor_segments s JOIN captures c ON c.id=s.capture_id
            LEFT JOIN detection_features f ON f.capture_id=c.id
            WHERE s.monitor_id=? AND s.status='completed'
              AND COALESCE(s.coverage_start,s.start_time)<?
              AND COALESCE(s.coverage_end,s.end_time+0.000001)>?
            ORDER BY COALESCE(s.coverage_start,s.start_time) DESC LIMIT ?
        """, (identifier, high, low, MAX_CAPSULES+1))
    else:
        rows = c.execute("""
            SELECT c.id,c.start_time,c.end_time,NULL AS coverage_start,NULL AS coverage_end,NULL AS coverage_source,c.local_ips,c.local_networks,f.payload
            FROM captures c LEFT JOIN detection_features f ON f.capture_id=c.id WHERE c.id=?
        """, (identifier,))
    total_rows = 0
    for row in rows:
        if len(window.evidence) >= MAX_CAPSULES:
            window.limited = window.capsule_limit = True
            break
        start = row["coverage_start"] if row["coverage_start"] is not None else row["start_time"]
        end = row["coverage_end"] if row["coverage_end"] is not None else row["end_time"]
        span = (start if start is not None else low, (end + .000001) if end is not None else high)
        window.evidence.append((span, row["id"]))
        if row["coverage_source"] == "file_birthtime" and row["coverage_end"] is not None or kind == "capture" and start is not None and end is not None:
            window.coverage.append(span)
        if row["local_ips"] == "[]" and row["local_networks"] == "[]":
            window.unavailable["locality"].append(span)
        if row["payload"] is None:
            window.unavailable["all"].append(span)
            continue
        try:
            block = unpack(row["payload"])
        except (ValueError, zlib.error):
            window.unavailable["all"].append(span)
            continue
        window.visibility.update(block["visibility"])
        for family in block["missing"]:
            window.unavailable[family].append(span)
        if block["visibility"]["tcp_without_flags"]:
            window.unavailable["tcp"].append(span)
        elif block.get("confirm_timeouts") and "tcp" not in block["missing"] and row["coverage_source"] == "file_birthtime" and row["coverage_end"] is not None:
            window.timeout_coverage.append(span)
        for family in ("rates", "tcp", "udp", "http", "scoped"):
            data = block["rows"].get(family, ())
            target = window.rows[family]
            if len(target) + len(data) > MAX_ROWS or total_rows + len(data) > MAX_FEATURE_ROWS:
                window.unavailable[family].append(span)
                window.limited = True
            else:
                target.extend(data)
                total_rows += len(data)
    window.coverage = merge_ranges(window.coverage)
    window.timeout_coverage = merge_ranges(window.timeout_coverage)
    window.unavailable = {kind: merge_ranges(spans) for kind, spans in window.unavailable.items()}
    return window


def prepared_attempts(window, kind):
    if window.attempts is not None:
        return window.attempts
    selected = sorted(window.rows["tcp"], key=lambda row: row[0])
    directions = {}
    tcp = []
    for stamp, source, peer, sport, port, direction, flags in selected:
        second = math.floor(stamp)
        tcp.append({"transport_protocol": "TCP", "source_ip": source, "destination_ip": peer,
                    "source_port": sport, "destination_port": port, "tcp_flags": flags,
                    "time_seconds": second, "time_nanoseconds": round((stamp-second)*1e9)})
        if flags & 0x16 == 0x02:
            directions[(stamp, source, sport, peer, port)] = direction
    # A capture file supplies observed replies. Only confirmed monitor ranges
    # can turn an absent reply into a timeout.
    timeouts = window.timeout_coverage if kind == "monitor" else []
    attempts = tcp_attempts(tcp, timeouts, window.coverage[-1][1] if window.coverage else 0)
    window.attempts = [(item, directions.get((item.started, *item.key), "unknown")) for item in attempts]
    return window.attempts


def collect(rule, policy, window, low, high, kind):
    metric, grain = rule["metric"], rule["window_seconds"]
    scope = policy.scope
    matches = scoped_filter(policy)
    groups = {}

    def group(stamp, subject):
        key = (int(stamp // grain) * grain, subject)
        if not low <= key[0] < high:
            return None
        if len(groups) >= MAX_GROUPS and key not in groups:
            raise StateLimit
        return groups.setdefault(key, Observation())

    if metric in RATE_METRICS:
        scoped = bool(scope.sources or scope.destinations or scope.ports or policy.whitelist)
        family = "scoped" if scoped else "rates"
        for row in window.rows[family]:
            second = row[0]
            if scoped:
                _, source, peer, _, port, direction, _, count, size = row
            else:
                _, direction, count, size = row
                source = peer = port = None
            if matches(source, peer, port, direction) and (out := group(second, ("", None, None))) is not None:
                out.samples += count
                out.count += size if metric == "bytes_spike" else count
        for out in groups.values():
            out.count //= grain
        return groups, (family,)

    if metric == "http_path_scan":
        for stamp, source, peer, _, port, direction, path, code, observed_at in window.rows["http"]:
            if observed_at >= high:
                continue
            if matches(source, peer, port, direction) and (out := group(stamp, (source, peer, port))) is not None:
                if path:
                    out.samples += 1
                    out.unique(path)
                    out.count = len(out.distinct)
                if code is not None:
                    out.confirmed += 1
                    out.failures += int(400 <= code < 500)
        return groups, ("http",)

    for attempt, direction in prepared_attempts(window, kind):
        source, sport, peer, port = attempt.key
        if metric == "ssh_suspicious" and not scope.ports and port != 22:
            continue
        if not matches(source, peer, port, direction):
            continue
        subject = (source, peer, None) if metric == "port_scan" else (
            (source, None, port) if metric == "host_scan" else
            ("", peer, port) if metric == "syn_burst" else (source, peer, port)
        )
        if (out := group(attempt.started, subject)) is None:
            continue
        out.samples += 1
        if attempt.outcome != "unobserved":
            out.confirmed += 1
        if attempt.outcome in ("peer_reset", "observed_timeout"):
            out.failures += 1
        if metric in SCAN_METRICS:
            out.unique(port if metric == "port_scan" else peer)
            out.count = len(out.distinct)
        elif metric in ("tcp_failures", "ssh_suspicious"):
            out.count = out.failures
        else:
            out.count = out.samples
            out.unique(source)
    if metric in SCAN_METRICS and not policy.minimum_failure_ratio:
        for stamp, source, peer, _, port, direction in window.rows["udp"]:
            subject = (source, peer, None) if metric == "port_scan" else (source, None, port)
            if matches(source, peer, port, direction) and (out := group(stamp, subject)) is not None:
                out.samples += 1
                out.unique(port if metric == "port_scan" else peer)
                out.count = len(out.distinct)
        return groups, ("tcp", "udp")
    return groups, ("tcp",)


def valid_windows(rule, policy, window, families, first, high, kind):
    grain = rule["window_seconds"]
    valid, unavailable = [], Counter()
    for stamp in range(first, math.floor(high / grain) * grain, grain):
        evidence_end = stamp + grain
        if kind == "monitor" and "tcp" in families:
            evidence_end += HANDSHAKE_SECONDS
        if not covers(window.coverage, stamp, evidence_end):
            unavailable["coverage"] += 1
        elif any(intersects(window.unavailable.get(family, ()), stamp, evidence_end)
                 for family in ("all", *families)):
            unavailable["features"] += 1
        else:
            valid.append(stamp)
    return valid, unavailable


def required_failure(rule, policy):
    # The rules for protocol DoS and repeated connection trouble always need
    # corroboration, even if the optional ratio is left at zero.
    floor = {"syn_burst": .5, "tcp_failures": .15, "ssh_suspicious": .5, "http_path_scan": .25}
    return max(policy.minimum_failure_ratio, floor.get(rule["metric"], 0))


def decisions(rule, policy, window, kind, first, high):
    grain = rule["window_seconds"]
    groups, families = collect(rule, policy, window, first - 3*grain, high, kind)
    if policy.scope.direction in ("inbound", "outbound"):
        families = (*families, "locality")
    valid, unavailable = valid_windows(rule, policy, window, families, first, high, kind)
    if first + grain > high:
        unavailable["window_alignment"] += 1
    prior_valid, _ = valid_windows(rule, policy, window, families, first - 3*grain, first, kind)
    if window.capsule_limit:
        unavailable["window_budget"] += 1
    valid_set = set(valid + prior_valid)
    by_time = defaultdict(dict)
    for (stamp, subject), observation in groups.items():
        by_time[stamp][subject] = observation
    output, health = {}, {}
    failure = required_failure(rule, policy)
    for stamp in valid:
        observed = by_time[stamp]
        if rule["metric"] == "http_path_scan" and not observed:
            unavailable["plaintext_http_unavailable"] += 1
            continue
        output[stamp] = {}
        health[stamp] = set()
        if rule["metric"] in RATE_METRICS:
            key = ("", None, None)
            prior = [stamp - offset * grain for offset in (3, 2, 1)]
            if not all(v in valid_set and (kind == "monitor" or key in by_time[v]) for v in prior):
                unavailable["baseline"] += 1
                del output[stamp], health[stamp]
                continue
            out = observed.setdefault(key, Observation())
            out.baseline = statistics.median(by_time[v].get(key, Observation()).count for v in prior)
        for subject, out in observed.items():
            failure_ratio = out.failures / out.samples if out.samples else 0
            possible_ratio = (out.failures + out.samples - out.confirmed) / out.samples if out.samples else 0
            if failure and out.samples >= policy.minimum_samples and (
                out.confirmed < policy.minimum_samples or failure_ratio < failure <= possible_ratio
            ):
                unavailable["outcomes"] += 1
                output[stamp][subject] = None
                continue
            if out.confirmed >= policy.minimum_samples:
                health[stamp].add(subject)
            healthy = out.count <= rule["threshold"] * policy.recovery_ratio
            corroborated = (not failure or failure_ratio >= failure)
            if rule["metric"] in RATE_METRICS:
                corroborated = out.baseline is not None and out.count >= out.baseline * policy.baseline_multiplier
            hit = out.samples >= policy.minimum_samples and out.count >= rule["threshold"] and corroborated
            output[stamp][subject] = (out, hit, healthy)
    return output, health, dict(unavailable)


def transition(rule, policy, state, stamp, subject, decision, recoverable, seed):
    grain = rule["window_seconds"]
    if stamp <= state.get("last", -10**20):
        return None
    if stamp != state.get("last", -10**20) + grain:
        state["hits"], state["clear"] = 0, 0
        if not state.get("active"):
            state.pop("baseline", None)
    state["last"] = stamp
    out, hit, healthy = decision
    if rule["metric"] in RATE_METRICS:
        baseline = state.get("baseline", out.baseline)
        if baseline is not None:
            trigger_rate = max(rule["threshold"], baseline * policy.baseline_multiplier)
            hit = out.samples >= policy.minimum_samples and out.count >= trigger_rate
            healthy = out.count <= trigger_rate * policy.recovery_ratio
            if hit:
                state["baseline"] = baseline
                out.baseline = baseline
    if hit:
        state["hits"] = state.get("hits", 0) + 1
        state["clear"] = 0
        if stamp < state.get("silenced_until", -10**20) and not state.get("active"):
            state["hits"] = 0
            state.pop("baseline", None)
            return ("suppressed", state["id"], out, None) if state.get("id") else None
        if not state.get("active") and state["hits"] * grain < max(grain, policy.duration_seconds):
            return None
        action = "hit" if state.get("active") else "opened"
        if action == "opened":
            start = stamp - (state["hits"] - 1) * grain
            state.update(active=True, start=start, id=str(uuid5(NAMESPACE_URL, json.dumps([*seed, subject, start]))))
        level = rule["severity"]
        if policy.escalate_after_seconds and state["hits"] * grain >= policy.escalate_after_seconds:
            level = SEVERITIES[min(SEVERITIES.index(level)+1, 2)]
        return action, state["id"], out, level
    state["hits"] = 0
    if not state.get("active"):
        state.pop("baseline", None)
        return None
    state["clear"] = state.get("clear", 0) + 1 if healthy and recoverable else 0
    if state["clear"] * grain >= policy.recovery_seconds:
        state.update(active=False, silenced_until=stamp + grain + policy.suppress_seconds, clear=0)
        state.pop("baseline", None)
        return "recovered", state["id"], out, None
    return None


def store_event(c, rule, policy, kind, identifier, key, state, stamp, change, evidence):
    action, eid, observation, level = change
    if action == "recovered":
        c.execute("UPDATE detection_events SET lifecycle='recovered',recovered_at=? WHERE id=?",
                  (stamp + rule["window_seconds"], eid))
        return
    if action == "suppressed":
        c.execute("UPDATE detection_events SET suppressed_windows=suppressed_windows+1 WHERE id=?", (eid,))
        return
    source, peer, port = key
    grain = rule["window_seconds"]
    snapshot = observation.snapshot() | {"window_start": utc(stamp), "window_end": utc(stamp+grain),
                                        "capture_ids": [cid for span, cid in evidence if intersects((span,), state["start"], stamp+grain)][:8]}
    now = time.time()
    c.execute("""INSERT INTO detection_events
        (id,scope_id,kind,rule_id,rule_name,rule_revision,metric,threshold,severity,source_ip,peer_ip,port,
         period_end,started_at,ended_at,peak,matched_windows,partial,first_seen_at,protected_until,
         policy_snapshot,observation,lifecycle)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,1,0,?,?,?,?,'active')
        ON CONFLICT(id) DO UPDATE SET ended_at=MAX(ended_at,excluded.ended_at),
          period_end=MAX(period_end,excluded.period_end),peak=MAX(peak,excluded.peak),
          matched_windows=matched_windows+1,
          observation=CASE WHEN excluded.peak>=peak THEN excluded.observation ELSE observation END,
          severity=CASE WHEN severity='critical' OR excluded.severity='critical' THEN 'critical'
                        WHEN severity='warning' OR excluded.severity='warning' THEN 'warning' ELSE 'info' END
          WHERE ended_at<excluded.ended_at""", (
        eid, identifier, kind, rule["id"], rule["name"], rule["revision"], rule["metric"], rule["threshold"],
        level, source, peer, port, stamp+grain, state["start"], stamp+grain, observation.count, now, now,
        json.dumps({"window_seconds": grain, "threshold": rule["threshold"],
                    "severity": rule["severity"], "effective_minimum_failure_ratio": required_failure(rule, policy),
                    **policy.model_dump()}), json.dumps(snapshot),
    ))


def apply_rule(db, rule, policy, kind, identifier, output, health, window, dry_run):
    stats = Counter()
    preview = []
    if not output:
        return stats, preview

    grain = rule["window_seconds"]

    def evaluate(c):
        seed = (kind, identifier, rule["id"], rule["revision"])
        states = {}
        existing = {}
        if c is not None:
            live = c.execute("SELECT revision,enabled FROM detection_rules WHERE id=?", (rule["id"],)).fetchone()
            if not live or (live[0], live[1]) != (rule["revision"], 1) or not scope_exists(c, kind, identifier):
                return
            existing = {tuple(json.loads(row[0])): row[1] for row in c.execute(
                "SELECT subject,state FROM detection_policy_states WHERE kind=? AND scope_id=? AND rule_id=? AND revision=?",
                seed)}
            states = {key: json.loads(value) for key, value in existing.items()}
        for stamp, observations in sorted(output.items()):
            # Missing entities are zero only on confirmed monitor windows (or
            # for the unscoped rate bucket). HTTP requires plaintext evidence.
            missing = {key for key, state in states.items() if state.get("active")} - observations.keys()
            keys = observations.keys() | missing
            for key in sorted(keys, key=repr):
                decision = observations.get(key)
                if decision is None and (key in observations or kind != "monitor" or rule["metric"] == "http_path_scan"):
                    continue
                if key not in states:
                    if decision is None or not decision[1]:
                        continue
                    if len(states) >= MAX_STATES_PER_RULE:
                        stale = min((key for key, value in states.items() if not value.get("active")
                                     and value.get("silenced_until", -10**20) <= stamp
                                     and value.get("last", stamp) < stamp - max(grain, policy.duration_seconds)),
                                    key=lambda subject: states[subject].get("last", 0), default=None)
                        if stale is None:
                            stats["state_budget"] += 1
                            continue
                        del states[stale]
                    states[key] = {}
                can_recover = key in health[stamp] or (kind == "monitor" and rule["metric"] != "http_path_scan") or rule["metric"] in RATE_METRICS
                result = transition(rule, policy, states[key], stamp, key, decision or (Observation(), False, True),
                                    can_recover, seed)
                if result is None:
                    continue
                stats[result[0]] += 1
                if c is not None:
                    store_event(c, rule, policy, kind, identifier, key, states[key], stamp, result, window.evidence)
                elif len(preview) < MAX_PREVIEW:
                    preview.append({"rule_id": rule["id"], "rule_name": rule["name"], "metric": rule["metric"],
                                    "action": result[0], "window_start": utc(stamp), "severity": result[3],
                                    "source_ip": key[0], "peer_ip": key[1], "port": key[2], **result[2].snapshot()})
        if c is None:
            return
        for key in existing.keys() - states.keys():
            c.execute("""DELETE FROM detection_policy_states
                         WHERE scope_id=? AND kind=? AND rule_id=? AND revision=? AND subject=?""",
                      (identifier, kind, rule["id"], rule["revision"], json.dumps(key)))
        touched = time.time()
        for key, state in states.items():
            encoded = json.dumps(state, separators=(",", ":"))
            if existing.get(key) == encoded:
                continue
            c.execute("""INSERT INTO detection_policy_states VALUES (?,?,?,?,?,?,?)
                         ON CONFLICT(scope_id,kind,rule_id,revision,subject) DO UPDATE
                         SET state=excluded.state,touched=excluded.touched""",
                      (identifier, kind, rule["id"], rule["revision"], json.dumps(key), encoded, touched))
        c.execute("""DELETE FROM detection_policy_states WHERE rowid IN (
                       SELECT rowid FROM detection_policy_states ORDER BY touched DESC,rowid DESC LIMIT -1 OFFSET ?)""",
                  (MAX_STATES,))
        c.execute("""DELETE FROM detection_events WHERE id IN (
                       SELECT id FROM detection_events ORDER BY first_seen_at DESC,id LIMIT -1 OFFSET ?)""", (MAX_EVENTS,))
        if stats and kind == "monitor":
            c.execute("UPDATE monitor_jobs SET data_version=data_version+1 WHERE id=?", (identifier,))

    if dry_run:
        evaluate(None)
    else:
        with db.connect(write_timeout=.5) as c:
            c.execute("BEGIN IMMEDIATE")
            evaluate(c)
    return stats, preview


def evaluate_policies(db, kind, identifier, rules, start=None, end=None, *, dry_run=False):
    with db.read() as c:
        low, high = scope_extent(c, kind, identifier)
        if low is None or high is None:
            return {"changed_windows": 0, "limited": False, "evaluation_rules": [], "preview": []}
        stop = min(high + .000001, end) if end is not None else high + .000001
        first = max(low, stop - DEFAULT_SPAN) if start is None else max(low, start)
        if first >= stop or stop - first > MAX_SPAN:
            raise APIError(422, "INVALID_DETECTION_RANGE", "检测窗口须大于零且不超过一小时")
        largest = max((rule["window_seconds"] for rule in rules), default=30)
        window = read_features(c, kind, identifier, first - 4*largest, stop + HANDSHAKE_SECONDS)
    statuses, preview, changed = [], [], 0
    for rule in rules:
        policy = RulePolicy.model_validate(rule.get("policy") or {})
        if not rule["enabled"] or policy.scope.kind not in ("all", kind):
            continue
        grain = rule["window_seconds"]
        begin = math.ceil(first / grain) * grain
        try:
            output, health, unavailable = decisions(rule, policy, window, kind, begin, stop)
            counts, hits = apply_rule(db, rule, policy, kind, identifier, output, health, window, dry_run)
        except StateLimit:
            output, counts, hits, unavailable = {}, {}, [], {"key_budget": 1}
        usable = sum(not subjects or any(value is not None for value in subjects.values()) for subjects in output.values())
        if unavailable.get("state_budget") or counts.get("state_budget"):
            unavailable["state_budget"] = counts.get("state_budget", 1)
        statuses.append({"rule_id": rule["id"], "rule_name": rule["name"], "metric": rule["metric"],
                         "status": ("partial" if unavailable else "evaluated") if usable else "not_evaluable",
                         "evaluated_windows": usable, "unavailable": unavailable, "actions": dict(counts)})
        changed += sum(counts.values())
        preview.extend(hits[:max(0, MAX_PREVIEW-len(preview))])
    if not dry_run:
        save_receipt(db, kind, identifier, rules, first, stop, statuses, window.visibility)
    return {"changed_windows": changed, "limited": window.limited, "evaluation_rules": statuses,
            "visibility": dict(window.visibility), "preview": preview, "dry_run": dry_run}


def save_receipt(db, kind, identifier, rules, first, stop, statuses, visibility):
    with db.connect(write_timeout=.5) as c:
        c.execute("BEGIN IMMEDIATE")
        live = {row[0]: row[1] for row in c.execute("SELECT id,revision FROM detection_rules WHERE enabled=1")}
        if not scope_exists(c, kind, identifier) or any(live.get(rule["id"]) != rule["revision"] for rule in rules):
            return
        c.execute("""INSERT INTO detection_evaluations VALUES (?,?,?,?,?,?)
                     ON CONFLICT(scope_id,kind) DO UPDATE SET start_at=excluded.start_at,end_at=excluded.end_at,
                       result=excluded.result,updated_at=excluded.updated_at""",
                  (identifier, kind, first, stop, json.dumps({"rules": statuses, "visibility": dict(visibility)}), time.time()))
        c.execute("""DELETE FROM detection_evaluations WHERE rowid IN (
                       SELECT rowid FROM detection_evaluations ORDER BY updated_at DESC,rowid DESC LIMIT -1 OFFSET 1024)""")
