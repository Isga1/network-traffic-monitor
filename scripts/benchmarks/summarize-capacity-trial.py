"""Summarize benchmark-capacity.py samples without copying packet contents."""

import argparse
import json
import math
from collections import Counter, defaultdict
from pathlib import Path


def stats(samples, period):
    ordered = sorted(samples)
    return dict(samples=len(ordered), over_period=sum(x > period * 1000 for x in ordered),
                **{k: round(ordered[math.ceil(len(ordered) * p) - 1], 3)
                   for k, p in (("p50", .50), ("p95", .95), ("p99", .99), ("max", 1))})


def summarize(path):
    report = path.with_suffix(".json")
    data = json.loads(report.read_text(encoding="utf-8")) if report.exists() else {}
    rows = [json.loads(s) for s in path.read_text(encoding="utf-8").splitlines() if s.strip()]
    times = defaultdict(list)
    for row in rows:
        phases = row.get("timings_ms")
        if not phases:
            continue
        for name, value in phases.items():
            times[name].append(value)
        times["processing"].append(sum(value for name, value in phases.items()
                                       if not name.startswith("capacity_")
                                       and name not in ("receive", "queued", "lock_hold")))
    period = data.get("period", 10)
    result = dict(audit_available="actual" in data, period=period,
                  polled_segments=rows[-1]["published"], peak_pending=max(r["pending"] for r in rows),
                  first_reclaim_s=next((r["at"] for r in rows if r["reclaimed"]), None),
                  phases_ms={name: stats(values, period) for name, values in times.items()})
    for key in ("initial_active_bytes", "initial_l2_bytes", "quota_bytes", "ledger", "actual",
                "status", "processed_segments", "processed_packets", "queue_pauses", "lost_segments",
                "failed_segments", "pending_segments", "gaps", "over_quota", "reclaimed", "sequence",
                "coverage", "tool_statistics", "cpu_s", "peak_rss_kib"):
        if key in data:
            result[key] = data[key]
    if data:
        result["counters"] = data["performance"]["capacity_counters"]
        result["runs"] = len(data["runs"])
        result["read_snapshots"] = len(data["reads"])
    if "sender_done" in data:
        result["pps"] = round(data["processed_packets"] / (data["sender_done"] - data["started"]), 2)
        result["tail_and_drain_s"] = round(data["stopped"] - data["sender_done"], 3)
    if "after" in data:
        start, end = data["before"], data["after"]
        cpu = [b - a for a, b in zip(start["cpu"], end["cpu"])]
        disk = [b - a for a, b in zip(start["disk"], end["disk"])]
        threads = Counter()
        for tid, (name, count) in end["threads"].items():
            threads[name] += count - start["threads"].get(tid, ("", 0))[1]
        result["linux"] = dict(seconds=round(end["at"] - start["at"], 2),
                               read_mib=round(disk[2] / 2048, 2), write_mib=round(disk[6] / 2048, 2),
                               read_await_ms=round(disk[3] / max(1, disk[0]), 2),
                               iowait_pct=round(cpu[4] * 100 / sum(cpu), 2),
                               surviving_threads_read_mib={k: round(v / 2**20, 2) for k, v in threads.items()})
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("samples", type=Path, nargs="+", help="JSONL files, with sibling JSON audits if available")
    args = parser.parse_args()
    print(json.dumps({p.stem: summarize(p) for p in args.samples}, indent=2))
