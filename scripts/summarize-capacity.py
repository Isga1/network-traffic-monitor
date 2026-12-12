"""Reduce the P2.2.8 read-only traces. Times are seconds unless marked ms."""

import argparse
import gzip
import json
import math
from bisect import bisect_left
from collections import Counter, defaultdict
from pathlib import Path


def distribution(values, period):
    ordered = sorted(values)
    if not ordered:
        return None
    return dict(n=len(ordered), over_period=sum(v > period for v in ordered), max=ordered[-1],
                **{f"p{p}": ordered[math.ceil(len(ordered) * p / 100) - 1] for p in (50, 95, 99)})


def stage(stack):
    s = " ".join(stack)
    if "_retire_packet_metadata" in s:
        return "delete"
    if "table_bytes" in s:
        if "check_metadata" in s:
            return "transaction"
        if "_refresh_capacity" in s:
            return "snapshot_l3" if "storage.py:421" in s else "snapshot_l2"
        if "storage.py:1111" in s or "storage.py:1116" in s:
            return "recheck"
        if "prepare_metadata" in s:
            return "precheck"
        if ".maintain" in s:
            return "maintenance"
        return "other_dbstat"
    if "storage.py:1056" in s:
        return "reclaim_wait"
    return "other"


def window(data):
    samples = data["samples"]
    elapsed = samples[-1]["t"] - samples[0]["t"]
    systems = [s["system"] for s in samples if "system" in s]

    def diff(field):
        return [b - a for a, b in zip(systems[0][field], systems[-1][field])]

    d, cpu = diff("disk"), diff("ticks")
    vmstat = next(v for k, v in data["logs"].items() if k.startswith("vmstat"))
    vm = [list(map(int, line.split())) for line in vmstat.splitlines()[3:]
          if line.strip() and line.split()[0].isdecimal()]
    stats = dict(start=data["started"], seconds=elapsed, read_mib=d[2] / 2048, write_mib=d[6] / 2048,
                 read_iops=d[0] / elapsed, r_await_ms=d[3] / max(d[0], 1), util=d[9] / elapsed / 10,
                 aqu_sz=d[10] / elapsed / 1000, iowait=cpu[4] / sum(cpu) * 100, steal=cpu[7] / sum(cpu) * 100,
                 load=[float(s["load"].split()[0]) for s in (systems[0], systems[-1])],
                 blocked=Counter(r[1] for r in vm), si_kib=sum(r[6] for r in vm), so_kib=sum(r[7] for r in vm),
                 max_wal=max((s.get("files", {}).get("-wal", 0) for s in samples), default=0),
                 processes={r["pid"]: r["read_bytes"] for r in data["top_processes"]},
                 threads={})
    rows = defaultdict(list)
    for sample in samples:
        for row in sample["threads"]:
            rows[row["tid"]].append(row)
    for tid, group in rows.items():
        first, last = group[0], group[-1]
        calls = [row["pread"] for row in group if "pread" in row]
        by_stage = Counter()
        for a, b in zip(group, group[1:]):
            left, right = stage(a.get("stack", [])), stage(b.get("stack", []))
            by_stage[left if left == right else "boundary"] += b["io"]["read_bytes"] - a["io"]["read_bytes"]
        stats["threads"][tid] = dict(
            unit=first["unit"], name=first["name"], samples=len(group),
            cpu_seconds=(last["ticks"] - first["ticks"]) / data["hz"],
            io={k: last["io"][k] - first["io"][k] for k in first["io"]},
            blocked=Counter(r.get("wchan", "?") for r in group if r["state"] == "D"),
            calls=Counter(f"{path} {size}" for path, size, offset in calls),
            backwards=sum(a[2] > b[2] for a, b in zip(calls, calls[1:])),
            stack_samples=Counter(stage(r.get("stack", [])) for r in group),
            sampled_bytes=by_stage,
        )
    return stats


def history(data):
    events = {row["id"]: row for row in data["events"]}
    runs = {r["ended_at"]: r for r in data["runs"] if r["ended_at"]}
    segments = defaultdict(list)
    latest = []
    for row in data["segments"]:
        segments[row["capture_run_id"]].append(row)
        if row["closed_at"] and row["analyzed_at"]:
            latest.append({"sequence": row["sequence"], "id": row["id"],
                           "lag": row["analyzed_at"] - row["closed_at"]})
    matched, unmatched = [], []
    for e in events.values():
        if e["kind"] != "gap" or "queue_pressure" not in (e.get("reason") or ""):
            continue
        r = runs.get(e["started_at"])
        if not r or not e["ended_at"]:
            unmatched.append(e["id"])
            continue
        closed = segments[r["id"]]
        row = dict(event=e["id"], start=r["started_at"], stop=r["ended_at"], count=len(closed),
                   run=r["ended_at"] - r["started_at"], gap=e["ended_at"] - e["started_at"])
        done = [s["analyzed_at"] for s in closed if s["analyzed_at"]]
        if done:
            row["drain"] = max(done) - r["ended_at"]
        prev = events.get(e["id"] - 1)
        if prev and prev["kind"] == "auto_resume":
            row["from_auto_event"] = r["ended_at"] - prev["started_at"]
            row["before_start"] = r["started_at"] - prev["started_at"]
        matched.append(row)
    return dict(matched=matched, unmatched=unmatched,
                last128=distribution([r["lag"] for r in latest[-128:]], 10),
                slow=[r for r in latest[-128:] if r["lag"] > 10],
                stats={k: distribution([x[k] for x in matched if k in x], 10)
                       for k in ("run", "gap", "drain", "from_auto_event", "before_start")})


def spy(rows):
    groups = []
    for row in rows:
        phases = {k: stage(v) for k, v in row["stacks"].items()}
        active = next(((k, v) for k, v in phases.items() if v in ("precheck", "transaction") or
                       (v == "reclaim_wait" and "prepare_metadata" in str(row["stacks"][k]))), (None, "other"))
        if not groups or groups[-1]["stage"] != active[1]:
            groups.append(dict(tid=active[0], stage=active[1], start=row["at"], samples=0, concurrent=0))
        g = groups[-1]
        g["samples"] += 1
        g["concurrent"] += int("maintenance" in phases.values())
        g["end"] = row["at"]
    return groups


def api(rows):
    segments = {}
    for row in rows:
        if "summary" not in row:
            continue
        info = row["summary"]
        if not info["performance"]["segments"]:
            continue
        segments[info["processed_segments"]] = {
            name: s["latest_ms"] for name, s in info["performance"]["stages"].items()}
    fields = {k for item in segments.values() for k in item}
    return dict(observed_ms=segments, stats_ms={
        k: distribution([item[k] for item in segments.values() if k in item], 10000) for k in sorted(fields)})


def slow_events(result, folder, prefix):
    """Join API stage totals to persisted segment IDs and sampled phase transitions."""
    final = folder / (prefix + "-final.json")
    if not final.exists():
        return
    db = json.loads(final.read_text(encoding="utf-8"))
    samples = result.get(prefix + "-spy.json.gz", [])
    api_rows = result[prefix + "-active-api.json"]["observed_ms"]
    records = []
    for segment in db["segments"]:
        phases = api_rows.get(segment["sequence"])
        if not phases or not segment["analyzed_at"] or max(phases.values()) <= 10000:
            continue
        end = segment["analyzed_at"]
        start = end - sum(v for k, v in phases.items() if k not in ("receive", "queued")) / 1000
        groups = [s for s in samples if s["stage"] != "other" and s["end"] >= start and s["start"] <= end]
        seconds = Counter()
        for group in groups:
            seconds[group["stage"]] += max(0, min(end, group["end"] + .5) - max(start, group["start"]))
        records.append(dict(sequence=segment["sequence"], id=segment["id"], analyzed_at=end,
                            estimated_worker_start=start, api_ms=phases, sampled_seconds=seconds,
                            intervals=groups, concurrent_samples=sum(g["concurrent"] for g in groups
                                                                   if g["stage"] == "transaction")))
    result[prefix + "-slow-events"] = records[::-1]


def correlate_locks(folder, prefix, stacks, records):
    """Match each process lock sample to the nearest external stack within 0.5 s."""
    if not records or not stacks:
        return
    times = [s["at"] for s in stacks]
    counts = defaultdict(lambda: defaultdict(Counter))
    # Use the later recording where consecutive drain windows overlap.
    until = math.inf
    windows = []
    for path in folder.glob(prefix + "-drain*.json.gz"):
        with gzip.open(path, "rt", encoding="utf-8") as stream:
            windows.append(json.load(stream))
    for data in sorted(windows, key=lambda w: w["started"], reverse=True):
        for sample in data["samples"]:
            when = data["started"] + sample["t"]
            if when >= until or "locks" not in sample or not times[0] <= when <= times[-1]:
                continue
            record = next((r for r in records if r["estimated_worker_start"] <= when < r["analyzed_at"]), None)
            if not record:
                continue
            index = bisect_left(times, when)
            if index and when - times[index - 1] <= times[index] - when:
                index -= 1
            if abs(times[index] - when) > .5:
                continue
            for thread in sample["threads"]:
                if not thread["name"].startswith("pcap-import"):
                    continue
                frames = stacks[index]["stacks"].get(str(thread["tid"]), [])
                totals = counts[record["sequence"]][stage(frames)]
                totals["sampled"] += 1
                totals["write_lock"] += int(any(" WRITE " in line and line.endswith(" 120 120")
                                                for line in sample["locks"]))
        until = data["started"]
    for record in records:
        record["lock_samples"] = counts[record["sequence"]]


def main(folder):
    result = {}
    for path in sorted(folder.glob("p228-*.json.gz")):
        with gzip.open(path, "rt", encoding="utf-8") as stream:
            data = json.load(stream)
        if path.name.endswith("-profile.json.gz"):
            result[path.name] = history(data)
        elif path.name.endswith("-spy.json.gz"):
            result[path.name] = spy(data)
        elif isinstance(data, dict) and "samples" in data:
            result[path.name] = window(data)
    for path in folder.glob("p228-*-active-api.json"):
        result[path.name] = api(json.loads(path.read_text(encoding="utf-8")))
        prefix = path.name.removesuffix("-active-api.json")
        slow_events(result, folder, prefix)
        traces = folder / (prefix + "-spy.json.gz")
        if traces.exists():
            with gzip.open(traces, "rt", encoding="utf-8") as stream:
                correlate_locks(folder, prefix, json.load(stream), result.get(prefix + "-slow-events"))
    (folder / "p228-summary.json").write_text(json.dumps(result, indent=2), encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path, nargs="?", default=Path("artifacts"))
    main(parser.parse_args().folder)
