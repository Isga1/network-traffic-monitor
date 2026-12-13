"""Window-local evidence. No packet scans, no inferred continuity across gaps."""
from datetime import datetime

from .monitor_stats import epoch

MAX_RANGES = 512


def merge(items):
    ranges = []
    for a, b in sorted(items):
        if b <= a:
            continue
        if ranges and a <= ranges[-1][1]:
            ranges[-1][1] = max(b, ranges[-1][1])
        else:
            ranges.append([a, b])
    return ranges


def bounds(scope, row):
    a, b = row["coverage_start"], row["coverage_end"]
    if a is None or b is None or row["coverage_source"] != "file_birthtime":
        return None
    if scope.low is not None:
        a = max(a, epoch(scope.low))
    if scope.high is not None:
        b = min(b, epoch(scope.high))
    return (a, b) if a < b else ()


def participation(scope, source, accepts, grain=None, intervals=None):
    """Count available segments before filtering. Unknown legacy times never certify a range."""
    selected = []
    count = missing = unknown = 0
    if intervals is None:
        for row in scope.segments:
            span = bounds(scope, row)
            if span == ():
                continue
            if not accepts(row):
                missing += 1
                continue
            count += 1
            if span:
                selected.append(span)
            else:
                unknown += 1
    else:
        selected = intervals
        count = len(selected)
    merged = merge(selected)
    lo, hi = epoch(scope.low), epoch(scope.high)
    full = (not missing and not unknown and len(merged) == 1 and lo is not None and hi is not None
            and merged[0][0] <= lo and merged[0][1] >= hi)
    status = "complete" if full else "partial" if merged else "unknown" if count else "unavailable"
    return dict(requested=scope.requested, source=source, grain=grain, status=status,
                ranges=merged[:MAX_RANGES], truncated=len(merged) > MAX_RANGES,
                known_count=count, missing_count=missing, unknown_count=unknown)


def clip(scope, start, end):
    if scope.low is not None:
        start = max(start, epoch(scope.low))
    if scope.high is not None:
        end = min(end, epoch(scope.high))
    return start, end


def alert_evidence(scope, windows):
    """Consume ordered matching events once. A saved event never certifies detector uptime."""
    evidence = participation(scope, "alerts", None, intervals=[])
    ranges = evidence["ranges"]
    for start, end in windows:
        evidence["known_count"] += 1
        a, b = clip(scope, start, end)
        if b <= a:
            continue
        if ranges and a <= ranges[-1][1]:
            ranges[-1][1] = max(b, ranges[-1][1])
        elif len(ranges) < MAX_RANGES:
            ranges.append([a, b])
        else:
            evidence["truncated"] = True
    evidence["status"] = "partial" if ranges else "unknown"
    return evidence


def chart_evidence(scope, result):
    grain = result.get("interval_seconds", 1)
    intervals = []
    states = {}
    for point in result["items"]:
        start = datetime.fromisoformat(point["bucket_start"].replace("Z", "+00:00")).timestamp()
        span = clip(scope, start, start + grain)
        if span[0] >= span[1]:
            continue
        if point.get("state") in ("observed", "zero"):
            intervals.append(span)
        else:
            states.setdefault(point.get("state", "unavailable"), []).append(span)
    result["participation"] = participation(scope, "buckets", None, grain, intervals)
    if states.get("observed_partial"):
        result["participation"]["status"] = "partial"
    layers = {key: [] for key in ("packets", "flows", "L0", "L1", "aggregate", "raw_missing")}
    for row in scope.segments:
        span = bounds(scope, row)
        if not span:
            continue
        if row["metadata_available"] and row["packet_index_status"] == "ready":
            layers["packets"].append(span)
        if row["metadata_available"]:
            layers["flows"].append(span)
        if row["raw_path"]:
            layers["L1" if row["raw_layer"] == "L1" else "L0"].append(span)
        elif row["raw_missing"]:
            layers["raw_missing"].append(span)
        if row["grains"]:
            layers["aggregate"].append(span)
    layers.update(states)
    layers = {key: merge(values) for key,values in layers.items()}
    result["retention"] = {key: values[:MAX_RANGES] for key, values in layers.items()}
    result["retention_truncated"] = any(len(values) > MAX_RANGES for values in layers.values())
