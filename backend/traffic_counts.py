"""Read the stored direction labels without reclassifying historical packets."""

DIRECTIONS = ("inbound", "outbound", "unknown")
METRICS = {"packets": "packet_count", "bytes": "byte_count"}

# Both queries alias the bucket table as b. Keep NULL for absent labels until
# coverage and the presence of unclassified packets are known.
TRAFFIC_SUMS = ", ".join(
    [f"SUM(b.{column}) AS {column}" for column in METRICS.values()]
    + [
        f"SUM(CASE WHEN b.direction='{label}' THEN b.{column} END) AS {label}_{metric}"
        for label in DIRECTIONS
        for metric, column in METRICS.items()
    ]
)


def filtered_totals(row, direction):
    """Preserve zero-filled filter totals even if the direction is uncertain."""
    if row is None:
        return 0, 0
    if direction:
        return row[f"{direction}_packets"] or 0, row[f"{direction}_bytes"] or 0
    return row["packet_count"], row["byte_count"]


def direction_counts(row, direction=None, *, complete=True):
    result = {}
    unknown = row and row["unknown_packets"]
    for label in DIRECTIONS:
        for metric in METRICS:
            key = f"{label}_{metric}"
            if direction and direction != label:
                result[key] = None
                continue
            value = row[key] if row is not None else None
            if value is None and complete and (label == "unknown" or not unknown):
                value = 0
            result[key] = value
    return result
