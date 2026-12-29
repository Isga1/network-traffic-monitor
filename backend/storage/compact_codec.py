"""Shared packet encoding for live writes and offline schema conversion."""

TERMS = ("protocol", "protocols", "transport_protocol", "direction", "source_ip", "destination_ip")
FIELDS = ("packet_id", "time_seconds", "time_nanoseconds", "frame_length", "captured_length",
          "source", "destination", "protocol", "protocols", "info", "source_ip", "destination_ip",
          "source_port", "destination_port", "transport_protocol", "direction", "flow_id", "tcp_flags")


def decode(name):
    value = f"p.{name}"
    if name in TERMS:
        return f"CASE typeof({value}) WHEN 'integer' THEN (SELECT term FROM packet_codes WHERE id={value}) ELSE {value} END"
    if name in ("source", "destination"):
        return f"coalesce({value},{decode(name+'_ip')})"
    return value


def encode(name):
    value = f"p.{name}"
    if name in TERMS:
        return f"coalesce((SELECT id FROM packet_codes WHERE term={value}),{value})"
    if name in ("source", "destination"):
        return f"nullif({value},p.{name}_ip)"
    return value


def add_codes(c, source, quota):
    # Fixed cardinality and byte ceiling; excess or long tokens stay inline.
    # Never recycle a code, never need to search packet_data for references.
    cap = min(16384, quota // 2048)
    for name in TERMS:
        available = cap - c.execute("SELECT coalesce(max(id),0) FROM packet_codes").fetchone()[0]
        if available <= 0:
            break
        c.execute(f"""INSERT OR IGNORE INTO packet_codes(term)
            SELECT DISTINCT {name} FROM {source} WHERE {name} IS NOT NULL
              AND length(CAST({name} AS BLOB))<=128 AND {name} NOT IN (SELECT term FROM packet_codes)
            LIMIT ?""", (available,))
