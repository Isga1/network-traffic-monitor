"""Resolve and report the per-capture addresses used for direction attribution."""
from .http_utils import normalize_ip


def canonical_ips(values):
    return sorted({normalize_ip(value).split("%", 1)[0] for value in values})


def addresses_for_capture(manual, interface):
    if manual is not None:
        return manual, {"mode": "manual", "reason": "manual_empty" if not manual else None}
    if interface is None:
        return [], {"mode": "auto", "reason": "interface_unavailable"}
    addresses = interface["addresses"]
    return addresses, {"mode": "auto", "reason": None if addresses else
                       (interface.get("address_reason") or "no_interface_addresses")}


def direction_statistics(unknown_packets, unknown_bytes, packets, size):
    if unknown_packets is None:
        return None
    return {
        "unknown_packets": unknown_packets,
        "unknown_bytes": unknown_bytes,
        "accounted_packets": packets,
        "accounted_bytes": size,
        "unknown_packet_ratio": unknown_packets / packets if packets else None,
        "unknown_byte_ratio": unknown_bytes / size if size else None,
    }
