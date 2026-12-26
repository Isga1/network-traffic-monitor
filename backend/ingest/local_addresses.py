"""Resolve and report the per-capture addresses used for direction attribution."""
import ipaddress
import json
from functools import lru_cache

from ..http_utils import APIError, ip_condition, normalize_ip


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



def canonical_networks(values):
    try:
        return sorted({str(ipaddress.ip_network(value, strict=False)) for value in values})
    except ValueError as error:
        raise APIError(422, "INVALID_IP", "本地网段须为有效的 IPv4／IPv6 CIDR") from error


def local_address_matcher(ips, networks):
    addresses = set(ips)
    if not networks:
        return addresses
    groups = {version: [] for version in (4, 6)}
    for network in map(ipaddress.ip_network, networks):
        groups[network.version].append(network)
    ranges = {version: tuple(ipaddress.collapse_addresses(group)) for version, group in groups.items()}

    @lru_cache(maxsize=4096)
    def contains(address):
        if not address:
            return False
        if address in addresses:
            return True
        value = ipaddress.ip_address(address)
        return any(value in network for network in ranges[value.version])

    class Matcher:
        def __contains__(self, address):
            return contains(address)

    return Matcher()


def capture_local_addresses(capture):
    return local_address_matcher(json.loads(capture["local_ips"]), json.loads(capture["local_networks"]))



def capture_ip_condition(address, side, capture):
    if side == "remote" and capture["local_networks"] != "[]":
        address = normalize_ip(address)
        return "((source_ip=? AND direction='inbound') OR (destination_ip=? AND direction='outbound'))", (address, address)
    return ip_condition(address, side, json.loads(capture["local_ips"]))
