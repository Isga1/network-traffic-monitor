"""Allowed list ordering shared by physical captures and monitor windows."""

import ipaddress

from .http_utils import APIError


PACKET_SORT = {
    "packet_id": ("packet_id",),
    "timestamp": ("time_seconds", "time_nanoseconds"),
    "frame_length": ("frame_length",),
    "source_ip": ("ip_key(source_ip)",),
    "destination_ip": ("ip_key(destination_ip)",),
    "source_port": ("source_port",),
    "destination_port": ("destination_port",),
    "protocol": ("protocol COLLATE NOCASE",),
}
FLOW_SORT = {
    "start_time": ("start_time",),
    "end_time": ("end_time",),
    "duration": ("(end_time-start_time)",),
    "packet_count": ("packet_count",),
    "byte_count": ("byte_count",),
    "a_ip": ("ip_key(a_ip)",),
    "b_ip": ("ip_key(b_ip)",),
    "a_port": ("a_port",),
    "b_port": ("b_port",),
    "protocol": ("protocol COLLATE NOCASE",),
}
HISTORY_SORT = {
    "created_at": ("created_at",),
    "packet_count": ("packet_count",),
    "file_size": ("file_size",),
}


def ip_key(value):
    if not value:
        return None
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return None
    return bytes((address.version,)) + address.packed


def order_sql(columns, sort, order, default, tie):
    if order not in ("asc", "desc") or (sort is not None and sort not in columns):
        raise APIError(422, "INVALID_SORT", "排序列或方向无效")
    if sort is None:
        return default
    keys = [f"{field} {order.upper()} NULLS LAST" for field in columns[sort]]
    return ", ".join([*keys, tie])


def sort_echo(sort, order):
    return {"sort": sort, "order": order} if sort else {}
