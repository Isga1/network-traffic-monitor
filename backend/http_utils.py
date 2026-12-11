import ipaddress
from datetime import datetime, timezone
from typing import Literal


class APIError(Exception):
    def __init__(self, status: int, code: str, message: str):
        self.status, self.code, self.message = status, code, message


def utc(value: float | None) -> str | None:
    return datetime.fromtimestamp(value, timezone.utc).isoformat().replace("+00:00", "Z") if value is not None else None


def normalize_ip(value: str) -> str:
    try:
        return str(ipaddress.ip_address(value))
    except ValueError as error:
        raise APIError(422, "INVALID_IP", f"无效的 IP 地址：{value}") from error


IPSide = Literal["any", "source", "destination", "remote"]


def ip_condition(address, side, local_ips):
    address = normalize_ip(address)
    if side == "any":
        return "(source_ip=? OR destination_ip=?)", (address, address)
    if side in ("source", "destination"):
        return f"{side}_ip=?", (address,)
    if side != "remote":
        raise APIError(422, "INVALID_IP_SIDE", "IP 视角无效")
    if not local_ips or address in local_ips:
        return "0", ()
    slots = ",".join("?" for _ in local_ips)
    return f"((source_ip=? AND destination_ip IN ({slots})) OR (destination_ip=? AND source_ip IN ({slots})))", (
        address, *local_ips, address, *local_ips,
    )


def time_range(start: datetime | None, end: datetime | None, whole_seconds: bool = False):
    for value in (start, end):
        if value is not None and (value.tzinfo is None or value.utcoffset() is None):
            raise APIError(422, "INVALID_TIME", "时间必须包含时区，例如 2026-01-01T00:00:00Z")
        if whole_seconds and value is not None and value.microsecond:
            raise APIError(422, "INVALID_TIME", "秒级曲线的 start、end 必须对齐整秒")
    if start and end and start >= end:
        raise APIError(422, "INVALID_TIME_RANGE", "start 必须早于 end（end 不包含）")
    return start.timestamp() if start else None, end.timestamp() if end else None
