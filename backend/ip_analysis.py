"""Endpoint statistics for packet windows with explicit attribution."""

import json
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter
from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from .http_utils import APIError, utc
from .ip_book import Trust, annotate_page, exact_ip, trust_filter
from .packet_api import packet_boundary
from .query_order import order_sql, sort_echo
from .workspace import MonitorScope


class AddressFilter(BaseModel):
    model_config = ConfigDict(extra="forbid")
    mode: Literal["include", "exclude"]
    addresses: list[Annotated[str, StringConstraints(min_length=1, max_length=45)]] = Field(max_length=400)


class IPQuery(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    start: str | None = Field(None, max_length=40)
    end: str | None = Field(None, max_length=40)
    ip: str | None = Field(None, max_length=45)
    view: Literal["remote", "source", "destination", "endpoints"] = "remote"
    trust: Trust | None = None
    address_filter: AddressFilter | None = None
    min_flows: int | None = Field(None, ge=0, le=9_000_000_000_000_000)
    min_packets: int | None = Field(None, ge=0, le=9_000_000_000_000_000)
    min_bytes: int | None = Field(None, ge=0, le=9_000_000_000_000_000)
    sort: Literal["ip", "flow_count", "packet_count", "byte_count", "first_seen", "last_seen"] | None = None
    order: Literal["asc", "desc"] = "desc"
    limit: int = Field(20, ge=1, le=200)
    offset: int = Field(0, ge=0, le=2_147_483_647)


SORT = {name: (name,) for name in ("flow_count", "packet_count", "byte_count", "first_seen", "last_seen")}
SORT["ip"] = ("ip_key(ip)",)


def aggregate_ips(connection, where, values, local_ips, body):
    if body.view == "remote" and local_ips:
        local = ",".join("?" for _ in local_ips)
        projection = f"""
            SELECT p.*,CASE
                WHEN source_ip IN ({local}) AND destination_ip NOT IN ({local}) THEN destination_ip
                WHEN destination_ip IN ({local}) AND source_ip NOT IN ({local}) THEN source_ip
            END AS ip FROM records p
        """
        values = [*values, *(local_ips * 4)]
    elif body.view == "endpoints":
        projection = "SELECT p.*,source_ip AS ip FROM records p UNION ALL SELECT p.*,destination_ip FROM records p WHERE destination_ip IS NOT source_ip"
    else:
        endpoint = {"source": "source_ip", "destination": "destination_ip", "remote": "NULL"}[body.view]
        projection = f"SELECT p.*,{endpoint} AS ip FROM records p"
    cte = f"""
        WITH records AS MATERIALIZED (
            SELECT capture_id,packet_id,source_ip,destination_ip,direction,frame_length,flow_id,
                time_seconds+time_nanoseconds/1000000000.0 AS stamp FROM packets WHERE {where}
        ), endpoints AS MATERIALIZED ({projection})
    """
    # The counts remain for the entire requested window, independently of row filters.
    packets, unassigned = connection.execute(cte + """
        SELECT (SELECT COUNT(*) FROM records),
               (SELECT COUNT(*) FROM records)-(SELECT COUNT(*) FROM (
                   SELECT DISTINCT capture_id,packet_id FROM endpoints WHERE ip IS NOT NULL
               ))
    """, values).fetchone()
    args = list(values)
    filters = ["ip IS NOT NULL"]
    if body.ip:
        filters.append("ip=?")
        args.append(exact_ip(body.ip))
    if body.address_filter:
        addresses = sorted({exact_ip(ip) for ip in body.address_filter.addresses})
        if addresses:
            operator = "IN" if body.address_filter.mode == "include" else "NOT IN"
            filters.append(f"ip {operator} ({','.join('?' for _ in addresses)})")
            args.extend(addresses)
        elif body.address_filter.mode == "include":
            filters.append("0")
    cte += f""", selected AS MATERIALIZED (SELECT * FROM endpoints WHERE {' AND '.join(filters)}),
        flows_by_ip AS (
            SELECT ip,COUNT(*) AS flow_count FROM (
                SELECT DISTINCT p.ip,f.protocol,f.a_ip,f.a_port,f.b_ip,f.b_port
                FROM selected p JOIN flows f ON f.id=p.flow_id
            ) GROUP BY ip
        ), counts AS (
            SELECT ip,COUNT(*) AS packet_count,SUM(frame_length) AS byte_count,
                MIN(stamp) AS first_seen,MAX(stamp) AS last_seen,
                SUM(direction='inbound') AS inbound_packets,SUM(direction='outbound') AS outbound_packets,
                SUM(CASE WHEN direction='inbound' THEN frame_length ELSE 0 END) AS inbound_bytes,
                SUM(CASE WHEN direction='outbound' THEN frame_length ELSE 0 END) AS outbound_bytes,
                SUM(direction='unknown') AS unknown_packets
            FROM selected GROUP BY ip
        ), results AS (
            SELECT c.*,COALESCE(f.flow_count,0) AS flow_count FROM counts c LEFT JOIN flows_by_ip f USING(ip)
        )
    """
    minimums = []
    for field, value in (("flow_count", body.min_flows), ("packet_count", body.min_packets), ("byte_count", body.min_bytes)):
        if value is not None:
            minimums.append(f"{field}>=?")
            args.append(value)
    filtered = "results" + (" WHERE " + " AND ".join(minimums) if minimums else "")
    ordering = order_sql(SORT, body.sort, body.order, "byte_count DESC,ip_key(ip),ip", "ip_key(ip),ip")
    rows = connection.execute(
        cte + f"SELECT *,COUNT(*) OVER() AS result_count FROM {filtered} ORDER BY {ordering} LIMIT ? OFFSET ?",
        [*args, body.limit, body.offset],
    ).fetchall()
    total = rows[0]["result_count"] if rows else (
        connection.execute(cte + "SELECT COUNT(*) FROM " + filtered, args).fetchone()[0] if body.offset else 0
    )
    items = []
    for row in rows:
        item = dict(row)
        item.pop("result_count")
        item.update(first_seen=utc(item["first_seen"]), last_seen=utc(item["last_seen"]), local=item["ip"] in local_ips)
        items.append(item)
    return {
        "items": items, "total": total, "limit": body.limit, "offset": body.offset,
        "window_packets": packets, "unassigned_packets": unassigned, "view": body.view,
        **sort_echo(body.sort, body.order),
    }


def create_ip_router(app, completed_capture):
    db, settings = app.state.database, app.state.settings
    router = APIRouter(prefix="/api/v1", tags=["IP 维度统计"])

    def resolve(c, body):
        if settings.mode == "agent":
            if body.trust:
                raise APIError(422, "ADDRESS_BOOK_PANEL_ONLY", "信任筛选由 Panel 地址簿解析")
            return body
        return body.model_copy(update={"address_filter": (
            AddressFilter.model_validate(resolved) if (resolved := trust_filter(c, None, body.trust)) else None
        )})

    def result(c, where, args, local_ips, body, **extra):
        page = {**aggregate_ips(c, where, args, local_ips, resolve(c, body)), **extra}
        return annotate_page(c, page, ("ip",), geoip=app.state.geoip) if settings.mode == "panel" else page

    @router.post("/captures/{capture_id}/ips/query")
    def capture_ips(capture_id: UUID, body: IPQuery):
        capture = completed_capture(str(capture_id))
        if capture["packet_index_status"] != "ready" or not capture["metadata_available"]:
            raise APIError(410, "IP_METADATA_UNAVAILABLE", "当前批次缺少逐包元数据，无法计算 IP 统计")
        low, high = packet_boundary(body.start), packet_boundary(body.end)
        if low is not None and high is not None and low >= high:
            raise APIError(422, "INVALID_TIME_RANGE", "开始时间必须早于结束时间")
        clauses, params = ["capture_id=?"], [str(capture_id)]
        for bound, operator in ((low, ">="), (high, "<")):
            if bound is not None:
                clauses.append(f"(time_seconds,time_nanoseconds){operator}(?,?)")
                params.extend(bound)
        with db.read() as c:
            return result(c, " AND ".join(clauses), params, json.loads(capture["local_ips"]), body)

    @router.post("/analysis/monitors/{job_id}/ips/query")
    def monitor_ips(job_id: UUID, body: IPQuery):
        with db.read() as c:
            scope = MonitorScope(db, job_id, body.start, body.end, c)
            if scope.segments and not any(
                row["metadata_available"] and row["packet_index_status"] == "ready" for row in scope.segments
            ):
                raise APIError(410, "IP_METADATA_UNAVAILABLE", "选区仅有汇总或元数据已过期，无法计算 IP 统计")
            where, args = scope.packet_where()
            return result(c, where, args, json.loads(scope.job["local_ips"]), body,
                          coverage=scope.coverage(), data_version=scope.job["data_version"])

    return router
