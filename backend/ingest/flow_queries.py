"""Packet-based flow counts for both physical and logical capture windows."""

from typing import Literal

from fastapi import APIRouter, Query

from ..analysis.book import annotate_page
from ..http_utils import APIError, IPSide, normalize_ip, utc
from ..models import Direction, FlowSummary, SortedPage
from ..packets.api import packet_boundary
from ..query_order import FLOW_SORT, order_sql, sort_echo
from .local_addresses import capture_ip_condition


def window_flows(where):
    return f"""
        SELECT MIN(f.id) AS flow_id,f.protocol,f.a_ip,f.a_port,f.b_ip,f.b_port,
            MIN(p.time_seconds+p.time_nanoseconds/1000000000.0) AS start_time,
            MAX(p.time_seconds+p.time_nanoseconds/1000000000.0) AS end_time,
            SUM(p.source_ip=f.a_ip AND p.source_port=f.a_port) AS a_to_b_packets,
            SUM(CASE WHEN p.source_ip=f.a_ip AND p.source_port=f.a_port THEN p.frame_length ELSE 0 END) AS a_to_b_bytes,
            SUM(NOT (p.source_ip=f.a_ip AND p.source_port=f.a_port)) AS b_to_a_packets,
            SUM(CASE WHEN NOT (p.source_ip=f.a_ip AND p.source_port=f.a_port) THEN p.frame_length ELSE 0 END) AS b_to_a_bytes,
            COUNT(*) AS packet_count,SUM(p.frame_length) AS byte_count,
            CASE WHEN COUNT(DISTINCT NULLIF(f.direction,'unknown'))=1
                THEN MAX(NULLIF(f.direction,'unknown')) ELSE 'unknown' END AS direction
        FROM (SELECT * FROM packets WHERE {where}) p JOIN flows f ON f.id=p.flow_id
        GROUP BY f.protocol,f.a_ip,f.a_port,f.b_ip,f.b_port
    """


def flow_page(connection, query, parameters, ordering, limit, offset):
    rows = connection.execute(
        f"SELECT *,COUNT(*) OVER() AS result_count FROM ({query}) ORDER BY {ordering} LIMIT ? OFFSET ?",
        [*parameters, limit, offset],
    ).fetchall()
    total = rows[0]["result_count"] if rows else (
        connection.execute(f"SELECT COUNT(*) FROM ({query})", parameters).fetchone()[0] if offset else 0
    )
    items = []
    for row in rows:
        item = dict(row)
        item.pop("result_count")
        item.update(start_time=utc(row["start_time"]), end_time=utc(row["end_time"]))
        items.append(item)
    return {"items": items, "total": total, "limit": limit, "offset": offset}


def create_flow_router(app, completed_capture):
    settings, database, geoip = app.state.settings, app.state.database, app.state.geoip
    router = APIRouter(prefix="/api/v1", tags=["分析结果"])

    @router.get(
        "/captures/{capture_id}/flows",
        response_model=SortedPage[FlowSummary],
        response_model_exclude_unset=True,
    )
    def get_flows(
        capture_id: str,
        ip: str | None = None,
        ip_side: IPSide = "any",
        port: int | None = Query(None, ge=0, le=65535),
        protocol: Literal["TCP", "UDP"] | None = None,
        direction: Direction | None = None,
        start: str | None = Query(None, max_length=40),
        end: str | None = Query(None, max_length=40),
        windowed: bool = False,
        limit: int = Query(20, ge=1, le=200),
        offset: int = Query(0, ge=0),
        sort: str | None = Query(None, max_length=24),
        order: str = "asc",
    ):
        capture = completed_capture(capture_id)
        if not capture["metadata_available"]:
            raise APIError(
                410,
                "FLOW_METADATA_EXPIRED",
                "会话元数据已回收，聚合仍按各层保留目标查询",
            )
        ordering = order_sql(FLOW_SORT, sort, order, "start_time,flow_id", "flow_id")
        low, high = packet_boundary(start), packet_boundary(end)
        if low is not None and high is not None and low >= high:
            raise APIError(422, "INVALID_TIME_RANGE", "开始时间必须早于结束时间")
        conditions, params = ["capture_id=?"], [capture_id]
        if ip is not None and ip_side != "any" or windowed and (low is not None or high is not None):
            if capture["packet_index_status"] != "ready":
                raise APIError(410, "FLOW_WINDOW_UNAVAILABLE", "选区会话统计需要逐包索引")
            if ip is not None:
                clause, args = capture_ip_condition(ip, ip_side, capture)
                conditions.append(clause)
                params.extend(args)
            if port is not None:
                conditions.append("(source_port=? OR destination_port=?)")
                params.extend((port, port))
            if protocol is not None:
                conditions.append("transport_protocol=?")
                params.append(protocol)
            for boundary, comparison in ((low, ">="), (high, "<")):
                if boundary is not None:
                    conditions.append(f"(time_seconds,time_nanoseconds){comparison}(?,?)")
                    params.extend(boundary)
            statement = "SELECT * FROM (" + window_flows(" AND ".join(conditions)) + ")"
            if direction:
                statement += " WHERE direction=?"
                params.append(direction)
            with database.read() as connection:
                result = flow_page(connection, statement, params, ordering, limit, offset)
                if settings.mode == "panel":
                    annotate_page(connection, result, ("a_ip", "b_ip"), geoip=geoip)
            return {**result, **sort_echo(sort, order), "count_scope": "window"}
        if ip is not None:
            conditions.append("(a_ip=? OR b_ip=?)")
            address = normalize_ip(ip)
            params.extend((address, address))
        if port is not None:
            conditions.append("(a_port=? OR b_port=?)")
            params.extend((port, port))
        for name, value in (("protocol", protocol), ("direction", direction)):
            if value is not None:
                conditions.append(f"{name}=?")
                params.append(value)
        if low is not None:
            conditions.append("end_time>=?")
            params.append(low[0] + low[1] / 1e9)
        if high is not None:
            conditions.append("start_time<?")
            params.append(high[0] + high[1] / 1e9)
        where = " AND ".join(conditions)
        with database.read() as connection:
            total = connection.execute(
                f"SELECT COUNT(*) FROM flows WHERE {where}", params
            ).fetchone()[0]
            rows = connection.execute(
                f"""SELECT *,id AS flow_id,a_to_b_packets+b_to_a_packets AS packet_count,
                    a_to_b_bytes+b_to_a_bytes AS byte_count FROM flows WHERE {where}
                    ORDER BY {ordering} LIMIT ? OFFSET ?""",
                [*params, limit, offset],
            ).fetchall()
        items = []
        for row in rows:
            item = dict(row)
            item.pop("id")
            item.pop("capture_id")
            item.update(
                start_time=utc(row["start_time"]),
                end_time=utc(row["end_time"]),
                packet_count=row["a_to_b_packets"] + row["b_to_a_packets"],
                byte_count=row["a_to_b_bytes"] + row["b_to_a_bytes"],
            )
            items.append(item)
        page = {"items": items, "total": total, "limit": limit, "offset": offset, **sort_echo(sort, order)}
        if settings.mode == "panel":
            with database.read() as connection:
                annotate_page(connection, page, ("a_ip", "b_ip"), geoip=geoip)
        return page

    return router
