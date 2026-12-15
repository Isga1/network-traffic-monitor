"""Endpoint statistics for packet windows with explicit attribution."""

import json
from copy import deepcopy
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Request
from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from .analysis_query import run_analysis
from .http_utils import APIError, utc
from .ip_book import Trust, annotate_page, exact_ip, trust_filter
from .packet_api import packet_boundary
from .query_order import order_sql, sort_echo
from .monitor_stats import Window, captures_in
from .workspace import MonitorScope, metadata_ready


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


def ip_filters(body):
    filters, args = ["ip IS NOT NULL"], []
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
    return filters, args


def packet_ip_groups(window, ids, only_unclassified=False):
    fields = "flow_id,source_ip,destination_ip,time_seconds,time_nanoseconds,frame_length,direction"
    if only_unclassified:
        where, args = captures_in(ids)
        source = f"SELECT {fields} FROM packets WHERE {where} AND flow_id IS NULL"
    else:
        source, args = window.packet_sources(ids, columns=fields)
    return f"""
        SELECT flow_id,source_ip,destination_ip,MIN(time_seconds+time_nanoseconds/1e9) AS first_seen,
            MAX(time_seconds+time_nanoseconds/1e9) AS last_seen,COUNT(*) AS packet_count,SUM(frame_length) AS byte_count,
            SUM(direction='inbound') AS inbound_packets,SUM(direction='outbound') AS outbound_packets,
            SUM(CASE WHEN direction='inbound' THEN frame_length ELSE 0 END) AS inbound_bytes,
            SUM(CASE WHEN direction='outbound' THEN frame_length ELSE 0 END) AS outbound_bytes,
            SUM(direction='unknown') AS unknown_packets,1 AS exact_seen,
            CASE direction WHEN 'inbound' THEN source_ip WHEN 'outbound' THEN destination_ip END AS remote_ip
        FROM ({source}) GROUP BY flow_id,source_ip,destination_ip,direction
    """, args


def ip_window_groups(window, view, deferred_times):
    c, timing = window.c, window.timing
    bidirectional = view in ("remote", "endpoints")
    use_flows = bidirectional or deferred_times
    partial = window.edges if use_flows else list(window.captures)
    if use_flows and window.whole:
        where, args = captures_in(window.whole)
        snapshots = {window.captures[cid]["local_ips"] for cid in window.whole}
        locals_unchanged = len(snapshots) == 1
        locals_sql = "?" if locals_unchanged else "c.local_ips"
        source = f"(SELECT * FROM flows WHERE {where}) f"
        if not locals_unchanged:
            source += " JOIN captures c ON c.id=f.capture_id"
        arguments = [next(iter(snapshots))] * 2 + args if locals_unchanged else args
        if bidirectional:
            project = """
                SELECT id AS flow_id,a_ip AS source_ip,b_ip AS destination_ip,start_time AS first_seen,end_time AS last_seen,
                    a_to_b_packets+b_to_a_packets AS packet_count,a_to_b_bytes+b_to_a_bytes AS byte_count,
                    CASE WHEN a_local=b_local THEN 0 WHEN a_local THEN b_to_a_packets ELSE a_to_b_packets END AS inbound_packets,
                    CASE WHEN a_local=b_local THEN 0 WHEN a_local THEN a_to_b_packets ELSE b_to_a_packets END AS outbound_packets,
                    CASE WHEN a_local=b_local THEN 0 WHEN a_local THEN b_to_a_bytes ELSE a_to_b_bytes END AS inbound_bytes,
                    CASE WHEN a_local=b_local THEN 0 WHEN a_local THEN a_to_b_bytes ELSE b_to_a_bytes END AS outbound_bytes,
                    CASE WHEN a_local=b_local THEN a_to_b_packets+b_to_a_packets ELSE 0 END AS unknown_packets,1 AS exact_seen,
                    CASE WHEN a_local!=b_local THEN CASE WHEN a_local THEN b_ip ELSE a_ip END END AS remote_ip
                FROM records"""
        else:
            project = """, oriented AS (
                    SELECT id AS flow_id,a_ip AS source_ip,b_ip AS destination_ip,start_time AS first_seen,end_time AS last_seen,
                        a_to_b_packets AS packet_count,a_to_b_bytes AS byte_count,a_local AS src_local,b_local AS dst_local,
                        b_to_a_packets=0 AS exact_seen FROM records WHERE a_to_b_packets>0
                    UNION ALL
                    SELECT id,b_ip,a_ip,start_time,end_time,b_to_a_packets,b_to_a_bytes,b_local,a_local,
                        a_to_b_packets=0 FROM records WHERE b_to_a_packets>0
                )
                SELECT flow_id,source_ip,destination_ip,first_seen,last_seen,packet_count,byte_count,
                    CASE WHEN src_local=0 AND dst_local=1 THEN packet_count ELSE 0 END AS inbound_packets,
                    CASE WHEN src_local=1 AND dst_local=0 THEN packet_count ELSE 0 END AS outbound_packets,
                    CASE WHEN src_local=0 AND dst_local=1 THEN byte_count ELSE 0 END AS inbound_bytes,
                    CASE WHEN src_local=1 AND dst_local=0 THEN byte_count ELSE 0 END AS outbound_bytes,
                    CASE WHEN src_local=dst_local THEN packet_count ELSE 0 END AS unknown_packets,exact_seen,NULL AS remote_ip
                FROM oriented"""
        with timing.measure("aggregate"):
            c.execute(f"""CREATE TEMP TABLE ip_groups AS
                WITH records AS MATERIALIZED (
                    SELECT f.*,(f.a_ip IN (SELECT value FROM json_each({locals_sql}))) AS a_local,
                        (f.b_ip IN (SELECT value FROM json_each({locals_sql}))) AS b_local
                    FROM {source}
                )
                {project}""", arguments)
        with timing.measure("scan"):
            # Non-transport frames are absent from flows. The flow index
            # restricts this query to the NULL slice of each complete capture.
            unclassified = [cid for cid in window.whole
                            if window.captures[cid]["total_packet_count"] != window.captures[cid]["analyzed_packet_count"]]
            if unclassified:
                sql, values = packet_ip_groups(window, unclassified, only_unclassified=True)
                c.execute("INSERT INTO ip_groups " + sql, values)
            if partial:
                sql, values = packet_ip_groups(window, partial)
                c.execute("INSERT INTO ip_groups " + sql, values)
    else:
        with timing.measure("scan"):
            for offset in range(0, max(1, len(partial)), 64):
                sql, values = packet_ip_groups(window, partial[offset:offset + 64])
                command = "INSERT INTO ip_groups " if offset else "CREATE TEMP TABLE ip_groups AS "
                c.execute(command + sql, values)


def endpoint_time(c, endpoint, ip, first):
    stamp, order, extreme = ("first_seen", "ASC", "MIN") if first else ("last_seen", "DESC", "MAX")
    best = None
    # Flow extrema bound either endpoint direction. Probe only the flows
    # whose bounds can still affect the returned row.
    for flow, bound, exact in c.execute(f"""
        SELECT flow_id,{stamp},exact_seen FROM ip_attributed WHERE ip=? ORDER BY {stamp} {order}
    """, (ip,)):
        if best is not None and (bound >= best if first else bound <= best):
            break
        value = bound if exact else c.execute(f"""
            SELECT {extreme}(time_seconds+time_nanoseconds/1e9) FROM packets
            WHERE capture_id=(SELECT capture_id FROM flows WHERE id=?) AND flow_id=? AND {endpoint}=?
        """, (flow, flow, ip)).fetchone()[0]
        if value is not None and (best is None or (value < best if first else value > best)):
            best = value
    return utc(best)


def monitor_ip_page(window, body):
    c, timing, cache = window.c, window.timing, window.cache
    filters, args = ip_filters(body)
    key = window.key("ip_page", tuple(filters), tuple(args), body.view, body.min_flows, body.min_packets, body.min_bytes,
                     body.sort, body.order, body.limit, body.offset)
    if (cached := cache.get(key, timing)) is not None:
        return cached
    deferred_times = body.view in ("source", "destination") and body.sort not in ("first_seen", "last_seen")
    ip_window_groups(window, body.view, deferred_times)
    if body.view == "remote":
        attribution = "remote_ip"
    elif body.view == "destination":
        attribution = "destination_ip"
    else:
        attribution = "source_ip"
    with timing.measure("aggregate"):
        c.execute(f"CREATE TEMP TABLE ip_attributed AS SELECT *,{attribution} AS ip FROM ip_groups")
    with timing.measure("count"):
        no_ip = "ip IS NULL"
        if body.view == "endpoints":
            no_ip += " AND destination_ip IS NULL"
        packets, unassigned = c.execute(
            f"SELECT COALESCE(SUM(packet_count),0),COALESCE(SUM(CASE WHEN {no_ip} THEN packet_count ELSE 0 END),0) FROM ip_attributed"
        ).fetchone()
    endpoints = """SELECT flow_id,source_ip,destination_ip,first_seen,last_seen,packet_count,byte_count,
                          inbound_packets,outbound_packets,inbound_bytes,outbound_bytes,unknown_packets,exact_seen,ip
                   FROM ip_attributed"""
    if body.view == "endpoints":
        endpoints += """ UNION ALL SELECT flow_id,source_ip,destination_ip,first_seen,last_seen,packet_count,byte_count,
                          inbound_packets,outbound_packets,inbound_bytes,outbound_bytes,unknown_packets,exact_seen,destination_ip
                         FROM ip_attributed WHERE destination_ip IS NOT source_ip"""
    additive = ("packet_count", "byte_count", "inbound_packets", "outbound_packets",
                "inbound_bytes", "outbound_bytes", "unknown_packets")
    sum_counts = ",".join(f"SUM({field}) AS {field}" for field in additive)
    with timing.measure("aggregate"):
        c.execute(f"""
            CREATE TEMP TABLE ip_results AS
            WITH per_flow AS (
                SELECT ip,f.protocol,f.a_ip,f.a_port,f.b_ip,f.b_port,
                    MIN(e.first_seen) AS first_seen,MAX(e.last_seen) AS last_seen,{sum_counts}
                FROM ({endpoints}) e LEFT JOIN flows f ON f.id=e.flow_id
                WHERE {" AND ".join(filters)} GROUP BY ip,f.protocol,f.a_ip,f.a_port,f.b_ip,f.b_port
            )
            SELECT ip,MIN(first_seen) AS first_seen,MAX(last_seen) AS last_seen,
                   {sum_counts},COUNT(protocol) AS flow_count
            FROM per_flow GROUP BY ip
        """, args)
    minimums, values = [], []
    for field, value in (("flow_count", body.min_flows), ("packet_count", body.min_packets), ("byte_count", body.min_bytes)):
        if value is not None:
            minimums.append(f"{field}>=?")
            values.append(value)
    where = " WHERE " + " AND ".join(minimums) if minimums else ""
    order = order_sql(SORT, body.sort, body.order, "byte_count DESC,ip_key(ip),ip", "ip_key(ip),ip")
    with timing.measure("count"):
        total = c.execute("SELECT COUNT(*) FROM ip_results" + where, values).fetchone()[0]
    with timing.measure("sort"):
        rows = c.execute(
            f"SELECT * FROM ip_results{where} ORDER BY {order} LIMIT ? OFFSET ?",
            (*values, body.limit, body.offset),
        ).fetchall() if body.offset < total else []
    items = [dict(row, first_seen=utc(row["first_seen"]), last_seen=utc(row["last_seen"]), local=body.view != "remote" and row["ip"] in window.local_ips)
             for row in rows]
    if deferred_times and items:
        with timing.measure("scan"):
            c.execute("CREATE INDEX temp.ip_attributed_by_ip ON ip_attributed(ip)")
            endpoint = "source_ip" if body.view == "source" else "destination_ip"
            for item in items:
                item["first_seen"] = endpoint_time(c, endpoint, item["ip"], first=True)
                item["last_seen"] = endpoint_time(c, endpoint, item["ip"], first=False)
    return cache.put(key, {
        "items": items, "total": total, "limit": body.limit, "offset": body.offset,
        "window_packets": packets, "unassigned_packets": unassigned, "view": body.view,
        **sort_echo(body.sort, body.order),
    })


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
    async def monitor_ips(job_id: UUID, body: IPQuery, request: Request):
        def query(cancelled, timing):
            with db.read(cancelled) as c:
                scope = MonitorScope(db, job_id, body.start, body.end, c, timing)
                window = Window(scope, c)
                extra = window.retained("ips") if body.view in ("remote", "endpoints") else set()
                if scope.segments and not extra and not any(metadata_ready(row) for row in scope.segments):
                    raise APIError(410, "IP_METADATA_UNAVAILABLE", "选区仅有汇总或元数据已过期，无法计算 IP 统计")
                page = monitor_ip_page(window, resolve(c, body))
                if settings.mode == "panel":
                    with timing.measure("annotate"):
                        page = annotate_page(c, deepcopy(page), ("ip",), geoip=app.state.geoip)
                from .retention import participation
                result = {**page, "participation": participation(scope, "ips", lambda r: metadata_ready(r) or r["capture_id"] in extra), "coverage": scope.coverage(), "data_version": scope.job["data_version"]}
            return timing.response(result)

        return await run_analysis(request, query)

    return router
