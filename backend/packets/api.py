import calendar
import re
from datetime import datetime, timezone
from decimal import Decimal
from typing import Callable

from fastapi import APIRouter, Path, Query, Response

from ..config import Settings
from ..core.analyzer import AnalysisError
from ..core.dissection import PacketDissector
from ..storage.db import Database
from ..http_utils import APIError, IPSide
from ..ingest.local_addresses import capture_ip_condition
from ..analysis.book import annotate_page
from ..models import Direction, PacketDetail, PacketSummary, SortedPage
from ..query_order import PACKET_SORT, order_sql, sort_echo


def packet_summary(row,capture=None, *, replay=False):
    item = dict(row)
    item['original_captured_length']=item['captured_length']
    item['raw_layer']=capture['raw_layer'] if capture and capture['raw_path'] else None
    if replay:
        item["replay"] = True
        if item["raw_layer"] == "L1":
            item["original_captured_length"] = None
    if capture and capture['raw_snaplen']:
        item['captured_length']=min(item['captured_length'],capture['raw_snaplen'])
    seconds, nanos = item.pop("time_seconds"), item.pop("time_nanoseconds")
    item["timestamp"] = datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S") + f".{nanos:09d}Z"
    # A string preserves nanoseconds through JSON and JavaScript number parsing.
    item["timestamp_epoch"] = str(Decimal(seconds) + Decimal(nanos) / 1_000_000_000)
    item["protocols"] = [name for name in item["protocols"].split(":") if name]
    return item


def packet_boundary(value: str | None):
    if value is None:
        return None
    match = re.fullmatch(r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2})", value)
    if not match:
        raise APIError(422, "INVALID_TIME", "包查询时间须使用带时区的 RFC 3339 格式，最多支持 9 位小数")
    try:
        date = datetime.fromisoformat(match[1] + match[3].replace("Z", "+00:00")).astimezone(timezone.utc)
    except (ValueError, OverflowError) as error:
        raise APIError(422, "INVALID_TIME", "包查询时间无效") from error
    return calendar.timegm(date.utctimetuple()), int((match[2] or "0").ljust(9, "0"))


def create_packet_router(settings: Settings, database: Database, completed_capture: Callable, geoip=None) -> APIRouter:
    router = APIRouter(prefix="/api/v1/captures/{capture_id}/packets", tags=["离线包查询"])
    dissector = PacketDissector(settings.tshark_path, settings.packet_query_timeout_seconds)

    def available(capture_id,raw=False,replay=False):
        capture = completed_capture(capture_id)
        if raw and (capture["raw_path"] is None or not (settings.data_dir / capture["raw_path"]).is_file()):
            raise APIError(410, "RAW_CAPTURE_EXPIRED", "原始抓包已清理或丢失，包查询不可用，流与曲线汇总仍可查询")
        if replay and raw and (capture["monitor_id"] or capture["source_type"] == "import"):
            return capture
        if not capture['metadata_available']:
            raise APIError(410,'PACKET_METADATA_EXPIRED','逐包元数据已回收，保留的聚合仍可查询')
        if capture['packet_index_status']=='unavailable':
            raise APIError(410,'RAW_CAPTURE_EXPIRED','逐包索引已回收或清理，仍可查看保留的会话与聚合')
        if capture["packet_index_status"] == "failed":
            raise APIError(503, "PACKET_INDEX_FAILED", capture["packet_index_error"] or "逐包索引建立失败，请重新导入")
        if capture["packet_index_status"] != "ready":
            raise APIError(409, "PACKET_INDEX_NOT_READY", "正在为历史批次建立逐包索引，请稍后重试")
        return capture

    def packet_row(capture_id, packet_id):
        with database.connect() as connection:
            row = connection.execute("SELECT * FROM packets WHERE capture_id=? AND packet_id=?", (capture_id, packet_id)).fetchone()
        if not row:
            raise APIError(404, "PACKET_NOT_FOUND", "该批次中未找到指定数据包")
        return row

    def query_error(error):
        status = {"PACKET_QUERY_TIMEOUT": 504, "TSHARK_UNAVAILABLE": 503, "PACKET_QUERY_BUSY": 503,
                  "PACKET_DETAIL_TOO_LARGE": 413, "CAPTURE_CHANGED": 409}.get(error.code, 502)
        return APIError(status, error.code, str(error))

    @router.get("", response_model=SortedPage[PacketSummary], response_model_exclude_unset=True)
    def list_packets(capture_id: str, start: str | None = Query(None, max_length=40), end: str | None = Query(None, max_length=40),
                     flow_id: int | None = Query(None, ge=1), ip: str | None = None, ip_side: IPSide = "any",
                     port: int | None = Query(None, ge=0, le=65535),
                     protocol: str | None = Query(None, min_length=1, max_length=64, pattern=r"^[a-zA-Z0-9_.-]+$"),
                     direction: Direction | None = None, limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0),
                     sort: str | None = Query(None, max_length=24), order: str = "asc", replay: bool = False):
        ordering = order_sql(PACKET_SORT, sort, order, "packet_id", "packet_id")
        start_at, end_at = packet_boundary(start), packet_boundary(end)
        if start_at is not None and end_at is not None and start_at >= end_at:
            raise APIError(422, "INVALID_TIME_RANGE", "start 必须早于 end（end 不包含）")
        with database.file_lease(capture_id):
            capture=available(capture_id, raw=replay, replay=replay)
            conditions, parameters = ["capture_id=?"], [capture_id]
            if flow_id is not None:
                if replay:
                    raise APIError(422, "REPLAY_FILTER_UNAVAILABLE", "原包回源支持包筛选，会话筛选需要常驻索引")
                with database.connect() as connection:
                    if not connection.execute("SELECT 1 FROM flows WHERE capture_id=? AND id=?", (capture_id, flow_id)).fetchone():
                        raise APIError(404, "FLOW_NOT_FOUND", "该批次中未找到指定会话")
                conditions.append("flow_id=?")
                parameters.append(flow_id)
            if ip is not None:
                clause, args = capture_ip_condition(ip, ip_side, capture)
                conditions.append(clause)
                parameters.extend(args)
            if port is not None:
                conditions.append("(source_port=? OR destination_port=?)")
                parameters.extend((port, port))
            if protocol is not None:
                conditions.append("(instr(':' || protocols || ':', ':' || ? || ':')>0 OR lower(protocol)=?)")
                parameters.extend((protocol.lower(), protocol.lower()))
            if direction is not None:
                conditions.append("direction=?")
                parameters.append(direction)
            for boundary, comparison in ((start_at, ">="), (end_at, "<")):
                if boundary is not None:
                    conditions.append(f"(time_seconds,time_nanoseconds) {comparison} (?,?)")
                    parameters.extend(boundary)
            where = " AND ".join(conditions)
            if replay and capture["source_type"] == "import":
                page = database.replay.capture_page(capture, start_at, end_at, where, parameters, ordering, limit, offset)
                page.update(sort_echo(sort, order))
                if settings.mode != "panel":
                    return page
                with database.read() as connection:
                    return annotate_page(connection, page, ("source_ip", "destination_ip"), geoip=geoip)
            with database.read() as connection:
                total = connection.execute(f"SELECT COUNT(*) FROM packets WHERE {where}", parameters).fetchone()[0]
                rows = connection.execute(f"SELECT * FROM packets WHERE {where} ORDER BY {ordering} LIMIT ? OFFSET ?",
                                          [*parameters, limit, offset]).fetchall()
                page = {"items": [packet_summary(row,capture) for row in rows], "total": total,
                        "limit": limit, "offset": offset, **sort_echo(sort, order)}
                return annotate_page(connection, page, ("source_ip", "destination_ip"), geoip=geoip) if settings.mode == "panel" else page

    @router.get("/{packet_id}", response_model=PacketDetail, response_model_exclude={"address_geo"})
    def get_packet(capture_id: str, packet_id: int = Path(..., ge=1), replay: bool = False):
        with database.file_lease(capture_id):
            capture = available(capture_id, raw=True, replay=replay)
            row = database.replay.single(capture, packet_id) if replay and (capture["monitor_id"] or capture["source_type"] == "import") else packet_row(capture_id, packet_id)
            try:
                tree = dissector.protocol_tree(settings.data_dir / capture["raw_path"], packet_id)
            except AnalysisError as error:
                raise query_error(error) from error
            return {**packet_summary(row,capture,replay=bool(replay and (capture["monitor_id"] or capture["source_type"] == "import"))), "protocol_tree": tree}

    @router.get("/{packet_id}/bytes", response_class=Response,
                responses={200: {"content": {"application/octet-stream": {"schema": {"type": "string", "format": "binary"}}}}})
    def get_bytes(capture_id: str, packet_id: int = Path(..., ge=1), replay: bool = False):
        with database.file_lease(capture_id):
            capture = available(capture_id, raw=True, replay=replay)
            row = database.replay.single(capture, packet_id) if replay and (capture["monitor_id"] or capture["source_type"] == "import") else packet_row(capture_id, packet_id)
            try:
                retained=packet_summary(row,capture)['captured_length']
                data = dissector.raw_bytes(settings.data_dir / capture["raw_path"], packet_id, retained)
            except AnalysisError as error:
                raise query_error(error) from error
            return Response(content=data, media_type="application/octet-stream", headers={
                "X-Packet-Source": ("replay" if replay and (capture["monitor_id"] or capture["source_type"] == "import") else "index") + "-" + (capture["raw_layer"] or "raw"),
                "X-Packet-Id": str(packet_id), "X-Frame-Length": str(row["frame_length"]),
                "X-Captured-Length": str(retained), "Cache-Control": "no-store"})

    return router
