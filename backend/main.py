import asyncio
import hashlib
import json
import logging
import math
import time
from contextlib import asynccontextmanager
from datetime import datetime
import os
from pathlib import Path
from typing import Literal
from uuid import UUID, uuid4

from fastapi import FastAPI, File, Form, Query, Request, UploadFile
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException

from . import BUILD_ID, VERSION
from .config import ROOT, Settings
from .core.analyzer import check_tshark
from .storage.db import Database
from .models import (
    CaptureSummary,
    Direction,
    FlowSummary,
    HistoryPage,
    ImportStatus,
    Page,
    SortedPage,
    TrafficPage,
)
from .http_utils import APIError, IPSide, normalize_ip, time_range, utc
from .packets.api import create_packet_router, packet_boundary
from .ingest.flow_queries import flow_page, window_flows
from .ingest.local_addresses import canonical_ips, canonical_networks, capture_ip_condition
from .analysis.book import annotate_page, create_book_router
from .analysis.ip import create_ip_router
from .geo.geoip import IPEnricher, create_geoip_router
from .packets.coloring import create_coloring_router
from .detection.api import Detector, create_detection_router
from .query_order import FLOW_SORT, order_sql, sort_echo
from .analysis.history import capture_summary, create_history_router, history_response, offline_analysis
from .ingest.alerts import create_alert_router
from .auth.agent import AgentAuthorization, SameOriginWrites
from .monitor.capture import CaptureService, capture_interfaces, dumpcap_health
from .monitor.capture_api import create_capture_router
from .nodes.gateway import NodeGateway, create_node_router
from .analysis.query import run_analysis
from .ingest.service import ImportService, recover_orphan_files
from .storage.removal import CaptureReadLease, create_removal_router, recover_removals
from .exports import create_export_router
from .packets.insights import create_insights_router
from .storage.storage import MetadataCleanup, StorageMaintenanceRequest, StorageManager, StoragePolicyUpdate
from .monitor.monitor import MonitorService, create_monitor_router
from .nodes.enrollment import create_enrollment_router
from .auth.panel import PanelAuthorization, create_auth_router, initialize_admin
from .nodes.link import LinkHub, create_link_router
from .analysis.workspace import create_workspace_router
from .nodes.releases import create_release_router

logger = logging.getLogger(__name__)
MAGIC = {
    b"\xd4\xc3\xb2\xa1",
    b"\xa1\xb2\xc3\xd4",
    b"\x4d\x3c\xb2\xa1",
    b"\xa1\xb2\x3c\x4d",
    b"\x0a\x0d\x0d\x0a",
}
MAX_PENDING_IMPORTS = 20


class UploadBodyLimit:
    def __init__(self, app, max_bytes: int):
        self.app, self.max_bytes = app, max_bytes

    async def __call__(self, scope, receive, send):
        if (
            scope["type"] != "http"
            or scope["method"] != "POST"
            or scope["path"] != "/api/v1/imports"
        ):
            return await self.app(scope, receive, send)
        consumed = 0

        async def limited_receive():
            nonlocal consumed
            message = await receive()
            consumed += len(message.get("body", b""))
            if consumed > self.max_bytes:
                raise HTTPException(status_code=413, detail="上传请求超过大小限制")
            return message

        await self.app(scope, limited_receive, send)


def import_summary(row) -> dict:
    return {
        "import_id": row["import_id"],
        "status": row["status"],
        "filename": row["filename"],
        "capture_id": row["id"] if row["status"] == "completed" else None,
        "processed_packets": row["processed_packets"],
        "offline_analysis": offline_analysis(row),
        "created_at": utc(row["created_at"]),
        "error": (
            {"code": row["error_code"], "message": row["error_message"]}
            if row["error_code"]
            else None
        ),
    }


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings()
    database = Database(settings.data_dir / "monitor.sqlite3")

    @asynccontextmanager
    async def lifespan(application: FastAPI):
        (settings.data_dir / "captures").mkdir(parents=True, exist_ok=True)
        database.initialize(new_schema=settings.new_db_schema)
        database.recover_interrupted()
        if settings.mode == "panel":
            initialize_admin(settings, database)
        if settings.mode == "agent":
            with database.connect() as connection:
                connection.execute(
                    "INSERT OR IGNORE INTO agent_credentials VALUES (1,?,?)",
                    (settings.agent_token, time.time()),
                )
        application.state.storage = StorageManager(settings, database)
        database.detector = Detector(database)
        application.state.storage.recover()
        recover_removals(settings, database)
        recover_orphan_files(settings, database)
        application.state.tshark = check_tshark(settings.tshark_path)
        if not application.state.tshark["available"]:
            logger.warning(application.state.tshark["message"])
        application.state.imports = ImportService(settings, database)
        if application.state.tshark["available"]:
            application.state.imports.backfill_existing()
        application.state.upload_lock = asyncio.Lock()
        if settings.mode == "agent":
            application.state.dumpcap = dumpcap_health(settings)
            application.state.capture = CaptureService(
                settings,
                database,
                application.state.imports,
                application.state.tshark["available"],
            )
            application.state.monitor = MonitorService(
                settings,
                database,
                application.state.imports,
                application.state.tshark["available"],
            )
            application.state.monitor.recover()
        else:
            application.state.links = LinkHub(application)
            application.state.gateway = NodeGateway(
                settings, database, application.state.links
            )
        # Recover the raw ledger before accepting writes. The maintenance
        # worker handles retention and the expensive capacity measurements.
        application.state.storage.reconcile()
        application.state.storage.request_maintenance()

        async def cleanup_loop():
            while True:
                await asyncio.sleep(10)
                application.state.storage.request_maintenance()

        cleanup = asyncio.create_task(cleanup_loop())

        async def health_loop():
            while True:
                if settings.mode == "panel":
                    with database.connect() as connection:
                        rows = connection.execute("SELECT * FROM nodes").fetchall()
                    await asyncio.gather(
                        *(application.state.gateway.probe(row) for row in rows),
                        return_exceptions=True,
                    )
                await asyncio.sleep(settings.node_health_interval_seconds)

        checks = asyncio.create_task(health_loop())

        async def recovery_loop():
            while True:
                await asyncio.sleep(5)
                if settings.mode == "agent":
                    try:
                        await asyncio.to_thread(application.state.monitor.recovery_tick)
                    except Exception:
                        logger.exception("Automatic capture recovery check failed")

        recoveries = asyncio.create_task(recovery_loop())
        try:
            runtime = os.getenv("MONITOR_READY_DIR")
            if runtime:
                (Path(runtime) / "ready").write_text(f"{os.environ.get('MONITOR_BOOT_PID', os.getpid())} {VERSION}", encoding="ascii")
            yield
        finally:
            cleanup.cancel()
            checks.cancel()
            recoveries.cancel()
            try:
                await cleanup
            except asyncio.CancelledError:
                pass
            try:
                await checks
            except asyncio.CancelledError:
                pass
            try:
                await recoveries
            except asyncio.CancelledError:
                pass
            if settings.mode == "agent":
                await asyncio.to_thread(application.state.monitor.close)
                application.state.capture.close()
            else:
                await application.state.links.close()
                await application.state.gateway.close()
            await asyncio.to_thread(database.replay.close)
            application.state.imports.close()
            await asyncio.to_thread(database.detector.close)
            application.state.storage.close()

    app = FastAPI(
        title="流量观测台" if settings.mode == "panel" else "流量采集 Agent",
        version=VERSION,
        lifespan=lifespan,
        description="离线与远程采集、多节点查询、协议与字节双向定位、协议分布、批次清理和秒级阈值告警。",
    )
    app.add_middleware(UploadBodyLimit, max_bytes=settings.max_upload_bytes + 1024**2)
    app.add_middleware(CaptureReadLease, database=database)
    if settings.mode == "agent":
        app.add_middleware(
            AgentAuthorization, token=settings.agent_token, database=database
        )
        original_openapi = app.openapi

        def secured_openapi():
            schema = original_openapi()
            schema.setdefault("components", {}).setdefault("securitySchemes", {})[
                "AgentBearer"
            ] = {"type": "http", "scheme": "bearer"}
            schema["security"] = [{"AgentBearer": []}]
            return schema

        app.openapi = secured_openapi
    else:
        app.add_middleware(SameOriginWrites)
        app.add_middleware(PanelAuthorization, database=database)
    app.state.database, app.state.settings = database, settings
    from .packets.replay import Replay
    database.replay = Replay(app)
    geoip = IPEnricher(settings.geoip_country_db, settings.geoip_asn_db) if settings.mode == "panel" else None
    app.state.geoip = geoip

    @app.exception_handler(APIError)
    async def api_error(_request, error):
        return JSONResponse(
            status_code=error.status,
            content={"error": {"code": error.code, "message": error.message}},
        )

    @app.exception_handler(RequestValidationError)
    async def validation_error(_request, error):
        details = [
            {"field": ".".join(map(str, item["loc"])), "message": item["msg"]}
            for item in error.errors()
        ]
        return JSONResponse(
            status_code=422,
            content={
                "error": {
                    "code": "INVALID_PARAMETER",
                    "message": "请求参数无效",
                    "details": details,
                }
            },
        )

    @app.exception_handler(HTTPException)
    async def http_error(_request, error):
        return JSONResponse(
            status_code=error.status_code,
            content={
                "error": {
                    "code": {404: "NOT_FOUND", 413: "FILE_TOO_LARGE"}.get(
                        error.status_code, "HTTP_ERROR"
                    ),
                    "message": str(error.detail),
                }
            },
        )

    @app.exception_handler(Exception)
    async def internal_error(_request, error):
        logger.error(
            "Request failed", exc_info=(type(error), error, error.__traceback__)
        )
        return JSONResponse(
            status_code=500,
            content={
                "error": {
                    "code": "INTERNAL_ERROR",
                    "message": "服务内部错误，请查看服务日志",
                }
            },
        )

    def completed_capture(capture_id: str):
        with database.connect() as connection:
            row = connection.execute(
                "SELECT * FROM captures WHERE id=? AND status='completed'",
                (capture_id,),
            ).fetchone()
        if not row:
            raise APIError(404, "CAPTURE_NOT_FOUND", "未找到已完成的抓包批次")
        return row

    if settings.mode == "panel":
        @app.get("/api/v1/runtime", tags=["系统"])
        def runtime_status():
            import platform
            import sqlite3
            from dataclasses import replace
            from .config import find_tshark, find_dumpcap

            detected = replace(settings, tshark_path=find_tshark(), dumpcap_path=find_dumpcap())
            shark = check_tshark(detected.tshark_path)
            os_info = {}
            try:
                os_info = platform.freedesktop_os_release()
            except OSError:
                pass
            distro = os_info.get("ID", "")
            command = None
            if distro in ("ubuntu", "debian"):
                command = "sudo apt-get update && sudo apt-get install tshark"
            elif distro in ("rocky", "almalinux", "alinux", "fedora"):
                command = "sudo dnf install wireshark-cli"
            elif distro == "alpine":
                command = "apk add tshark"
            return dict(version=VERSION, build=BUILD_ID, architecture=platform.machine(), sqlite=sqlite3.sqlite_version,
                        system=os_info.get("PRETTY_NAME", platform.system()), tshark=shark,
                        dumpcap=dumpcap_health(detected), data_dir=str(settings.data_dir),
                        writable=settings.data_dir.is_dir() and os.access(settings.data_dir, os.W_OK | os.X_OK),
                        install_command=command, restart_required=shark["available"] and (
                            not app.state.tshark["available"] or detected.tshark_path != settings.tshark_path))

    @app.get("/api/v1/health", tags=["系统"])
    def health():
        tool = app.state.tshark
        capture_ready, capture_error = False, None
        if settings.mode == "agent":
            try:
                capture_ready = (
                    tool["available"]
                    and app.state.dumpcap["available"]
                    and bool(capture_interfaces(settings))
                )
            except APIError as error:
                capture_error = error.message
        return {
            "mode": settings.mode,
            "status": "ok" if tool["available"] else "degraded",
            "analysis_ready": tool["available"],
            "capture_ready": capture_ready,
            "capture_error": capture_error,
            "dumpcap": app.state.dumpcap if settings.mode == "agent" else None,
            "tshark": tool,
            "limits": {
                "max_upload_bytes": settings.max_upload_bytes,
                "raw_quota_bytes": settings.raw_quota_bytes,
                "raw_retention_days": app.state.storage.policy().truncated_days,
                "capture_max_seconds": settings.capture_max_seconds,
                "capture_max_bytes": settings.capture_max_bytes,
            },
        }

    @app.get("/api/v1/storage", tags=["存储策略"])
    async def storage_status(request: Request):
        return await run_analysis(
            request, lambda cancelled, timing: timing.response(app.state.storage.status(timing, cancelled)),
        )

    @app.put("/api/v1/storage", tags=["存储策略"])
    def storage_update(body: StoragePolicyUpdate):
        return app.state.storage.update_policy(body)

    @app.post("/api/v1/storage/maintenance", status_code=202, tags=["存储策略"])
    def storage_cleanup(body: StorageMaintenanceRequest | None = None):
        return app.state.storage.start_maintenance(body.request_id, body.preview_id) if body else app.state.storage.start_maintenance()

    @app.post("/api/v1/storage/metadata/preview", tags=["存储策略"])
    def storage_metadata_preview(body: MetadataCleanup):
        return app.state.storage.preview_metadata_cleanup(body)

    @app.post("/api/v1/storage/maintenance/{task_id}/cancel", tags=["存储策略"])
    def storage_metadata_cancel(task_id: UUID):
        return app.state.storage.cancel_metadata_cleanup(task_id)

    @app.get("/api/v1/storage/maintenance/{task_id}", tags=["存储策略"])
    def storage_maintenance_status(task_id: UUID):
        return app.state.storage.maintenance_status(task_id)

    @app.post(
        "/api/v1/imports",
        status_code=202,
        response_model=ImportStatus,
        tags=["离线导入"],
    )
    async def upload_capture(
        file: UploadFile = File(...),
        local_ips: list[str] = Form(default=[]),
        local_networks: list[str] = Form(default=[]),
        analysis_mode: Literal["full", "auto", "summary"] = Form(default="auto"),
        reclaim_metadata: bool = Form(default=False),
        source_label: str = Form(default="", max_length=120),
        request_id: UUID | None = Form(default=None),
    ):
        try:
            if request_id is None and not app.state.tshark["available"]:
                raise APIError(503, "TSHARK_UNAVAILABLE", app.state.tshark["message"])
            if len(local_ips) > 64 or len(local_networks) > 64:
                raise APIError(422, "INVALID_IP", "本机 IP 和本地网段各最多支持 64 个")
            ips = canonical_ips(value.strip() for value in local_ips if value.strip())
            networks = canonical_networks(value.strip() for value in local_networks if value.strip())
            filename = (file.filename or "").replace("\\", "/").rsplit("/", 1)[-1]
            suffix = Path(filename).suffix.lower()
            if suffix not in (".pcap", ".pcapng"):
                raise APIError(422, "UNSUPPORTED_FILE", "请上传 .pcap 或 .pcapng 文件")
            if len(filename) > 255:
                raise APIError(422, "INVALID_FILENAME", "文件名不能超过 255 个字符")
            if file.size is not None and file.size > settings.max_upload_bytes:
                raise APIError(
                    413,
                    "FILE_TOO_LARGE",
                    f"单文件不能超过 {settings.max_upload_bytes // 1024**2} MiB",
                )
            if await file.read(4) not in MAGIC:
                raise APIError(
                    422, "INVALID_CAPTURE", "文件头不是有效的 PCAP/PCAPNG 格式"
                )
            await file.seek(0)
            source_label = source_label.strip()
            key = str(request_id) if request_id else None
            fingerprint = None
            if key:
                identity = [filename, ips, source_label]
                if networks or analysis_mode != "auto" or reclaim_metadata:
                    identity.extend((networks, analysis_mode, reclaim_metadata))
                digest = hashlib.sha256(json.dumps(identity).encode())
                while chunk := await file.read(1024**2):
                    digest.update(chunk)
                fingerprint = digest.hexdigest()
                await file.seek(0)
            capture_id, import_id = str(uuid4()), str(uuid4())
            raw_path = f"captures/{capture_id}{suffix}"
            target = settings.data_dir / raw_path
            async with app.state.upload_lock:
                with database.read() as connection:
                    existing = connection.execute(
                        "SELECT * FROM import_requests WHERE id=?", (key,)
                    ).fetchone() if key else None
                    if existing:
                        if existing["fingerprint"] != fingerprint:
                            raise APIError(409, "IMPORT_REQUEST_CONFLICT", "此导入请求编号已用于其他文件或参数")
                        if existing["capture_id"] is None:
                            raise APIError(410, "IMPORT_RESULT_REMOVED", "此请求的导入结果已删除")
                        row = connection.execute(
                            "SELECT * FROM captures WHERE id=?", (existing["capture_id"],)
                        ).fetchone()
                        return import_summary(row)
                    pending = connection.execute(
                        "SELECT COUNT(*) FROM captures WHERE status IN ('queued','analyzing') AND source_type='import' AND monitor_id IS NULL"
                    ).fetchone()[0]
                if not app.state.tshark["available"]:
                    raise APIError(503, "TSHARK_UNAVAILABLE", app.state.tshark["message"])
                if pending >= MAX_PENDING_IMPORTS:
                    raise APIError(503, "IMPORT_QUEUE_FULL", "离线导入队列已满，请稍后重试")
                reserve_bytes = (
                    file.size if file.size is not None else settings.max_upload_bytes
                )
                storage = app.state.storage
                with database.storage_lock:
                    with database.read() as reader:
                        live = reader.execute("""SELECT 1 FROM monitor_jobs
                            WHERE status IN ('queued','running','paused','stopping') LIMIT 1""").fetchone()
                    live_reserve = settings.monitor_segment_bytes if live else 0
                    if not storage.has_capacity(reserve_bytes + live_reserve):
                        raise APIError(
                            507,
                            "STORAGE_QUOTA_EXCEEDED",
                            "原包存储配额不足，请稍后重试或增加配额",
                        )
                    with database.connect() as connection:
                        connection.execute(
                            """INSERT INTO captures (id,import_id,filename,source_label,local_ips,local_networks,import_mode,
                                                      import_reclaim,raw_path,file_size,created_at,status)
                               VALUES (?,?,?,?,?,?,?,?,?,?,?,'queued')""",
                            (
                                capture_id,
                                import_id,
                                filename,
                                source_label,
                                json.dumps(ips), json.dumps(networks), analysis_mode, int(reclaim_metadata),
                                raw_path,
                                reserve_bytes,
                                time.time(),
                            ),
                        )
                try:
                    size = 0
                    with target.open("xb") as output:
                        while chunk := await file.read(1024**2):
                            size += len(chunk)
                            if size > reserve_bytes:
                                raise APIError(
                                    413, "FILE_TOO_LARGE", "文件超过单文件大小限制"
                                )
                            output.write(chunk)
                    with database.connect() as connection:
                        connection.execute(
                            "UPDATE captures SET file_size=? WHERE id=?",
                            (size, capture_id),
                        )
                        row = connection.execute(
                            "SELECT * FROM captures WHERE id=?", (capture_id,)
                        ).fetchone()
                        if key:
                            connection.execute(
                                "INSERT INTO import_requests VALUES (?,?,?)", (key, fingerprint, capture_id)
                            )
                except BaseException:
                    target.unlink(missing_ok=True)
                    with database.connect() as connection:
                        connection.execute(
                            "DELETE FROM captures WHERE id=?", (capture_id,)
                        )
                    raise
                app.state.imports.submit_offline(capture_id)
            return import_summary(row)
        finally:
            await file.close()

    @app.get("/api/v1/imports", response_model=Page[ImportStatus], tags=["离线导入"])
    def list_imports(
        limit: int = Query(20, ge=1, le=200), offset: int = Query(0, ge=0)
    ):
        with database.connect() as connection:
            total = connection.execute("SELECT COUNT(*) FROM captures").fetchone()[0]
            rows = connection.execute(
                "SELECT * FROM captures ORDER BY created_at DESC, id LIMIT ? OFFSET ?",
                (limit, offset),
            ).fetchall()
        return {
            "items": [import_summary(row) for row in rows],
            "total": total,
            "limit": limit,
            "offset": offset,
        }

    @app.get(
        "/api/v1/imports/{import_id}", response_model=ImportStatus, tags=["离线导入"]
    )
    def get_import(import_id: str):
        with database.connect() as connection:
            row = connection.execute(
                "SELECT * FROM captures WHERE import_id=?", (import_id,)
            ).fetchone()
        if not row:
            raise APIError(404, "IMPORT_NOT_FOUND", "未找到导入任务")
        return import_summary(row)

    @app.get("/api/v1/captures", response_model=HistoryPage, response_model_exclude_unset=True, tags=["历史批次"])
    def list_captures(
        limit: int = Query(20, ge=1, le=200),
        offset: int = Query(0, ge=0),
        include_segments: bool = False,
        include_monitors: bool = False,
        sort: str | None = Query(None, max_length=24),
        order: str = "desc",
    ):
        return history_response(database, limit, offset, sort, order,
                                include_monitors=include_monitors, include_segments=include_segments)

    @app.get(
        "/api/v1/captures/{capture_id}",
        response_model=CaptureSummary,
        tags=["历史批次"],
    )
    def get_capture(capture_id: str):
        capture = completed_capture(capture_id)
        policy = app.state.storage.policy()
        age = time.time() - (capture["completed_at"] or capture["created_at"])
        return {
            **capture_summary(capture),
            "traffic_resolutions": [
                interval
                for interval, days in (
                    (1, policy.seconds_days),
                    (60, policy.minutes_days),
                    (3600, policy.hours_days),
                )
                if 0 < capture["analysis_traffic_grain"] <= interval and age <= days * 86400
            ],
        }

    @app.get(
        "/api/v1/captures/{capture_id}/flows",
        response_model=SortedPage[FlowSummary],
        response_model_exclude_unset=True,
        tags=["分析结果"],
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

    @app.get(
        "/api/v1/captures/{capture_id}/traffic",
        response_model=TrafficPage,
        tags=["分析结果"],
    )
    def get_traffic(
        capture_id: str,
        start: datetime | None = None,
        end: datetime | None = None,
        direction: Direction | None = None,
        limit: int = Query(3600, ge=1, le=10000),
        offset: int = Query(0, ge=0),
        interval_seconds: int = Query(1),
    ):
        capture = completed_capture(capture_id)
        if interval_seconds not in (1, 60, 3600):
            raise APIError(422, "INVALID_PARAMETER", "粒度仅支持 1、60、3600 秒")
        if not 0 < capture["analysis_traffic_grain"] <= interval_seconds:
            raise APIError(410, "TRAFFIC_RESOLUTION_UNAVAILABLE", "所选粒度未生成，请查看此批次可用的聚合粒度")
        policy = app.state.storage.policy()
        days = {
            1: policy.seconds_days,
            60: policy.minutes_days,
            3600: policy.hours_days,
        }[interval_seconds]
        if (
            time.time() - (capture["completed_at"] or capture["created_at"])
            > days * 86400
        ):
            raise APIError(
                410,
                "TRAFFIC_RESOLUTION_EXPIRED",
                "所选粒度已到保留目标，请选择仍可用的更粗粒度",
            )
        start_at, end_at = time_range(start, end, whole_seconds=True)
        first = (
            math.floor(capture["start_time"] / interval_seconds) * interval_seconds
            if capture["start_time"] is not None
            else None
        )
        last = (
            (math.floor(capture["end_time"] / interval_seconds) + 1) * interval_seconds
            if capture["end_time"] is not None
            else None
        )
        low = (
            max(first, int(start_at))
            if first is not None and start_at is not None
            else first
        )
        high = (
            min(last, int(end_at)) if last is not None and end_at is not None else last
        )
        if low is not None:
            low = math.ceil(low / interval_seconds) * interval_seconds
        total = (
            max(0, math.ceil((high - low) / interval_seconds))
            if low is not None and high is not None
            else 0
        )
        items = []
        if total and offset < total:
            page_low, page_high = low + offset * interval_seconds, min(
                high, low + (offset + limit) * interval_seconds
            )
            table = "traffic_buckets" if interval_seconds == 1 else "traffic_rollups"
            sql = f"SELECT bucket_start, SUM(packet_count) AS packets, SUM(byte_count) AS bytes FROM {table} "
            sql += "WHERE capture_id=? AND bucket_start>=? AND bucket_start<?"
            params = [capture_id, page_low, page_high]
            if interval_seconds != 1:
                sql += " AND interval_seconds=?"
                params.append(interval_seconds)
            if direction:
                sql += " AND direction=?"
                params.append(direction)
            with database.connect() as connection:
                rows = connection.execute(
                    sql + " GROUP BY bucket_start", params
                ).fetchall()
            counts = {
                row["bucket_start"]: (row["packets"], row["bytes"]) for row in rows
            }
            items = [
                {
                    "bucket_start": utc(second),
                    "packet_count": counts.get(second, (0, 0))[0],
                    "byte_count": counts.get(second, (0, 0))[1],
                }
                for second in range(page_low, page_high, interval_seconds)
            ]
        return {
            "items": items,
            "total": total,
            "limit": limit,
            "offset": offset,
            "direction": direction,
            "coverage_start": utc(first),
            "coverage_end": utc(last),
            "interval_seconds": interval_seconds,
        }

    app.include_router(create_packet_router(settings, database, completed_capture, geoip))
    app.include_router(create_removal_router(settings, database))
    app.include_router(create_export_router(settings, database))
    app.include_router(create_insights_router(database, completed_capture))
    app.include_router(create_alert_router(database, completed_capture))
    app.include_router(create_history_router(database))
    app.include_router(create_workspace_router(app))
    app.include_router(create_ip_router(app, completed_capture))
    app.include_router(create_detection_router(app))
    app.include_router(create_enrollment_router(app))
    if settings.mode == "agent":
        app.include_router(create_capture_router(app))
        app.include_router(create_monitor_router(app))
    else:
        app.include_router(create_book_router(database))
        app.include_router(create_geoip_router(geoip))
        app.include_router(create_coloring_router(database))
        app.include_router(create_node_router(app))
        app.include_router(create_auth_router(app))
        app.include_router(create_link_router(app))
        app.include_router(create_release_router(app))

    # The production frontend and API share one origin; development uses Vite's proxy.
    frontend = ROOT / "frontend/dist"
    if (
        settings.mode == "panel"
        and settings.web_enabled
        and (frontend / "index.html").is_file()
    ):
        if (frontend / "assets").is_dir():
            app.mount(
                "/assets", StaticFiles(directory=frontend / "assets"), name="assets"
            )

        @app.get("/", include_in_schema=False)
        def index():
            return FileResponse(frontend / "index.html")

        @app.get("/favicon.svg", include_in_schema=False)
        def favicon():
            return FileResponse(frontend / "favicon.svg")

        @app.get("/{path:path}", include_in_schema=False)
        def spa_fallback(path: str):
            if path == "api" or path.startswith(("api/", "assets/")):
                raise HTTPException(status_code=404)
            return FileResponse(frontend / "index.html")

    return app


app = create_app()
