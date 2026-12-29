import asyncio
import logging
import os
import time
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException

from . import VERSION
from .config import ROOT, Settings
from .core.analyzer import check_tshark
from .storage.db import Database
from .http_utils import APIError
from .packets.api import create_packet_router
from .ingest.api import UploadBodyLimit, create_import_router
from .ingest.flow_queries import create_flow_router
from .analysis.book import create_book_router
from .analysis.ip import create_ip_router
from .analysis.history import create_history_router
from .analysis.traffic import create_traffic_router
from .geo.geoip import IPEnricher, create_geoip_router
from .packets.coloring import create_coloring_router
from .detection.api import Detector, create_detection_router
from .ingest.alerts import create_alert_router
from .auth.agent import AgentAuthorization, SameOriginWrites
from .monitor.capture import CaptureService, dumpcap_health
from .monitor.capture_api import create_capture_router
from .nodes.gateway import NodeGateway, create_node_router
from .ingest.service import ImportService, recover_orphan_files
from .storage.removal import CaptureReadLease, create_removal_router, recover_removals
from .exports import create_export_router
from .packets.insights import create_insights_router
from .storage.api import create_storage_router
from .storage.storage import StorageManager
from .monitor.api import create_monitor_router
from .monitor.monitor import MonitorService
from .nodes.enrollment import create_enrollment_router
from .auth.panel import PanelAuthorization, create_auth_router, initialize_admin
from .nodes.link import LinkHub, create_link_router
from .analysis.workspace import create_workspace_router
from .nodes.releases import create_release_router
from .system import create_system_router

logger = logging.getLogger(__name__)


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

    app.include_router(create_system_router(app))
    app.include_router(create_storage_router(app))
    app.include_router(create_import_router(app))
    app.include_router(create_packet_router(settings, database, completed_capture, geoip))
    app.include_router(create_removal_router(settings, database))
    app.include_router(create_export_router(settings, database))
    app.include_router(create_insights_router(database, completed_capture))
    app.include_router(create_alert_router(database, completed_capture))
    app.include_router(create_history_router(app, completed_capture))
    app.include_router(create_flow_router(app, completed_capture))
    app.include_router(create_traffic_router(app, completed_capture))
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
