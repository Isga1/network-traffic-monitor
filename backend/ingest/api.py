"""Offline import endpoints and the upload body limit middleware."""

import hashlib
import json
import time
from pathlib import Path
from typing import Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, File, Form, Query, UploadFile
from starlette.exceptions import HTTPException

from ..analysis.history import offline_analysis
from ..http_utils import APIError, utc
from ..models import ImportStatus, Page
from .local_addresses import canonical_ips, canonical_networks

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


def create_import_router(app):
    settings, database = app.state.settings, app.state.database
    router = APIRouter(prefix="/api/v1/imports", tags=["离线导入"])

    @router.post("", status_code=202, response_model=ImportStatus)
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

    @router.get("", response_model=Page[ImportStatus])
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

    @router.get("/{import_id}", response_model=ImportStatus)
    def get_import(import_id: str):
        with database.connect() as connection:
            row = connection.execute(
                "SELECT * FROM captures WHERE import_id=?", (import_id,)
            ).fetchone()
        if not row:
            raise APIError(404, "IMPORT_NOT_FOUND", "未找到导入任务")
        return import_summary(row)

    return router
