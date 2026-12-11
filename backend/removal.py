"""Durable deletion intents coordinate file cleanup and SQLite cascades."""
import logging
import re
import time
from uuid import UUID

from fastapi import APIRouter
from starlette.responses import JSONResponse

from .http_utils import APIError
from .insights import ensure_saved_insights

logger = logging.getLogger(__name__)


class CaptureReadLease:
    def __init__(self, app, database):
        self.app, self.database = app, database

    async def __call__(self, scope, receive, send):
        match = re.match(r"^/api/v1/captures/([^/]+)(?:/|$)", scope.get("path", ""))
        if scope["type"] != "http" or not match or scope["method"] not in ("GET", "POST"):
            return await self.app(scope, receive, send)
        try:
            with self.database.file_lease(match[1]):
                await self.app(scope, receive, send)
        except APIError as error:
            await JSONResponse({"error": {"code": error.code, "message": error.message}}, status_code=error.status)(scope, receive, send)


def finish_removal(settings, database, capture_id):
    with database.connect() as connection:
        operation = connection.execute("SELECT * FROM capture_removals WHERE capture_id=?", (capture_id,)).fetchone()
    if operation["state"] == "completed":
        return {"capture_id": capture_id, "mode": operation["mode"], "status": "completed", "already_completed": True}
    try:
        with database.connect() as connection:
            paths={row[0] for row in connection.execute('SELECT path FROM storage_assets WHERE capture_id=?',(capture_id,))}
        if operation['raw_path']:paths.add(operation['raw_path'])
        for raw_path in paths:
            path = (settings.data_dir / raw_path).resolve()
            if path.parent != (settings.data_dir / "captures").resolve():
                raise OSError("Unexpected capture file path")
            path.unlink(missing_ok=True)
        with database.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            if operation["mode"] == "batch":
                # Keep task/request IDs for idempotence, explicitly mark removed results.
                connection.execute("UPDATE capture_jobs SET capture_id=NULL,result_deleted=1 WHERE capture_id=?", (capture_id,))
                connection.execute("DELETE FROM captures WHERE id=?", (capture_id,))
            else:
                connection.execute("DELETE FROM packets WHERE capture_id=?", (capture_id,))
                connection.execute("DELETE FROM storage_assets WHERE capture_id=?",(capture_id,))
                connection.execute("UPDATE captures SET raw_path=NULL,raw_layer=NULL,packet_index_status='unavailable',packet_index_error=NULL WHERE id=?", (capture_id,))
            connection.execute("UPDATE capture_removals SET state='completed',error=NULL,updated_at=? WHERE capture_id=?", (time.time(), capture_id))
    except Exception as error:
        logger.warning("Capture cleanup pending for %s: %s", capture_id, type(error).__name__)
        with database.connect() as connection:
            connection.execute("UPDATE capture_removals SET error=?,updated_at=? WHERE capture_id=?", (type(error).__name__, time.time(), capture_id))
        raise APIError(503, "CAPTURE_REMOVAL_PENDING", "文件或数据库清理尚未完成，已保存恢复记录；请重试，服务启动与定期清理也会恢复") from error
    return {"capture_id": capture_id, "mode": operation["mode"], "status": "completed", "already_completed": False}


def remove_capture(settings, database, capture_id, mode):
    with database.storage_lock, database.raw_lock:
        if database.raw_readers.get(capture_id):
            raise APIError(409, "CAPTURE_IN_USE", "该批次正在被查询或建立索引，请完成后再清理")
        with database.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            old = connection.execute("SELECT * FROM capture_removals WHERE capture_id=?", (capture_id,)).fetchone()
            if old and (old["mode"] == mode or old["mode"] == "batch"):
                pass
            else:
                capture = connection.execute("SELECT * FROM captures WHERE id=?", (capture_id,)).fetchone()
                if not capture:
                    raise APIError(404, "CAPTURE_NOT_FOUND", "未找到待清理的分析批次")
                active = connection.execute("SELECT 1 FROM capture_jobs WHERE capture_id=? AND status IN ('queued','capturing','analyzing')", (capture_id,)).fetchone()
                converting=connection.execute("SELECT 1 FROM storage_operations WHERE capture_id=? AND state!='completed'",(capture_id,)).fetchone()
                if capture["status"] in ("queued", "analyzing") or capture["packet_index_status"] == "indexing" or active or converting:
                    raise APIError(409, "CAPTURE_IN_USE", "正在导入、解析、采集或建立索引的批次不能删除")
                if old and old["state"] == "pending":
                    raise APIError(409, "CAPTURE_REMOVAL_PENDING", "请先完成已提交的原包清理，再删除整个批次")
                now = time.time()
                if mode == "raw":
                    ensure_saved_insights(connection, capture_id)
                connection.execute("INSERT INTO capture_removals VALUES (?,?,'pending',?,NULL,?,?) "
                                   "ON CONFLICT(capture_id) DO UPDATE SET mode=excluded.mode,state='pending',raw_path=excluded.raw_path,error=NULL,updated_at=excluded.updated_at",
                                   (capture_id, mode, capture["raw_path"], now, now))
        return finish_removal(settings, database, capture_id)


def recover_removals(settings, database):
    with database.storage_lock, database.raw_lock:
        with database.connect() as connection:
            pending = connection.execute("SELECT capture_id FROM capture_removals WHERE state='pending'").fetchall()
        for row in pending:
            if database.raw_readers.get(row[0]):
                continue
            try:
                finish_removal(settings, database, row[0])
            except APIError:
                pass


def create_removal_router(settings, database):
    router = APIRouter(prefix="/api/v1/captures", tags=["批次清理"])

    @router.delete("/{capture_id}/raw")
    def clear_raw(capture_id: UUID):
        return remove_capture(settings, database, str(capture_id), "raw")

    @router.delete("/{capture_id}")
    def delete_batch(capture_id: UUID):
        return remove_capture(settings, database, str(capture_id), "batch")

    return router
