"""Durable deletion intents coordinate file cleanup and SQLite cascades."""
import logging
import re
import time
from typing import Literal
from uuid import UUID

from fastapi import APIRouter
from pydantic import BaseModel, ConfigDict, Field
from starlette.responses import JSONResponse

from ..http_utils import APIError
from ..packets.insights import ensure_saved_insights
from .compact import delete_packets
from .capacity import metadata_write

logger = logging.getLogger(__name__)
MAX_BATCH_CAPTURES = 50


class CaptureSelection(BaseModel):
    model_config = ConfigDict(extra="forbid")
    capture_ids: list[UUID] = Field(min_length=1, max_length=MAX_BATCH_CAPTURES)


class BatchRemoval(CaptureSelection):
    mode: Literal["raw", "batch"]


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
            # Isolate the L2 page delta from any other cascaded deletes.
            with metadata_write(connection):
                delete_packets(connection, capture_id)
                if operation["mode"] == "batch":
                    connection.execute("DELETE FROM flows WHERE capture_id=?", (capture_id,))
            if operation["mode"] == "batch":
                # Keep task/request IDs for idempotence, explicitly mark removed results.
                connection.execute("UPDATE capture_jobs SET capture_id=NULL,result_deleted=1 WHERE capture_id=?", (capture_id,))
                connection.execute("DELETE FROM captures WHERE id=?", (capture_id,))
            else:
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


def batch_removal(settings, database, ids, mode):
    items = []
    for capture_id in dict.fromkeys(map(str, ids)):
        item = {"capture_id": capture_id}
        with database.read() as connection:
            capture = connection.execute(
                "SELECT status,monitor_id,raw_path FROM captures WHERE id=?", (capture_id,)
            ).fetchone()
            prior = connection.execute(
                "SELECT mode,state FROM capture_removals WHERE capture_id=?", (capture_id,)
            ).fetchone()
            monitor = connection.execute(
                "SELECT 1 FROM monitor_jobs WHERE id=?", (capture_id,)
            ).fetchone()
        if monitor or (capture and capture["monitor_id"]):
            item.update(status="skipped", code="MONITOR_CAPTURE", message="持续监控任务及轮转分段不能批量删除")
        elif not capture and not prior:
            item.update(status="skipped", code="CAPTURE_NOT_FOUND", message="当前来源没有此批次")
        elif prior and prior["state"] == "completed" and (prior["mode"] == mode or prior["mode"] == "batch"):
            item.update(status="skipped", code="ALREADY_REMOVED", message="所选内容已清理")
        elif capture and capture["status"] in ("queued", "analyzing"):
            item.update(status="failed", code="CAPTURE_IN_USE", message="正在导入或解析的批次不能清理")
        elif mode == "raw" and capture and not capture["raw_path"] and (not prior or prior["state"] == "completed"):
            item.update(status="skipped", code="RAW_CAPTURE_EXPIRED", message="批次没有可清理的原包")
        else:
            try:
                result = remove_capture(settings, database, capture_id, mode)
                if result["already_completed"]:
                    item.update(status="skipped", code="ALREADY_REMOVED", message="所选内容已清理")
                else:
                    item.update(status="completed", message="已清理")
            except APIError as error:
                item.update(status="failed", code=error.code, message=error.message)
        items.append(item)
    return {"mode": mode, "items": items}


def create_removal_router(settings, database):
    router = APIRouter(prefix="/api/v1/captures", tags=["批次清理"])

    @router.post("/batch")
    def remove_selected(body: BatchRemoval):
        return batch_removal(settings, database, body.capture_ids, body.mode)

    @router.delete("/{capture_id}/raw")
    def clear_raw(capture_id: UUID):
        return remove_capture(settings, database, str(capture_id), "raw")

    @router.delete("/{capture_id}")
    def delete_batch(capture_id: UUID):
        return remove_capture(settings, database, str(capture_id), "batch")

    return router
