"""Bounded, source-scoped archives of retained captures or selected frames."""

import io
import json
import struct
import threading
from collections import defaultdict
from uuid import UUID
from zipfile import ZIP_STORED, ZipFile

import zstandard
from fastapi import APIRouter, Depends, Response
from pydantic import BaseModel, ConfigDict, Field

from .export_pcap import ExportLimit, ReadBudget, copy_selected_frames
from .http_utils import APIError
from .core.pcap import open_capture
from .storage.removal import CaptureSelection

MAX_ARCHIVE_BYTES = 16 * 1024**2
MAX_PAYLOAD_BYTES = MAX_ARCHIVE_BYTES - 128 * 1024
MAX_PACKET_SELECTION = 200
PACKET_SCAN_BYTES = 64 * 1024**2
PACKET_SCAN_SECONDS = 12


class PacketReference(BaseModel):
    model_config = ConfigDict(extra="forbid")
    capture_id: UUID
    packet_id: int = Field(ge=1, le=2**63 - 1, strict=True)


class PacketSelection(BaseModel):
    model_config = ConfigDict(extra="forbid")
    packets: list[PacketReference] = Field(min_length=1, max_length=MAX_PACKET_SELECTION)


def attachment(buffer, filename):
    if buffer.tell() > MAX_ARCHIVE_BYTES:
        raise APIError(413, "EXPORT_TOO_LARGE", "导出超过 16 MiB，请减少选择项")
    return Response(buffer.getvalue(), media_type="application/zip", headers={
        "Content-Disposition": f'attachment; filename="{filename}"',
        "Cache-Control": "no-store",
    })


def write_manifest(archive, kind, items):
    archive.writestr("manifest.json", json.dumps({"version": 1, "kind": kind, "items": items}, ensure_ascii=False, indent=2))


def raw_capture(settings, capture):
    if not capture["raw_path"]:
        raise APIError(410, "RAW_CAPTURE_EXPIRED", "没有可用的抓包文件")
    path = (settings.data_dir / capture["raw_path"]).resolve()
    if path.parent != (settings.data_dir / "captures").resolve() or not path.is_file():
        raise APIError(410, "RAW_CAPTURE_EXPIRED", "没有可用的抓包文件")
    return path


def capture_by_id(connection, capture_id):
    return connection.execute("SELECT * FROM captures WHERE id=?", (capture_id,)).fetchone()


def export_captures(settings, database, selection):
    buffer = io.BytesIO()
    items = []
    payload = 0
    with ZipFile(buffer, "w", compression=ZIP_STORED) as archive:
        for capture_id in dict.fromkeys(map(str, selection)):
            item = {"capture_id": capture_id}
            try:
                with database.file_lease(capture_id):
                    with database.connect() as connection:
                        capture = capture_by_id(connection, capture_id)
                    if capture is None:
                        raise APIError(404, "CAPTURE_NOT_FOUND", "当前来源没有此批次")
                    if capture["monitor_id"]:
                        raise APIError(422, "MONITOR_CAPTURE", "轮转分段请在监控报文列表中选包导出")
                    item["filename"] = capture["filename"]
                    if capture["status"] != "completed":
                        raise APIError(409, "CAPTURE_IN_USE", "批次尚未完成解析")
                    path = raw_capture(settings, capture)
                    size = path.stat().st_size
                    if size > MAX_PAYLOAD_BYTES - payload:
                        raise ExportLimit("Retained file exceeded the archive budget")
                    with path.open("rb") as source:
                        data = source.read(size + 1)
                    if len(data) != size:
                        raise OSError("Retained file size changed")
                    name = f"captures/{capture_id}{''.join(path.suffixes)}"
                    archive.writestr(name, data)
                    payload += size
                    item.update(status="completed", path=name, bytes=size, layer=capture["raw_layer"], snaplen=capture["raw_snaplen"])
            except APIError as error:
                item.update(status="skipped" if error.status in (404, 410, 422) else "failed", code=error.code, message=error.message)
            except ExportLimit:
                item.update(status="skipped", code="EXPORT_TOO_LARGE", message="此文件超过本次打包剩余容量")
            except OSError:
                item.update(status="failed", code="EXPORT_READ_FAILED", message="无法读取保存的抓包文件")
            items.append(item)
        write_manifest(archive, "captures", items)
    return attachment(buffer, "captures.zip")


def export_packets(settings, database, selection, source_id, logical):
    if logical:
        with database.connect() as connection:
            if not connection.execute("SELECT 1 FROM monitor_jobs WHERE id=?", (source_id,)).fetchone():
                raise APIError(404, "MONITOR_NOT_FOUND", "当前来源没有此监控任务")
    else:
        with database.connect() as connection:
            if not capture_by_id(connection, source_id):
                raise APIError(404, "CAPTURE_NOT_FOUND", "当前来源没有此批次")
    grouped = defaultdict(dict)
    for packet in selection:
        capture_id, number = str(packet.capture_id), packet.packet_id
        grouped[capture_id][number] = {"capture_id": capture_id, "packet_id": number}

    read_budget = ReadBudget(PACKET_SCAN_BYTES, PACKET_SCAN_SECONDS, MAX_PAYLOAD_BYTES)
    pcapng = io.BytesIO()
    output_frame = 0
    for capture_id, items in grouped.items():
        position = pcapng.tell()
        try:
            if not logical and capture_id != source_id:
                raise APIError(404, "PACKET_OUTSIDE_SOURCE", "报文不属于所选批次")
            with database.file_lease(capture_id):
                with database.read() as connection:
                    capture = capture_by_id(connection, capture_id)
                    if not capture or (logical and capture["monitor_id"] != source_id):
                        raise APIError(404, "PACKET_OUTSIDE_SOURCE", "报文不属于所选任务")
                    rows = {
                        row["packet_id"]: row for row in connection.execute(
                            "SELECT packet_id, time_seconds, time_nanoseconds, frame_length, captured_length FROM packets "
                            "WHERE capture_id=? AND packet_id IN (" + ",".join("?" for _ in items) + ")",
                            (capture_id, *items),
                        )
                    }
                path = raw_capture(settings, capture)
                if capture["status"] != "completed" or capture["packet_index_status"] != "ready":
                    raise APIError(409, "PACKET_INDEX_NOT_READY", "批次的逐包索引不可用")
                for number in items.keys() - rows.keys():
                    items[number].update(status="skipped", code="PACKET_NOT_FOUND", message="报文元数据不可用")
                if not rows:
                    continue
                with open_capture(path) as source:
                    frames = copy_selected_frames(source, pcapng, rows, capture["raw_snaplen"], read_budget, MAX_PAYLOAD_BYTES)
                for number, (original, captured, timed) in frames.items():
                    row = rows[number]
                    output_frame += 1
                    items[number].update(
                        status="completed", frame_length=original, captured_length=captured,
                        truncated=captured < original, layer=capture["raw_layer"], output_packet_id=output_frame,
                        time_seconds=row["time_seconds"] if timed else None,
                        time_nanoseconds=row["time_nanoseconds"] if timed else None,
                    )
        except APIError as error:
            issue = {"status": "skipped" if error.status in (404, 410) else "failed", "code": error.code, "message": error.message}
        except ExportLimit:
            issue = {"status": "skipped", "code": "EXPORT_LIMIT", "message": "已达到选包扫描时间、扫描字节或输出上限"}
        except (OSError, ValueError, struct.error, zstandard.ZstdError):
            issue = {"status": "failed", "code": "EXPORT_READ_FAILED", "message": "无法从保存的文件验证并提取所选报文"}
        else:
            continue
        pcapng.seek(position)
        pcapng.truncate()
        for item in items.values():
            if "status" not in item:
                item.update(issue)

    buffer = io.BytesIO()
    with ZipFile(buffer, "w", compression=ZIP_STORED) as archive:
        if pcapng.tell():
            archive.writestr("packets.pcapng", pcapng.getvalue())
        write_manifest(archive, "packets", [item for items in grouped.values() for item in items.values()])
    return attachment(buffer, "selected-packets.zip")


def create_export_router(settings, database):
    slot = threading.BoundedSemaphore(1)

    def export_slot():
        if not slot.acquire(blocking=False):
            raise APIError(503, "EXPORT_BUSY", "已有导出运行中，请稍后重试")
        try:
            yield
        finally:
            slot.release()

    router = APIRouter(prefix="/api/v1", tags=["抓包导出"], dependencies=[Depends(export_slot)])

    @router.post("/captures/export", response_class=Response)
    def selected_captures(body: CaptureSelection):
        return export_captures(settings, database, body.capture_ids)

    @router.post("/captures/{capture_id}/packets/export", response_class=Response)
    def selected_capture_packets(capture_id: UUID, body: PacketSelection):
        return export_packets(settings, database, body.packets, str(capture_id), False)

    @router.post("/analysis/monitors/{job_id}/packets/export", response_class=Response)
    def selected_monitor_packets(job_id: UUID, body: PacketSelection):
        return export_packets(settings, database, body.packets, str(job_id), True)

    return router
