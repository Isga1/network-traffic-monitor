"""HTTP endpoints for continuous monitoring and interface traffic."""

import json
from uuid import UUID

from fastapi import APIRouter, Query
from pydantic import BaseModel, ConfigDict, Field

from ..http_utils import APIError, utc
from ..ingest.local_addresses import direction_statistics
from .coverage import traffic_window
from .segments import PENDING_SEGMENTS


class StartMonitor(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    request_id: UUID
    interface: str = Field(min_length=1, max_length=512)
    profile: str = Field(default="all", min_length=1, max_length=64)
    local_ips: list[str] | None = Field(default=None, max_length=64)
    source_label: str = Field(default="", max_length=120)
    recover_on_restart: bool = False
    recover_on_pressure: bool = False
    adaptive_summary: bool = False


def create_monitor_router(app):
    root = APIRouter(prefix="/api/v1/monitor", tags=["持续监控"])
    router = APIRouter(prefix="/jobs")

    @root.get("/interface-traffic")
    async def counters(
        interface: str = Query(min_length=1, max_length=512),
        interval_seconds: int = Query(5),
        limit: int = Query(300, ge=1, le=1440),
        start: str | None = None, end: str | None = None,
    ):
        from ..detection.api import seconds

        low, high = seconds(start), seconds(end)
        if interval_seconds not in (5, 60) or (low is not None and high is not None and low >= high):
            raise APIError(422, "INVALID_PARAMETER", "粒度或时间范围无效")
        return service().interface_counters.window(interface, start=low, end=high, interval=interval_seconds, limit=limit)

    def service():
        return app.state.monitor

    class RecoveryPolicy(BaseModel):
        model_config = ConfigDict(extra="forbid")
        on_restart: bool = False
        on_pressure: bool = False

    @router.put("/{job_id}/recovery")
    def recovery(job_id: UUID, body: RecoveryPolicy):
        service().get(job_id)
        with app.state.database.connect() as c:
            c.execute(
                "UPDATE monitor_jobs SET recovery_policy=?,healthy_checks=0 WHERE id=?",
                (body.model_dump_json(), str(job_id)),
            )
        return service().summary(service().get(job_id))

    @router.post("", status_code=202)
    def start(body: StartMonitor):
        return service().create(body)

    @router.get("")
    def jobs(limit: int = Query(20, ge=1, le=200), offset: int = Query(0, ge=0)):
        with app.state.database.read() as connection:
            rows = connection.execute(
                "SELECT * FROM monitor_jobs ORDER BY created_at DESC,id LIMIT ? OFFSET ?",
                (limit, offset),
            ).fetchall()
            total = connection.execute("SELECT COUNT(*) FROM monitor_jobs").fetchone()[
                0
            ]
            pending = {}
            if rows:
                ids = [row["id"] for row in rows]
                placeholders = ",".join("?" for _ in ids)
                pending = dict(connection.execute(
                    f"SELECT monitor_id,COUNT(*) FROM monitor_segments WHERE {PENDING_SEGMENTS} "
                    f"AND monitor_id IN ({placeholders}) GROUP BY monitor_id", ids,
                ))
        return {
            "items": [{**service().job_summary(row), "pending_segments": pending.get(row["id"], 0)} for row in rows],
            "total": total,
            "limit": limit,
            "offset": offset,
        }

    @router.get("/{job_id}")
    def job(job_id: UUID, light: bool = False):
        row = service().get(job_id)
        if light:
            return {"data_version": row["data_version"], "status": service().job_summary(row)["status"]}
        return service().summary(row)

    @router.post("/{job_id}/{action}")
    def action(job_id: UUID, action: str):
        if action not in ("stop", "pause", "resume"):
            raise APIError(404, "NOT_FOUND", "未知监控操作")
        return service().action(str(job_id), action)

    @router.get("/{job_id}/segments")
    def segments(
        job_id: UUID, limit: int = Query(20, ge=1, le=200), offset: int = Query(0, ge=0)
    ):
        service().get(job_id)
        with app.state.database.connect() as connection:
            rows = connection.execute(
                """SELECT s.*,COALESCE(s.local_ips,c.local_ips) AS snapshot_ips,
                          COALESCE(s.local_ip_status,c.local_ip_status) AS snapshot_status,
                          c.unknown_packet_count,c.unknown_byte_count
                   FROM monitor_segments s LEFT JOIN captures c ON c.id=s.capture_id
                   WHERE s.monitor_id=? ORDER BY s.sequence DESC LIMIT ? OFFSET ?""",
                (str(job_id), limit, offset),
            ).fetchall()
            total = connection.execute(
                "SELECT COUNT(*) FROM monitor_segments WHERE monitor_id=?",
                (str(job_id),),
            ).fetchone()[0]
        return {
            "items": [
                {
                    **{k: v for k, v in dict(row).items() if k not in ("source_path", "snapshot_ips", "snapshot_status",
                                                                          "unknown_packet_count", "unknown_byte_count")},
                    "local_ips": json.loads(row["snapshot_ips"]) if row["snapshot_ips"] is not None else None,
                    "local_ip_status": json.loads(row["snapshot_status"]) if row["snapshot_status"] else None,
                    "direction_statistics": direction_statistics(row["unknown_packet_count"], row["unknown_byte_count"],
                                                                 row["packet_count"], row["byte_count"]),
                }
                for row in rows
            ],
            "total": total,
            "limit": limit,
            "offset": offset,
        }

    @router.get("/{job_id}/summary-samples")
    def summary_samples(job_id: UUID, limit: int = Query(6, ge=1, le=20)):
        service().get(job_id)
        with app.state.database.read() as c:
            rows = c.execute("""SELECT s.sequence,s.analysis_mode,s.analysis_reason,s.coverage_start,s.coverage_end,
                                     s.start_time,s.end_time,m.payload
                                FROM monitor_summary_samples m JOIN monitor_segments s ON s.id=m.segment_id
                                WHERE m.monitor_id=? ORDER BY m.id DESC LIMIT ?""", (str(job_id), limit)).fetchall()
        return {"items": [{
            "sequence": row["sequence"], "mode": row["analysis_mode"], "reason": row["analysis_reason"],
            "coverage_start": utc(row["coverage_start"]), "coverage_end": utc(row["coverage_end"]),
            "first_packet_at": utc(row["start_time"]), "last_packet_at": utc(row["end_time"]),
            **json.loads(row["payload"]),
        } for row in rows], "semantics": "bounded_admitted_keys_per_segment"}

    @router.get("/{job_id}/traffic")
    def traffic(
        job_id: UUID,
        interval_seconds: int = Query(1),
        limit: int = Query(300, ge=1, le=3600),
        direction: str | None = None,
    ):
        row = service().get(job_id)
        return {
            **traffic_window(
                app.state.database,
                job_id,
                interval=interval_seconds,
                direction=direction,
                limit=limit,
                latest=True,
            ),
            "processed_packets": row["processed_packets"],
            "processed_bytes": row["processed_bytes"],
        }

    root.include_router(router)
    return root
