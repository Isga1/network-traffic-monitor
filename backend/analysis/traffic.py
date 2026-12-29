"""Capture-level traffic bucket queries."""

import math
import time
from datetime import datetime

from fastapi import APIRouter, Query

from ..http_utils import APIError, time_range, utc
from ..models import Direction, TrafficPage


def create_traffic_router(app, completed_capture):
    database = app.state.database
    router = APIRouter(prefix="/api/v1", tags=["分析结果"])

    @router.get("/captures/{capture_id}/traffic", response_model=TrafficPage)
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

    return router
