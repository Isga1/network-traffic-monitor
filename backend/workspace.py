"""Cross-segment queries keep physical capture and packet identities intact."""

import json
import math
import time
from collections import Counter
from uuid import UUID

from fastapi import APIRouter, Query, Request

from .http_utils import APIError, normalize_ip, utc
from .insights import (
    aggregate_packets,
    exclusive_distribution,
    protocol_hierarchy,
    CATEGORY_ORDER,
)
from .packet_api import packet_boundary, packet_summary


class MonitorScope:
    def __init__(self, db, job_id, start=None, end=None):
        self.db, self.job_id = db, str(job_id)
        self.low, self.high = packet_boundary(start), packet_boundary(end)
        if self.low is not None and self.high is not None and self.low >= self.high:
            raise APIError(422, "INVALID_TIME_RANGE", "开始时间必须早于结束时间")
        with db.connect() as c:
            self.job = c.execute(
                "SELECT * FROM monitor_jobs WHERE id=?", (self.job_id,)
            ).fetchone()
            if not self.job:
                raise APIError(404, "MONITOR_NOT_FOUND", "未找到持续任务")
            self.segments = c.execute(
                "SELECT s.*,c.raw_path,c.raw_layer,c.raw_snaplen,c.metadata_available,c.packet_index_status,c.local_ips,c.completed_at FROM monitor_segments s LEFT JOIN captures c ON c.id=s.capture_id WHERE s.monitor_id=? AND s.status='completed' AND (? IS NULL OR s.end_time>=?) AND (? IS NULL OR s.start_time<?) ORDER BY s.sequence",
                (
                    self.job_id,
                    self.low[0] if self.low else None,
                    self.low[0] if self.low else None,
                    self.high[0] if self.high else None,
                    self.high[0] + self.high[1] / 1e9 if self.high else None,
                ),
            ).fetchall()

    def packet_where(self, filters=None):
        filters = filters or {}
        where = [
            "capture_id IN (SELECT id FROM captures WHERE monitor_id=? AND status='completed' AND metadata_available=1 AND packet_index_status='ready')"
        ]
        args = [self.job_id]
        for boundary, comparison in ((self.low, ">="), (self.high, "<")):
            if boundary is not None:
                where.append(f"(time_seconds,time_nanoseconds) {comparison} (?,?)")
                args.extend(boundary)
        for key in ("ip", "port", "protocol", "direction", "flow_id"):
            value = filters.get(key)
            if value is None or value == "":
                continue
            if key == "ip":
                value = normalize_ip(value)
                where.append("(source_ip=? OR destination_ip=?)")
                args.extend((value, value))
            elif key == "port":
                try:
                    value = int(value)
                except ValueError:
                    raise APIError(422, "INVALID_PARAMETER", "端口必须为整数")
                if not 0 <= value <= 65535:
                    raise APIError(422, "INVALID_PARAMETER", "端口超出范围")
                where.append("(source_port=? OR destination_port=?)")
                args.extend((value, value))
            elif key == "protocol":
                where.append(
                    "(instr(':'||protocols||':',':'||?||':')>0 OR lower(protocol)=?)"
                )
                args.extend((value.lower(), value.lower()))
            elif key == "direction":
                if value not in ("inbound", "outbound", "unknown"):
                    raise APIError(422, "INVALID_PARAMETER", "方向无效")
                where.append("direction=?")
                args.append(value)
            else:
                try:
                    flow_id = int(value)
                except ValueError:
                    raise APIError(422, "INVALID_PARAMETER", "会话 ID 无效")
                with self.db.connect() as c:
                    f = c.execute(
                        "SELECT f.* FROM flows f JOIN captures c ON c.id=f.capture_id WHERE f.id=? AND c.monitor_id=?",
                        (flow_id, self.job_id),
                    ).fetchone()
                if not f:
                    raise APIError(404, "FLOW_NOT_FOUND", "该监控任务未找到会话")
                where.append(
                    "transport_protocol=? AND ((source_ip=? AND source_port=? AND destination_ip=? AND destination_port=?) OR (destination_ip=? AND destination_port=? AND source_ip=? AND source_port=?))"
                )
                args.extend(
                    (
                        f["protocol"],
                        f["a_ip"],
                        f["a_port"],
                        f["b_ip"],
                        f["b_port"],
                        f["a_ip"],
                        f["a_port"],
                        f["b_ip"],
                        f["b_port"],
                    )
                )
        return " AND ".join(where), args

    def coverage(self):
        layers = Counter()
        unavailable = []
        selected_ids = {s["id"] for s in self.segments}
        with self.db.connect() as c:
            grains = {}
            for r in c.execute(
                "SELECT DISTINCT segment_id,interval_seconds FROM monitor_buckets WHERE monitor_id=?",
                (self.job_id,),
            ):
                if r["segment_id"] in selected_ids:
                    grains.setdefault(r["segment_id"], []).append(r["interval_seconds"])
        partial = any(
            not s["metadata_available"] or s["packet_index_status"] != "ready"
            for s in self.segments
        )
        uncertain = partial and any(
            boundary and (boundary[0] % min(values) or boundary[1])
            for values in grains.values()
            for boundary in (self.low, self.high)
        )
        for s in self.segments:
            layer = s["raw_layer"] if s["raw_path"] else "none"
            layers[layer] += 1
            for kind, missing in (
                ("raw", not s["raw_path"]),
                (
                    "metadata",
                    not s["metadata_available"] or s["packet_index_status"] != "ready",
                ),
                ("aggregate", s["id"] not in grains),
            ):
                if missing:
                    unavailable.append(
                        {
                            "start": utc(s["start_time"]),
                            "end": utc(s["end_time"]),
                            "kind": kind,
                            "reason": (
                                "result_deleted"
                                if not s["capture_id"]
                                else "retention_or_cleanup"
                            ),
                        }
                    )
        with self.db.connect() as c:
            events = c.execute(
                "SELECT * FROM monitor_events WHERE monitor_id=? AND kind='gap' AND (? IS NULL OR COALESCE(ended_at,?)>=?) AND (? IS NULL OR started_at<?) ORDER BY started_at LIMIT 201",
                (
                    self.job_id,
                    self.low[0] if self.low else None,
                    time.time(),
                    self.low[0] if self.low else None,
                    self.high[0] if self.high else None,
                    self.high[0] if self.high else None,
                ),
            ).fetchall()
        return {
            "layers": dict(layers),
            "aggregate_resolutions": sorted(
                {v for values in grains.values() for v in values}
            ),
            "totals_available": not uncertain
            and not any(
                not s["metadata_available"] and s["id"] not in grains
                for s in self.segments
            ),
            "totals_from_aggregates": any(
                not s["metadata_available"] for s in self.segments
            ),
            "aggregate_boundary_uncertain": bool(uncertain),
            "unavailable_ranges": unavailable[:2000],
            "unavailable_count": len(unavailable),
            "ranges_truncated": len(unavailable) > 2000,
            "gaps": [
                {
                    **dict(e),
                    "started_at": utc(e["started_at"]),
                    "ended_at": utc(e["ended_at"]),
                }
                for e in events[:200]
            ],
            "gaps_truncated": len(events) > 200,
            "pending": self.job["status"] in ("queued", "running", "stopping"),
            "latest_analyzed_at": utc(self.job["latest_analyzed_at"]),
            "semantics": "closed_and_analyzed_segments_only",
            "partial_metadata": any(
                not s["metadata_available"] or s["packet_index_status"] != "ready"
                for s in self.segments
            ),
        }

    def summary(self):
        where, args = self.packet_where()
        coverage = self.coverage()
        with self.db.connect() as c:
            row = c.execute(
                f"SELECT COUNT(*) AS packets,COALESCE(SUM(frame_length),0) AS bytes,COUNT(flow_id) AS analyzed,COALESCE(SUM(CASE WHEN flow_id IS NOT NULL THEN frame_length ELSE 0 END),0) AS analyzed_bytes,MIN(time_seconds) AS first,MAX(time_seconds) AS last FROM packets WHERE {where}",
                args,
            ).fetchone()
            packet_count, byte_count = row["packets"], row["bytes"]
            if coverage["partial_metadata"]:
                fallback = c.execute(
                    "WITH grain AS (SELECT segment_id,MIN(interval_seconds) AS seconds FROM monitor_buckets WHERE monitor_id=? GROUP BY segment_id) SELECT COALESCE(SUM(b.packet_count),0),COALESCE(SUM(b.byte_count),0) FROM monitor_buckets b JOIN grain g ON g.segment_id=b.segment_id AND g.seconds=b.interval_seconds WHERE b.monitor_id=? AND (? IS NULL OR b.bucket_start>=?) AND (? IS NULL OR b.bucket_start<?)",
                    (
                        self.job_id,
                        self.job_id,
                        self.low[0] if self.low else None,
                        self.low[0] if self.low else None,
                        self.high[0] if self.high else None,
                        self.high[0] if self.high else None,
                    ),
                ).fetchone()
                packet_count, byte_count = fallback
            flows = (
                c.execute(
                    f"SELECT COUNT(*) FROM (SELECT f.protocol,f.a_ip,f.a_port,f.b_ip,f.b_port FROM packets p JOIN flows f ON f.id=p.flow_id WHERE "
                    + where.replace("capture_id", "p.capture_id")
                    .replace("time_seconds", "p.time_seconds")
                    .replace("time_nanoseconds", "p.time_nanoseconds")
                    + " GROUP BY f.protocol,f.a_ip,f.a_port,f.b_ip,f.b_port)",
                    args,
                ).fetchone()[0]
                if row["analyzed"]
                else 0
            )
            alert_count = c.execute(
                "SELECT COUNT(*) FROM alerts a JOIN captures c ON c.id=a.capture_id WHERE c.monitor_id=? AND (? IS NULL OR a.window_end>?) AND (? IS NULL OR a.window_start<?)",
                (
                    self.job_id,
                    self.low[0] if self.low else None,
                    self.low[0] if self.low else None,
                    self.high[0] if self.high else None,
                    self.high[0] if self.high else None,
                ),
            ).fetchone()[0]
        first = min(
            (s["start_time"] for s in self.segments if s["start_time"] is not None),
            default=None,
        )
        last = max(
            (s["end_time"] for s in self.segments if s["end_time"] is not None),
            default=None,
        )
        return {
            "capture_id": self.job_id,
            "import_id": self.job["request_id"],
            "filename": self.job["source_label"] or "持续监控",
            "source_type": "monitor_session",
            "source_label": self.job["source_label"],
            "interface": self.job["interface"],
            "local_ips": json.loads(self.job["local_ips"]),
            "file_size": 0,
            "raw_available": any(s["raw_path"] for s in self.segments),
            "raw_layer": "mixed",
            "raw_snaplen": None,
            "metadata_available": not coverage["partial_metadata"],
            "packet_index_status": "ready",
            "packet_index_error": None,
            "status": "completed",
            "monitor_status": self.job["status"],
            "analysis_kind": "monitor",
            "monitor_id": self.job_id,
            "created_at": utc(self.job["created_at"]),
            "completed_at": utc(self.job["stopped_at"]),
            "start_time": utc(first),
            "end_time": utc(last),
            "total_packet_count": packet_count,
            "total_byte_count": byte_count,
            "analyzed_packet_count": (
                row["analyzed"] if not coverage["partial_metadata"] else 0
            ),
            "analyzed_byte_count": (
                row["analyzed_bytes"] if not coverage["partial_metadata"] else 0
            ),
            "skipped_packet_count": (
                packet_count - row["analyzed"]
                if not coverage["partial_metadata"]
                else 0
            ),
            "analysis_statistics_available": not coverage["partial_metadata"],
            "flow_count": flows,
            "alert_count": alert_count,
            "coverage": coverage,
            "flow_identity": "monitor_bidirectional_five_tuple",
            "traffic_resolutions": coverage["aggregate_resolutions"],
        }


def create_workspace_router(app):
    router = APIRouter(prefix="/api/v1", tags=["统一分析"])
    db = app.state.database

    def scope(job_id, start, end):
        return MonitorScope(db, job_id, start, end)

    @router.get("/history")
    def history(limit: int = Query(20, ge=1, le=200), offset: int = Query(0, ge=0)):
        from .main import capture_summary

        with db.connect() as c:
            ids = c.execute(
                "SELECT id,created_at,'capture' AS kind FROM captures WHERE status='completed' AND monitor_id IS NULL UNION ALL SELECT id,created_at,'monitor' FROM monitor_jobs ORDER BY created_at DESC,id LIMIT ? OFFSET ?",
                (limit, offset),
            ).fetchall()
            total = c.execute(
                "SELECT (SELECT COUNT(*) FROM captures WHERE status='completed' AND monitor_id IS NULL)+(SELECT COUNT(*) FROM monitor_jobs)"
            ).fetchone()[0]
        items = []
        for item in ids:
            if item["kind"] == "monitor":
                items.append(scope(item["id"], None, None).summary())
            else:
                with db.connect() as c:
                    row = c.execute(
                        "SELECT * FROM captures WHERE id=?", (item["id"],)
                    ).fetchone()
                    removal = c.execute(
                        "SELECT * FROM capture_removals WHERE capture_id=? AND state='pending'",
                        (item["id"],),
                    ).fetchone()
                items.append(
                    {**capture_summary(row, removal), "analysis_kind": "capture"}
                )
        return {"items": items, "total": total, "limit": limit, "offset": offset}

    app.state.list_history = history

    @router.get("/analysis/monitors/{job_id}")
    def summary(job_id: UUID, start: str | None = None, end: str | None = None):
        return scope(job_id, start, end).summary()

    @router.get("/analysis/monitors/{job_id}/coverage")
    def coverage(job_id: UUID, start: str | None = None, end: str | None = None):
        return scope(job_id, start, end).coverage()

    @router.get("/analysis/monitors/{job_id}/packets")
    def packets(
        job_id: UUID,
        request: Request,
        start: str | None = None,
        end: str | None = None,
        limit: int = Query(20, ge=1, le=200),
        offset: int = Query(0, ge=0),
    ):
        selected = scope(job_id, start, end)
        where, args = selected.packet_where(request.query_params)
        with db.connect() as c:
            c.execute("BEGIN")
            total = c.execute(
                "SELECT COUNT(*) FROM packets WHERE " + where, args
            ).fetchone()[0]
            rows = c.execute(
                "SELECT * FROM packets WHERE "
                + where
                + " ORDER BY time_seconds,time_nanoseconds,capture_id,packet_id LIMIT ? OFFSET ?",
                [*args, limit, offset],
            ).fetchall()
            captures = {
                r["id"]: r
                for r in c.execute(
                    "SELECT * FROM captures WHERE monitor_id=? AND status='completed'",
                    (str(job_id),),
                )
            }
        return {
            "items": [packet_summary(row, captures[row["capture_id"]]) for row in rows],
            "total": total,
            "limit": limit,
            "offset": offset,
            "coverage": selected.coverage(),
        }

    @router.get("/analysis/monitors/{job_id}/flows")
    def flows(
        job_id: UUID,
        request: Request,
        start: str | None = None,
        end: str | None = None,
        limit: int = Query(20, ge=1, le=200),
        offset: int = Query(0, ge=0),
    ):
        selected = scope(job_id, start, end)
        filters = dict(request.query_params)
        direction = filters.pop("direction", None)
        where, args = selected.packet_where(filters)
        query = (
            "SELECT MIN(f.id) AS flow_id,f.protocol,f.a_ip,f.a_port,f.b_ip,f.b_port,MIN(p.time_seconds+p.time_nanoseconds/1000000000.0) AS start_time,MAX(p.time_seconds+p.time_nanoseconds/1000000000.0) AS end_time,SUM(CASE WHEN p.source_ip=f.a_ip AND p.source_port=f.a_port THEN 1 ELSE 0 END) AS a_to_b_packets,SUM(CASE WHEN p.source_ip=f.a_ip AND p.source_port=f.a_port THEN p.frame_length ELSE 0 END) AS a_to_b_bytes,SUM(CASE WHEN NOT (p.source_ip=f.a_ip AND p.source_port=f.a_port) THEN 1 ELSE 0 END) AS b_to_a_packets,SUM(CASE WHEN NOT (p.source_ip=f.a_ip AND p.source_port=f.a_port) THEN p.frame_length ELSE 0 END) AS b_to_a_bytes,COUNT(*) AS packet_count,SUM(p.frame_length) AS byte_count,CASE WHEN COUNT(DISTINCT CASE WHEN f.direction!='unknown' THEN f.direction END)=1 THEN MAX(CASE WHEN f.direction!='unknown' THEN f.direction END) ELSE 'unknown' END AS direction FROM (SELECT * FROM packets WHERE "
            + where
            + ") p JOIN flows f ON f.id=p.flow_id GROUP BY f.protocol,f.a_ip,f.a_port,f.b_ip,f.b_port"
        )
        outer = "SELECT * FROM (" + query + ")"
        params = list(args)
        if direction:
            if direction not in ("inbound", "outbound", "unknown"):
                raise APIError(422, "INVALID_PARAMETER", "方向无效")
            outer += " WHERE direction=?"
            params.append(direction)
        with db.connect() as c:
            total = c.execute(
                "SELECT COUNT(*) FROM (" + outer + ")", params
            ).fetchone()[0]
            rows = c.execute(
                outer + " ORDER BY start_time,flow_id LIMIT ? OFFSET ?",
                [*params, limit, offset],
            ).fetchall()
        return {
            "items": [
                {
                    **dict(r),
                    "start_time": utc(r["start_time"]),
                    "end_time": utc(r["end_time"]),
                }
                for r in rows
            ],
            "total": total,
            "limit": limit,
            "offset": offset,
            "coverage": selected.coverage(),
        }

    @router.get("/analysis/monitors/{job_id}/traffic")
    def traffic(
        job_id: UUID,
        start: str | None = None,
        end: str | None = None,
        direction: str | None = None,
        interval_seconds: int = Query(1),
        limit: int = Query(3600, ge=1, le=10000),
        offset: int = Query(0, ge=0),
    ):
        selected = scope(job_id, start, end)
        if interval_seconds not in (1, 60, 3600) or direction not in (
            None,
            "inbound",
            "outbound",
            "unknown",
        ):
            raise APIError(422, "INVALID_PARAMETER", "粒度或方向无效")
        where = "monitor_id=? AND interval_seconds=?"
        args = [str(job_id), interval_seconds]
        for boundary, op in ((selected.low, ">="), (selected.high, "<")):
            if boundary:
                where += f" AND bucket_start{op}?"
                args.append(boundary[0])
        if direction:
            where += " AND direction=?"
            args.append(direction)
        with db.connect() as c:
            total = c.execute(
                "SELECT COUNT(DISTINCT bucket_start) FROM monitor_buckets WHERE "
                + where,
                args,
            ).fetchone()[0]
            rows = c.execute(
                "SELECT bucket_start,SUM(packet_count) AS packet_count,SUM(byte_count) AS byte_count FROM monitor_buckets WHERE "
                + where
                + " GROUP BY bucket_start ORDER BY bucket_start LIMIT ? OFFSET ?",
                [*args, limit, offset],
            ).fetchall()
        return {
            "items": [
                {**dict(r), "bucket_start": utc(r["bucket_start"])} for r in rows
            ],
            "total": total,
            "limit": limit,
            "offset": offset,
            "direction": direction,
            "interval_seconds": interval_seconds,
            "coverage_start": utc(selected.low[0]) if selected.low else None,
            "coverage_end": utc(selected.high[0]) if selected.high else None,
            "coverage": selected.coverage(),
        }

    @router.get("/analysis/monitors/{job_id}/insights")
    def insights(
        job_id: UUID,
        request: Request,
        start: str | None = None,
        end: str | None = None,
        metric: str = "bytes",
        top_n: int = Query(10, ge=1, le=50),
    ):
        selected = scope(job_id, start, end)
        if metric not in ("packets", "bytes"):
            raise APIError(422, "INVALID_PARAMETER", "统计指标须为 packets 或 bytes")
        where, args = selected.packet_where(request.query_params)
        coverage = selected.coverage()
        retained = next(
            (
                s
                for s in selected.segments
                if s["metadata_available"] and s["packet_index_status"] == "ready"
            ),
            None,
        )
        if not retained and selected.segments:
            raise APIError(
                410,
                "INSIGHTS_FILTER_UNAVAILABLE",
                "该范围的包元数据已不可用；请查看仍保留的聚合粒度或其他时间范围",
            )
        with db.connect() as c:
            result = (
                aggregate_packets(c, retained["capture_id"], where, args)
                if retained
                else {
                    "protocol_stacks": [],
                    "remote_hosts": [],
                    "remote_ports": [],
                    "total_packet_count": 0,
                    "total_byte_count": 0,
                    "remote_packet_count": 0,
                    "unassigned_packet_count": 0,
                    "local_ips": json.loads(selected.job["local_ips"]),
                    "byte_basis": "frame.len",
                }
            )
        column = "packet_count" if metric == "packets" else "byte_count"
        hosts = sorted(result["remote_hosts"], key=lambda x: (-x[column], x["name"]))[
            :top_n
        ]
        ports = sorted(result["remote_ports"], key=lambda x: (-x[column], x["name"]))[
            :top_n
        ]

        def remainder(all_rows, top):
            return {
                k: sum(r[k] for r in all_rows) - sum(r[k] for r in top)
                for k in ("packet_count", "byte_count")
            }

        return {
            **result,
            "capture_id": str(job_id),
            "capture_total_packet_count": result["total_packet_count"],
            "capture_total_byte_count": result["total_byte_count"],
            "distribution": exclusive_distribution(result["protocol_stacks"]),
            "hierarchy": protocol_hierarchy(result["protocol_stacks"]),
            "classification_order": CATEGORY_ORDER,
            "classification_version": "p20-v1",
            "distribution_exclusive": True,
            "hierarchy_nonexclusive": True,
            "filtered": True,
            "metric": metric,
            "top_n": top_n,
            "remote_hosts": hosts,
            "remote_ports": ports,
            "remote_hosts_remainder": remainder(result["remote_hosts"], hosts),
            "remote_ports_remainder": remainder(result["remote_ports"], ports),
            "coverage": coverage,
        }

    @router.get("/analysis/monitors/{job_id}/alerts")
    def alerts(
        job_id: UUID,
        start: str | None = None,
        end: str | None = None,
        limit: int = Query(20, ge=1, le=200),
        offset: int = Query(0, ge=0),
    ):
        selected = scope(job_id, start, end)
        where = "c.monitor_id=?"
        args = [str(job_id)]
        if selected.low:
            where += " AND a.window_end>?"
            args.append(selected.low[0])
        if selected.high:
            where += " AND a.window_start<?"
            args.append(selected.high[0])
        with db.connect() as c:
            total = c.execute(
                "SELECT COUNT(*) FROM alerts a JOIN captures c ON c.id=a.capture_id WHERE "
                + where,
                args,
            ).fetchone()[0]
            rows = c.execute(
                "SELECT a.* FROM alerts a JOIN captures c ON c.id=a.capture_id WHERE "
                + where
                + " ORDER BY window_start DESC,id LIMIT ? OFFSET ?",
                [*args, limit, offset],
            ).fetchall()
        return {
            "items": [
                {
                    **dict(r),
                    "alert_id": r["id"],
                    **{
                        key: utc(r[key])
                        for key in ("window_start", "window_end", "created_at")
                    },
                }
                for r in rows
            ],
            "total": total,
            "limit": limit,
            "offset": offset,
            "coverage": selected.coverage(),
        }

    return router
