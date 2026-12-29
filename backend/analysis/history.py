"""Read the history page without constructing analysis scopes."""

import json
import time

from fastapi import APIRouter, Query
from fastapi.responses import JSONResponse

from ..http_utils import utc
from ..ingest.local_addresses import direction_statistics
from ..models import CaptureSummary, HistoryPage
from ..query_order import HISTORY_SORT, order_sql, sort_echo


def offline_analysis(row):
    if row["import_mode"] is None:
        return None
    return {
        "requested": row["import_mode"], "published": row["analysis_level"], "reason": row["analysis_reason"],
        "thresholds": row["analysis_threshold_status"],
        "retained": {
            "packets": bool(row["metadata_available"] and row["packet_index_status"] == "ready"),
            "flows": bool(row["metadata_available"]),
            "raw": (row["raw_layer"] or "L0") if row["raw_path"] else None,
        } if row["analysis_level"] else None,
    }


def capture_summary(row, removal_mode=None):
    return {
        "capture_id": row["id"],
        "import_id": row["import_id"],
        "filename": row["filename"],
        "source_type": row["source_type"],
        "source_label": row["source_label"],
        "interface": row["interface"],
        "local_ips": json.loads(row["local_ips"]),
        "local_networks": json.loads(row["local_networks"]),
        "offline_analysis": offline_analysis(row),
        "local_ip_status": json.loads(row["local_ip_status"]) if row["local_ip_status"] else None,
        "direction_statistics": direction_statistics(row["unknown_packet_count"], row["unknown_byte_count"],
                                                     row["total_packet_count"], row["total_byte_count"]),
        "file_size": row["file_size"],
        "raw_available": row["raw_path"] is not None and removal_mode is None,
        "status": row["status"],
        "raw_layer": row["raw_layer"] if row["raw_path"] else None,
        "raw_snaplen": row["raw_snaplen"],
        "metadata_available": bool(row["metadata_available"]),
        "monitor_id": row["monitor_id"],
        "segment_index": row["segment_index"],
        "tool_statistics": json.loads(row["tool_statistics"]) if row["tool_statistics"] else None,
        "protected_until": utc(row["protected_until"]) if row["protected_until"] > time.time() else None,
        "removal_pending": removal_mode is not None,
        "removal_mode": removal_mode,
        "packet_index_status": row["packet_index_status"],
        "packet_index_error": row["packet_index_error"],
        "alert_count": row["alert_count"],
        **{name: utc(row[name]) for name in ("created_at", "completed_at", "start_time", "end_time")},
        **{name: row[name] for name in ("total_packet_count", "analyzed_packet_count", "total_byte_count", "analyzed_byte_count", "flow_count")},
        "skipped_packet_count": row["total_packet_count"] - row["analyzed_packet_count"],
    }


def monitor_summary(job, storage):
    retained = {key: storage[key] if storage else 0 for key in (
        "segments", "packet_index_segments", "packet_index_packets", "packet_index_frame_bytes",
        "full_raw_segments", "truncated_raw_segments", "raw_file_bytes", "aggregate_only_segments",
    )}
    flow_only = storage["flow_only_segments"] if storage else 0
    if flow_only:
        retained["flow_only_segments"] = flow_only
    indexed = retained["packet_index_segments"]
    retained["unavailable_statistics_segments"] = retained["segments"] - indexed - flow_only - retained["aggregate_only_segments"]
    complete_index = indexed > 0 and indexed == retained["segments"]
    full, truncated = retained["full_raw_segments"], retained["truncated_raw_segments"]
    if indexed:
        index_status = "ready"
    elif not job["processed_segments"] and job["status"] in ("queued", "running", "paused", "stopping"):
        index_status = "pending"
    else:
        index_status = "unavailable"
    return {
        "capture_id": job["id"],
        "import_id": job["request_id"],
        "filename": job["source_label"] or "持续监控",
        "source_type": "monitor_session",
        "source_label": job["source_label"],
        "interface": job["interface"],
        "local_ips": json.loads(job["local_ips"]),
        "file_size": 0,
        "raw_available": bool(full or truncated),
        "raw_layer": "mixed" if full and truncated else "L0" if full else "L1" if truncated else None,
        "metadata_available": complete_index,
        "packet_index_status": index_status,
        "packet_index_error": None,
        "status": "completed",
        "monitor_status": job["status"],
        "data_version": job["data_version"],
        "analysis_kind": "monitor",
        "monitor_id": job["id"],
        "created_at": utc(job["created_at"]),
        "completed_at": utc(job["stopped_at"]),
        "monitor_started_at": utc(job["started_at"]),
        "latest_closed_at": utc(job["latest_closed_at"]),
        "latest_analyzed_at": utc(job["latest_analyzed_at"]),
        "start_time": utc(storage["start_time"]) if storage else None,
        "end_time": utc(storage["end_time"]) if storage else None,
        "count_basis": "cumulative_published_segments",
        "processed_segments": job["processed_segments"],
        "total_packet_count": job["processed_packets"],
        "total_byte_count": job["processed_bytes"],
        "retained": retained,
        "analyzed_packet_count": None,
        "analyzed_byte_count": None,
        "skipped_packet_count": None,
        "analysis_statistics_available": complete_index,
        "flow_count": None,
        "alert_count": storage["alert_count"] if storage else 0,
        "flow_identity": "monitor_bidirectional_five_tuple",
    }


def capture_summaries(connection, ids):
    if not ids:
        return {}
    placeholders = ",".join("?" for _ in ids)
    rows = connection.execute(f"""
        SELECT c.*,r.mode AS pending_mode FROM captures c
        LEFT JOIN capture_removals r ON r.capture_id=c.id AND r.state='pending'
        WHERE c.id IN ({placeholders})
    """, ids)
    return {row["id"]: {**capture_summary(row, row["pending_mode"]), "analysis_kind": "capture"} for row in rows}


def monitor_summaries(connection, ids):
    if not ids:
        return {}
    placeholders = ",".join("?" for _ in ids)
    # Segment publication and retention update these records transactionally. Read
    # availability from them instead of re-reading packets, flows, or time buckets.
    storage = {row["monitor_id"]: row for row in connection.execute(f"""
        WITH segments AS (
            SELECT s.id,s.monitor_id,s.packet_count,s.byte_count,s.capture_id,
                   COALESCE(s.coverage_start,s.start_time) AS starts,
                   COALESCE(s.coverage_end,s.end_time) AS ends,
                   CASE WHEN c.raw_path IS NOT NULL THEN COALESCE(c.raw_layer,'L0') END AS raw_layer,
                   COALESCE(c.metadata_available=1 AND c.packet_index_status='ready',0) AS indexed, c.metadata_available AS has_flows,
                   c.alert_count
            FROM monitor_segments s LEFT JOIN captures c ON c.id=s.capture_id
            WHERE s.status='completed' AND s.monitor_id IN ({placeholders})
        )
        SELECT monitor_id, COUNT(*) AS segments, MIN(starts) AS start_time, MAX(ends) AS end_time,
               COUNT(*) FILTER (WHERE indexed) AS packet_index_segments,
               COALESCE(SUM(packet_count) FILTER (WHERE indexed),0) AS packet_index_packets,
               COALESCE(SUM(byte_count) FILTER (WHERE indexed),0) AS packet_index_frame_bytes,
               COUNT(*) FILTER (WHERE raw_layer='L0') AS full_raw_segments,
               COUNT(*) FILTER (WHERE raw_layer='L1') AS truncated_raw_segments,
               COALESCE(SUM((SELECT SUM(size) FROM storage_assets a WHERE a.capture_id=segments.capture_id)),0) AS raw_file_bytes,
               COUNT(*) FILTER (WHERE NOT indexed AND has_flows) AS flow_only_segments,
               COUNT(*) FILTER (WHERE NOT indexed AND NOT COALESCE(has_flows,0) AND EXISTS(
                   SELECT 1 FROM monitor_statistics m WHERE m.segment_id=segments.id
               )) AS aggregate_only_segments,
               COALESCE(SUM(alert_count),0) AS alert_count
        FROM segments GROUP BY monitor_id
    """, ids)}
    jobs = connection.execute(f"SELECT * FROM monitor_jobs WHERE id IN ({placeholders})", ids)
    return {job["id"]: monitor_summary(job, storage.get(job["id"])) for job in jobs}


def history_response(db, limit, offset, sort, order, *, include_monitors=True, include_segments=False):
    ordering = order_sql(HISTORY_SORT, sort, order, "created_at DESC,id,kind", "id,kind")
    selection = "status='completed'"
    if include_monitors or not include_segments:
        selection += " AND monitor_id IS NULL"
    records = f"SELECT id,created_at,total_packet_count AS packet_count,file_size,'capture' AS kind FROM captures WHERE {selection}"
    count = f"(SELECT COUNT(*) FROM captures WHERE {selection})"
    if include_monitors:
        records += " UNION ALL SELECT id,created_at,processed_packets,NULL,'monitor' FROM monitor_jobs"
        count += " + (SELECT COUNT(*) FROM monitor_jobs)"
    with db.read() as connection:
        start = time.perf_counter()
        rows = connection.execute(f"SELECT id,kind FROM ({records}) ORDER BY {ordering} LIMIT ? OFFSET ?", (limit, offset)).fetchall()
        total = connection.execute("SELECT " + count).fetchone()[0]
        history_sql_ms = (time.perf_counter() - start) * 1000
        start = time.perf_counter()
        captures = capture_summaries(connection, [row["id"] for row in rows if row["kind"] == "capture"])
        monitors = monitor_summaries(connection, [row["id"] for row in rows if row["kind"] == "monitor"])
        items = [(monitors if row["kind"] == "monitor" else captures)[row["id"]] for row in rows]
    summary_ms = (time.perf_counter() - start) * 1000
    start = time.perf_counter()
    page = HistoryPage(items=items, total=total, limit=limit, offset=offset, **sort_echo(sort, order))
    response = JSONResponse(page.model_dump(mode="json", exclude_unset=True))
    serialize_ms = (time.perf_counter() - start) * 1000
    response.headers["Server-Timing"] = (
        f"history_sql;dur={history_sql_ms:.3f}, task_summary;dur={summary_ms:.3f}, serialize;dur={serialize_ms:.3f}"
    )
    return response


def create_history_router(app, completed_capture):
    db = app.state.database
    router = APIRouter(prefix="/api/v1", tags=["历史批次"])

    @router.get("/history", response_model=HistoryPage, response_model_exclude_unset=True)
    def history(limit: int = Query(20, ge=1, le=200), offset: int = Query(0, ge=0),
                sort: str | None = Query(None, max_length=24), order: str = "desc"):
        return history_response(db, limit, offset, sort, order)

    @router.get("/captures", response_model=HistoryPage, response_model_exclude_unset=True)
    def list_captures(
        limit: int = Query(20, ge=1, le=200),
        offset: int = Query(0, ge=0),
        include_segments: bool = False,
        include_monitors: bool = False,
        sort: str | None = Query(None, max_length=24),
        order: str = "desc",
    ):
        return history_response(db, limit, offset, sort, order,
                                include_monitors=include_monitors, include_segments=include_segments)

    @router.get("/captures/{capture_id}", response_model=CaptureSummary)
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

    return router
