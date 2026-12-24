"""Cross-segment queries keep physical capture and packet identities intact."""

import json
import time
from collections import Counter
from contextlib import nullcontext
from copy import deepcopy
from uuid import UUID

from fastapi import APIRouter, Query, Request

from .query import AnalysisCache, AnalysisTiming, run_analysis
from ..http_utils import APIError, utc
from .book import annotate_page
from ..query_order import FLOW_SORT, PACKET_SORT, order_sql, sort_echo
from ..packets.insights import exclusive_distribution, parse_temporary_ips, protocol_hierarchy, CATEGORY_ORDER
from ..packets.api import packet_boundary
from ..monitor.coverage import traffic_window
from ..monitor.retention import alert_evidence, chart_evidence, participation
from ..monitor.stats import Window, epoch, whole_capture


def metadata_ready(row):
    return bool(row["metadata_available"]) and row["packet_index_status"] == "ready"


class MonitorScope:
    def __init__(self, db, job_id, start=None, end=None, connection=None, timing=None):
        self.db, self.job_id = db, str(job_id)
        self.timing = timing or AnalysisTiming()
        self.c = connection
        self.requested = [start, end]
        self.low, self.high = packet_boundary(start), packet_boundary(end)
        if self.low is not None and self.high is not None and self.low >= self.high:
            raise APIError(422, "INVALID_TIME_RANGE", "开始时间必须早于结束时间")
        with self.timing.measure("segments"), self.reader() as c:
            self.job = c.execute("SELECT * FROM monitor_jobs WHERE id=?", (self.job_id,)).fetchone()
            if not self.job:
                raise APIError(404, "MONITOR_NOT_FOUND", "未找到持续任务")
            filters = ["s.monitor_id=?", "s.status='completed'"]
            args = [self.job_id]
            for boundary, expression, operator in (
                (self.low, "COALESCE(s.coverage_end,s.end_time,s.closed_at)", ">="),
                (self.high, "COALESCE(s.coverage_start,s.start_time,s.closed_at)", "<"),
            ):
                if boundary is not None:
                    filters.append(f"{expression}{operator}?")
                    args.append(epoch(boundary))
            self.segments = c.execute(
                """SELECT s.id,s.sequence,s.capture_id,s.coverage_start,s.coverage_end,s.start_time,s.end_time,
                    s.coverage_source,s.analysis_mode,s.analysis_reason,s.closed_at,c.completed_at,
                    (c.raw_path IS NULL AND EXISTS(SELECT 1 FROM storage_events e
                         WHERE e.reason='missing_file' AND e.capture_id=c.id)) AS raw_missing,
                    s.packet_count,s.byte_count,c.raw_path,c.raw_layer,c.metadata_available,c.packet_index_status,
                    c.total_packet_count,c.analyzed_packet_count,COALESCE(s.local_ips,c.local_ips) AS local_ips,
                    (SELECT GROUP_CONCAT(interval_seconds) FROM monitor_statistics m WHERE m.segment_id=s.id) AS grains
                   FROM monitor_segments s LEFT JOIN captures c ON c.id=s.capture_id WHERE """
                + " AND ".join(filters),
                args,
            ).fetchall()
        self.retention_version = Window.revision(tuple(
            (s["id"], s["capture_id"], s["grains"], s["metadata_available"], s["packet_index_status"], s["raw_layer"], bool(s["raw_path"])) for s in self.segments
        ))

    def reader(self):
        return nullcontext(self.c) if self.c is not None else self.db.read()

    def expired_source(self, segment, grains):
        """An expired slice can use buckets only if they represent every frame."""
        if not grains:
            return None
        if not segment["packet_count"] or whole_capture(segment, self.low, self.high):
            return 0   # Persisted full-segment frame totals.
        grain = min(grains)
        if segment["total_packet_count"] is not None and segment["analyzed_packet_count"] == segment["total_packet_count"]:
            bounds = ((self.low, segment["start_time"], ">"), (self.high, segment["end_time"], "<="))
            if all(
                bound is None or (epoch(bound) < edge if side == ">" else epoch(bound) > edge)
                or (bound[1] == 0 and bound[0] % grain == 0)
                for bound, edge, side in bounds
            ):
                return grain
        return None

    def coverage(self, detail=False):
        with self.timing.measure("coverage"):
            return self._coverage(detail)

    def _coverage(self, detail):
        layers = Counter()
        modes = Counter()
        resolutions = set()
        unavailable, unavailable_count, expired = [], 0, {}
        first = last = None
        incomplete = uncertain = False
        segments = sorted(self.segments, key=lambda s: s["sequence"]) if detail else self.segments
        for segment in segments:
            layer = segment["raw_layer"] if segment["raw_path"] else "none"
            layers[layer] += 1
            mode = segment["analysis_mode"] or "detail"
            modes[mode] += 1
            grains = tuple(map(int, segment["grains"].split(","))) if segment["grains"] else ()
            resolutions.update(grains)
            missing_metadata = not metadata_ready(segment)
            if missing_metadata:
                source = expired[segment["id"]] = self.expired_source(segment, grains)
                incomplete |= source is None
                uncertain |= source is None and bool(grains)
            low = segment["coverage_start"] if segment["coverage_start"] is not None else segment["start_time"]
            high = segment["coverage_end"] if segment["coverage_end"] is not None else segment["end_time"]
            if low is not None:
                first = low if first is None else min(first, low)
            if high is not None:
                last = high if last is None else max(last, high)
            for kind, missing in (("raw", not segment["raw_path"]), ("metadata", missing_metadata), ("aggregate", not grains)):
                if missing:
                    unavailable_count += 1
                    if detail and len(unavailable) < 2000:
                        unavailable.append({
                            "start": utc(low), "end": utc(high), "kind": kind,
                            "reason": "result_deleted" if not segment["capture_id"] else
                                      "adaptive_summary" if mode != "detail" and kind in ("raw", "metadata")
                                      else "retention_or_cleanup",
                        })
        low, high = epoch(self.low), epoch(self.high)
        event_where = "monitor_id=? AND kind='gap'"
        args = [self.job_id]
        if low is not None:
            event_where += " AND COALESCE(ended_at,?)>=?"
            args.extend((time.time(), low))
        if high is not None:
            event_where += " AND started_at<?"
            args.append(high)
        with self.reader() as c:
            gap_count = c.execute("SELECT COUNT(*) FROM monitor_events WHERE " + event_where, args).fetchone()[0]
            events = c.execute(
                "SELECT * FROM monitor_events WHERE " + event_where + " ORDER BY started_at,id LIMIT 200", args,
            ).fetchall() if detail and gap_count else ()
        self.expired, self.first, self.last = expired, first, last
        return {
            "layers": dict(layers),
            "capture_modes": dict(modes),
            "aggregate_resolutions": sorted(resolutions),
            "totals_available": not incomplete,
            "totals_from_aggregates": any(source is not None for source in expired.values()),
            "aggregate_boundary_uncertain": uncertain,
            "unavailable_ranges": unavailable,
            "unavailable_count": unavailable_count,
            "ranges_truncated": unavailable_count > 2000,
            "gap_count": gap_count,
            "gaps": [dict(e, started_at=utc(e["started_at"]), ended_at=utc(e["ended_at"])) for e in events],
            "gaps_truncated": gap_count > 200,
            "detail_included": detail,
            "retention_version": self.retention_version.hex(),
            "pending": self.job["status"] in ("queued", "running", "stopping"),
            "latest_analyzed_at": utc(self.job["latest_analyzed_at"]),
            "semantics": "closed_and_analyzed_segments_only",
            "partial_metadata": bool(expired),
        }

    def expired_totals(self, c):
        counts = [0, 0]
        by_grain = {}
        for s in self.segments:
            source = self.expired.get(s["id"])
            if source == 0:
                counts[0] += s["packet_count"]
                counts[1] += s["byte_count"]
            elif source is not None:
                by_grain.setdefault(source, []).append(s["id"])
        with self.timing.measure("aggregate"):
            for grain, ids in by_grain.items():
                # Bucket starts are whole seconds. The resolved range contains
                # complete buckets wherever packet observations are possible.
                filters = ["segment_id IN (SELECT value FROM json_each(?))", "interval_seconds=?"]
                args = [json.dumps(ids), grain]
                for bound, op in ((self.low, ">="), (self.high, "<")):
                    if bound is not None:
                        filters.append(f"bucket_start{op}?")
                        cutoff = bound[0] // grain * grain if op == ">=" else bound[0] + bool(bound[1])
                        args.append(cutoff)
                row = c.execute(
                    "SELECT COALESCE(SUM(packet_count),0),COALESCE(SUM(byte_count),0) FROM monitor_buckets WHERE "
                    + " AND ".join(filters), args,
                ).fetchone()
                counts[0] += row[0]
                counts[1] += row[1]
        return counts

    def summary(self, light=False):
        coverage = self.coverage(detail=not light)
        with self.reader() as c:
            window = Window(self, c)
            packet_count, byte_count, analyzed, analyzed_bytes = window.totals()
            if self.expired:
                expired_packets, expired_bytes = self.expired_totals(c)
                packet_count += expired_packets
                byte_count += expired_bytes
            window.retained("flows")
            flows = window.flow_count(light)
            with self.timing.measure("count"):
                low, high = epoch(self.low), epoch(self.high)
                alert_count = c.execute(
                    "SELECT COUNT(*) FROM alerts a JOIN captures c ON c.id=a.capture_id "
                    "WHERE c.monitor_id=? AND (? IS NULL OR a.window_end>?) AND (? IS NULL OR a.window_start<?)",
                    (self.job_id, low, low, high, high),
                ).fetchone()[0]
        partial = coverage["partial_metadata"]
        return {
            "capture_id": self.job_id,
            "import_id": self.job["request_id"],
            "filename": self.job["source_label"] or "持续监控",
            "source_type": "monitor_session",
            "source_label": self.job["source_label"],
            "interface": self.job["interface"],
            "local_ips": window.local_ips,
            "file_size": 0,
            "raw_available": any(s["raw_path"] for s in self.segments),
            "raw_layer": "mixed",
            "raw_snaplen": None,
            "metadata_available": not partial,
            "packet_index_status": "ready",
            "packet_index_error": None,
            "status": "completed",
            "monitor_status": self.job["status"],
            "data_version": self.job["data_version"],
            "analysis_kind": "monitor",
            "monitor_id": self.job_id,
            "created_at": utc(self.job["created_at"]),
            "completed_at": utc(self.job["stopped_at"]),
            "start_time": utc(self.first),
            "end_time": utc(self.last),
            "total_packet_count": packet_count,
            "total_byte_count": byte_count,
            "totals_count_basis": "captured_frames" if coverage["totals_available"] else "known_captured_frames",
            "analyzed_packet_count": analyzed if not partial else 0,
            "analyzed_byte_count": analyzed_bytes if not partial else 0,
            "skipped_packet_count": packet_count - analyzed if not partial else 0,
            "analysis_statistics_available": not partial,
            "flow_count": flows,
            "alert_count": alert_count,
            "coverage": coverage,
            "flow_identity": "monitor_bidirectional_five_tuple",
            "traffic_resolutions": coverage["aggregate_resolutions"],
        }


def create_workspace_router(app):
    router = APIRouter(prefix="/api/v1", tags=["统一分析"])
    db = app.state.database
    db.analysis_cache = AnalysisCache()

    def scope(job_id, start, end):
        return MonitorScope(db, job_id, start, end)

    async def execute(request, job_id, start, end, build):
        def query(cancelled, timing):
            with db.read(cancelled) as c:
                selected = MonitorScope(db, job_id, start, end, c, timing)
                result = build(c, selected)
            return timing.response(result)

        return await run_analysis(request, query)

    @router.get("/analysis/monitors/{job_id}")
    async def summary(job_id: UUID, request: Request, start: str | None = None, end: str | None = None, light: bool = False):
        return await execute(request, job_id, start, end, lambda c, selected: selected.summary(light))

    @router.get("/analysis/monitors/{job_id}/coverage")
    async def coverage(job_id: UUID, request: Request, start: str | None = None, end: str | None = None):
        return await execute(request, job_id, start, end, lambda c, selected: selected.coverage(detail=True))

    @router.get("/analysis/monitors/{job_id}/packets")
    async def packets(
        job_id: UUID, request: Request, start: str | None = None, end: str | None = None,
        limit: int = Query(20, ge=1, le=200), offset: int = Query(0, ge=0),
        sort: str | None = Query(None, max_length=24), order: str = "asc",
    ):
        ordering = order_sql(PACKET_SORT, sort, order, "time_seconds,time_nanoseconds,capture_id,packet_id", "capture_id,packet_id")
        if request.query_params.get("replay") == "true":
            def replay(cancelled, timing):
                with db.read(cancelled) as reader:
                    selected = MonitorScope(db, job_id, start, end, reader, timing)
                    window = Window(selected, reader)
                    clauses, values, _, _ = window.filters(request.query_params)
                    coverage = selected.coverage()
                # Release WAL snapshot before starting TShark. Replay takes fresh file leases.
                with timing.measure("replay"):
                    result = db.replay.page(selected, window.bounds + clauses, window.bound_args + values,
                                            ordering, limit, offset, cancelled)
                if app.state.settings.mode == "panel":
                    with db.read(cancelled) as c:
                        result = annotate_page(c, result, ("source_ip","destination_ip"), geoip=app.state.geoip)
                return timing.response({**result, **sort_echo(sort, order), "coverage": coverage,
                                        "data_version": selected.job["data_version"]})
            return await run_analysis(request, replay)

        def page(c, selected):
            result = Window(selected, c).packet_page(
                request.query_params, ordering, sort, order, limit, offset,
            )
            if app.state.settings.mode == "panel":
                with selected.timing.measure("annotate"):
                    result = annotate_page(c, deepcopy(result), ("source_ip", "destination_ip"), geoip=app.state.geoip)
            return {
                **result, "participation": participation(selected, "packets", metadata_ready),
                "coverage": selected.coverage(), "data_version": selected.job["data_version"], **sort_echo(sort, order),
            }

        return await execute(request, job_id, start, end, page)

    @router.get("/analysis/monitors/{job_id}/flows")
    async def flows(
        job_id: UUID, request: Request, start: str | None = None, end: str | None = None,
        limit: int = Query(20, ge=1, le=200), offset: int = Query(0, ge=0),
        sort: str | None = Query(None, max_length=24), order: str = "asc",
    ):
        ordering = order_sql(FLOW_SORT, sort, order, "start_time,flow_id", "flow_id")
        filters = dict(request.query_params)
        direction = filters.pop("direction", None)

        def page(c, selected):
            window = Window(selected, c)
            extra = window.retained("flows", filters)
            result = window.flow_page(filters, ordering, direction, limit, offset)
            if app.state.settings.mode == "panel":
                with selected.timing.measure("annotate"):
                    result = annotate_page(c, deepcopy(result), ("a_ip", "b_ip"), geoip=app.state.geoip)
            return {
                **result, **sort_echo(sort, order), "count_scope": "window",
                "participation": participation(selected, "flows", lambda r: metadata_ready(r) or r["capture_id"] in extra),
                "coverage": selected.coverage(), "data_version": selected.job["data_version"],
            }

        return await execute(request, job_id, start, end, page)

    @router.get("/analysis/monitors/{job_id}/traffic")
    async def traffic(
        job_id: UUID, request: Request, start: str | None = None, end: str | None = None,
        direction: str | None = None, interval_seconds: int = Query(1),
        limit: int = Query(3600, ge=1, le=10000), offset: int = Query(0, ge=0),
    ):
        def page(c, selected):
            result = traffic_window(db, job_id, start, end, interval_seconds, direction, limit, offset,
                                    connection=c, job=selected.job, timing=selected.timing)
            chart_evidence(selected, result)
            return {**result, "coverage": selected.coverage(), "data_version": selected.job["data_version"]}

        return await execute(request, job_id, start, end, page)

    @router.get("/analysis/monitors/{job_id}/insights")
    async def insights(
        job_id: UUID, request: Request, start: str | None = None, end: str | None = None,
        metric: str = "bytes", top_n: int = Query(10, ge=1, le=50),
        temporary_local_ips: str | None = Query(None, max_length=3072),
    ):
        if metric not in ("packets", "bytes"):
            raise APIError(422, "INVALID_PARAMETER", "统计指标须为 packets 或 bytes")
        temporary_ips = parse_temporary_ips(temporary_local_ips)

        def page(c, selected):
            window = Window(selected, c)
            filters = request.query_params
            # Stored summaries do not contain the two endpoints needed to reassign direction.
            extra = set() if temporary_ips else window.retained("insights", filters)
            def eligible(row):
                return metadata_ready(row) or row["capture_id"] in extra
            has_evidence = any(eligible(s) for s in selected.segments)
            if selected.segments and not has_evidence:
                raise APIError(
                    410, "INSIGHTS_FILTER_UNAVAILABLE",
                    "该范围的包元数据已不可用；请查看仍保留的聚合粒度或其他时间范围",
                )
            evidence = participation(selected, "insights", eligible)
            compiled = window.filters(filters, temporary_ips=temporary_ips)
            key = window.key("insights_page", window.filter_values(filters), tuple(temporary_ips), metric, top_n)
            if (cached := window.cache.get(key, selected.timing)) is not None:
                return {**cached, "participation": evidence, "coverage": selected.coverage()}
            result = window.insight_rollups(filters, compiled, temporary_ips)
            column = "packet_count" if metric == "packets" else "byte_count"
            with selected.timing.measure("sort"):
                hosts = sorted(result["remote_hosts"], key=lambda row: (-row[column], row["name"]))[:top_n]
                ports = sorted(result["remote_ports"], key=lambda row: (-row[column], row["name"]))[:top_n]

            def remainder(all_rows, top):
                return {k: sum(r[k] for r in all_rows) - sum(r[k] for r in top) for k in ("packet_count", "byte_count")}

            with selected.timing.measure("aggregate"):
                response = {
                    **result,
                    "capture_id": str(job_id),
                    "temporary_local_ips": temporary_ips,
                    "indexed_segments_available": any(metadata_ready(s) for s in selected.segments),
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
                }
                if has_evidence:
                    response["population"] = "all_captured_frames"
            return {**window.cache.put(key, response), "participation": evidence, "coverage": selected.coverage()}

        return await execute(request, job_id, start, end, page)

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
            args.append(selected.high[0] + bool(selected.high[1]))
        with db.read() as c:
            evidence = alert_evidence(selected, c.execute(
                "SELECT a.window_start,a.window_end FROM alerts a JOIN captures c ON c.id=a.capture_id WHERE "
                + where + " ORDER BY a.window_start", args,
            ))
            total = evidence["known_count"]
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
            "participation": evidence,
            "coverage": selected.coverage(),
        }

    return router
