"""Bounded background evaluation and source-scoped incident history."""

import json
import heapq
import logging
import math
import threading
import time
from typing import Literal
from uuid import NAMESPACE_URL, UUID, uuid4, uuid5

from fastapi import APIRouter, Body, Query
from pydantic import BaseModel, ConfigDict, Field

from .detection_logic import HANDSHAKE_SECONDS, hits, tcp_attempts
from .http_utils import APIError, utc
from .monitor_coverage import merge_ranges
from .packet_api import packet_boundary

log = logging.getLogger(__name__)
MAX_QUEUE = 256
MAX_EVENTS = 2000
MAX_ROWS = 50_000
MAX_HITS = 2000
AUTO_SPAN = 600
MANUAL_SPAN = 3600


class DetectionRule(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    name: str = Field(min_length=1, max_length=80)
    metric: Literal["port_scan", "host_scan", "syn_burst", "tcp_failures"]
    threshold: int = Field(ge=1, le=MAX_ROWS)
    window_seconds: int = Field(30, ge=5, le=300)
    severity: Literal["warning", "critical"] = "warning"
    enabled: bool = True


class EvaluationRange(BaseModel):
    model_config = ConfigDict(extra="forbid")
    start: str | None = Field(None, max_length=40)
    end: str | None = Field(None, max_length=40)


def rule_data(row):
    return {**dict(row), "rule_id": row["id"], "enabled": bool(row["enabled"]), "updated_at": utc(row["updated_at"])}


def seconds(value):
    stamp = packet_boundary(value)
    return None if stamp is None else stamp[0] + stamp[1] / 1e9


def capture_condition(kind):
    return "monitor_id=?" if kind == "monitor" else "id=?"


def scope_info(connection, identifier, kind):
    if kind == "monitor":
        task = connection.execute("SELECT status FROM monitor_jobs WHERE id=?", (identifier,)).fetchone()
        if not task:
            raise APIError(404, "MONITOR_NOT_FOUND", "未找到持续任务")
        evidence = connection.execute("""
            SELECT MIN(coverage_start),MAX(coverage_end) FROM monitor_segments
            WHERE monitor_id=? AND status='completed' AND coverage_source='file_birthtime'
        """, (identifier,)).fetchone()
    else:
        task = connection.execute("SELECT status FROM captures WHERE id=? AND status='completed'", (identifier,)).fetchone()
        if not task:
            raise APIError(404, "CAPTURE_NOT_FOUND", "未找到已完成的分析批次")
        evidence = (None, None)
    frames = connection.execute(f"""
        SELECT MIN(start_time),MAX(end_time),COUNT(*) FROM captures
        WHERE {capture_condition(kind)} AND status='completed' AND metadata_available=1 AND packet_index_status='ready'
    """, (identifier,)).fetchone()
    lows = [stamp for stamp in (evidence[0], frames[0]) if stamp is not None]
    highs = [stamp for stamp in (evidence[1], frames[1] + 1e-6 if frames[1] is not None else None) if stamp is not None]
    return task["status"], min(lows, default=None), max(highs, default=None), frames[2]


def windows(connection, kind, identifier, start, end):
    if kind != "monitor":
        return []
    return merge_ranges(
        (row[0], row[1])
        for row in connection.execute("""
            SELECT s.coverage_start,s.coverage_end FROM monitor_segments s
            JOIN captures c ON c.id=s.capture_id
            WHERE s.monitor_id=? AND s.status='completed' AND s.coverage_source='file_birthtime'
              AND s.coverage_start<? AND s.coverage_end>?
              AND c.metadata_available=1 AND c.packet_index_status='ready'
        """, (identifier, end, start))
    )


def adaptive_detection_coverage(connection, kind, identifier, low, high):
    if kind == "capture":
        row = connection.execute("SELECT import_mode,metadata_available,packet_index_status FROM captures WHERE id=?",
                                 (identifier,)).fetchone()
        if row and row["import_mode"] and (not row["metadata_available"] or row["packet_index_status"] != "ready"):
            return {"status": "not_evaluable_on_capture", "reason": "packet_order_and_flow_evidence_unavailable"}
        return None
    if kind != "monitor":
        return None
    clauses = ["monitor_id=?", "analysis_mode IN ('summary','lite')", "status='completed'"]
    args = [identifier]
    if low is not None:
        clauses.append("COALESCE(coverage_end,end_time,closed_at)>?")
        args.append(low)
    if high is not None:
        clauses.append("COALESCE(coverage_start,start_time,closed_at)<?")
        args.append(high)
    if connection.execute("SELECT 1 FROM monitor_segments WHERE " + " AND ".join(clauses) + " LIMIT 1", args).fetchone():
        return {"status": "not_evaluable_on_summary_ranges", "reason": "packet_order_and_flow_evidence_unavailable"}
    clauses = ["monitor_id=?", "kind='gap'"]
    args = [identifier]
    if low is not None:
        clauses.append("(ended_at IS NULL OR ended_at>?)")
        args.append(low)
    if high is not None:
        clauses.append("started_at<?")
        args.append(high)
    if connection.execute("SELECT 1 FROM monitor_events WHERE " + " AND ".join(clauses) + " LIMIT 1", args).fetchone():
        return {"status": "not_evaluable_on_capture_gaps", "reason": "capture_coverage_missing"}
    return None


def protect_new_capture(connection, capture_id, hours):
    capture = connection.execute("""
        SELECT monitor_id,start_time,end_time,created_at FROM captures WHERE id=?
    """, (capture_id,)).fetchone()
    if not capture or not capture["monitor_id"] or capture["start_time"] is None:
        return
    until = connection.execute("""
        SELECT MAX(protected_until) FROM detection_events
        WHERE scope_id=? AND kind='monitor' AND ended_at>? AND started_at<=? AND protected_until>?
    """, (
        capture["monitor_id"], capture["start_time"] - 30, capture["end_time"] + 30, time.time(),
    )).fetchone()[0]
    if until:
        connection.execute(
            "UPDATE captures SET protected_until=MAX(protected_until,?) WHERE id=?",
            (min(until, capture["created_at"] + hours * 3600), capture_id),
        )


def save_hit(connection, rule, event, kind, identifier, now, retention_hours):
    grain = rule["window_seconds"]
    period = event["window"] // (grain * 4) * (grain * 4)
    entity = [kind, identifier, rule["id"], rule["revision"], period, event["source"], event["peer"], event["port"]]
    event_id = str(uuid5(NAMESPACE_URL, json.dumps(entity, separators=(",", ":"))))
    connection.execute("""
        INSERT OR IGNORE INTO detection_events VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
    """, (
        event_id, identifier, kind, rule["id"], rule["name"], rule["revision"], rule["metric"],
        rule["threshold"], rule["severity"], event["source"], event["peer"], event["port"],
        period + grain * 4, event["window"], event["end"], event["observed"], 0, int(event["partial"]),
        now, now + retention_hours * 3600,
    ))
    changed = connection.execute("""
        INSERT INTO detection_hits VALUES (?,?,?,?)
        ON CONFLICT(event_id,window_start) DO UPDATE SET
            observed=MAX(observed,excluded.observed),partial=MIN(partial,excluded.partial)
        WHERE excluded.observed>observed OR excluded.partial<partial
    """, (event_id, event["window"], event["observed"], int(event["partial"]))).rowcount
    if not changed:
        return False
    connection.execute("""
        UPDATE detection_events SET started_at=MIN(started_at,?),ended_at=MAX(ended_at,?),
            peak=(SELECT MAX(observed) FROM detection_hits WHERE event_id=?),
            matched_windows=(SELECT COUNT(*) FROM detection_hits WHERE event_id=?),
            partial=(SELECT MAX(partial) FROM detection_hits WHERE event_id=?)
        WHERE id=?
    """, (event["window"], event["end"], event_id, event_id, event_id, event_id))
    record = connection.execute(
        "SELECT started_at,ended_at,protected_until FROM detection_events WHERE id=?", (event_id,),
    ).fetchone()
    if record["protected_until"] > now:
        connection.execute(f"""
            UPDATE captures SET protected_until=MAX(protected_until,MIN(?,created_at+?))
            WHERE {capture_condition(kind)} AND status='completed' AND start_time<? AND end_time>=?
              AND EXISTS(SELECT 1 FROM storage_assets a WHERE a.capture_id=captures.id AND a.layer='L0')
        """, (record["protected_until"], retention_hours * 3600, identifier, record["ended_at"] + 30, record["started_at"] - 30))
    return True


def evaluate(database, kind, identifier, start=None, end=None, automatic=False):
    with database.read() as c:
        if automatic and kind == "monitor" and start is not None and end is not None:
            low, high = start, end + 1e-6
        else:
            _, low, high, ready = scope_info(c, identifier, kind)
            if not ready:
                capability = adaptive_detection_coverage(c, kind, identifier, start, end)
                if capability:
                    return {"changed_windows": 0, "limited": False, "evaluation_coverage": capability}
                raise APIError(410, "DETECTION_METADATA_UNAVAILABLE", "异常检测需要当前范围的逐包元数据")
        if low is None or high is None:
            return {"changed_windows": 0, "limited": False}
        rules = c.execute("SELECT * FROM detection_rules WHERE enabled=1 ORDER BY id").fetchall()
        if not rules:
            return {"changed_windows": 0, "limited": False}
        largest = max(rule["window_seconds"] for rule in rules)
        if automatic and start is not None and kind == "monitor":
            first, stop = start - largest - HANDSHAKE_SECONDS, high
        else:
            stop = high if end is None else end
            first = max(low, stop - AUTO_SPAN) if start is None else start
        if first >= stop or (not automatic and stop - first > MANUAL_SPAN):
            raise APIError(422, "INVALID_DETECTION_RANGE", "检测窗口须大于零且不超过一小时")
        ranges = [(rule, int(first // rule["window_seconds"]) * rule["window_seconds"],
                   math.ceil(stop / rule["window_seconds"]) * rule["window_seconds"]) for rule in rules]
        lower = min(item[1] for item in ranges) - HANDSHAKE_SECONDS
        upper = max(item[2] for item in ranges) + HANDSHAKE_SECONDS
        coverage = windows(c, kind, identifier, lower, upper)
        capability = adaptive_detection_coverage(c, kind, identifier, lower, upper)
        high = max([high, *(right for _, right in coverage)])
        rows = c.execute(f"""
            SELECT source_ip,destination_ip,source_port,destination_port,transport_protocol,tcp_flags,
                   time_seconds,time_nanoseconds
            FROM packets WHERE capture_id IN (
                SELECT id FROM captures WHERE {capture_condition(kind)} AND status='completed'
                  AND metadata_available=1 AND packet_index_status='ready' AND end_time>=? AND start_time<?
            ) AND time_seconds>=? AND time_seconds<?
            ORDER BY time_seconds,time_nanoseconds,capture_id,packet_id LIMIT ?
        """, (identifier, lower, upper, lower, upper, MAX_ROWS + 1)).fetchall()
    clipped = len(rows) > MAX_ROWS
    packets = rows[:MAX_ROWS]
    attempts = tcp_attempts(packets, coverage, high, not clipped) if any(
        rule["metric"] in ("tcp_failures", "syn_burst") for rule in rules
    ) else ()
    candidates = 0

    def observations():
        nonlocal candidates
        for rule, first, stop in ranges:
            for event in hits(rule, packets, attempts, first, stop, coverage, clipped):
                candidates += 1
                yield rule, event

    groups = heapq.nlargest(MAX_HITS, observations(), key=lambda item: (item[1]["observed"], item[1]["window"], item[0]["id"]))
    limited = clipped or candidates > MAX_HITS
    changed = 0
    now = time.time()
    for offset in range(0, len(groups), 32):
        with database.connect() as c:
            c.execute("BEGIN IMMEDIATE")
            if not c.execute(f"SELECT 1 FROM {'monitor_jobs' if kind == 'monitor' else 'captures'} WHERE id=?", (identifier,)).fetchone():
                break
            policy = database.storage.policy(c)
            live = {row[0]: row[1] for row in c.execute("SELECT id,revision FROM detection_rules WHERE enabled=1")}
            batch = sum(
                save_hit(c, rule, event, kind, identifier, now, policy.full_hours)
                for rule, event in groups[offset:offset + 32] if live.get(rule["id"]) == rule["revision"]
            )
            changed += batch
            if batch and kind == "monitor":
                c.execute("UPDATE monitor_jobs SET data_version=data_version+1 WHERE id=?", (identifier,))
            c.execute("DELETE FROM detection_events WHERE first_seen_at<?", (now - policy.hours_days * 86400,))
            c.execute("""
                DELETE FROM detection_events WHERE id IN (
                    SELECT id FROM detection_events ORDER BY first_seen_at DESC,id LIMIT -1 OFFSET ?
                )
            """, (MAX_EVENTS,))
    return {"changed_windows": changed, "limited": limited, "evaluation_coverage": capability}


class Detector:
    def __init__(self, database):
        self.database = database
        self.stop = threading.Event()
        self.wake = threading.Event()
        self.thread = threading.Thread(target=self.run, name="traffic-detector", daemon=True)
        self.thread.start()

    def enqueue(self, connection, capture_id):
        if not connection.execute("SELECT 1 FROM detection_rules WHERE enabled=1 LIMIT 1").fetchone():
            return
        if connection.execute("SELECT COUNT(*) FROM detection_queue").fetchone()[0] >= MAX_QUEUE:
            connection.execute("UPDATE detection_runtime SET skipped=skipped+1 WHERE id=1")
        else:
            connection.execute("INSERT OR IGNORE INTO detection_queue VALUES (?,?,0)", (capture_id, time.time()))

    def close(self):
        self.stop.set()
        self.wake.set()
        self.thread.join()

    def run(self):
        while not self.stop.is_set():
            try:
                with self.database.read() as c:
                    item = c.execute("""
                        SELECT q.*,c.monitor_id,c.start_time,c.end_time,s.coverage_start,s.coverage_end
                        FROM detection_queue q JOIN captures c ON c.id=q.capture_id
                        LEFT JOIN monitor_segments s ON s.capture_id=c.id
                        WHERE q.due_at<=? ORDER BY q.due_at,q.capture_id LIMIT 1
                    """, (time.time(),)).fetchone()
                if not item:
                    self.wake.wait(10)
                    self.wake.clear()
                    continue
                self.process(item)
            except Exception:
                log.exception("Detection queue read failed")
                self.stop.wait(5)

    def process(self, item):
        monitor = item["monitor_id"]
        start = item["coverage_start"] if item["coverage_start"] is not None else item["start_time"]
        end = item["coverage_end"] if item["coverage_end"] is not None else item["end_time"]
        try:
            evaluate(self.database, "monitor" if monitor else "capture", monitor or item["capture_id"],
                     start if monitor and end is not None else None, end if monitor and start is not None else None,
                     automatic=True)
        except APIError as error:
            if error.status not in (404, 410):
                self.failed(item, error)
                return
        except Exception as error:
            self.failed(item, error)
            return
        with self.database.connect() as c:
            c.execute("DELETE FROM detection_queue WHERE capture_id=?", (item["capture_id"],))

    def failed(self, item, error):
        attempts = item["attempts"] + 1
        log.warning("Detection task %s failed (%s)", item["capture_id"], type(error).__name__)
        with self.database.connect() as c:
            if attempts < 3:
                c.execute("UPDATE detection_queue SET attempts=?,due_at=? WHERE capture_id=?",
                          (attempts, time.time() + 5 * attempts, item["capture_id"]))
            else:
                c.execute("DELETE FROM detection_queue WHERE capture_id=?", (item["capture_id"],))
                c.execute("UPDATE detection_runtime SET failed=failed+1 WHERE id=1")


def create_detection_router(app):
    db = app.state.database
    router = APIRouter(prefix="/api/v1", tags=["跨段异常检测"])

    @router.get("/detection/rules")
    def rules():
        with db.read() as c:
            items = [rule_data(row) for row in c.execute("SELECT * FROM detection_rules ORDER BY updated_at DESC,id")]
        return {"items": items, "total": len(items)}

    @router.post("/detection/rules", status_code=201)
    @router.put("/detection/rules/{rule_id}")
    def upsert(body: DetectionRule, rule_id: UUID | None = None):
        identifier = str(rule_id or uuid4())
        with db.connect() as c:
            c.execute("BEGIN IMMEDIATE")
            previous = c.execute("SELECT revision FROM detection_rules WHERE id=?", (identifier,)).fetchone()
            if not previous and rule_id:
                raise APIError(404, "RULE_NOT_FOUND", "未找到异常检测规则")
            if not previous and c.execute("SELECT COUNT(*) FROM detection_rules").fetchone()[0] >= 24:
                raise APIError(409, "RULE_LIMIT_EXCEEDED", "每个节点最多配置 24 条异常检测规则")
            row = c.execute("""
                INSERT INTO detection_rules VALUES (?,?,?,?,?,?,?,?,?)
                ON CONFLICT(id) DO UPDATE SET name=excluded.name,metric=excluded.metric,threshold=excluded.threshold,
                  window_seconds=excluded.window_seconds,severity=excluded.severity,enabled=excluded.enabled,
                  revision=excluded.revision,updated_at=excluded.updated_at RETURNING *
            """, (identifier, body.name, body.metric, body.threshold, body.window_seconds, body.severity,
                  int(body.enabled), previous[0] + 1 if previous else 1, time.time())).fetchone()
            return rule_data(row)

    @router.delete("/detection/rules/{rule_id}")
    def delete(rule_id: UUID):
        with db.connect() as c:
            if not c.execute("DELETE FROM detection_rules WHERE id=?", (str(rule_id),)).rowcount:
                raise APIError(404, "RULE_NOT_FOUND", "未找到异常检测规则")
        return {"deleted": True}

    def event_page(kind, identifier, start, end, limit, offset):
        low, high = seconds(start), seconds(end)
        if low is not None and high is not None and low >= high:
            raise APIError(422, "INVALID_TIME_RANGE", "开始时间必须早于结束时间")
        params = [identifier, kind]
        where = "scope_id=? AND kind=?"
        if low is not None:
            where += " AND ended_at>?"
            params.append(low)
        if high is not None:
            where += " AND started_at<?"
            params.append(high)
        with db.read() as c:
            status, _, last, _ = scope_info(c, identifier, kind)
            policy = db.storage.policy(c)
            where += " AND first_seen_at>=?"
            params.append(time.time() - policy.hours_days * 86400)
            total = c.execute("SELECT COUNT(*) FROM detection_events WHERE " + where, params).fetchone()[0]
            items = []
            for row in c.execute(
                "SELECT * FROM detection_events WHERE " + where + " ORDER BY started_at DESC,id LIMIT ? OFFSET ?",
                [*params, limit, offset],
            ):
                lower, upper = row["started_at"] - 30, row["ended_at"] + 30
                evidence = c.execute(f"""
                    SELECT COUNT(*),COALESCE(SUM(raw_path IS NOT NULL AND raw_layer='L0'),0),
                           COALESCE(SUM(raw_path IS NOT NULL AND raw_layer='L1'),0),
                           COALESCE(SUM(raw_path IS NOT NULL AND protected_until>?),0),
                           COALESCE(SUM(metadata_available=1 AND packet_index_status='ready'),0)
                    FROM captures WHERE {capture_condition(kind)} AND status='completed' AND start_time<? AND end_time>=?
                """, (time.time(), identifier, upper, lower)).fetchone()
                items.append({
                    **dict(row), "event_id": row["id"], "partial": bool(row["partial"]),
                    "started_at": utc(row["started_at"]), "ended_at": utc(row["ended_at"]),
                    "first_seen_at": utc(row["first_seen_at"]), "protected_until": utc(row["protected_until"]),
                    "status": "active" if status in ("queued", "running", "paused", "stopping") and last is not None and last < row["period_end"] else "ended",
                    "evidence": {
                        "start": utc(lower), "end": utc(upper), "associated_segments": evidence[0],
                        "full": evidence[1], "truncated": evidence[2], "protected": evidence[3], "metadata": evidence[4],
                    },
                })
            runtime = dict(c.execute("SELECT skipped,failed FROM detection_runtime WHERE id=1").fetchone())
            runtime["pending"] = c.execute("SELECT COUNT(*) FROM detection_queue").fetchone()[0]
            capability = adaptive_detection_coverage(c, kind, identifier, low, high)
        return {"items": items, "total": total, "limit": limit, "offset": offset, "runtime": runtime,
                "evaluation_coverage": capability}

    @router.get("/captures/{capture_id}/events")
    def capture_events(capture_id: UUID, start: str | None = None, end: str | None = None,
                       limit: int = Query(20, ge=1, le=200), offset: int = Query(0, ge=0, le=2_147_483_647)):
        return event_page("capture", str(capture_id), start, end, limit, offset)

    @router.get("/analysis/monitors/{job_id}/events")
    def monitor_events(job_id: UUID, start: str | None = None, end: str | None = None,
                       limit: int = Query(20, ge=1, le=200), offset: int = Query(0, ge=0, le=2_147_483_647)):
        return event_page("monitor", str(job_id), start, end, limit, offset)

    @router.post("/captures/{capture_id}/events/evaluate")
    def capture_evaluate(capture_id: UUID, body: EvaluationRange = Body(default_factory=EvaluationRange)):
        return evaluate(db, "capture", str(capture_id), seconds(body.start), seconds(body.end))

    @router.post("/analysis/monitors/{job_id}/events/evaluate")
    def monitor_evaluate(job_id: UUID, body: EvaluationRange = Body(default_factory=EvaluationRange)):
        return evaluate(db, "monitor", str(job_id), seconds(body.start), seconds(body.end))

    return router
