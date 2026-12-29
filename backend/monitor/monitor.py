"""Continuous monitoring job lifecycle, admission and interface addresses."""

import json
import sqlite3
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from uuid import uuid4

from ..http_utils import APIError, utc
from ..ingest.local_addresses import addresses_for_capture, canonical_ips, direction_statistics
from ..storage.policy import STORAGE_PAUSES
from ..storage.sqlite_writer import busy
from .adaptive_capture import AdaptiveCapture, SUMMARY_MODES
from .api import StartMonitor, create_monitor_router
from .capture import CaptureService, capture_interfaces
from .counters import InterfaceCounters
from .recovery import MonitorRecoveryMixin
from .ring import RingCaptureMixin
from .segments import PENDING_SEGMENTS, SegmentProcessingMixin, publish_segment

# Preserve the original service and helper imports for callers.
__all__ = [
    "MonitorService", "StartMonitor", "create_monitor_router", "monitor_job_summary",
    "publish_segment", "CaptureService", "capture_interfaces", "ACTIVE",
    "ADDRESS_REFRESH_SECONDS", "PENDING_SEGMENTS",
]

ACTIVE = ("queued", "running", "paused", "stopping")
ADDRESS_REFRESH_SECONDS = 10


def monitor_job_summary(row):
    lag = (
        max(0, time.time() - (row["latest_analyzed_at"] or row["started_at"] or time.time()))
        if row["status"] == "running" else None
    )
    return {
        **{key: row[key] for key in (
            "status", "interface", "profile", "source_label", "pause_reason", "processed_segments",
            "processed_packets", "processed_bytes", "process_starts", "data_version", "lost_segments",
            "failed_segments", "queue_pauses",
        )},
        "job_id": row["id"],
        "request_id": row["request_id"],
        "local_ips": json.loads(row["local_ips"]),
        "local_ip_status": json.loads(row["local_ip_status"]) if row["local_ip_status"] else None,
        "direction_statistics": direction_statistics(row["unknown_packet_count"], row["unknown_byte_count"],
                                                      row["direction_packet_count"], row["direction_byte_count"])
            if row["direction_packet_count"] else None,
        **{key: utc(row[key]) for key in ("created_at", "started_at", "stopped_at", "latest_closed_at", "latest_analyzed_at")},
        "lag_seconds": lag,
        "lag_target_seconds": 30,
        "poll_seconds": 2,
        "semantics": "closed_and_analyzed_segments_only",
        "provisional": row["status"] in ACTIVE,
        "tool_statistics": json.loads(row["tool_statistics"]) if row["tool_statistics"] else None,
        "recovery_policy": json.loads(row["recovery_policy"]),
        "adaptive_summary": bool(row["adaptive_summary"]),
        "analysis_mode": row["analysis_mode"],
        "analysis_reason": row["analysis_reason"],
        "recovery_blocker": row["recovery_blocker"],
        "recovery_metadata_target": row["recovery_metadata_target"],
        "metadata_required_bytes": row["metadata_required_bytes"],
        "resume_attempts": row["resume_attempts"],
        "next_resume_at": utc(row["next_resume_at"]),
        "error": {"code": row["error_code"], "message": row["error_message"]} if row["error_code"] else None,
    }


class MonitorService(RingCaptureMixin, SegmentProcessingMixin, MonitorRecoveryMixin):
    """Coordinate jobs, sharing one set of workers and controls per service."""

    def __init__(self, settings, database, imports, analysis_ready=True):
        self.settings, self.database, self.imports = settings, database, imports
        self.storage = database.storage
        self.analysis_ready = analysis_ready
        self.executor = ThreadPoolExecutor(
            max_workers=1, thread_name_prefix="dumpcap-monitor"
        )
        self.address_worker = ThreadPoolExecutor(max_workers=1, thread_name_prefix="monitor-addresses")
        self.lock = threading.Lock()
        self.controls = {}
        self.recovery_busy = False
        self.closing = False
        self.process_factory = subprocess.Popen
        self.interface_counters = InterfaceCounters(settings.capture_interfaces)
        self.interface_counters.thread.start()
        (settings.data_dir / "rings").mkdir(exist_ok=True)

    def get(self, job_id):
        with self.database.connect() as connection:
            row = connection.execute(
                "SELECT * FROM monitor_jobs WHERE id=?", (str(job_id),)
            ).fetchone()
        if not row:
            raise APIError(404, "MONITOR_NOT_FOUND", "未找到持续监控任务")
        return row

    def job_summary(self, row):
        result = monitor_job_summary(row)
        control = self.controls.get(row["id"], {})
        if control.get("finalization_failed"):
            result.update(status="interrupted", pause_reason="finalization_failed", lag_seconds=None)
        elif control.get("exited_at") and not control["done"].is_set() and result["status"] == "running":
            result.update(status="stopping", lag_seconds=None)
        return result

    def summary(self, row):
        with self.database.connect() as connection:
            pending = connection.execute(
                f"SELECT COUNT(*) FROM monitor_segments WHERE monitor_id=? AND {PENDING_SEGMENTS}",
                (row["id"],),
            ).fetchone()[0]
            events = [
                dict(v)
                for v in connection.execute(
                    "SELECT * FROM monitor_events WHERE monitor_id=? ORDER BY id DESC LIMIT 50",
                    (row["id"],),
                )
            ]
        performance = self.storage.performance.summary(row["id"])
        performance["capacity_counters"]["database.external_commits_detected"] = self.database.writer.invalidations
        return {
            **self.job_summary(row),
            "pending_segments": pending,
            "interface_traffic": self.interface_counters.describe(row["interface"]),
            "adaptive": control.status() if (control := self.controls.get(row["id"], {}).get("adaptive")) else None,
            "performance": performance,
            "recovery_reclaim": self.storage.recovery_reclaim_status(row["id"])
                if row["pause_reason"] in STORAGE_PAUSES else None,
            "events": events,
        }

    def event(self, job_id, kind, message, ended=None, started=None):
        if started is None:
            started = min(time.time(), ended) if ended is not None else time.time()
        with self.database.connect() as connection:
            connection.execute(
                "INSERT INTO monitor_events (monitor_id,kind,started_at,ended_at,message) VALUES (?,?,?,?,?)",
                (job_id, kind, started, ended, message),
            )

    def create(self, body):
        params = body.model_dump(mode="json")
        params.pop("request_id")
        for key in ("recover_on_restart", "recover_on_pressure", "adaptive_summary"):
            if not params[key]:
                params.pop(key)
        if params["local_ips"] is not None:
            params["local_ips"] = canonical_ips(params["local_ips"])
        canonical = json.dumps(params, sort_keys=True)
        with self.database.capture_lock:
            with self.database.connect() as connection:
                old = connection.execute(
                    "SELECT * FROM monitor_jobs WHERE request_id=?",
                    (str(body.request_id),),
                ).fetchone()
                if old:
                    if old["parameters"] != canonical:
                        raise APIError(
                            409, "REQUEST_ID_CONFLICT", "request_id 已用于不同参数"
                        )
                    return self.summary(old)
                self._check_slot(connection)
            if not self.analysis_ready:
                raise APIError(503, "TSHARK_UNAVAILABLE", "TShark 不可用")
            if body.profile not in self.settings.capture_profiles:
                raise APIError(422, "INVALID_PROFILE", "请使用节点提供的采集预设")
            interfaces = {v["name"]: v for v in capture_interfaces(self.settings)}
            if body.interface not in interfaces:
                raise APIError(422, "INVALID_INTERFACE", "网卡不存在或不在允许列表")
            local_ips, ip_status = addresses_for_capture(params["local_ips"], interfaces[body.interface])
            mode, reason = self._admission_mode(body.adaptive_summary)
            job_id = str(uuid4())
            with self.database.connect() as connection:
                connection.execute("BEGIN IMMEDIATE")
                self._check_slot(connection)
                connection.execute(
                    "INSERT INTO monitor_jobs (id,request_id,parameters,interface,profile,local_ips,local_ip_status,source_label,status,created_at) VALUES (?,?,?,?,?,?,?,?,'queued',?)",
                    (
                        job_id,
                        str(body.request_id),
                        canonical,
                        body.interface,
                        body.profile,
                        json.dumps(local_ips),
                        json.dumps(ip_status),
                        body.source_label,
                        time.time(),
                    ),
                )
                connection.execute(
                    "UPDATE monitor_jobs SET recovery_policy=?,adaptive_summary=?,analysis_mode=?,analysis_reason=? WHERE id=?",
                    (
                        json.dumps(
                            {
                                "on_restart": body.recover_on_restart,
                                "on_pressure": body.recover_on_pressure,
                            }
                        ),
                        int(body.adaptive_summary), mode, reason, job_id,
                    ),
                )
            self._launch(job_id)
        return self.summary(self.get(job_id))

    @staticmethod
    def _check_slot(connection, except_id=""):
        if (
            connection.execute(
                "SELECT 1 FROM capture_jobs WHERE status IN ('queued','capturing','analyzing')"
            ).fetchone()
            or connection.execute(
                "SELECT 1 FROM monitor_jobs WHERE status IN ('queued','running','paused','stopping') AND id!=?",
                (except_id,),
            ).fetchone()
        ):
            raise APIError(409, "CAPTURE_BUSY", "节点已有采集任务，请先停止该任务")

    def _admission_mode(self, adaptive, mode="detail", reason=None):
        if mode in SUMMARY_MODES:
            return mode, reason
        try:
            self.storage.require_metadata_baseline()
        except APIError as error:
            if not adaptive or error.code not in ("METADATA_QUOTA_EXCEEDED", "METADATA_UNPROVEN", "METADATA_CALIBRATING"):
                raise
            return "summary", "metadata_pressure"
        return mode, reason

    def _adaptive_state(self, row):
        if not row["adaptive_summary"]:
            return None
        mode, reason = row["analysis_mode"], row["analysis_reason"]
        if reason == "healthy_probe":
            mode, reason = "summary", "interrupted_probe"
        return AdaptiveCapture(self.settings.monitor_queue_size + 1, self.settings.monitor_segment_seconds, mode, reason)

    @staticmethod
    def _automatic_addresses(row):
        mode = json.loads(row["local_ip_status"] or "{}").get("mode")
        if mode:
            return mode == "auto"
        params = json.loads(row["parameters"])
        # Before address modes existed the UI submitted [] for an empty field.
        # Keep the original request intact for idempotent retries.
        if "local_ips" in params and params["local_ips"] is None:
            return True
        return not params.get("local_ips") and not json.loads(row["local_ips"])

    @staticmethod
    def _next_address_refresh(now):
        return now + ADDRESS_REFRESH_SECONDS

    def _refresh_addresses(self, job_id, interface, stop):
        try:
            selected = next((item for item in capture_interfaces(self.settings) if item["name"] == interface), None)
            addresses, status = addresses_for_capture(None, selected)
        except APIError as error:
            addresses = []
            status = {"mode": "auto", "reason": "address_query_failed", "message": error.message}
        if stop.is_set() or self.closing:
            return
        encoded, identification = json.dumps(addresses), json.dumps(status)
        try:
            with self.database.connect(write_timeout=.1) as c:
                # A fixed address set need not acquire the shared writer.
                current = c.execute("SELECT local_ips,local_ip_status FROM monitor_jobs WHERE id=?",
                                    (job_id,)).fetchone()
                if current and tuple(current) != (encoded, identification):
                    c.execute("""UPDATE monitor_jobs SET local_ips=?,local_ip_status=? WHERE id=?
                                 AND status IN ('queued','running')""", (encoded, identification, job_id))
        except sqlite3.OperationalError as error:
            if not busy(error):
                raise

    def _launch(self, job_id):
        control = {
            "stop": threading.Event(),
            "reason": None,
            "done": threading.Event(),
            "pool": threading.BoundedSemaphore(self.settings.monitor_queue_size + 1),
            "adaptive": self._adaptive_state(self.get(job_id)),
        }
        with self.lock:
            previous = self.controls.get(job_id, {}).get("adaptive")
            if previous and control["adaptive"]:
                previous.new_epoch()
                control["adaptive"] = previous
            self.controls = {key: value for key, value in self.controls.items()
                             if not value["done"].is_set() or value.get("retry_at") or value.get("finalization_failed")}
            self.controls[job_id] = control
        self.executor.submit(self._run, job_id, control)

    def action(self, job_id, action, *, automatic=None):
        row = self.get(job_id)
        if action == "resume":
            with self.database.capture_lock:
                with self.lock:
                    control = self.controls.get(job_id)
                    if control and not control["done"].is_set():
                        raise APIError(
                            409,
                            "MONITOR_DRAINING",
                            "正在结束采集和解析尾段，请稍后恢复",
                        )
                row = self.get(job_id)
                if automatic is not None and automatic != (row["status"], row["pause_reason"], row["recovery_policy"]):
                    raise APIError(409, "CAPTURE_BUSY", "恢复条件已变化")
                if row["status"] not in ("paused", "interrupted"):
                    raise APIError(
                        409, "MONITOR_NOT_PAUSED", "仅暂停或中断的任务可恢复"
                    )
                if not self._drained(job_id):
                    raise APIError(409, "MONITOR_DRAINING", "尚有未处理的采集文件，请等待重放完成")
                if not self.storage.has_capacity():
                    self.storage.request_maintenance()
                    raise APIError(507, "STORAGE_PRESSURE", "存储条件尚未恢复")
                mode, reason = self._admission_mode(
                    row["adaptive_summary"], row["analysis_mode"], row["analysis_reason"])
                with self.database.connect() as connection:
                    connection.execute("BEGIN IMMEDIATE")
                    self._check_slot(connection, job_id)
                    if not connection.execute(
                        """UPDATE monitor_jobs SET status='queued',pause_reason=NULL,error_code=NULL,
                        error_message=NULL,stopped_at=NULL,tool_statistics=NULL,metadata_required_bytes=0,
                        recovery_blocker=NULL,recovery_metadata_target=NULL,analysis_mode=?,analysis_reason=?
                        WHERE id=? AND status=? AND pause_reason IS ? AND recovery_policy=?""",
                        (mode, reason, job_id, row["status"], row["pause_reason"], row["recovery_policy"]),
                    ).rowcount:
                        raise APIError(409, "CAPTURE_BUSY", "恢复条件已变化")
                    if self._automatic_addresses(row):
                        connection.execute("UPDATE monitor_jobs SET local_ips='[]',local_ip_status=? WHERE id=?",
                                           (json.dumps({"mode": "auto", "reason": "address_refresh_pending"}), job_id))
                self.storage.reset_recovery_reclaim(job_id)
                self._launch(job_id)
        elif action in ("stop", "pause"):
            with self.lock:
                control = self.controls.get(job_id)
                if control and not control["done"].is_set():
                    if control["reason"] == "user_stop" and action == "pause":
                        raise APIError(
                            409, "MONITOR_STOPPING", "任务正在停止，请等待尾段处理完成"
                        )
                    control["reason"] = (
                        "user_stop" if action == "stop" else "user_pause"
                    )
                    control["stop"].set()
                    with self.database.connect() as connection:
                        connection.execute(
                            "UPDATE monitor_jobs SET status='stopping' WHERE id=?",
                            (job_id,),
                        )
                elif row["status"] == "paused" and action == "pause":
                    with self.database.connect() as connection:
                        connection.execute("""UPDATE monitor_jobs SET pause_reason='user_pause',healthy_checks=0,
                            recovery_blocker=NULL,recovery_metadata_target=NULL,next_resume_at=NULL
                            WHERE id=? AND status='paused'""", (job_id,))
                elif row["status"] in ("paused", "interrupted") and action == "stop":
                    with self.database.connect() as connection:
                        connection.execute(
                            "UPDATE monitor_jobs SET status='completed',stopped_at=? WHERE id=?",
                            (time.time(), job_id),
                        )
        return self.summary(self.get(job_id))

    def close(self):
        self.closing = True
        with self.lock:
            for control in self.controls.values():
                control["reason"] = control["reason"] or "service_restart"
                control["stop"].set()
        self.interface_counters.close()
        self.executor.shutdown(wait=True)
        self.address_worker.shutdown(wait=True, cancel_futures=True)
