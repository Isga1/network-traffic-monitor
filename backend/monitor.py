"""A single bounded dumpcap ring, with independently published closed segments."""

import json
import logging
import math
import os
import re
import sqlite3
import subprocess
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from uuid import UUID, uuid4

from fastapi import APIRouter, Query
from pydantic import BaseModel, ConfigDict, Field

from .capture import CaptureService, capture_interfaces
from .http_utils import APIError, normalize_ip, utc
from .monitor_coverage import CoverageBusy, CoverageRecorder, traffic_window
from .sqlite_writer import busy
from .storage_capacity import accounting, version

logger = logging.getLogger(__name__)
ACTIVE = ("queued", "running", "paused", "stopping")
PENDING_SEGMENTS = "status IN ('transferring','queued','analyzing')"


class StartMonitor(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    request_id: UUID
    interface: str = Field(min_length=1, max_length=512)
    profile: str = Field(default="all", min_length=1, max_length=64)
    local_ips: list[str] | None = Field(default=None, max_length=64)
    source_label: str = Field(default="", max_length=120)
    recover_on_restart: bool = False
    recover_on_pressure: bool = False


def publish_segment(connection, capture_id):
    """Called inside the capture publication transaction; a replay is a no-op."""
    segment = connection.execute(
        "SELECT * FROM monitor_segments WHERE capture_id=?", (capture_id,)
    ).fetchone()
    if not segment or segment["status"] == "completed":
        return
    capture = connection.execute(
        "SELECT * FROM captures WHERE id=?", (capture_id,)
    ).fetchone()
    for interval in (1, 60, 3600):
        connection.execute(
            "INSERT OR IGNORE INTO monitor_statistics VALUES (?,?)",
            (segment["id"], interval),
        )
        connection.execute(
            "INSERT OR IGNORE INTO monitor_buckets SELECT ?,?,?,(bucket_start / ?) * ?,direction,SUM(packet_count),SUM(byte_count) FROM traffic_buckets WHERE capture_id=? GROUP BY (bucket_start / ?),direction",
            (
                segment["id"],
                segment["monitor_id"],
                interval,
                interval,
                interval,
                capture_id,
                interval,
            ),
        )
    now = time.time()
    connection.execute(
        "UPDATE monitor_segments SET status='completed',analyzed_at=?,packet_count=?,byte_count=?,start_time=?,end_time=? WHERE id=?",
        (
            now,
            capture["total_packet_count"],
            capture["total_byte_count"],
            capture["start_time"],
            capture["end_time"],
            segment["id"],
        ),
    )
    connection.execute(
        "UPDATE monitor_jobs SET processed_segments=processed_segments+1,processed_packets=processed_packets+?,processed_bytes=processed_bytes+?,latest_analyzed_at=? WHERE id=?",
        (
            capture["total_packet_count"],
            capture["total_byte_count"],
            now,
            segment["monitor_id"],
        ),
    )
    return segment["capture_run_id"]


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
        **{key: utc(row[key]) for key in ("created_at", "started_at", "stopped_at", "latest_closed_at", "latest_analyzed_at")},
        "lag_seconds": lag,
        "lag_target_seconds": 30,
        "poll_seconds": 2,
        "semantics": "closed_and_analyzed_segments_only",
        "provisional": row["status"] in ACTIVE,
        "tool_statistics": json.loads(row["tool_statistics"]) if row["tool_statistics"] else None,
        "recovery_policy": json.loads(row["recovery_policy"]),
        "recovery_blocker": row["recovery_blocker"],
        "recovery_metadata_target": row["recovery_metadata_target"],
        "metadata_required_bytes": row["metadata_required_bytes"],
        "resume_attempts": row["resume_attempts"],
        "next_resume_at": utc(row["next_resume_at"]),
        "error": {"code": row["error_code"], "message": row["error_message"]} if row["error_code"] else None,
    }


class MonitorService:
    def __init__(self, settings, database, imports, analysis_ready=True):
        self.settings, self.database, self.imports = settings, database, imports
        self.storage = database.storage
        self.analysis_ready = analysis_ready
        self.executor = ThreadPoolExecutor(
            max_workers=1, thread_name_prefix="dumpcap-monitor"
        )
        self.lock = threading.Lock()
        self.controls = {}
        self.recovery_busy = False
        self.closing = False
        self.process_factory = subprocess.Popen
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
            "performance": performance,
            "recovery_reclaim": self.storage.recovery_reclaim_status(row["id"])
                if row["pause_reason"] == "metadata_pressure" else None,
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
        for key in ("recover_on_restart", "recover_on_pressure"):
            if not params[key]:
                params.pop(key)
        if params["local_ips"] is not None:
            params["local_ips"] = sorted({normalize_ip(v) for v in params["local_ips"]})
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
            local_ips = (
                params["local_ips"]
                if params["local_ips"] is not None
                else interfaces[body.interface]["addresses"]
            )
            self.storage.require_metadata_baseline()
            job_id = str(uuid4())
            with self.database.connect() as connection:
                connection.execute("BEGIN IMMEDIATE")
                self._check_slot(connection)
                connection.execute(
                    "INSERT INTO monitor_jobs (id,request_id,parameters,interface,profile,local_ips,source_label,status,created_at) VALUES (?,?,?,?,?,?,?,'queued',?)",
                    (
                        job_id,
                        str(body.request_id),
                        canonical,
                        body.interface,
                        body.profile,
                        json.dumps(local_ips),
                        body.source_label,
                        time.time(),
                    ),
                )
                connection.execute(
                    "UPDATE monitor_jobs SET recovery_policy=? WHERE id=?",
                    (
                        json.dumps(
                            {
                                "on_restart": body.recover_on_restart,
                                "on_pressure": body.recover_on_pressure,
                            }
                        ),
                        job_id,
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

    def _launch(self, job_id):
        control = {
            "stop": threading.Event(),
            "reason": None,
            "done": threading.Event(),
            "pool": threading.BoundedSemaphore(self.settings.monitor_queue_size + 1),
        }
        with self.lock:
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
                self.storage.require_metadata_baseline()
                with self.database.connect() as connection:
                    connection.execute("BEGIN IMMEDIATE")
                    self._check_slot(connection, job_id)
                    if not connection.execute(
                        """UPDATE monitor_jobs SET status='queued',pause_reason=NULL,error_code=NULL,
                        error_message=NULL,stopped_at=NULL,tool_statistics=NULL,metadata_required_bytes=0,
                        recovery_blocker=NULL,recovery_metadata_target=NULL
                        WHERE id=? AND status=? AND pause_reason IS ? AND recovery_policy=?""",
                        (job_id, row["status"], row["pause_reason"], row["recovery_policy"]),
                    ).rowcount:
                        raise APIError(409, "CAPTURE_BUSY", "恢复条件已变化")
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

    def _lost(self, job_id, path):
        relative = path.relative_to(self.settings.data_dir).as_posix()
        with self.database.connect() as connection:
            connection.execute(
                "UPDATE monitor_segments SET status='failed',error='source_missing' "
                "WHERE monitor_id=? AND source_path=? AND status!='completed'",
                (job_id, relative),
            )
            connection.execute("UPDATE monitor_jobs SET lost_segments=lost_segments+1 WHERE id=?", (job_id,))
        self.event(job_id, "segment_missing", "闭合分段文件已丢失", time.time())

    def _closed(self, job_id, path, ring_id, control, draining=False):
        """Persist ownership and quota before renaming a closed file."""
        started = time.monotonic()
        try:
            size = path.stat().st_size
        except FileNotFoundError:
            self._lost(job_id, path)
            control["reason"] = control["reason"] or "segment_missing"
            control["stop"].set()
            return
        source = path.relative_to(self.settings.data_dir).as_posix()
        capture_id = str(uuid4())
        relative = f"captures/{capture_id}.pcapng"
        policy = self.storage.policy()
        with self.database.storage_lock, self.database.connect() as connection:
            if not draining and not self.storage.has_capacity(size):
                control["reason"] = control["reason"] or "storage_pressure"
                control["stop"].set()
                self.storage.request_maintenance()
                return
            connection.execute("BEGIN IMMEDIATE")
            recorded = connection.execute(
                "SELECT id,sequence,capture_id FROM monitor_segments WHERE monitor_id=? AND source_path=?",
                (job_id, source),
            ).fetchone()
            if recorded and recorded["capture_id"]:
                return
            seq = recorded["sequence"] if recorded else connection.execute(
                "SELECT COALESCE(MAX(sequence),0)+1 FROM monitor_segments WHERE monitor_id=?", (job_id,)
            ).fetchone()[0]
            now = time.time()
            connection.execute("""
                INSERT INTO captures (id,import_id,filename,source_type,source_label,interface,local_ips,
                                      raw_path,file_size,created_at,status,monitor_id,segment_index)
                SELECT ?,?,?,'monitor',source_label,interface,local_ips,?,?,?,'queued',id,?
                FROM monitor_jobs WHERE id=?
            """, (capture_id, str(uuid4()), f"monitor-{job_id[:8]}-{seq}.pcapng", relative, size, now, seq, job_id))
            if recorded:
                segment_id = recorded["id"]
                connection.execute(
                    "UPDATE monitor_segments SET capture_id=?,status='transferring' WHERE id=?",
                    (capture_id, segment_id),
                )
            else:
                segment_id = str(uuid4())
                connection.execute("""
                    INSERT INTO monitor_segments (id,monitor_id,sequence,capture_id,source_path,status,closed_at)
                    VALUES (?,?,?,?,?,'transferring',?)
                """, (segment_id, job_id, seq, capture_id, source, now))
            self.storage.register_asset(connection, capture_id, size=size, policy=policy)
            if draining:
                connection.execute(
                    "UPDATE storage_reservations SET bytes=MAX(0,bytes-?) WHERE id=?", (size, ring_id)
                )
            connection.commit()
            try:
                path.replace(self.settings.data_dir / relative)
            except FileNotFoundError:
                connection.execute("DELETE FROM storage_assets WHERE capture_id=?", (capture_id,))
                connection.execute(
                    "UPDATE captures SET status='failed',raw_path=NULL,error_code='SEGMENT_MISSING' WHERE id=?",
                    (capture_id,),
                )
                connection.commit()
                self._lost(job_id, path)
                control["reason"] = control["reason"] or "segment_missing"
                control["stop"].set()
                return
            connection.execute("UPDATE monitor_segments SET status='queued' WHERE id=?", (segment_id,))
            connection.execute("UPDATE monitor_jobs SET latest_closed_at=? WHERE id=?", (now, job_id))
        return capture_id, time.monotonic() - started

    def _submit_segment(self, capture_id, control, receive=0):
        queued_at = time.monotonic()

        def analyze():
            started = time.monotonic()
            with self.database.connect() as connection:
                capture = connection.execute(
                    "SELECT monitor_id,raw_path,local_ips,segment_index FROM captures WHERE id=?", (capture_id,)
                ).fetchone()
            phases = {"receive": receive, "queued": started - queued_at}
            result = self.imports.analyze_saved(
                capture_id, capture["raw_path"], json.loads(capture["local_ips"]), phases
            )
            diagnostic = None
            with self.database.connect() as connection:
                status = connection.execute(
                    "SELECT status,error_code FROM captures WHERE id=?", (capture_id,)
                ).fetchone()
                if time.monotonic() - queued_at + receive >= self.settings.monitor_segment_seconds:
                    owner = capture["monitor_id"]
                    segment = connection.execute(
                        "SELECT id FROM monitor_segments WHERE monitor_id=? AND sequence=?",
                        (owner, capture["segment_index"]),
                    ).fetchone()
                    balance = accounting(connection)
                    diagnostic = {
                        "segment_id": segment[0] if segment else None,
                        "capture_id": capture_id, "version": version(balance),
                        "metadata_bytes": balance["balance"],
                        "quota_bytes": self.storage.policy(connection).metadata_quota_bytes,
                        "pending_at_finish": connection.execute(
                            f"SELECT COUNT(*) FROM monitor_segments WHERE monitor_id=? AND {PENDING_SEGMENTS}",
                            (owner,),
                        ).fetchone()[0],
                    }
            if status["status"] == "completed":
                self.storage.schedule(capture_id)
                self.storage.request_maintenance()
            elif status["status"] == "failed":
                control["reason"] = control["reason"] or (
                    "metadata_pressure" if status["error_code"] in ("METADATA_QUOTA_EXCEEDED", "METADATA_CALIBRATION_REQUIRED") else "analysis_failed"
                )
                control["stop"].set()
            if result is not None:
                self.storage.performance.segment(capture["monitor_id"], phases, *result,
                                                 sequence=capture["segment_index"], context=diagnostic)

        def finished(future):
            try:
                future.result()
            except Exception:
                logger.exception("Segment worker interrupted: %s", capture_id)
                control["reason"] = control["reason"] or "segment_failed"
                control["stop"].set()
            finally:
                if pool := control.get("pool"):
                    pool.release()

        future = self.imports.executor.submit(analyze)
        future.add_done_callback(finished)
        return future

    def _settle_ring(self, job_id, root):
        # The writer is gone. Its reservation now covers only files still in the ring.
        ring_id = f"ring-{job_id}"
        size = sum(path.stat().st_size for path in root.glob("*.pcapng"))
        with self.database.storage_lock, self.database.connect() as connection:
            if size:
                connection.execute("""
                    INSERT INTO storage_reservations VALUES (?,?,'ring',?,?,?)
                    ON CONFLICT(id) DO UPDATE SET bytes=excluded.bytes
                """, (ring_id, job_id, f"rings/{job_id}/", size, time.time()))
            else:
                connection.execute("DELETE FROM storage_reservations WHERE id=?", (ring_id,))
        return ring_id

    def _stopping(self, job_id, control, root, statistics):
        exited = control.setdefault("exited_at", time.time())
        statistics["process_exited_at"] = utc(exited)
        paths = list(root.glob("*.pcapng"))
        statistics["ring_files_at_stop"] = len(paths)
        with self.database.connect() as c:
            statistics["unregistered_at_stop"] = sum(
                c.execute("SELECT 1 FROM monitor_segments WHERE monitor_id=? AND source_path=?",
                          (job_id, path.relative_to(self.settings.data_dir).as_posix())).fetchone() is None
                for path in paths
            )
            statistics["pending_at_stop"] = c.execute(
                f"SELECT COUNT(*) FROM monitor_segments WHERE monitor_id=? AND {PENDING_SEGMENTS}", (job_id,)
            ).fetchone()[0]
            c.execute("UPDATE monitor_jobs SET status='stopping',tool_statistics=? WHERE id=?",
                      (json.dumps(statistics), job_id))

    def _run(self, job_id, control):
        try:
            self._capture(job_id, control)
        except Exception:
            # If even the final status cannot be written, leave all durable
            # transfers and the ring reservation for recovery after restart.
            logger.exception("Monitor finalization failed: %s", job_id)
            control["finalization_failed"] = True
            self.storage.performance.count("capture", "finalization_failed")
        finally:
            control["done"].set()

    def _capture(self, job_id, control):
        process = None
        reader = None
        recorder = None
        run_id = uuid4()
        statistics = dict(source="dumpcap_summary", run_id=str(run_id), available=False,
                          received=None, dropped=None, estimated=False)
        last_alive_at = time.time()
        capture_stopped_at = None
        reservation = f"ring-{job_id}"
        pool = control["pool"]
        last_safety_check = 0.0
        root = self.settings.data_dir / "rings" / job_id
        root.mkdir(exist_ok=True)

        try:
            row = self.get(job_id)
            slots = self.settings.monitor_queue_size + 3
            if any(root.glob("*.pcapng")):
                control["reason"] = "pending_recovery"
                return
            budget = slots * self.settings.monitor_segment_bytes
            if not self.storage.reserve(
                reservation, job_id, "ring", f"rings/{job_id}/", budget
            ):
                control["reason"] = "storage_pressure"
                return
            if control["stop"].is_set():
                return
            size_kib = max(
                1, (self.settings.monitor_segment_bytes - 65536 - 4096) // 1024
            )
            prefix = f"segment_{run_id.hex}"
            command = [
                self.settings.dumpcap_path,
                "-q",
                "-n",
                "-i",
                row["interface"],
                "-s",
                "65535",
                "-b",
                f"duration:{self.settings.monitor_segment_seconds}",
                "-b",
                f"filesize:{size_kib}",
                "-b",
                f"files:{slots}",
                "-b",
                "printname:stdout",
                "-w",
                str(root / f"{prefix}.pcapng"),
            ]
            bpf = self.settings.capture_profiles[row["profile"]]
            if bpf:
                command += ["-f", bpf]
            options = {}
            if os.name == "nt":
                options["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
                info = subprocess.STARTUPINFO()
                info.dwFlags |= subprocess.STARTF_USESHOWWINDOW
                info.wShowWindow = subprocess.SW_HIDE
                options["startupinfo"] = info
            with tempfile.TemporaryFile() as stderr:
                launched_at = time.time()
                statistics["launched_at"] = utc(launched_at)
                process = self.process_factory(
                    command,
                    stdout=subprocess.PIPE,
                    stderr=stderr,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    **options,
                )
                recorder = CoverageRecorder(
                    self.database, job_id, root, prefix, str(run_id), launched_at
                )
                recorder.poll()
                with self.database.connect() as connection:
                    connection.execute(
                        "UPDATE monitor_jobs SET status='running',started_at=COALESCE(started_at,?),epoch_started_at=?,"
                        "tool_statistics=?,process_starts=process_starts+1 WHERE id=?",
                        (launched_at, launched_at, json.dumps(statistics), job_id),
                    )

                def read_closed():
                    try:
                        for line in process.stdout:
                            candidate = Path(line.strip()).resolve()
                            if (
                                candidate.parent != root.resolve()
                                or not candidate.name.startswith("segment_")
                                or candidate.suffix != ".pcapng"
                            ):
                                continue
                            recorder.closed(candidate)
                            # The notification may arrive after a slot was
                            # overwritten. Check even while draining, when
                            # there may be no durable 'writing' row to find.
                            if not candidate.is_file():
                                self._lost(job_id, candidate)
                                control["reason"] = control["reason"] or "segment_missing"
                                control["stop"].set()
                                continue
                            if self.closing or control["stop"].is_set():
                                continue
                            if not pool.acquire(blocking=False):
                                control["reason"] = control["reason"] or "queue_pressure"
                                control["stop"].set()
                                continue
                            self._receive(job_id, candidate, reservation, control)
                    except Exception as error:
                        logger.exception("Closed-file notification failed: %s", job_id)
                        blocked = isinstance(error, sqlite3.OperationalError) and busy(error)
                        control["reason"] = "coverage_write_busy" if blocked else "notification_failed"
                        control["stop"].set()
                    finally:
                        process.stdout.close()

                reader = threading.Thread(
                    target=read_closed, name="dumpcap-closed", daemon=True
                )
                reader.start()
                while process.poll() is None:
                    last_alive_at = time.time()
                    recorder.poll()
                    if control["stop"].wait(0.2) or self.closing:
                        control["reason"] = control["reason"] or "service_restart"
                        capture_stopped_at = time.time()
                        CaptureService._stop_owned(process)
                        break
                    now = time.monotonic()
                    if now - last_safety_check >= 0.2:
                        last_safety_check = now
                        if not self.storage.disk()["safe"]:
                            self.storage.request_maintenance()
                            control["reason"] = control["reason"] or "disk_watermark"
                            control["stop"].set()
                        elif self.storage.usage()["accounted_bytes"] > self.settings.raw_quota_bytes:
                            self.storage.request_maintenance()
                            control["reason"] = control["reason"] or "storage_pressure"
                            control["stop"].set()
                statistics["stop_requested_at"] = utc(capture_stopped_at)
                self._stopping(job_id, control, root, statistics)
                reader.join()
                recorder.finish(
                    confirmed=process.returncode == 0,
                    ended_at=capture_stopped_at or last_alive_at,
                )
                stderr.seek(0)
                diagnostic = stderr.read(1024 * 1024).decode("utf-8", "replace")
                match = re.search(
                    r"Packets received/dropped on interface.*?:\s*(\d+)\s*/\s*(\d+)",
                    diagnostic,
                )
                if match:
                    statistics.update(
                        available=True, received=int(match[1]), dropped=int(match[2])
                    )
                with self.database.connect() as connection:
                    connection.execute(
                        "UPDATE monitor_jobs SET tool_statistics=?,status='stopping' WHERE id=?",
                        (json.dumps(statistics), job_id),
                    )
                if process.returncode and not control["reason"]:
                    control["reason"] = "process_exit"
        except (CoverageBusy, sqlite3.OperationalError) as error:
            logger.exception("Monitor write failed: %s", job_id)
            control["reason"] = "coverage_write_busy" if isinstance(error, CoverageBusy) or busy(error) else "process_failed"
        except Exception:
            logger.exception("Monitor failed: %s", job_id)
            control["reason"] = "process_failed"
        finally:
            if process:
                if process.poll() is None:
                    capture_stopped_at = time.time()
                CaptureService._stop_owned(process)
                if "exited_at" not in control:
                    statistics["stop_requested_at"] = utc(capture_stopped_at)
                    self._stopping(job_id, control, root, statistics)
            if reader and reader.is_alive():
                reader.join()
            if recorder:
                try:
                    recorder.finish(confirmed=False, ended_at=capture_stopped_at or last_alive_at)
                except Exception:
                    logger.exception("Unconfirmed capture boundary: %s", job_id)
                    control["reason"] = "coverage_failed"
                    with self.database.connect() as c:
                        c.execute("UPDATE monitor_segments SET coverage_source='unconfirmed' WHERE capture_run_id=? AND coverage_end IS NULL",
                                  (recorder.run_id,))
                        c.execute("UPDATE monitor_capture_runs SET status='interrupted',ended_at=observed_until WHERE id=?",
                                  (recorder.run_id,))
                statistics["heartbeat_retries"] = recorder.busy_count
            try:
                self._settle_ring(job_id, root)
                if not self.closing:
                    for path in sorted(root.glob("*.pcapng")):
                        pool.acquire()
                        self._receive(job_id, path, reservation, control, draining=True)
                if not any(root.glob("*.pcapng")):
                    self.storage.release(reservation)
                    if recorder:
                        with self.database.connect() as connection:
                            lost = connection.execute(
                                "UPDATE monitor_segments SET status='failed',error='source_missing' "
                                "WHERE capture_run_id=? AND status='writing'",
                                (recorder.run_id,),
                            ).rowcount
                            if lost:
                                connection.execute(
                                    "UPDATE monitor_jobs SET lost_segments=lost_segments+? WHERE id=?",
                                    (lost, job_id),
                                )
                        if lost:
                            self.event(job_id, "segment_missing", f"{lost} 个环形分段未能接收", time.time())
            except Exception:
                logger.exception("Could not drain ring: %s", job_id)
                control["reason"] = "segment_failed"
            for _ in range(self.settings.monitor_queue_size + 1):
                pool.acquire()
            reason = control["reason"] or "process_exit"
            status = (
                "completed"
                if reason == "user_stop"
                else "interrupted" if reason == "service_restart" else "paused"
            )
            drained_at = time.time()
            if "exited_at" in control:
                statistics["drained_at"] = utc(drained_at)
                statistics["drain_ms"] = round(max(0, drained_at - control["exited_at"]) * 1000, 3)
            with self.database.connect() as connection:
                connection.execute("BEGIN IMMEDIATE")
                if recorder:
                    run = connection.execute("SELECT started_at,ended_at FROM monitor_capture_runs WHERE id=?",
                                             (recorder.run_id,)).fetchone()
                    if run:
                        statistics.update(coverage_started_at=utc(run[0]), coverage_ended_at=utc(run[1]))
                        if run[0] is not None:
                            gap = connection.execute("""SELECT started_at FROM monitor_events
                                WHERE monitor_id=? AND kind='gap' AND ended_at=? ORDER BY id DESC LIMIT 1""",
                                                     (job_id, run[0])).fetchone()
                            if gap:
                                statistics["resume_gap_ms"] = round(max(0, run[0] - gap[0]) * 1000, 3)
                if status != "completed":
                    connection.execute("""INSERT INTO monitor_events(monitor_id,kind,message,started_at)
                        SELECT ?,'gap',?,? WHERE NOT EXISTS(
                            SELECT 1 FROM monitor_events WHERE monitor_id=? AND kind='gap' AND ended_at IS NULL)""",
                                       (job_id, f"采集已暂停，原因 {reason}", capture_stopped_at or last_alive_at, job_id))
                connection.execute(
                    "UPDATE monitor_jobs SET status=?,pause_reason=?,stopped_at=?,tool_statistics=?,"
                    "queue_pauses=queue_pauses+? WHERE id=?",
                    (status, None if status == "completed" else reason, drained_at,
                     json.dumps(statistics) if process else None, int(reason == "queue_pressure"), job_id),
                )

    def _receive(self, job_id, path, reservation, control, draining=False):
        submitted = False
        try:
            received = self._closed(job_id, path, reservation, control, draining)
            if received:
                self._submit_segment(received[0], control, received[1])
                submitted = True
        finally:
            if not submitted and control.get("pool"):
                control["pool"].release()

    def recover(self):
        """Replay persisted transfer intents and drain the stopped writer's ring."""
        with self.database.connect() as connection:
            jobs = connection.execute("""
                SELECT id FROM monitor_jobs j WHERE status IN ('interrupted','paused')
                OR EXISTS(SELECT 1 FROM monitor_segments s WHERE s.monitor_id=j.id
                          AND s.status IN ('queued','transferring','analyzing'))
            """).fetchall()
        for job in jobs:
            job_id = job["id"]
            root = self.settings.data_dir / "rings" / job_id
            reservation = self._settle_ring(job_id, root)
            control = {"reason": None, "stop": threading.Event(), "done": threading.Event()}
            with self.lock:
                self.controls[job_id] = control
            self.executor.submit(self._replay, job_id, root, reservation, control)

    def _replay(self, job_id, root, reservation, control):
        try:
            with self.database.connect() as connection:
                segments = connection.execute("""
                    SELECT s.id,s.capture_id,s.source_path,c.raw_path FROM monitor_segments s
                    JOIN captures c ON c.id=s.capture_id WHERE s.monitor_id=?
                    AND s.status IN ('queued','transferring','analyzing') ORDER BY s.sequence
                """, (job_id,)).fetchall()
            if segments or any(root.glob("*.pcapng")):
                try:
                    self.storage.require_metadata_baseline(replay=True)
                except APIError as error:
                    self._defer_replay(job_id, control, error.message)
                    return
            for segment in segments:
                target = self.settings.data_dir / segment["raw_path"]
                source = self.settings.data_dir / segment["source_path"]
                if not target.exists() and source.is_file():
                    source.replace(target)
                    self._settle_ring(job_id, root)
                if target.is_file():
                    with self.database.connect() as connection:
                        connection.execute("UPDATE monitor_segments SET status='queued' WHERE id=?", (segment["id"],))
                    self._submit_segment(segment["capture_id"], control).result()
                else:
                    with self.database.connect() as connection:
                        connection.execute("DELETE FROM storage_assets WHERE capture_id=?", (segment["capture_id"],))
                        connection.execute(
                            "UPDATE captures SET status='failed',raw_path=NULL,error_code='SEGMENT_MISSING' WHERE id=?",
                            (segment["capture_id"],),
                        )
                    self._lost(job_id, source)
            for path in sorted(root.glob("*.pcapng")):
                if self.closing:
                    break
                received = self._closed(job_id, path, reservation, control, draining=True)
                if received:
                    self._submit_segment(received[0], control, received[1]).result()
            self._settle_ring(job_id, root)
            if not self.closing and not any(root.glob("*.pcapng")):
                # An interrupted writer can leave a durable 'writing' record
                # after its file vanished. Never certify it as idle traffic.
                with self.database.connect() as c:
                    missing = c.execute("""UPDATE monitor_segments SET status='failed',
                        coverage_source='unconfirmed',error='source_missing'
                        WHERE monitor_id=? AND status='writing'""", (job_id,)).rowcount
                    if missing:
                        c.execute("UPDATE monitor_jobs SET lost_segments=lost_segments+? WHERE id=?", (missing, job_id))
                        c.execute("""INSERT INTO monitor_events(monitor_id,kind,started_at,ended_at,message)
                            VALUES (?,'segment_missing',?,?,?)""", (job_id, time.time(), time.time(),
                                                                  f"重放时有 {missing} 个分段文件缺失"))
            control.pop("replay_attempts", None)
        except sqlite3.OperationalError as error:
            if not busy(error):
                raise
            self._defer_replay(job_id, control, "写库繁忙，保留未处理的采集文件")
        finally:
            control["done"].set()

    def _defer_replay(self, job_id, control, message):
        attempts = control.get("replay_attempts", 0)
        control["retry_at"] = time.monotonic() + min(300, 5 * 2 ** min(attempts, 6))
        control["replay_attempts"] = attempts + 1
        self.storage.performance.count("replay", "deferred")
        if not attempts:
            self.event(job_id, "replay_deferred", message, time.time())

    def close(self):
        self.closing = True
        with self.lock:
            for control in self.controls.values():
                control["reason"] = control["reason"] or "service_restart"
                control["stop"].set()
        self.executor.shutdown(wait=True)

    def _drained(self, job_id):
        if any((self.settings.data_dir / "rings" / job_id).glob("*.pcapng")):
            return False
        with self.database.read() as reader:
            return reader.execute(
                f"SELECT 1 FROM monitor_segments WHERE monitor_id=? AND (status='writing' OR {PENDING_SEGMENTS}) LIMIT 1",
                (job_id,),
            ).fetchone() is None

    def _repair_finalization(self, job_id, control):
        # Only restart the durable transfer replay. A failed process cannot be
        # restarted automatically, even if the write lock has since cleared.
        ended = control.get("exited_at", time.time())
        with self.database.connect(write_timeout=.1) as c:
            c.execute("BEGIN IMMEDIATE")
            c.execute("""UPDATE monitor_segments SET coverage_source='unconfirmed'
                WHERE monitor_id=? AND coverage_end IS NULL AND status='writing'""", (job_id,))
            c.execute("""UPDATE monitor_capture_runs SET status='interrupted',ended_at=observed_until
                WHERE monitor_id=? AND status='running'""", (job_id,))
            c.execute("""UPDATE monitor_jobs SET status='interrupted',pause_reason='finalization_failed',
                stopped_at=?,tool_statistics=NULL WHERE id=?""", (time.time(), job_id))
            c.execute("""INSERT INTO monitor_events(monitor_id,kind,message,started_at)
                VALUES (?,'gap','采集清算写入失败，写库恢复后重放剩余文件',?)""", (job_id, ended))
        root = self.settings.data_dir / "rings" / job_id
        reservation = self._settle_ring(job_id, root)
        control.update(finalization_failed=False, done=threading.Event(), stop=threading.Event())
        control.pop("pool", None)
        self.executor.submit(self._replay, job_id, root, reservation, control)

    def recovery_tick(self, now=None):
        now = time.time() if now is None else now
        try:
            self._check_recovery(now)
        except sqlite3.OperationalError as error:
            if not busy(error):
                raise
            self.storage.performance.count("recovery", "busy")
            # A missed observation must break the consecutive-health streak.
            self.recovery_busy = True

    def _check_recovery(self, now):
        with self.lock:
            failed = [(key, control) for key, control in self.controls.items()
                      if control.get("finalization_failed") and control["done"].is_set()]
            for job_id, control in self.controls.items():
                if control.get("retry_at", math.inf) <= time.monotonic() and control["done"].is_set():
                    control.pop("retry_at")
                    control["done"].clear()
                    root = self.settings.data_dir / "rings" / job_id
                    self.executor.submit(self._replay, job_id, root, f"ring-{job_id}", control)
        for job_id, control in failed:
            self._repair_finalization(job_id, control)
        with self.database.connect(write_timeout=.1) as c:
            reset = "status='running' AND epoch_started_at<? AND (resume_attempts!=0 OR next_resume_at IS NOT NULL)"
            if c.execute("SELECT 1 FROM monitor_jobs WHERE " + reset, (now - 60,)).fetchone():
                c.execute("UPDATE monitor_jobs SET resume_attempts=0,next_resume_at=NULL WHERE " + reset, (now - 60,))
            jobs = c.execute(
                "SELECT * FROM monitor_jobs WHERE status IN ('paused','interrupted')"
            ).fetchall()
        for job in jobs:
            policy = json.loads(job["recovery_policy"])
            reason = job["pause_reason"]
            restart = (
                job["status"] == "interrupted"
                and reason == "service_restart"
                and policy.get("on_restart")
            )
            pressure = reason in (
                "storage_pressure",
                "disk_watermark",
                "queue_pressure",
                "metadata_pressure",
                "coverage_write_busy",
            ) and policy.get("on_pressure")
            if not (restart or pressure) or (job["next_resume_at"] or 0) > now:
                continue
            with self.lock:
                control = self.controls.get(job["id"])
                if control and not control["done"].is_set():
                    continue
            drained = self._drained(job["id"])
            budget = (self.settings.monitor_queue_size + 4) * self.settings.monitor_segment_bytes
            if drained and not self.storage.has_capacity(budget):
                self.storage.reclaim_capacity(budget)
            disk = self.storage.disk()
            usage = self.storage.usage()
            quota = self.storage.policy()
            target = self.storage.recovery_metadata_target(quota.metadata_quota_bytes, reason, job["metadata_required_bytes"])
            blocker = None
            if not drained:
                blocker = "pending_segments"
            elif disk["free_ratio"] < .18 or disk["free_bytes"] < int(1.25 * 1024**3):
                blocker = "disk_watermark"
            elif usage["accounted_bytes"] + budget > quota.raw_quota_bytes:
                blocker = "raw_budget"
            elif target <= 0:
                blocker = "metadata_demand_exceeds_quota"
            elif not self.storage.recovery_metadata_fits(target):
                blocker = "metadata_headroom"
                if reason == "metadata_pressure":
                    self.storage.request_recovery_reclaim(job["id"], target, quota.metadata_quota_bytes)
            safe = blocker is None
            checks = (0 if self.recovery_busy else job["healthy_checks"]) + 1 if safe else 0
            if (checks != job["healthy_checks"] or safe or blocker != job["recovery_blocker"]
                    or target != job["recovery_metadata_target"]):
                with self.database.connect(write_timeout=.1) as c:
                    c.execute("BEGIN IMMEDIATE")
                    if not c.execute("""UPDATE monitor_jobs SET healthy_checks=?,recovery_blocker=?,recovery_metadata_target=?
                        WHERE id=? AND status=? AND pause_reason=? AND recovery_policy=?""",
                        (checks, blocker, target, job["id"], job["status"], reason, job["recovery_policy"])).rowcount:
                        continue
            self.recovery_busy = False
            if checks < 2:
                continue
            try:
                self.action(job["id"], "resume", automatic=(job["status"], reason, job["recovery_policy"]))
                self.event(job["id"], "auto_resume", "按已配置策略自动恢复采集", now)
            except APIError as error:
                if error.code == "CAPTURE_BUSY":
                    continue
            attempts = job["resume_attempts"] + 1
            with self.database.connect() as c:
                c.execute(
                    "UPDATE monitor_jobs SET resume_attempts=?,next_resume_at=?,healthy_checks=0 WHERE id=?",
                    (attempts, now + min(300, 5 * 2 ** min(attempts, 6)), job["id"]),
                )


def create_monitor_router(app):
    router = APIRouter(prefix="/api/v1/monitor/jobs", tags=["持续监控"])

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
                "SELECT * FROM monitor_segments WHERE monitor_id=? ORDER BY sequence DESC LIMIT ? OFFSET ?",
                (str(job_id), limit, offset),
            ).fetchall()
            total = connection.execute(
                "SELECT COUNT(*) FROM monitor_segments WHERE monitor_id=?",
                (str(job_id),),
            ).fetchone()[0]
        return {
            "items": [
                {k: v for k, v in dict(row).items() if k != "source_path"}
                for row in rows
            ],
            "total": total,
            "limit": limit,
            "offset": offset,
        }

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

    return router
