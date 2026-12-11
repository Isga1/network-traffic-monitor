"""A single bounded dumpcap ring, with independently published closed segments."""

import json
import logging
import math
import os
import queue
import re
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
from .monitor_coverage import CoverageRecorder, traffic_window

logger = logging.getLogger(__name__)
ACTIVE = ("queued", "running", "paused", "stopping")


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

    def summary(self, row):
        with self.database.connect() as connection:
            pending = connection.execute(
                "SELECT COUNT(*) FROM monitor_segments WHERE monitor_id=? AND status IN ('queued','transferring','analyzing')",
                (row["id"],),
            ).fetchone()[0]
            events = [
                dict(v)
                for v in connection.execute(
                    "SELECT * FROM monitor_events WHERE monitor_id=? ORDER BY id DESC LIMIT 50",
                    (row["id"],),
                )
            ]
        with self.lock:
            control = self.controls.get(row["id"])
            if control:
                pending = max(pending, len(control.get("closed_files", ())))
        lag = (
            max(
                0,
                time.time()
                - (row["latest_analyzed_at"] or row["started_at"] or time.time()),
            )
            if row["status"] == "running"
            else None
        )
        return {
            **{
                key: row[key]
                for key in (
                    "status",
                    "interface",
                    "profile",
                    "source_label",
                    "pause_reason",
                    "processed_segments",
                    "processed_packets",
                    "processed_bytes",
                    "process_starts",
                )
            },
            "job_id": row["id"],
            "request_id": row["request_id"],
            "local_ips": json.loads(row["local_ips"]),
            **{
                key: utc(row[key])
                for key in (
                    "created_at",
                    "started_at",
                    "stopped_at",
                    "latest_closed_at",
                    "latest_analyzed_at",
                )
            },
            "pending_segments": pending,
            "lag_seconds": lag,
            "lag_target_seconds": 30,
            "poll_seconds": 2,
            "semantics": "closed_and_analyzed_segments_only",
            "provisional": row["status"] in ACTIVE,
            "tool_statistics": (
                json.loads(row["tool_statistics"]) if row["tool_statistics"] else None
            ),
            "events": events,
            "recovery_policy": json.loads(row["recovery_policy"]),
            "resume_attempts": row["resume_attempts"],
            "next_resume_at": utc(row["next_resume_at"]),
            "error": (
                {"code": row["error_code"], "message": row["error_message"]}
                if row["error_code"]
                else None
            ),
        }

    def event(self, job_id, kind, message, ended=None):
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
        with self.database.storage_lock:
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
            "closed_files": set(),
        }
        with self.lock:
            self.controls[job_id] = control
        self.executor.submit(self._run, job_id, control)

    def action(self, job_id, action):
        row = self.get(job_id)
        if action == "resume":
            with self.database.storage_lock:
                with self.lock:
                    control = self.controls.get(job_id)
                    if control and not control["done"].is_set():
                        raise APIError(
                            409,
                            "MONITOR_DRAINING",
                            "正在结束采集和解析尾段，请稍后恢复",
                        )
                if row["status"] not in ("paused", "interrupted"):
                    raise APIError(
                        409, "MONITOR_NOT_PAUSED", "仅暂停或中断的任务可恢复"
                    )
                if not self.storage.maintain():
                    raise APIError(507, "STORAGE_PRESSURE", "存储条件尚未恢复")
                with self.database.connect() as connection:
                    connection.execute("BEGIN IMMEDIATE")
                    self._check_slot(connection, job_id)
                    connection.execute(
                        "UPDATE monitor_events SET ended_at=? WHERE monitor_id=? AND kind='gap' AND ended_at IS NULL",
                        (time.time(), job_id),
                    )
                    connection.execute(
                        "UPDATE monitor_jobs SET status='queued',pause_reason=NULL,error_code=NULL,error_message=NULL,stopped_at=NULL WHERE id=?",
                        (job_id,),
                    )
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
                elif row["status"] in ("paused", "interrupted") and action == "stop":
                    with self.database.connect() as connection:
                        connection.execute(
                            "UPDATE monitor_jobs SET status='completed',stopped_at=? WHERE id=?",
                            (time.time(), job_id),
                        )
        return self.summary(self.get(job_id))

    def _closed(self, job_id, path, writer_done, control):
        """Record transfer intent before rename, then publish only after parsing."""
        if not path.is_file():
            with self.database.connect() as connection:
                connection.execute(
                    "UPDATE monitor_segments SET status='failed',error='source_missing' WHERE monitor_id=? AND source_path=?",
                    (job_id, path.relative_to(self.settings.data_dir).as_posix()),
                )
            self.event(job_id, "gap", "闭合分段已丢失，未计入统计", time.time())
            control["reason"] = "segment_missing"
            control["stop"].set()
            return
        row = self.get(job_id)
        capture_id = str(uuid4())
        segment_id = str(uuid4())
        relative = f"captures/{capture_id}.pcapng"
        size = path.stat().st_size
        reservation = str(uuid4())
        with self.database.storage_lock:
            enough = self.storage.reserve(
                reservation, job_id, "segment", relative, size
            )
        if not enough and not writer_done.is_set():
            control["reason"] = control["reason"] or "storage_pressure"
            control["stop"].set()
            writer_done.wait(15)
        with self.database.storage_lock:
            if not enough and not writer_done.is_set():
                raise RuntimeError("Writer did not stop")
            if not path.is_file():
                self.storage.release(reservation)
                with self.database.connect() as connection:
                    connection.execute(
                        "UPDATE monitor_segments SET status='failed',error='source_missing' WHERE monitor_id=? AND source_path=?",
                        (job_id, path.relative_to(self.settings.data_dir).as_posix()),
                    )
                self.event(job_id, "gap", "分段在接收前被环形写入器回收", time.time())
                return
            with self.database.connect() as connection:
                recorded = connection.execute(
                    "SELECT * FROM monitor_segments WHERE monitor_id=? AND source_path=?",
                    (job_id, path.relative_to(self.settings.data_dir).as_posix()),
                ).fetchone()
                if recorded and recorded["capture_id"]:
                    self.storage.release(reservation)
                    return
                seq = (
                    recorded["sequence"]
                    if recorded
                    else connection.execute(
                        "SELECT COALESCE(MAX(sequence),0)+1 FROM monitor_segments WHERE monitor_id=?",
                        (job_id,),
                    ).fetchone()[0]
                )
                if recorded:
                    segment_id = recorded["id"]
                connection.execute(
                    "INSERT INTO captures (id,import_id,filename,source_type,source_label,interface,local_ips,raw_path,file_size,created_at,status,monitor_id,segment_index) VALUES (?,?,?,'monitor',?,?,?,?,?,?,'queued',?,?)",
                    (
                        capture_id,
                        str(uuid4()),
                        f"monitor-{job_id[:8]}-{seq}.pcapng",
                        row["source_label"],
                        row["interface"],
                        row["local_ips"],
                        relative,
                        size,
                        time.time(),
                        job_id,
                        seq,
                    ),
                )
                if recorded:
                    connection.execute(
                        "UPDATE monitor_segments SET capture_id=?,status='transferring' WHERE id=?",
                        (capture_id, segment_id),
                    )
                else:
                    connection.execute(
                        "INSERT INTO monitor_segments (id,monitor_id,sequence,capture_id,source_path,status,closed_at) VALUES (?,?,?,?,?,'transferring',?)",
                        (
                            segment_id,
                            job_id,
                            seq,
                            capture_id,
                            path.relative_to(self.settings.data_dir).as_posix(),
                            time.time(),
                        ),
                    )
            path.replace(self.settings.data_dir / relative)
            with self.database.connect() as connection:
                connection.execute(
                    "UPDATE monitor_segments SET status='queued' WHERE id=?",
                    (segment_id,),
                )
                connection.execute(
                    "UPDATE monitor_jobs SET latest_closed_at=? WHERE id=?",
                    (time.time(), job_id),
                )
            self.storage.release(reservation)
        self.imports.submit(capture_id, relative, json.loads(row["local_ips"])).result()
        with self.database.connect() as connection:
            capture = connection.execute(
                "SELECT status,error_message,error_code FROM captures WHERE id=?",
                (capture_id,),
            ).fetchone()
            if capture["status"] != "completed":
                connection.execute(
                    "UPDATE monitor_segments SET status='failed',error=? WHERE id=?",
                    (capture["error_message"], segment_id),
                )
                control["reason"] = (
                    "metadata_pressure"
                    if capture["error_code"] == "METADATA_QUOTA_EXCEEDED"
                    else "analysis_failed"
                )
                control["stop"].set()
        if capture["status"] != "completed":
            self.event(job_id, "gap", "分段解析失败，未计入统计", time.time())
        self.storage.maintain()
        self.storage.schedule(capture_id)

    def _run(self, job_id, control):
        process = None
        recorder = None
        last_alive_at = time.time()
        capture_stopped_at = None
        writer_done = threading.Event()
        pending = queue.Queue(self.settings.monitor_queue_size)
        reservation = f"ring-{job_id}"
        seen = set()
        errors = []
        root = self.settings.data_dir / "rings" / job_id
        root.mkdir(exist_ok=True)

        def worker():
            while True:
                path = pending.get()
                try:
                    if path is None:
                        return
                    if self.closing:
                        continue
                    self._closed(job_id, path, writer_done, control)
                except Exception:
                    logger.exception("Closed segment failed: %s", job_id)
                    errors.append("segment_failed")
                    control["reason"] = "segment_failed"
                    control["stop"].set()
                    self.event(
                        job_id, "gap", "分段处理失败，保留文件待重启恢复", time.time()
                    )
                finally:
                    with self.lock:
                        control["closed_files"].discard(path)
                    pending.task_done()

        consumer = threading.Thread(target=worker, name="monitor-segments", daemon=True)
        consumer.start()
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
            run_id = uuid4()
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
                        "UPDATE monitor_jobs SET status='running',started_at=COALESCE(started_at,?),epoch_started_at=?,process_starts=process_starts+1 WHERE id=?",
                        (time.time(), time.time(), job_id),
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
                            if candidate in seen:
                                continue
                            recorder.closed(candidate)
                            with self.lock:
                                control["closed_files"].add(candidate)
                            with self.database.connect() as connection:
                                connection.execute(
                                    "UPDATE monitor_jobs SET latest_closed_at=? WHERE id=?",
                                    (time.time(), job_id),
                                )
                            try:
                                pending.put_nowait(candidate)
                                seen.add(candidate)
                            except queue.Full:
                                control["reason"] = "queue_pressure"
                                control["stop"].set()
                    except Exception:
                        logger.exception("Closed-file notification failed: %s", job_id)
                        control["reason"] = "notification_failed"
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
                    if not self.storage.disk()["safe"]:
                        if not self.storage.maintain():
                            control["reason"] = "disk_watermark"
                            control["stop"].set()
                    if (
                        self.storage.usage()["accounted_bytes"]
                        > self.storage.policy().raw_quota_bytes
                    ):
                        control["reason"] = "storage_pressure"
                        control["stop"].set()
                reader.join()
                recorder.finish(
                    confirmed=process.returncode == 0,
                    ended_at=capture_stopped_at or last_alive_at,
                )
                # Once the process is stopped, its ring no longer needs future write budget.
                self.storage.release(reservation)
                writer_done.set()
                stderr.seek(0)
                diagnostic = stderr.read(1024 * 1024).decode("utf-8", "replace")
                statistics = {
                    "source": "dumpcap_summary",
                    "available": False,
                    "received": None,
                    "dropped": None,
                    "estimated": False,
                }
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
                        "UPDATE monitor_jobs SET tool_statistics=? WHERE id=?",
                        (json.dumps(statistics), job_id),
                    )
                if process.returncode and not control["reason"]:
                    control["reason"] = "process_exit"
                for path in sorted(root.glob("*.pcapng")):
                    if path not in seen:
                        with self.lock:
                            control["closed_files"].add(path)
                        pending.put(path)
                        seen.add(path)
        except Exception:
            logger.exception("Monitor failed: %s", job_id)
            control["reason"] = "process_failed"
        finally:
            if process:
                if process.poll() is None:
                    capture_stopped_at = time.time()
                CaptureService._stop_owned(process)
            if recorder:
                recorder.finish(
                    confirmed=False, ended_at=capture_stopped_at or last_alive_at
                )
            self.storage.release(reservation)
            writer_done.set()
            pending.put(None)
            pending.join()
            consumer.join()
            reason = control["reason"] or "process_exit"
            status = (
                "completed"
                if reason == "user_stop"
                else "interrupted" if reason == "service_restart" else "paused"
            )
            with self.database.connect() as connection:
                connection.execute(
                    "UPDATE monitor_jobs SET status=?,pause_reason=?,stopped_at=? WHERE id=?",
                    (
                        status,
                        None if status == "completed" else reason,
                        time.time(),
                        job_id,
                    ),
                )
            if status != "completed":
                self.event(job_id, "gap", f"采集已暂停：{reason}；恢复后继续")
            control["done"].set()

    def recover(self):
        """Never restart capture implicitly; replay owned closed files and intents."""
        with self.database.connect() as connection:
            segments = connection.execute(
                "SELECT s.*,c.raw_path,c.local_ips FROM monitor_segments s JOIN captures c ON c.id=s.capture_id WHERE s.status IN ('queued','transferring','analyzing')"
            ).fetchall()
            jobs = connection.execute(
                "SELECT * FROM monitor_jobs WHERE status IN ('interrupted','paused')"
            ).fetchall()
        for segment in segments:
            target = self.settings.data_dir / segment["raw_path"]
            source = self.settings.data_dir / segment["source_path"]
            if not target.exists() and source.is_file():
                source.replace(target)
            if target.is_file():
                self.imports.submit(
                    segment["capture_id"],
                    segment["raw_path"],
                    json.loads(segment["local_ips"]),
                )
            else:
                with self.database.connect() as connection:
                    connection.execute(
                        "UPDATE monitor_segments SET status='failed',error='source_missing' WHERE id=?",
                        (segment["id"],),
                    )
                self.event(
                    segment["monitor_id"], "gap", "重启时发现闭合分段缺失", time.time()
                )

        def replay(row):
            done = threading.Event()
            done.set()
            control = {"reason": None, "stop": threading.Event()}
            root = self.settings.data_dir / "rings" / row["id"]
            for path in sorted(root.glob("*.pcapng")):
                self._closed(row["id"], path, done, control)
            self.event(row["id"], "gap", "服务重启，采集未自动恢复")

        for row in jobs:
            self.executor.submit(replay, row)

    def close(self):
        self.closing = True
        with self.lock:
            for control in self.controls.values():
                control["reason"] = control["reason"] or "service_restart"
                control["stop"].set()
        self.executor.shutdown(wait=True)

    def recovery_tick(self, now=None):
        now = time.time() if now is None else now
        with self.database.connect() as c:
            c.execute(
                "UPDATE monitor_jobs SET resume_attempts=0,next_resume_at=NULL WHERE status='running' AND epoch_started_at<?",
                (now - 60,),
            )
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
            ) and policy.get("on_pressure")
            if not (restart or pressure) or (job["next_resume_at"] or 0) > now:
                continue
            with self.lock:
                control = self.controls.get(job["id"])
                if control and not control["done"].is_set():
                    continue
            budget = (
                self.settings.monitor_queue_size + 5
            ) * self.settings.monitor_segment_bytes
            self.storage.maintain(budget)
            disk = self.storage.disk()
            usage = self.storage.usage()
            quota = self.storage.policy()
            safe = (
                disk["free_ratio"] >= 0.18
                and disk["free_bytes"] >= int(1.25 * 1024**3)
                and usage["accounted_bytes"] + budget <= quota.raw_quota_bytes
                and self.storage.metadata_bytes() < quota.metadata_quota_bytes * 0.8
            )
            checks = job["healthy_checks"] + 1 if safe else 0
            with self.database.connect() as c:
                c.execute(
                    "UPDATE monitor_jobs SET healthy_checks=? WHERE id=?",
                    (checks, job["id"]),
                )
            if checks < 2:
                continue
            try:
                self.action(job["id"], "resume")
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
        with app.state.database.connect() as connection:
            rows = connection.execute(
                "SELECT * FROM monitor_jobs ORDER BY created_at DESC LIMIT ? OFFSET ?",
                (limit, offset),
            ).fetchall()
            total = connection.execute("SELECT COUNT(*) FROM monitor_jobs").fetchone()[
                0
            ]
        return {
            "items": [service().summary(row) for row in rows],
            "total": total,
            "limit": limit,
            "offset": offset,
        }

    @router.get("/{job_id}")
    def job(job_id: UUID):
        return service().summary(service().get(job_id))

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
