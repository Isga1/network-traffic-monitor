"""Layered retention with durable file operations and accounted write budgets."""

import json
import logging
import shutil
import sqlite3
import threading
import time
from collections import deque
from contextlib import contextmanager
from datetime import datetime
from typing import Literal
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from uuid import UUID, uuid4

from fastapi import APIRouter, Request
from pydantic import BaseModel, ConfigDict, Field, model_validator

from ..analysis.query import AnalysisTiming, run_analysis
from ..http_utils import APIError, utc
from ..packets.insights import ensure_saved_insights
from ..core.pcap import compress_capture, truncate_capture
from ..performance import Performance
from .compact import delete_packets
from .capacity import (
    AGGREGATE_TABLES,
    CapacitySample,
    LayerRefresh,
    accounting,
    active_page_bytes,
    dbstat_missing,
    calibration_mark,
    capacity_phase,
    metadata_write,
    ledger_bytes,
    set_balance,
    table_bytes,
    version,
)

logger = logging.getLogger(__name__)
GIB = 1024**3
MIB = 1024**2
DISK_MIN_FREE = 256 * MIB
DISK_MIN_PERCENT = 15
DISK_RESUME_PERCENT = 18
STORAGE_PAUSES = ("metadata_pressure", "disk_watermark", "storage_pressure")


class StoragePolicy(BaseModel):
    model_config = ConfigDict(extra="forbid")
    raw_quota_bytes: int = Field(default=2 * GIB, ge=1, le=5 * GIB)
    full_hours: int = Field(default=24, ge=1, le=168)
    truncated_days: int = Field(default=7, ge=1, le=30)
    truncate_bytes: int = Field(default=256, ge=64, le=2048)
    flow_days: int | None = Field(default=None, ge=1, le=365)
    metadata_days: int = Field(default=30, ge=1, le=90)
    flow_soft_quota_percent: int = Field(default=25, ge=5, le=95)
    metadata_quota_bytes: int = Field(default=512 * MIB, ge=MIB, le=2 * GIB)
    seconds_days: int = Field(default=7, ge=1, le=30)
    minutes_days: int = Field(default=30, ge=1, le=90)
    hours_days: int = Field(default=365, ge=1, le=365)

    @model_validator(mode="after")
    def ordered(self):
        if (
            self.full_hours > self.truncated_days * 24
            or self.truncated_days > self.metadata_days
        ):
            raise ValueError("完整、截断与元数据保留目标必须按层递增")
        if self.flow_days is not None and self.flow_days < self.metadata_days:
            raise ValueError("会话留存不能短于逐包索引留存")
        if not self.seconds_days <= self.minutes_days <= self.hours_days:
            raise ValueError("秒、分、小时保留目标必须按层递增")
        return self


class StoragePolicyUpdate(StoragePolicy):
    raw_quota_bytes: int = Field(default=2 * GIB, ge=131072, le=5 * GIB)


class StorageMaintenanceRequest(BaseModel):
    request_id: UUID | None = None
    preview_id: UUID | None = None


class MetadataCleanup(BaseModel):
    model_config = ConfigDict(extra="forbid")
    layer: Literal["packets", "flows"]
    mode: Literal["before", "target", "all"]
    before: datetime | None = None
    target_bytes: int | None = Field(default=None, ge=0, le=2 * GIB)

    @model_validator(mode="after")
    def selection(self):
        if self.mode == "before":
            if self.before is None or self.before.utcoffset() is None or self.target_bytes is not None:
                raise ValueError("请指定带时区的时间截止点")
        elif self.before is not None or (self.mode == "target") != (self.target_bytes is not None):
            raise ValueError("请指定目标用量或显式选择全量")
        return self


def publish_rollups(connection, capture_id):
    for interval in (60, 3600):
        connection.execute(
            "INSERT OR REPLACE INTO traffic_rollups SELECT capture_id,?,(bucket_start / ?) * ?,direction,SUM(packet_count),SUM(byte_count) FROM traffic_buckets WHERE capture_id=? GROUP BY capture_id,(bucket_start / ?),direction",
            (interval, interval, interval, capture_id, interval),
        )


def protect_alerts(connection, capture_id, full_hours=24):
    capture = connection.execute(
        "SELECT * FROM captures WHERE id=?", (capture_id,)
    ).fetchone()
    if not capture:
        return
    windows = connection.execute(
        "SELECT window_start,window_end FROM alerts WHERE capture_id=?",
        (capture_id,),
    ).fetchall()
    lifetime = full_hours * 3600
    for window in windows:
        if capture["monitor_id"]:
            connection.execute(
                "UPDATE captures SET protected_until=MAX(protected_until,created_at+?) WHERE monitor_id=? AND start_time<? AND end_time>=?",
                (
                    lifetime,
                    capture["monitor_id"],
                    window["window_end"] + 30,
                    window["window_start"] - 30,
                ),
            )
        else:
            connection.execute(
                "UPDATE captures SET protected_until=MAX(protected_until,created_at+?) WHERE id=?",
                (lifetime, capture_id),
            )
    if capture["monitor_id"] and capture["start_time"] is not None:
        matched = connection.execute(
            "SELECT 1 FROM alerts a JOIN captures c ON c.id=a.capture_id WHERE c.monitor_id=? AND a.window_start<=? AND a.window_end>? LIMIT 1",
            (
                capture["monitor_id"],
                capture["end_time"] + 30,
                capture["start_time"] - 30,
            ),
        ).fetchone()
        if matched:
            connection.execute(
                "UPDATE captures SET protected_until=MAX(protected_until,created_at+?) WHERE id=?",
                (lifetime, capture_id),
            )
    connection.execute(
        "INSERT INTO storage_events (capture_id,layer,reason,byte_count,message,created_at) SELECT id,'L0','protection_missing',0,?,? FROM captures WHERE protected_until>? AND raw_path IS NULL AND (id=? OR monitor_id=?) AND NOT EXISTS(SELECT 1 FROM storage_events WHERE reason='protection_missing' AND capture_id=captures.id)",
        (
            "异常窗口关联的部分原包已不可用，保护不能恢复此前已丢失的内容",
            time.time(),
            time.time(),
            capture_id,
            capture["monitor_id"],
        ),
    )


class StorageManager:
    capacity_ttl = 300
    capacity_retry = 15

    def __init__(self, settings, database):
        self.settings, self.database = settings, database
        self.disk_usage = shutil.disk_usage
        self.executor = ThreadPoolExecutor(
            max_workers=1, thread_name_prefix="capture-retention"
        )
        self.inflight = set()
        self.inflight_lock = threading.Lock()
        self.maintenance_lock = threading.Lock()
        self.reclaim_lock = threading.Lock()
        self.maintenance_executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="storage-maintenance")
        self.maintenance_task = None
        self.urgent_reclaim = ThreadPoolExecutor(max_workers=1, thread_name_prefix="storage-urgent")
        self.emergency_task = None
        self.recovery_reclaim_task = None
        self.recovery_reclaim_due = 0
        self.recovery_reclaim_job = None
        self.recovery_released_bytes = 0
        self.cleanup_previews = {}
        self.metadata_lock = threading.Lock()
        self.metadata_executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="storage-l2")
        self.metadata_task = None
        self.calibration_retry_at = 0
        self.calibration_failures = 0
        self.scan_lock = threading.Lock()
        self.growth_run = None
        self.recent_growth = deque(maxlen=64)
        self.growth_at = 0
        self.watermark_active = False
        self.retirement_lock = threading.Lock()
        self.capacity_executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="storage-capacity")
        self.capacity_task = None
        self.capacity_layers = {"l2": LayerRefresh(), "l3": LayerRefresh()}
        self.capacity_generation = 0
        self.capacity_attempt = None
        self.next_reconcile = 0
        self.performance = Performance(settings.monitor_segment_seconds)
        self.closed = False
        self.last_cleanup = None
        self.last_error = None
        with database.connect() as connection:
            for layer, raw in connection.execute("SELECT layer,sample FROM storage_capacity_samples"):
                try:
                    self.capacity_layers[layer].sample = CapacitySample.load(raw)
                except (TypeError, KeyError, ValueError):
                    logger.warning("Ignoring invalid capacity snapshot for %s", layer)
            stored = connection.execute(
                "SELECT configuration FROM storage_policy WHERE id=1"
            ).fetchone()
            if stored:
                settings.raw_quota_bytes = StoragePolicy.model_validate_json(
                    stored[0]
                ).raw_quota_bytes
            else:
                policy = StoragePolicy(raw_quota_bytes=settings.raw_quota_bytes)
                connection.execute(
                    "INSERT INTO storage_policy VALUES (1,?,?)",
                    (policy.model_dump_json(), time.time()),
                )
        database.storage = self
        database.start_writer()
        with database.connect() as connection:
            try:
                connection.execute("SELECT pgsize FROM dbstat LIMIT 1").fetchone()
                self.dbstat_available = True
            except sqlite3.OperationalError as error:
                if not dbstat_missing(error):
                    raise
                self.dbstat_available = False
        self.register_existing()
        with database.connect() as connection:
            connection.execute("""
                UPDATE storage_maintenance_tasks SET state='interrupted',finished_at=?,
                    result=CASE WHEN request IS NOT NULL THEN json_set(COALESCE(result,'{}'),'$.outcome','interrupted') ELSE result END,
                    error='服务重启中断维护。已登记的文件操作会通过恢复流程继续处理'
                WHERE state IN ('queued','running')
            """, (time.time(),))
            connection.execute("""
                DELETE FROM storage_reservations WHERE kind IN ('segment','conversion')
                AND NOT EXISTS(SELECT 1 FROM storage_operations o WHERE o.id=storage_reservations.id)
            """)

    def policy(self, connection=None):
        if connection is None:
            with self.database.connect() as current:
                return self.policy(current)
        value = connection.execute("SELECT configuration FROM storage_policy WHERE id=1").fetchone()[0]
        policy = StoragePolicy.model_validate_json(value)
        # Settings remains the authoritative in-process quota, including explicit
        # test/deployment overrides; API updates persist it and update Settings.
        return policy.model_copy(
            update={"raw_quota_bytes": self.settings.raw_quota_bytes}
        )

    def update_policy(self, body):
        with self.database.storage_lock, self.database.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            previous = self.policy(connection)
            if body.raw_quota_bytes < self.usage(connection)["accounted_bytes"]:
                raise APIError(
                    409,
                    "STORAGE_RESERVED",
                    "新配额小于当前文件与预留空间，请先停止采集并清理原包",
                )
            if (
                body.metadata_quota_bytes != previous.metadata_quota_bytes
                and not self.metadata_fits(body.metadata_quota_bytes, connection)
            ):
                raise APIError(
                    409,
                    "METADATA_QUOTA_IN_USE",
                    "新配额小于当前元数据用量，请先缩短保留目标并完成回收",
                )
            connection.execute(
                "UPDATE storage_policy SET configuration=?,updated_at=? WHERE id=1",
                (body.model_dump_json(), time.time()),
            )
            if (body.full_hours, body.truncated_days) != (previous.full_hours, previous.truncated_days):
                connection.execute(
                    "UPDATE storage_assets SET expires_at=created_at+CASE WHEN layer='L0' THEN ? ELSE ? END",
                    (body.full_hours * 3600, body.truncated_days * 86400),
                )
            if body.full_hours != previous.full_hours:
                connection.execute(
                    "UPDATE captures SET protected_until=MIN(protected_until,created_at+?)",
                    (body.full_hours * 3600,),
                )
            connection.commit()
            self.settings.raw_quota_bytes = body.raw_quota_bytes
        self._invalidate_capacity()
        self.request_maintenance()
        return self.status()

    def path(self, value):
        result = (self.settings.data_dir / value).resolve()
        if (
            not result.is_relative_to(self.settings.data_dir)
            or result == self.settings.data_dir
        ):
            raise ValueError("Unexpected storage path")
        return result

    def event(self, reason, message, capture_id=None, layer=None, byte_count=0):
        with self.database.connect() as connection:
            connection.execute(
                "INSERT INTO storage_events (capture_id,layer,reason,byte_count,message,created_at) VALUES (?,?,?,?,?,?)",
                (capture_id, layer, reason, byte_count, message, time.time()),
            )

    def register_existing(self):
        with self.database.connect() as connection:
            rows = connection.execute(
                "SELECT c.* FROM captures c WHERE raw_path IS NOT NULL AND NOT EXISTS(SELECT 1 FROM storage_assets a WHERE a.capture_id=c.id)"
            ).fetchall()
        for row in rows:
            self.register_capture(row["id"])

    def register_capture(self, capture_id):
        with self.database.storage_lock, self.database.connect() as connection:
            self.register_asset(connection, capture_id)

    def register_asset(self, connection, capture_id, size=None, policy=None):
        row = connection.execute(
            "SELECT * FROM captures WHERE id=?", (capture_id,)
        ).fetchone()
        if not row or not row["raw_path"]:
            return
        path = self.path(row["raw_path"])
        if size is None:
            try:
                size = path.stat().st_size
            except FileNotFoundError:
                return
        policy = policy or self.policy(connection)
        layer = row["raw_layer"] or "L0"
        lifetime = (
            policy.full_hours * 3600 if layer == "L0" else policy.truncated_days * 86400
        )
        connection.execute(
            "INSERT OR IGNORE INTO storage_assets VALUES (?,?,?,?,?,?,?,?,?)",
            (
                str(uuid4()),
                capture_id,
                layer,
                row["raw_path"],
                size,
                "zstd" if path.suffix == ".zst" else "plain",
                row["raw_snaplen"],
                row["created_at"],
                row["created_at"] + lifetime,
            ),
        )

    def usage(self, connection=None):
        if connection is None:
            with self.database.connect() as current:
                return self.usage(current)
        used, reserved = connection.execute("""
                SELECT assets+untracked, reservations
                    + (SELECT COALESCE(SUM(c.file_size),0) FROM captures c
                       WHERE c.status IN ('queued','analyzing') AND c.raw_path IS NOT NULL
                       AND NOT EXISTS(SELECT 1 FROM storage_assets a WHERE a.capture_id=c.id)
                       AND NOT EXISTS(SELECT 1 FROM capture_jobs j WHERE j.capture_id=c.id
                                      AND j.status IN ('queued','capturing')))
                    + (SELECT COALESCE(SUM(max_bytes),0) FROM capture_jobs
                       WHERE status IN ('queued','capturing'))
                FROM storage_ledger WHERE id=1
        """).fetchone()
        return {"used_bytes": used, "reserved_bytes": reserved, "accounted_bytes": used + reserved}

    def reconcile(self):
        """Count filesystem discrepancies outside locks and publish against the same ledger revision."""
        with self.database.connect() as connection:
            connection.execute("BEGIN")
            revision = connection.execute("SELECT revision FROM storage_ledger").fetchone()[0]
            assets = dict(connection.execute("SELECT path,size FROM storage_assets").fetchall())
            active = {row[0] for row in connection.execute(
                "SELECT raw_path FROM captures WHERE status IN ('queued','analyzing') AND raw_path IS NOT NULL"
            )}
            prefixes = [row[0] for row in connection.execute(
                "SELECT path_prefix FROM storage_reservations WHERE path_prefix IS NOT NULL"
            )]
        extra = 0
        missing = set(assets) - active
        for directory in ("captures", "rings"):
            base = self.settings.data_dir / directory
            if not base.exists():
                continue
            for path in base.rglob("*"):
                if not path.is_file():
                    continue
                relative = path.relative_to(self.settings.data_dir).as_posix()
                missing.discard(relative)
                if relative in active or any(
                    relative.startswith(prefix) for prefix in prefixes
                ):
                    continue
                try:
                    extra += max(0, path.stat().st_size - assets.get(relative, 0))
                except FileNotFoundError:
                    pass
        with self.database.storage_lock, self.database.connect() as connection:
            changed = connection.execute(
                "UPDATE storage_ledger SET untracked=? WHERE id=1 AND revision=?",
                (extra, revision),
            ).rowcount
        self.next_reconcile = time.monotonic() + (300 if changed else 10)
        if changed:
            for relative in sorted(missing)[:32]:
                with self.database.connect() as connection:
                    row = connection.execute("SELECT * FROM storage_assets WHERE path=?", (relative,)).fetchone()
                if row and not self.path(relative).exists():
                    self._delete(row, "missing_file")

    @property
    def recovery_raw_budget(self):
        # The ring plus one segment being handed off for analysis.
        return (self.settings.monitor_queue_size + 4) * self.settings.monitor_segment_bytes

    def disk(self):
        usage = self.disk_usage(self.settings.data_dir)
        minimum = max(DISK_MIN_FREE, (usage.total * DISK_MIN_PERCENT + 99) // 100)
        # A fixed GiB threshold can take most of a small VPS volume. Leave
        # enough room above the stop line to fill the ring even on small disks.
        resume = max(minimum + max(64 * MIB, self.recovery_raw_budget),
                     (usage.total * DISK_RESUME_PERCENT + 99) // 100)
        return {
            "total_bytes": usage.total,
            "free_bytes": usage.free,
            "free_ratio": usage.free / usage.total if usage.total else 0,
            "min_free_bytes": minimum,
            "resume_free_bytes": resume,
            "safe": usage.free >= minimum,
            "resume_safe": usage.free >= resume,
        }

    def metadata_bytes(self):
        with self.database.read() as connection:
            return self.metadata_size(connection)

    metadata_size = staticmethod(table_bytes)

    def metadata_fits(self, limit, connection=None):
        if connection is None:
            with self.database.read() as current:
                return self.metadata_fits(limit, current)
        used = ledger_bytes(connection)
        if used is not None:
            return used <= limit
        if active_page_bytes(connection) <= limit:
            return True
        self._request_calibration("policy")
        return False

    def _retry_delay(self, failures):
        return min(300, self.capacity_retry * 2 ** min(5, failures - 1))

    def _needs_calibration(self, row):
        # A write crossing SQLite's lock-byte page leaves a usable upper
        # bound, but only an exact baseline permits forecast/recovery eviction.
        return row["balance"] is None or (self.dbstat_available and not row["exact"])

    def _calibrate(self, source):
        result = None
        try:
            with self.scan_lock:
                result = self._measure_baseline(source)
            return result
        except Exception:
            self.performance.count(source, "calibration_errors")
            logger.warning("L2 calibration failed (%s)", source, exc_info=True)
            raise
        finally:
            with self.metadata_lock:
                if result is None:
                    self.calibration_failures += 1
                    self.calibration_retry_at = time.monotonic() + self._retry_delay(self.calibration_failures)
                else:
                    self.calibration_failures = self.calibration_retry_at = 0

    def _measure_baseline(self, source):
        # Never walk a B-tree while holding SQLite's writer or the scheduling mutex.
        started = time.monotonic()
        if self.database.writer.changed():
            with self.database.connect() as connection:
                connection.execute("BEGIN IMMEDIATE")
            self.performance.count(source, "external_invalidation")
        with self.database.read() as reader:
            row = accounting(reader)
            if not self._needs_calibration(row):
                self.performance.count(source, "reuse")
                return row["balance"]
            token = version(row)[:2]
            mark, delta = calibration_mark(reader, row)
            measured_at = time.time()
            if self.dbstat_available:
                self.performance.count(source, "l2_scans")
                scan_started = time.monotonic()
                try:
                    used = self.metadata_size(reader)
                finally:
                    self.performance.record("capacity_dbstat", scan_started, source=source, version=token)
            else:
                used = active_page_bytes(reader)
        self.performance.record("l2_calibration", started)
        with self.database.connect() as writer:
            writer.execute("BEGIN IMMEDIATE")
            current = accounting(writer)
            latest, total = calibration_mark(writer, current)
            if latest != mark:
                self.performance.count(source, "discarded")
                return None
            if token != version(current)[:2]:
                # A whole-database upper bound includes unrelated writes as well.
                if self.dbstat_available:
                    used += total - delta
                    if not 0 <= used <= active_page_bytes(writer):
                        self.performance.count(source, "discarded")
                        return None
                else:
                    used = active_page_bytes(writer)
                measured_at = time.time()
                self.performance.count(source, "caught_up")
            set_balance(writer, used, self.dbstat_available, measured_at)
        return used

    def _request_calibration(self, source):
        with self.metadata_lock:
            if self.closed:
                return None
            if not self.metadata_task or self.metadata_task.done():
                if time.monotonic() < self.calibration_retry_at:
                    self.performance.count(source, "backoff")
                    return None
                self.metadata_task = self.metadata_executor.submit(self._calibrate, source)
            else:
                self.performance.count(source, "joined")
            return self.metadata_task

    def _balance(self, source):
        with self.database.read() as reader:
            row = accounting(reader)
        used = row["balance"]
        if self._needs_calibration(row) or self.database.writer.changed():
            future = self._request_calibration(source)
            if future:
                future.result()
            # A publication may have superseded a measurement or a previous waiter.
            with self.database.read() as reader:
                used = ledger_bytes(reader)
        else:
            self.performance.count(source, "reuse")
        return used

    def recovery_metadata_fits(self, limit):
        if self.database.writer.changed():
            self._request_calibration("recovery")
            return False
        with self.database.read() as reader:
            row = accounting(reader)
            used = row["balance"]
            if used is None and active_page_bytes(reader) <= limit:
                return True
        if self._needs_calibration(row):
            self._request_calibration("recovery")
        return used is not None and used <= limit

    def recovery_metadata_target(self, quota, reason, demand):
        if reason not in STORAGE_PAUSES:
            return quota - 4096
        with self.metadata_lock:
            predicted = self._growth_estimate()
        reserve = max(demand, min(quota // 4, predicted), min(quota // 100, 8 * MIB), 4096)
        return quota - reserve

    def request_recovery_reclaim(self, job_id, target, quota):
        # recovery_metadata_fits has already queued any necessary scan. Do
        # not spend a recovery tick (or start its cooldown) on an upper bound.
        with self.database.read() as reader:
            row = accounting(reader)
            if not row["exact"] or row["balance"] is None or row["balance"] <= target:
                return
        with self.inflight_lock:
            if (self.closed or time.monotonic() < self.recovery_reclaim_due
                    or (self.recovery_reclaim_task and not self.recovery_reclaim_task.done())):
                return
            deadline = time.monotonic() + min(2, self.settings.monitor_segment_seconds)
            if self.recovery_reclaim_job != job_id:
                self.recovery_released_bytes = 0
            self.recovery_reclaim_job = job_id
            self.recovery_reclaim_due = time.monotonic() + 10
            self.recovery_reclaim_task = self.urgent_reclaim.submit(
                self._reclaim_for_recovery, job_id, target, deadline, quota
            )

    def _reclaim_for_recovery(self, job_id, target, deadline, quota=None):
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not self.retirement_lock.acquire(timeout=remaining):
            return False
        try:
            fits = self._expire_packet_metadata(0, deadline, recovery=(job_id, target, quota))
            if not fits:
                self.performance.count("recovery", "reclaim_incomplete")
            return fits
        finally:
            self.retirement_lock.release()

    def reset_recovery_reclaim(self, job_id):
        with self.inflight_lock:
            if self.recovery_reclaim_job == job_id:
                self.recovery_reclaim_job = None
                self.recovery_released_bytes = 0

    def recovery_reclaim_status(self, job_id):
        with self.inflight_lock:
            task = self.recovery_reclaim_task
            if task is None or self.recovery_reclaim_job != job_id:
                return None
            state = "running"
            if task.done():
                state = "ready" if not task.cancelled() and not task.exception() and task.result() else "incomplete"
            return {"state": state, "released_bytes": self.recovery_released_bytes,
                    "next_attempt_at": utc(time.time() + max(0, self.recovery_reclaim_due - time.monotonic()))}

    def require_metadata_baseline(self, *, replay=False):
        """Check admission before opening the ring, never wait on an HTTP thread."""
        with self.database.read() as reader:
            limit = self.policy(reader).metadata_quota_bytes
            if active_page_bytes(reader) <= limit:
                return
            incremental = not reader.execute("PRAGMA auto_vacuum").fetchone()[0]
            balance = ledger_bytes(reader)
            if incremental and balance is not None and balance <= limit and not self.database.writer.changed():
                return
            if balance is not None and balance > limit:
                self.request_maintenance()
                raise APIError(507, "METADATA_QUOTA_EXCEEDED", "L2 已超过配额，请在回收后重试")
            supported = self.dbstat_available and incremental
        if not supported:
            raise APIError(507, "METADATA_UNPROVEN", "整库上界超过配额且无法验证 L2 增量，已拒绝开始采集")
        if replay:
            # A stopped ring is already protected. Let the recovery worker join
            # the startup scan instead of failing a queued segment on cold start.
            if self._balance("replay") is not None:
                return
        else:
            self._request_calibration("admission")
        raise APIError(409, "METADATA_CALIBRATING", "正在核算 L2 页数，请在容量更新后重试")

    def prepare_metadata(self, phases):
        with capacity_phase(phases, "capacity_precheck"):
            with self.database.read() as c:
                valid = not self._needs_calibration(accounting(c))
            if valid and not self.database.writer.changed():
                self.performance.count("precheck", "fast")
                return
        self.performance.count("precheck", "unproven")
        # Defer calibration to the common reader. A new small database can
        # still publish using the whole-database post-write upper bound.
        self._request_calibration("precheck")

    def wait_for_metadata(self, growth, phases):
        if growth <= 0 or growth >= self.policy().metadata_quota_bytes:
            return False
        with capacity_phase(phases, "capacity_reclaim_wait"):
            timeout = min(2, self.settings.monitor_segment_seconds)
            with self.inflight_lock:
                if self.closed or (self.emergency_task and not self.emergency_task.done()):
                    return False
                future = self.emergency_task = self.urgent_reclaim.submit(
                    self.expire_metadata, growth, time.monotonic() + timeout
                )
            try:
                return future.result(timeout=timeout)
            except TimeoutError:
                future.cancel()
                self.performance.count("reclaim", "timed_out")
                return False

    def observe_growth(self, run_id, growth):
        with self.metadata_lock:
            if run_id != self.growth_run:
                self.recent_growth.clear()
                self.watermark_active = False
                self.growth_run = run_id
            self.recent_growth.append(max(0, growth))
            self.growth_at = time.monotonic()

    @staticmethod
    def _running(connection, run_id):
        return connection.execute("""
            SELECT 1 FROM monitor_capture_runs r JOIN monitor_jobs j ON j.id=r.monitor_id
            WHERE r.id=? AND r.status='running' AND j.status='running'
        """, (run_id,)).fetchone() is not None

    def _growth_estimate(self):
        # Called under metadata_lock. Use recent growth including zero-growth
        # segments. The latest sample also covers a sudden increase in traffic.
        samples = sorted(self.recent_growth)
        if not samples or time.monotonic() - self.growth_at > 3 * self.settings.monitor_segment_seconds:
            return 0
        percentile = samples[(95 * len(samples) - 1) // 100]
        return (5 * max(percentile, self.recent_growth[-1]) + 3) // 4

    def _watermark(self, reader, used, quota):
        with self.metadata_lock:
            headroom = self._growth_estimate()
            run_id = self.growth_run
        if not headroom or not self._running(reader, run_id):
            return None, quota
        # Leave room for a segment while the background worker runs and a
        # second one before it needs to wake again. Limit early retirement.
        high, low = self._watermark_limits(quota, headroom)
        with self.metadata_lock:
            if self.growth_run != run_id:
                return None, quota
            self.watermark_active = used >= high or (self.watermark_active and used > low)
            return (run_id, low) if self.watermark_active else (None, quota)

    @staticmethod
    def _watermark_limits(quota, headroom):
        return (quota - min(quota // 4, max(2 * headroom, quota // 100)),
                quota - min(quota // 3, max(3 * headroom, quota // 50)))

    def _watermark_status(self, quota):
        with self.metadata_lock:
            growth = self._growth_estimate()
            if not growth:
                return None
            recent = sum(self.recent_growth) / len(self.recent_growth) if len(self.recent_growth) >= 8 else 0
            high, low = self._watermark_limits(quota, growth)
            return {"high_bytes": high, "low_bytes": low, "growth_bytes": growth,
                    "estimated_seconds": low * self.settings.monitor_segment_seconds / recent if recent else None}

    def check_metadata(self, connection, quota=None):
        if quota is None:
            quota = self.policy(connection).metadata_quota_bytes
        if not self.metadata_fits(quota, connection):
            from ..core.analyzer import AnalysisError
            raise AnalysisError("METADATA_QUOTA_EXCEEDED", "逐包元数据容量不足，请调整配额或清理历史数据后重试")

    @staticmethod
    def _flow_basis(connection, row):
        mark, _ = calibration_mark(connection, row)
        released = connection.execute("SELECT released_bytes FROM storage_l2_deltas WHERE id=1").fetchone()[0]
        return [*mark, released]

    def _sample_layer(self, layer):
        started = time.monotonic()
        if layer == "l2":
            # Join before taking the scan slot. The calibration worker uses it too.
            self._balance("page")
        with self.scan_lock, self.database.read() as c:
            row = accounting(c)
            measured = time.time()
            flow_bytes = spans = flow_basis = None
            if layer == "l3":
                exact = self.dbstat_available
                if exact:
                    self.performance.count("page", "l3_scans")
                    used = self.metadata_size(c, AGGREGATE_TABLES)
                else:
                    used = active_page_bytes(c)
            else:
                used = row["balance"]
                if used is None:
                    raise APIError(409, "CAPACITY_INVALIDATED", "L2 校准期间发生未计量变更，稍后自动重试")
                exact = bool(row["exact"])
                spans = {}
                for key, condition in (("packets", "packet_index_status='ready'"), ("flows", "metadata_available=1")):
                    span = c.execute(f"""
                        WITH intervals AS (
                            SELECT start_time AS lo, end_time AS hi FROM captures
                            WHERE status='completed' AND {condition}
                        ), ordered AS (
                            SELECT lo, hi, MAX(hi) OVER (ORDER BY lo,hi
                                ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING) AS prior_hi
                            FROM intervals WHERE lo IS NOT NULL AND hi >= lo
                        )
                        SELECT MIN(lo),MAX(hi),(SELECT COUNT(*) FROM intervals),
                            SUM(MAX(0,hi-MAX(lo,COALESCE(prior_hi,lo)))) FROM ordered
                    """).fetchone()
                    spans[key] = [utc(span[0]), utc(span[1]), span[2], span[3]]
                if exact and self.dbstat_available:
                    self.performance.count("page", "flow_scans")
                    flow_bytes = table_bytes(c, ("flows",))
                    flow_basis = self._flow_basis(c, row)
        self.performance.record(layer + "_sample", started)
        return CapacitySample(used, measured, (time.monotonic() - started) * 1000,
                              version(row), exact, row["measured_at"] if layer == "l2" else None,
                              flow_bytes, spans, flow_basis)

    def _refresh_capacity(self, generation):
        # Publish each layer immediately. L3 can complete even with no L2 baseline.
        for layer in ("l3", "l2"):
            with self.metadata_lock:
                refresh = self.capacity_layers[layer]
                if not refresh.refreshing:
                    continue
            try:
                sample = self._sample_layer(layer)
                # A busy writer may prevent persistence. Never discard a valid
                # measurement or repeat a disk scan just to retry a cache write.
                try:
                    with self.database.connect(write_timeout=.5) as writer:
                        sample.save(writer, layer)
                except sqlite3.Error:
                    self.performance.count("page", "snapshot_write_errors")
                    logger.warning("Could not persist %s display snapshot", layer, exc_info=True)
            except Exception as error:
                logger.warning("Storage %s sample failed", layer, exc_info=True)
                if isinstance(error, APIError):
                    failure = {"code": error.code, "message": error.message}
                else:
                    failure = {"code": getattr(error, "sqlite_errorname", "CAPACITY_SAMPLE_FAILED"),
                               "message": "容量统计失败，请查看服务日志"}
                with self.metadata_lock:
                    refresh.failures += 1
                    refresh.error = failure
                    refresh.retry_at = time.monotonic() + self._retry_delay(refresh.failures)
                    refresh.refreshing = False
            else:
                with self.metadata_lock:
                    refresh.sample = sample
                    refresh.due = time.monotonic() + self.capacity_ttl if self.capacity_generation == generation else 0
                    refresh.error = None
                    refresh.failures = refresh.retry_at = 0
                    refresh.refreshing = False

    def _capacity_state(self, timing=None, *, reclaim=False):
        with self.database.read() as reader:
            row = accounting(reader)
            token = version(row)
            if reclaim and (not row["exact"] or (row["balance"] or 0) < self.policy(reader).metadata_quota_bytes * 2 // 3):
                return
        external = self.database.writer.changed()
        started = time.perf_counter()
        with self.metadata_lock:
            if timing is not None:
                timing.durations["metadata_lock"] = (time.perf_counter() - started) * 1000
            now = time.monotonic()
            idle = not self.closed and (self.capacity_task is None or self.capacity_task.done())
            schedule = False
            layers = {}
            for layer, refresh in self.capacity_layers.items():
                if reclaim and layer == "l3":
                    continue
                # Recalibration may restore precision without changing any L2 row.
                precision_changed = (layer == "l2" and refresh.sample is not None and row["balance"] is not None
                                     and refresh.sample.exact != bool(row["exact"]))
                stale = external or precision_changed or refresh.stale(layer, token)
                if idle and stale and now >= max(refresh.due, refresh.retry_at):
                    refresh.attempted = time.time()
                    refresh.refreshing = schedule = True
                sample = refresh.sample
                layers[layer] = {
                    "state": ("refreshing" if refresh.refreshing else "failed" if refresh.error
                              else "stale" if stale else "fresh"),
                    "stale": stale, "error": refresh.error,
                    "attempted_at": utc(refresh.attempted),
                    "measured_at": utc(sample.measured_at) if sample else None,
                    "exact": sample.exact if sample else None,
                    "retry_seconds": max(0, int(refresh.retry_at - now)) if refresh.error else 0,
                }
            if schedule:
                self.capacity_attempt = time.time()
                self.capacity_task = self.capacity_executor.submit(self._refresh_capacity, self.capacity_generation)
            if reclaim:
                return
            l2 = self.capacity_layers["l2"].sample
            l3 = self.capacity_layers["l3"].sample
            attempt = self.capacity_attempt
        state = next(s for s in ("refreshing", "failed", "stale", "fresh")
                     if any(layer["state"] == s for layer in layers.values()))
        # Live ledger totals are cheap. Keep packet/flow details tied to the
        # same older snapshot so a later deletion cannot produce negative bytes.
        live = not external and row["balance"] is not None
        metadata = row["balance"] if live else l2.used if l2 else None
        return metadata, l2, l3, {
            "state": state, "layers": layers, "metadata_live": live,
            "stale": any(layer["stale"] for layer in layers.values()),
            "metadata_at": utc(row["measured_at"] if live else l2.metadata_at if l2 else None),
            "metadata_exact": bool(row["exact"]) if live else l2.exact if l2 else None,
            "version": (l2.version[0], l2.version[1], l3.version[2]) if l2 and l3 else None,
            "current_version": token,
            "measured_at": utc(min(l2.measured_at, l3.measured_at)) if l2 and l3 else None,
            "attempted_at": utc(attempt),
            "error": layers["l2"]["error"] or layers["l3"]["error"],
            "l2_scan_ms": round(l2.elapsed_ms, 3) if l2 else None,
            "l3_scan_ms": round(l3.elapsed_ms, 3) if l3 else None,
        }

    def _invalidate_capacity(self):
        with self.metadata_lock:
            self.watermark_active = False
            for refresh in self.capacity_layers.values():
                refresh.due = 0
            self.capacity_generation += 1

    def status(self, timing=None, cancelled=None):
        timing = timing or AnalysisTiming()
        with self.database.read(cancelled) as connection:
            with timing.measure("policy"):
                policy = self.policy(connection)
            with timing.measure("ledger"):
                usage = self.usage(connection)
            with timing.measure("assets"):
                assets = self._asset_status(connection)
        with timing.measure("disk"):
            disk = self.disk()
            database_bytes = self.database.path.stat().st_size
        with timing.measure("l2"):
            metadata_bytes, l2, l3, capacity = self._capacity_state(timing)
        with timing.measure("l3"):
            aggregate_bytes = l3.used if l3 else None
        return {
            "policy": policy.model_dump(),
            "reclamation": self.performance.reclamation(),
            "watermarks": self._watermark_status(policy.metadata_quota_bytes),
            "usage": {
                **usage,
                "metadata_bytes": metadata_bytes,
                "flow_bytes": l2.flow_bytes if l2 else None,
                "packet_bytes": l2.used - l2.flow_bytes if l2 and l2.flow_bytes is not None else None,
                "retained_spans": l2.spans if l2 else None,
                "retained_windows": self._retained_windows(l2, policy),
                "metadata_accounting": "table_pages" if self.dbstat_available else "l2_allocation_upper_bound",
                "aggregate_bytes": aggregate_bytes,
                "protected_bytes": assets.pop("protected_bytes"),
                "database_bytes": database_bytes,
            },
            **assets,
            "disk": disk,
            "capacity": capacity,
            "limits": {
                "raw_quota_max_bytes": 5 * GIB,
                "truncate_max_bytes": 2048,
                "disk_min_free_bytes": DISK_MIN_FREE,
                "disk_min_free_ratio": DISK_MIN_PERCENT / 100,
                "disk_resume_free_ratio": DISK_RESUME_PERCENT / 100,
            },
            "last_cleanup": utc(self.last_cleanup),
            "last_error": self.last_error,
        }

    @staticmethod
    def _retained_windows(sample, policy):
        if not sample or not sample.spans:
            return None
        flow_target = policy.metadata_quota_bytes * policy.flow_soft_quota_percent // 100
        result = {}
        for name, span in sample.spans.items():
            covered = span[3] if len(span) > 3 else None
            estimate = None
            if covered and sample.flow_bytes is not None:
                flow = name == "flows"
                used = sample.flow_bytes if flow else sample.used - sample.flow_bytes
                budget = flow_target if flow else policy.metadata_quota_bytes - flow_target
                days = (policy.flow_days or policy.metadata_days) if flow else policy.metadata_days
                if used > 0:
                    estimate = min(days * 86400, covered * budget / used)
            result[name] = {"indexed_seconds": covered, "estimated_seconds": estimate}
        return result

    def _asset_status(self, connection):
        protected_bytes = connection.execute(
            """SELECT COALESCE(SUM(a.size),0)
               FROM captures c CROSS JOIN storage_assets a
               WHERE c.protected_until>0 AND c.protected_until>?
               AND a.capture_id=c.id AND a.layer='L0'""",
            (time.time(),),
        ).fetchone()[0]
        layers = [
            dict(row)
            for row in connection.execute(
                "SELECT layer,COUNT(*) AS files,COALESCE(SUM(size),0) AS bytes FROM storage_assets GROUP BY layer"
            )
        ]
        pending = connection.execute("SELECT COUNT(*) FROM storage_operations WHERE state!='completed'").fetchone()[0]
        events = [dict(row) for row in connection.execute("SELECT * FROM storage_events ORDER BY id DESC LIMIT 20")]
        task = connection.execute("SELECT * FROM storage_maintenance_tasks ORDER BY rowid DESC LIMIT 1").fetchone()
        return {
            "protected_bytes": protected_bytes,
            "layers": layers,
            "pending_operations": pending,
            "events": events,
            "maintenance": self._task_status(task) if task else None,
        }

    def reserve(self, reservation_id, owner, kind, prefix, amount, evict=True):
        if evict and not self.has_capacity(amount):
            self.reclaim_capacity(amount)
        with self.database.storage_lock:
            with self.database.connect() as connection:
                old = connection.execute(
                    "SELECT bytes FROM storage_reservations WHERE id=?",
                    (reservation_id,),
                ).fetchone()
            if old:
                return old[0] == amount
            if not self.has_capacity(amount):
                return False
            with self.database.connect() as connection:
                connection.execute(
                    "INSERT INTO storage_reservations VALUES (?,?,?,?,?,?)",
                    (reservation_id, owner, kind, prefix, amount, time.time()),
                )
            return True

    def has_capacity(self, amount=0):
        disk = self.disk()
        return (
            self.usage()["accounted_bytes"] + amount <= self.settings.raw_quota_bytes
            and disk["free_bytes"] >= disk["min_free_bytes"] + amount
        )

    def release(self, reservation_id):
        with self.database.storage_lock, self.database.connect() as connection:
            connection.execute(
                "DELETE FROM storage_reservations WHERE id=?", (reservation_id,)
            )

    def _preferred(self, connection, capture_id):
        asset = connection.execute(
            "SELECT * FROM storage_assets WHERE capture_id=? ORDER BY layer LIMIT 1",
            (capture_id,),
        ).fetchone()
        connection.execute(
            "UPDATE captures SET raw_path=?,raw_layer=?,raw_snaplen=? WHERE id=?",
            (
                asset["path"] if asset else None,
                asset["layer"] if asset else None,
                asset["snaplen"] if asset else None,
                capture_id,
            ),
        )

    def _busy(self, capture_id):
        if self.database.raw_readers.get(capture_id):
            return True
        with self.database.connect() as connection:
            row = connection.execute(
                "SELECT status,packet_index_status FROM captures WHERE id=?",
                (capture_id,),
            ).fetchone()
            pending = connection.execute(
                "SELECT 1 FROM storage_operations WHERE capture_id=? AND state!='completed'",
                (capture_id,),
            ).fetchone()
            removing = connection.execute(
                "SELECT 1 FROM capture_removals WHERE capture_id=? AND state='pending'",
                (capture_id,),
            ).fetchone()
        return (
            not row
            or row["status"] not in ("completed", "failed")
            or row["packet_index_status"] == "indexing"
            or pending is not None
            or removing is not None
        )

    def _delete(self, asset, reason, *, recovery=None):
        with self.database.storage_lock, self.database.raw_lock:
            if self._busy(asset["capture_id"]):
                return False
            with self.database.connect() as connection:
                if recovery is not None:
                    # Re-check manual intent in the transaction that records
                    # the durable deletion, even after waiting behind a writer.
                    connection.execute("BEGIN IMMEDIATE")
                    if not connection.execute("""SELECT 1 FROM monitor_jobs
                        WHERE id=? AND status=? AND pause_reason IS ? AND recovery_policy=?""",
                        (recovery["id"], recovery["status"], recovery["pause_reason"], recovery["recovery_policy"]),
                    ).fetchone():
                        return None  # Cancel this pass, not just this asset.
                current = connection.execute(
                    "SELECT * FROM storage_assets WHERE id=? AND path=?", (asset["id"], asset["path"])
                ).fetchone()
                if not current or (reason == "target_retention" and not self._retention_due(connection, current)):
                    return False
                if reason != "missing_file" and asset["layer"] == "L0" and connection.execute(
                    "SELECT protected_until FROM captures WHERE id=?", (asset["capture_id"],)
                ).fetchone()[0] > time.time():
                    return False
                ensure_saved_insights(connection, asset["capture_id"])
                op = str(uuid4())
                connection.execute(
                    "INSERT INTO storage_operations (id,capture_id,asset_id,kind,source_path,layer,state,created_at,reason) VALUES (?,?,?,'delete',?,?,'pending',?,?)",
                    (
                        op,
                        asset["capture_id"],
                        asset["id"],
                        asset["path"],
                        asset["layer"],
                        time.time(),
                        reason,
                    ),
                )
            return self._execute(op)

    def _retention_due(self, connection, asset):
        now = time.time()
        if asset["expires_at"] > now:
            return False
        if asset["layer"] == "L1" or asset["created_at"] + self.policy(connection).truncated_days * 86400 <= now:
            return True
        return connection.execute(
            "SELECT 1 FROM storage_assets WHERE capture_id=? AND layer='L1'", (asset["capture_id"],)
        ).fetchone() is not None

    def _execute(self, operation_id):
        with self.database.connect() as connection:
            op = connection.execute(
                "SELECT * FROM storage_operations WHERE id=?", (operation_id,)
            ).fetchone()
        if not op or op["state"] == "completed":
            return True
        source = self.path(op["source_path"])
        target = self.path(op["target_path"]) if op["target_path"] else None
        try:
            if op["state"] == "published":
                with self.database.storage_lock, self.database.raw_lock, self.database.connect() as connection:
                    source.unlink(missing_ok=True)
                    connection.execute(
                        "UPDATE storage_operations SET state='completed',error=NULL,completed_at=? WHERE id=?",
                        (time.time(), operation_id),
                    )
                    connection.execute("DELETE FROM storage_reservations WHERE id=?", (operation_id,))
                return True
            policy = self.policy()
            snaplen = op["snaplen"] or policy.truncate_bytes
            if op["kind"] != "delete" and not target.is_file():
                started = time.monotonic()
                temporary = Path(str(target) + ".part")
                temporary.unlink(missing_ok=True)
                if op["kind"] == "compress":
                    compress_capture(source, temporary, op["reserve_bytes"])
                else:
                    truncate_capture(
                        source,
                        temporary,
                        snaplen,
                        op["reserve_bytes"],
                    )
                temporary.replace(target)
                self.performance.record(op["kind"], started)
            target_size = target.stat().st_size if target else None
            with self.database.storage_lock, self.database.raw_lock:
                if self.database.raw_readers.get(op["capture_id"]):
                    return False
                with self.database.connect() as connection:
                    connection.execute("BEGIN IMMEDIATE")
                    state = connection.execute(
                        "SELECT state FROM storage_operations WHERE id=?", (operation_id,)
                    ).fetchone()
                    if not state or state["state"] != op["state"]:
                        return not state or state["state"] == "completed"
                    asset = connection.execute(
                        "SELECT * FROM storage_assets WHERE id=?", (op["asset_id"],)
                    ).fetchone()
                    capture = connection.execute(
                        "SELECT * FROM captures WHERE id=?", (op["capture_id"],)
                    ).fetchone()
                    if not capture:
                        source.unlink(missing_ok=True)
                        if target:
                            target.unlink(missing_ok=True)
                    elif op["kind"] == "delete":
                        protected = op["reason"] != "missing_file" and op["layer"] == "L0" and capture["protected_until"] > time.time()
                        retained = asset and op["reason"] == "target_retention" and not self._retention_due(connection, asset)
                        if protected or retained:
                            connection.execute(
                                "UPDATE storage_operations SET state='completed',error=NULL WHERE id=?",
                                (operation_id,),
                            )
                            return False
                        source.unlink(missing_ok=True)
                        connection.execute(
                            "DELETE FROM storage_assets WHERE id=?", (op["asset_id"],)
                        )
                    elif op["kind"] == "compress":
                        connection.execute(
                            "UPDATE storage_assets SET path=?,size=?,encoding='zstd' WHERE id=?",
                            (op["target_path"], target_size, op["asset_id"]),
                        )
                    elif op["kind"] == "truncate":
                        connection.execute(
                            "INSERT OR REPLACE INTO storage_assets VALUES (?,?,?,?,?,?,?,?,?)",
                            (
                                str(uuid4()),
                                op["capture_id"],
                                "L1",
                                op["target_path"],
                                target_size,
                                "plain",
                                snaplen,
                                capture["created_at"],
                                capture["created_at"]
                                + self.policy(connection).truncated_days * 86400,
                            ),
                        )
                    if capture:
                        self._preferred(connection, op["capture_id"])
                    connection.execute(
                        "UPDATE storage_operations SET state=?,error=NULL,completed_at=? WHERE id=?",
                        (
                            "published" if op["kind"] == "compress" else "completed",
                            time.time(),
                            operation_id,
                        ),
                    )
                    if op["kind"] == "compress" and asset:
                        connection.execute(
                            "UPDATE storage_reservations SET path_prefix=?,bytes=? WHERE id=?",
                            (op["source_path"], asset["size"], operation_id),
                        )
                    else:
                        connection.execute("DELETE FROM storage_reservations WHERE id=?", (operation_id,))
                # Conversion commits the new path before removing the immutable old
                # copy. A crash here is recovered from the completed operation.
                if op["kind"] == "compress" and source != target:
                    source.unlink(missing_ok=True)
                    with self.database.connect() as connection:
                        connection.execute(
                            "UPDATE storage_operations SET state='completed',error=NULL WHERE id=?",
                            (operation_id,),
                        )
                        connection.execute("DELETE FROM storage_reservations WHERE id=?", (operation_id,))
            if op["kind"] == "delete":
                self.event(
                    op["reason"] or "retention",
                    "回收原包文件",
                    op["capture_id"],
                    op["layer"],
                    asset["size"] if asset else 0,
                )
            return True
        except Exception as error:
            self.last_error = type(error).__name__
            with self.database.connect() as connection:
                connection.execute(
                    "UPDATE storage_operations SET error=? WHERE id=?",
                    (type(error).__name__, operation_id),
                )
            logger.warning(
                "Storage operation pending: %s (%s)", operation_id, type(error).__name__
            )
            return False

    def recover(self, retry=True):
        with self.database.connect() as connection:
            pending = connection.execute(
                "SELECT * FROM storage_operations WHERE state!='completed' ORDER BY created_at LIMIT 32"
            ).fetchall()
        for op in pending:
            with self.inflight_lock:
                if op["capture_id"] in self.inflight:
                    continue
            if (
                retry
                or op["kind"] == "delete"
                or op["state"] == "published"
            ):
                self._execute(op["id"])

    def convert(self, capture_id, kind):
        with self.database.storage_lock, self.database.raw_lock:
            if self._busy(capture_id):
                return False
            with self.database.connect() as connection:
                asset = connection.execute(
                    "SELECT * FROM storage_assets WHERE capture_id=? AND layer='L0'",
                    (capture_id,),
                ).fetchone()
                existing = connection.execute(
                    "SELECT 1 FROM storage_assets WHERE capture_id=? AND layer='L1'",
                    (capture_id,),
                ).fetchone()
                capture = connection.execute(
                    "SELECT file_size FROM captures WHERE id=?", (capture_id,)
                ).fetchone()
            if (
                not asset
                or (kind == "compress" and asset["encoding"] == "zstd")
                or (kind == "truncate" and existing)
            ):
                return True
            suffix = ".pcap" if ".pcapng" not in asset["path"] else ".pcapng"
            target = (
                f'captures/{capture_id}-{asset["layer"]}{suffix}.zst'
                if kind == "compress"
                else f"captures/{capture_id}-L1{suffix}"
            )
            reserve = (
                asset["size"] + asset["size"] // 128 + 131072
                if kind == "compress"
                else capture["file_size"] + 4096
            )
            op = str(uuid4())
            if not self.has_capacity(reserve):
                return False
            with self.database.connect() as connection:
                now = time.time()
                snaplen = self.policy(connection).truncate_bytes if kind == "truncate" else None
                connection.execute(
                    "INSERT INTO storage_reservations VALUES (?,?,'conversion',?,?,?)",
                    (op, capture_id, target, reserve, now),
                )
                connection.execute(
                    "INSERT INTO storage_operations (id,capture_id,asset_id,kind,source_path,target_path,layer,state,reserve_bytes,created_at,snaplen) VALUES (?,?,?,?,?,?,?,'pending',?,?,?)",
                    (
                        op,
                        capture_id,
                        asset["id"],
                        kind,
                        asset["path"],
                        target,
                        "L0" if kind == "compress" else "L1",
                        reserve,
                        now,
                        snaplen,
                    ),
                )
        return self._execute(op)

    def schedule(self, capture_id, kind="compress"):
        with self.inflight_lock:
            if self.closed or capture_id in self.inflight or len(self.inflight) >= 32:
                return
            self.inflight.add(capture_id)

        def run():
            try:
                if kind == "delete_summary":
                    with self.database.read() as connection:
                        operation = connection.execute(
                            "SELECT id FROM storage_operations WHERE capture_id=? AND reason='summary_only' AND state='pending'",
                            (capture_id,),
                        ).fetchone()
                    if operation:
                        self._execute(operation[0])
                else:
                    self.convert(capture_id, kind)
            finally:
                with self.inflight_lock:
                    self.inflight.discard(capture_id)

        self.executor.submit(run)

    def _evict(self, reserve_bytes=0, *, recovery=None):
        if reserve_bytes > self.settings.raw_quota_bytes:
            return False
        disk = self.disk()
        target = disk["min_free_bytes"] + reserve_bytes
        if recovery is not None:
            target = max(target, disk["resume_free_bytes"])
        if target > disk["total_bytes"]:
            return False
        quota_needed = self.usage()["accounted_bytes"] + reserve_bytes - self.settings.raw_quota_bytes
        disk_needed = target - disk["free_bytes"]
        if max(quota_needed, disk_needed) <= 0:
            return True
        cursor = (0, "", "")
        deleted = 0
        while max(quota_needed, disk_needed) > 0:
            with self.database.connect() as connection:
                rows = connection.execute("""
                    SELECT a.* FROM storage_assets a JOIN captures c ON c.id=a.capture_id
                    WHERE (a.created_at,a.layer,a.id)>(?,?,?)
                    AND (a.layer!='L0' OR c.protected_until<=?)
                    AND c.status IN ('completed','failed') AND c.packet_index_status!='indexing'
                    ORDER BY a.created_at,a.layer,a.id LIMIT 64
                """, (*cursor, time.time())).fetchall()
            if not rows:
                break
            for asset in rows:
                cursor = (asset["created_at"], asset["layer"], asset["id"])
                if recovery is not None and deleted >= 64:
                    return False
                result = self._delete(asset, "disk_watermark" if disk_needed > 0 else "quota", recovery=recovery)
                if result is None:
                    return False
                if result:
                    deleted += 1
                    quota_needed -= asset["size"]
                    if disk_needed > 0:
                        # Filesystem blocks and WAL growth differ from logical
                        # sizes. Stop early on real free space, then recheck.
                        disk_needed = min(disk_needed - asset["size"], target - self.disk()["free_bytes"])
                    if max(quota_needed, disk_needed) <= 0:
                        break
        return (self.disk()["free_bytes"] >= target
                and self.usage()["accounted_bytes"] + reserve_bytes <= self.settings.raw_quota_bytes)

    def reclaim_capacity(self, reserve_bytes=0, *, recovery=None):
        with self.reclaim_lock:
            return self._evict(reserve_bytes, recovery=recovery)

    def request_maintenance(self):
        with self.inflight_lock:
            if self.closed or (self.maintenance_task and not self.maintenance_task.done()):
                return
            self.maintenance_task = self.maintenance_executor.submit(self.maintain)

    @staticmethod
    def _task_status(row):
        return {
            "task_id": row["id"], "state": row["state"], "phase": row["phase"],
            "created_at": utc(row["created_at"]), "started_at": utc(row["started_at"]),
            "finished_at": utc(row["finished_at"]), "error": row["error"],
            "capacity_safe": None if row["capacity_safe"] is None else bool(row["capacity_safe"]),
            "cleanup": json.loads(row["result"]) if row["result"] else None,
            "cancel_requested": bool(row["cancel_requested"]),
            "targeted_cleanup": row["request"] is not None,
        }

    def maintenance_status(self, task_id):
        with self.database.connect() as connection:
            row = connection.execute("SELECT * FROM storage_maintenance_tasks WHERE id=?", (str(task_id),)).fetchone()
        if row is None:
            raise APIError(404, "MAINTENANCE_NOT_FOUND", "未找到清理任务，可能已超出任务记录保留范围")
        return self._task_status(row)

    def start_maintenance(self, request_id=None, preview_id=None):
        task_id = str(request_id or uuid4())
        with self.database.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            existing = connection.execute("SELECT * FROM storage_maintenance_tasks WHERE id=?", (task_id,)).fetchone()
            if existing:
                return self._task_status(existing)
            active = connection.execute(
                "SELECT * FROM storage_maintenance_tasks WHERE state IN ('queued','running')"
            ).fetchone()
            if active:
                if request_id is not None:
                    raise APIError(409, "MAINTENANCE_IN_PROGRESS", "已有存储清理任务正在执行")
                return self._task_status(active)
            plan = None
            if preview_id:
                with self.inflight_lock:
                    plan = self.cleanup_previews.get(str(preview_id))
                if not plan or plan["expires"] <= time.time():
                    raise APIError(409, "CLEANUP_PREVIEW_EXPIRED", "请重新预览清理影响")
                stamp = connection.execute("SELECT updated_at FROM storage_policy WHERE id=1").fetchone()[0]
                if stamp != plan["policy_at"]:
                    raise APIError(409, "CLEANUP_POLICY_CHANGED", "策略已变化，请重新预览")
                # Reserve this preview in the durable task for idempotent submission.
                if connection.execute("SELECT 1 FROM storage_maintenance_tasks WHERE json_extract(request,'$.id')=?",
                                      (str(preview_id),)).fetchone():
                    raise APIError(409, "CLEANUP_PREVIEW_USED", "预览已执行，请生成新预览")
            row = connection.execute("""
                INSERT INTO storage_maintenance_tasks(id,state,phase,created_at,request)
                VALUES (?,'queued','queued',?,?) RETURNING *
            """, (task_id, time.time(), json.dumps(plan) if plan else None)).fetchone()
            connection.execute("""
                DELETE FROM storage_maintenance_tasks WHERE rowid IN (
                    SELECT rowid FROM storage_maintenance_tasks ORDER BY rowid DESC LIMIT -1 OFFSET 64
                )
            """)
        with self.inflight_lock:
            if self.closed:
                raise APIError(503, "STORAGE_SHUTTING_DOWN", "存储服务正在关闭")
            self.maintenance_task = self.maintenance_executor.submit(self._run_metadata_cleanup if plan else self._run_maintenance, task_id)
        return self._task_status(row)

    @staticmethod
    def _cleanup_candidates(plan):
        condition = ("packet_index_status='ready'" if plan["layer"] == "packets"
                     else "packet_index_status='unavailable'")
        return f"""FROM captures WHERE status='completed' AND metadata_available=1 AND {condition}
                    AND COALESCE(completed_at,created_at)<=? AND packet_index_changed_at<=?"""

    def preview_metadata_cleanup(self, body):
        now = time.time()
        plan = {"id": str(uuid4()), "layer": body.layer, "mode": body.mode, "target": body.target_bytes,
                "cutoff": min(now, body.before.timestamp()) if body.before else now, "preview_at": now - .002, "expires": now + 300}
        # SQLite packet-state timestamps resolve to milliseconds. Exclude
        # transitions at the preview boundary so confirmation cannot grow scope.
        with self.database.read() as c:
            plan["policy_at"] = c.execute("SELECT updated_at FROM storage_policy WHERE id=1").fetchone()[0]
            total, oldest, newest = c.execute("SELECT COUNT(*),MIN(start_time),MAX(end_time) "
                + self._cleanup_candidates(plan), (plan["cutoff"], plan["preview_at"])).fetchone()
            used = ledger_bytes(c)
            if used is None:
                self._request_calibration("manual_cleanup")
                raise APIError(409, "METADATA_CALIBRATING", "容量校准完成后可预览清理")
            if body.target_bytes is not None and body.target_bytes >= used:
                total, oldest, newest = 0, None, None
            layer_total = c.execute("SELECT COUNT(*) " + self._cleanup_candidates(plan), (now, now)).fetchone()[0]
        with self.inflight_lock:
            self.cleanup_previews = {key: value for key, value in self.cleanup_previews.items()
                                     if value["expires"] > now}
            if len(self.cleanup_previews) >= 32:
                self.cleanup_previews.pop(next(iter(self.cleanup_previews)))
            self.cleanup_previews[plan["id"]] = plan
        with self.metadata_lock:
            sample = self.capacity_layers["l2"].sample
        estimate = None
        if sample and sample.flow_bytes is not None and layer_total:
            size = sample.used - sample.flow_bytes if body.layer == "packets" else sample.flow_bytes
            estimate = max(0, size) * total // layer_total
        return {"preview_id": plan["id"], "batches": total, "cutoff": utc(plan["cutoff"]),
                "oldest": utc(oldest), "newest": utc(newest), "used_bytes": used,
                "estimated_bytes": estimate, "layer": body.layer, "target_bytes": body.target_bytes,
                "expires_at": utc(plan["expires"])}

    def cancel_metadata_cleanup(self, task_id):
        with self.database.connect() as c:
            if not c.execute("""UPDATE storage_maintenance_tasks SET cancel_requested=1
                WHERE id=? AND request IS NOT NULL AND state IN ('queued','running')""", (str(task_id),)).rowcount:
                raise APIError(409, "CLEANUP_NOT_ACTIVE", "分层清理任务已经结束或不存在")
        return self.maintenance_status(task_id)

    def _run_metadata_cleanup(self, task_id, cursor=None):
        try:
            self._metadata_cleanup_batch(task_id, cursor)
        except Exception:
            logger.exception("Metadata cleanup failed")
            self._finish_metadata_cleanup(task_id, "error")

    def _finish_metadata_cleanup(self, task_id, outcome):
        with self.database.connect() as c:
            used = ledger_bytes(c)
            c.execute("""UPDATE storage_maintenance_tasks SET state=?,phase='finished',finished_at=?,
                result=json_set(COALESCE(result,'{"removed":0,"skipped":0,"released_bytes":0}'),'$.outcome',?,'$.used_bytes',?)
                WHERE id=?""", ({"error": "failed", "interrupted": "interrupted"}.get(outcome, "completed"), time.time(), outcome, used, task_id))

    def _metadata_cleanup_batch(self, task_id, cursor):
        if cursor is None:
            with self.database.connect() as c:
                c.execute("""UPDATE storage_maintenance_tasks SET state='running',phase='metadata_cleanup',
                    started_at=?,result='{"removed":0,"skipped":0,"released_bytes":0}'
                    WHERE id=? AND state='queued'""", (time.time(), task_id))
        with self.database.read() as c:
            task = c.execute("SELECT * FROM storage_maintenance_tasks WHERE id=?", (task_id,)).fetchone()
            plan = json.loads(task["request"])
            stamp = c.execute("SELECT updated_at FROM storage_policy WHERE id=1").fetchone()[0]
            used = ledger_bytes(c)
            if task["cancel_requested"]:
                outcome = "cancelled"
            elif stamp != plan["policy_at"]:
                outcome = "policy_changed"
            elif used is None:
                outcome = "ledger_unknown"
            elif plan["target"] is not None and used <= plan["target"]:
                outcome = "target_reached"
            else:
                outcome = None
            if not outcome:
                stamp_expr = "COALESCE(completed_at,created_at)"
                after = f" AND ({stamp_expr},id)>(?,?)" if cursor else ""
                candidates = c.execute(f"SELECT {stamp_expr},id " + self._cleanup_candidates(plan)
                    + f"{after} ORDER BY 1,2 LIMIT 8", (plan["cutoff"], plan["preview_at"], *(cursor or ()))).fetchall()
        if outcome:
            self._finish_metadata_cleanup(task_id, outcome)
            return
        if not candidates:
            result = json.loads(task["result"])
            self._finish_metadata_cleanup(task_id, "partial" if plan["target"] is not None or result["skipped"] else "completed")
            return
        skipped = 0
        for stamp, cid in candidates:
            amount = self._retire_packet_metadata(
                cid, plan["policy_at"], plan["cutoff"], "metadata_manual", plan["target"], None,
                plan["layer"], 0, deadline=time.monotonic() + .75, manual_task=(task_id, plan["preview_at"]),
            )
            if amount is None:
                with self.database.read() as c:
                    used = ledger_bytes(c)
                if plan["target"] is not None and used is not None and used <= plan["target"]:
                    break
                skipped += 1
        if skipped:
            with self.database.connect() as c:
                c.execute("""UPDATE storage_maintenance_tasks SET result=json_set(result,
                    '$.skipped',json_extract(result,'$.skipped')+?) WHERE id=?""", (skipped, task_id))
        with self.inflight_lock:
            closed = self.closed
            if not closed:
                # Queue one bounded chunk at a time so publication and recovery
                # can use the writer between chunks.
                self.maintenance_task = self.maintenance_executor.submit(
                    self._run_metadata_cleanup, task_id, tuple(candidates[-1])
                )
        if closed:
            self._finish_metadata_cleanup(task_id, "interrupted")

    def _run_maintenance(self, task_id):
        with self.database.connect() as connection:
            connection.execute(
                "UPDATE storage_maintenance_tasks SET state='running',started_at=? WHERE id=?", (time.time(), task_id)
            )

        def progress(phase):
            with self.database.connect() as connection:
                connection.execute("UPDATE storage_maintenance_tasks SET phase=? WHERE id=?", (phase, task_id))

        error = None
        safe = None
        try:
            safe = self.maintain(progress=progress)
        except Exception:
            logger.exception("Storage maintenance failed")
            error = "清理任务失败，请查看服务日志"
        self._invalidate_capacity()
        with self.database.connect() as connection:
            connection.execute("""
                UPDATE storage_maintenance_tasks SET state=?,phase=?,finished_at=?,capacity_safe=?,error=? WHERE id=?
            """, ("failed" if error else "completed", "finished", time.time(), safe, error, task_id))

    def maintain(self, reserve_bytes=0, progress=None):
        progress = progress or (lambda _: None)
        with self.maintenance_lock:
            started = time.monotonic()
            from .removal import recover_removals

            progress("recovery")
            recover_removals(self.settings, self.database)
            self.recover(retry=False)
            if time.monotonic() >= self.next_reconcile:
                self.reconcile()
            policy = self.policy()
            now = time.time()
            progress("raw_retention")
            with self.database.connect() as connection:
                assets = connection.execute(
                    """SELECT a.*,l1.id AS truncated FROM storage_assets a JOIN captures c ON c.id=a.capture_id
                       LEFT JOIN storage_assets l1 ON l1.capture_id=c.id AND l1.layer='L1'
                       WHERE a.expires_at<=? AND (a.layer!='L0' OR c.protected_until<=?)
                       AND c.status IN ('completed','failed') AND c.packet_index_status!='indexing'
                       AND NOT EXISTS(SELECT 1 FROM storage_operations o WHERE o.capture_id=c.id AND o.state!='completed')
                       ORDER BY a.expires_at LIMIT 64""", (now, now)
                ).fetchall()
            for asset in assets:
                if (
                    asset["layer"] == "L0"
                    and not asset["truncated"]
                    and asset["created_at"] + policy.truncated_days * 86400 > now
                ):
                    self.schedule(asset["capture_id"], "truncate")
                    continue
                self._delete(asset, "target_retention")
            progress("metadata_retention")
            self.expire_metadata()
            self._capacity_state(reclaim=True)
            progress("capacity")
            safe = self.reclaim_capacity(reserve_bytes)
            progress("file_operations")
            self.schedule_pending()
            self.last_cleanup = now
            self.performance.record("maintenance", started)
            return safe

    def schedule_pending(self):
        with self.database.connect() as connection:
            operations = connection.execute(
                "SELECT id,capture_id FROM storage_operations WHERE state!='completed' AND kind!='delete' LIMIT 16"
            ).fetchall()
            rows = connection.execute(
                "SELECT capture_id FROM storage_assets WHERE layer='L0' AND encoding='plain' ORDER BY created_at LIMIT 32"
            ).fetchall()
        for operation in operations:
            capture_id = operation["capture_id"]
            with self.inflight_lock:
                if self.closed or capture_id in self.inflight or len(self.inflight) >= 32:
                    continue
                self.inflight.add(capture_id)

            def retry(op=operation["id"], cid=capture_id):
                try:
                    self._execute(op)
                finally:
                    with self.inflight_lock:
                        self.inflight.discard(cid)

            self.executor.submit(retry)
        for row in rows:
            self.schedule(row["capture_id"])

    def expire_metadata(self, reserve_bytes=0, deadline=None):
        # A timer is an opportunity to expire data, not a request for a full scan.
        with self.database.read() as reader:
            limit = self.policy(reader).metadata_quota_bytes - reserve_bytes
            row = accounting(reader)
            calibrate = self._needs_calibration(row) and (row["balance"] is not None or active_page_bytes(reader) > limit)
        if calibrate and limit > 0:
            if reserve_bytes and deadline is None:
                self._balance("precheck")
            else:
                self._request_calibration("maintenance")
        # The lock only serializes retirement. In particular it does not
        # cover the potentially long, single-flight read above.
        acquired = time.monotonic()
        wait = max(0, deadline - acquired) if deadline is not None else -1
        if not self.retirement_lock.acquire(timeout=wait):
            self.performance.count("reclaim", "retirement_busy")
            return False
        try:
            self.performance.record("retirement_lock_wait", acquired)
            fits = self._expire_packet_metadata(reserve_bytes, deadline)
        finally:
            self.retirement_lock.release()
        if not reserve_bytes:
            self._expire_rollups()
        return fits

    def _expire_packet_metadata(self, reserve_bytes, deadline=None, *, recovery=None):
        now = time.time()
        with self.database.read() as reader:
            policy = self.policy(reader)
            cutoff = now - policy.metadata_days * 86400
            limit = policy.metadata_quota_bytes - reserve_bytes
            if limit <= 0:
                return False
            policy_at = reader.execute("SELECT updated_at FROM storage_policy WHERE id=1").fetchone()[0]
            balance = accounting(reader)
            flow_basis = self._flow_basis(reader, balance)
            used = balance["balance"]
            forecast_run = None
            if recovery:
                if (not balance["exact"] or used is None or recovery[1] <= 0
                        or recovery[2] not in (None, policy.metadata_quota_bytes)):
                    return False
                if used <= recovery[1]:
                    return True
                limit = min(limit, recovery[1])
            if not (reserve_bytes or recovery) and balance["exact"] and used is not None and used <= limit:
                forecast_run, limit = self._watermark(reader, used, limit)
            if used is None and active_page_bytes(reader) <= limit:
                used = 0  # Sufficient for the threshold comparison only.
        # On a dbstat-less restart the entire DB may exceed the L2 quota
        # due to L3 alone. Never retire unexpired data on that timer signal.
        pressure = used is not None and used > limit and (balance["exact"] or (reserve_bytes and not self.dbstat_available))
        if reserve_bytes and not pressure:
            return used is not None and used <= limit
        with self.database.read() as reader:
            flow_cutoff = now - (policy.flow_days or policy.metadata_days) * 86400
            # Distinct partial indexes avoid walking a long flow-only prefix on each publication.
            candidates = []
            for layer, condition, threshold in (
                ("packets", "packet_index_status!='unavailable'", cutoff),
                ("flows", "packet_index_status='unavailable'", flow_cutoff),
            ):
                query = f"""
                    SELECT id,COALESCE(completed_at,created_at) AS expiry_base,
                           (import_mode IS NOT NULL AND import_reclaim=0) AS offline_priority
                    FROM captures
                    WHERE status='completed' AND metadata_available=1 AND packet_index_status!='indexing'
                        AND {condition} AND COALESCE(completed_at,created_at)<=? {{priority}}
                    ORDER BY COALESCE(completed_at,created_at),id LIMIT 32
                """
                rows = reader.execute(query.format(priority=""), (now if pressure else threshold,)).fetchall()
                preferred_rows = reader.execute(
                    query.format(priority="AND import_mode IS NOT NULL AND import_reclaim=0"), (now,)
                ).fetchall() if pressure else ()
                unique = {r["id"]: r for r in (*rows, *preferred_rows)}
                candidates.extend((r, layer, r["expiry_base"] <= threshold) for r in unique.values())
            # Apply due retention first. Under pressure reclaim discretionary
            # offline indexes before taking unexpired real-time detail.
            candidates.sort(key=lambda item: (not item[2], pressure and not item[2] and not item[0]["offline_priority"],
                                              item[1] == "flows", item[0]["expiry_base"]))
        with self.metadata_lock:
            sample = self.capacity_layers["l2"].sample
            flow_bytes = None
            if (sample and sample.flow_bytes is not None and sample.flow_basis
                    and sample.flow_basis[:2] == flow_basis[:2]
                    and sample.flow_basis[2] <= flow_basis[2]
                    and time.time() - sample.measured_at <= 2 * self.capacity_ttl):
                # Treat every released L2 page as a possible flow page.
                # Concurrent deletions between measurement and publication
                # are charged using the measurement snapshot's counter.
                flow_bytes = max(0, sample.flow_bytes - (flow_basis[2] - sample.flow_basis[2]))
        flow_target = policy.metadata_quota_bytes * policy.flow_soft_quota_percent // 100
        if pressure and flow_bytes is not None and flow_bytes > flow_target:
            # Flow-only captures can release borrowed space without removing
            # packet indexes. Limit this preference to the sampled excess.
            preferred = flow_bytes - flow_target
        else:
            preferred = 0
        for _ in range(min(32, len(candidates))):
            index = 0
            if pressure and preferred > 0 and not candidates[0][2]:
                index = next((i for i, item in enumerate(candidates) if item[1] == "flows"), 0)
            capture, layer, expired = candidates.pop(index)
            if deadline is not None and time.monotonic() >= deadline:
                return False
            if not expired and not pressure:
                break
            started = time.monotonic()
            reason = "metadata_recovery" if recovery else "metadata_watermark" if forecast_run else "metadata_quota"
            amount = self._retire_packet_metadata(
                capture["id"], policy_at, (cutoff if layer == "packets" else flow_cutoff) if expired else now,
                reason if recovery else "metadata_retention" if expired else reason, limit, forecast_run, layer, flow_cutoff,
                deadline=deadline, recovery_job=recovery[0] if recovery else None,
                flow_preference=(sample, flow_target) if index and layer == "flows" else None,
            )
            if amount is None:
                if index and layer == "flows":
                    preferred = 0
                continue
            self.performance.record("capacity_reclaim_delete", started)
            self.performance.count("reclaim", "elapsed_seconds", time.monotonic() - started)
            if layer == "flows":
                preferred -= amount
            self.performance.count("reclaim", "batches")
            self.performance.count("reclaim", "released_bytes", amount)
            if recovery:
                self.performance.count("recovery", "released_bytes", amount)
                with self.inflight_lock:
                    if self.recovery_reclaim_job == recovery[0]:
                        self.recovery_released_bytes += amount
            if forecast_run and not expired:
                self.performance.count("watermark", "batches")
                self.performance.count("watermark", "released_bytes", amount)
            if pressure:
                started = time.monotonic()
                with self.database.read() as reader:
                    used = ledger_bytes(reader)
                self.performance.record("capacity_recheck", started)
                if used is None:
                    self._request_calibration("recheck")
                    return False
                pressure = used > limit
        return used is not None and used <= limit

    @contextmanager
    def _retirement_writer(self, deadline):
        wait = max(0, deadline - time.monotonic()) if deadline is not None else None
        with self.database.connect(write_timeout=wait) as connection:
            connection.execute("BEGIN IMMEDIATE")
            if deadline is not None:
                connection.set_progress_handler(lambda: time.monotonic() >= deadline, 2000)
            try:
                yield connection
            finally:
                if deadline is not None:
                    connection.set_progress_handler(None, 0)

    def _retire_packet_metadata(self, capture_id, policy_at, cutoff, reason, limit, forecast_run, layer, flow_cutoff,
                                *, deadline=None, recovery_job=None, manual_task=None, flow_preference=None):
        wait = max(0, deadline - time.monotonic()) if deadline is not None else -1
        if not self.database.raw_lock.acquire(timeout=wait):
            return None
        try:
            if self.database.raw_readers.get(capture_id):
                return None
            with self._retirement_writer(deadline) as connection:
                balance = accounting(connection)
                before = balance["balance"]
                if (reason in ("metadata_recovery", "metadata_watermark")
                        or (reason == "metadata_quota" and self.dbstat_available)) and not balance["exact"]:
                    return None
                if flow_preference:
                    sample, target = flow_preference
                    current_basis = self._flow_basis(connection, balance)
                    if (sample.flow_basis[:2] != current_basis[:2]
                            or sample.flow_bytes - (current_basis[2] - sample.flow_basis[2]) <= target):
                        return None
                if manual_task and not connection.execute("""SELECT 1 FROM storage_maintenance_tasks
                    WHERE id=? AND state='running' AND cancel_requested=0""", (manual_task[0],)).fetchone():
                    return None
                if recovery_job:
                    job = connection.execute("""SELECT pause_reason FROM monitor_jobs
                        WHERE id=? AND status='paused' AND json_extract(recovery_policy,'$.on_pressure')=1""",
                        (recovery_job,)).fetchone()
                    if not job or job["pause_reason"] not in STORAGE_PAUSES:
                        return None
                if reason != "metadata_retention" and (before is None or (limit is not None and before <= limit)):
                    return None
                if reason == "metadata_watermark" and not self._running(connection, forecast_run):
                    return None
                current = connection.execute("""
                    SELECT packet_index_status,packet_index_changed_at,COALESCE(completed_at,created_at) AS stamp
                    FROM captures WHERE id=? AND status='completed' AND metadata_available=1
                    AND packet_index_status!='indexing' AND COALESCE(completed_at,created_at)<=?
                    AND (SELECT updated_at FROM storage_policy WHERE id=1)=?
                """, (capture_id, cutoff, policy_at)).fetchone()
                if not current or (current["packet_index_status"] == "unavailable") != (layer == "flows"):
                    return None
                if manual_task and current["packet_index_changed_at"] > manual_task[1]:
                    return None
                remove_flows = layer == "flows" or (not manual_task and current["stamp"] <= flow_cutoff)
                if layer == "packets":
                    with metadata_write(connection):
                        delete_packets(connection, capture_id)
                    connection.execute("UPDATE captures SET packet_index_status='unavailable' WHERE id=?", (capture_id,))
                    if not connection.execute("SELECT 1 FROM flows WHERE capture_id=? LIMIT 1", (capture_id,)).fetchone():
                        connection.execute("UPDATE captures SET metadata_available=0 WHERE id=?", (capture_id,))
                        remove_flows = False
                if remove_flows:
                    # Fail closed even on inconsistent legacy cross-capture references.
                    if connection.execute("""SELECT 1 FROM flows f JOIN packets p ON p.flow_id=f.id
                        WHERE f.capture_id=? LIMIT 1""", (capture_id,)).fetchone():
                        if manual_task:
                            return None
                        raise RuntimeError("会话仍有逐包引用，拒绝级联删除")
                    with metadata_write(connection):
                        connection.execute("DELETE FROM flows WHERE capture_id=?", (capture_id,))
                    connection.execute("UPDATE captures SET metadata_available=0 WHERE id=?", (capture_id,))
                after = ledger_bytes(connection)
                released = max(0, before - after) if before is not None and after is not None else 0
                label = "会话" if layer == "flows" else ("逐包与到期会话" if remove_flows else "逐包索引")
                message = f"{label}已回收，L2 从 {before} 到 {after} 字节，目标 {limit} 字节"
                event_layer = "L2b" if layer == "flows" else ("L2" if remove_flows else "L2a")
                connection.execute("""
                    INSERT INTO storage_events (capture_id,layer,reason,byte_count,message,created_at)
                    VALUES (?,?,?,?,?,?)
                """, (capture_id, event_layer, reason, released, message, time.time()))
                if manual_task:
                    connection.execute("""UPDATE storage_maintenance_tasks SET result=json_set(result,
                        '$.released_bytes',json_extract(result,'$.released_bytes')+?,
                        '$.removed',json_extract(result,'$.removed')+1) WHERE id=?""", (released, manual_task[0]))
                return released
        except sqlite3.OperationalError as error:
            from .sqlite_writer import busy
            interrupted = getattr(error, "sqlite_errorcode", None) == getattr(sqlite3, "SQLITE_INTERRUPT", 9) or str(error) == "interrupted"
            if deadline is None or not (busy(error) or interrupted):
                raise
            self.performance.count("reclaim", "deadline" if interrupted else "writer_busy")
            return None
        finally:
            self.database.raw_lock.release()

    def _expire_rollups(self):
        now = time.time()
        for bit, interval, retention in (
            (1, 1, "seconds_days"),
            (2, 60, "minutes_days"),
            (4, 3600, "hours_days"),
        ):
            with self.database.connect() as connection:
                connection.execute("BEGIN IMMEDIATE")
                cutoff = now - getattr(self.policy(connection), retention) * 86400
                rows = connection.execute(f"""
                    SELECT id FROM captures
                    WHERE status='completed' AND (retention_mask & {bit})=0
                    AND COALESCE(completed_at,created_at)<=?
                    ORDER BY COALESCE(completed_at,created_at),id LIMIT 64
                """, (cutoff,)).fetchall()
                segments = connection.execute(f"""
                    SELECT id FROM monitor_segments WHERE (retention_mask & {bit})=0
                    AND closed_at<=? AND status IN ('completed','failed')
                    ORDER BY closed_at,id LIMIT 64
                """, (cutoff,)).fetchall()
                if interval == 1:
                    connection.executemany("DELETE FROM traffic_buckets WHERE capture_id=?", rows)
                else:
                    connection.executemany(
                        "DELETE FROM traffic_rollups WHERE interval_seconds=? AND capture_id=?",
                        ((interval, row[0]) for row in rows),
                    )
                if interval == 3600:
                    connection.executemany("DELETE FROM capture_insights WHERE capture_id=?", rows)
                connection.executemany(f"UPDATE captures SET retention_mask=retention_mask|{bit} WHERE id=?", rows)
                for table in ("monitor_buckets", "monitor_statistics"):
                    connection.executemany(
                        f"DELETE FROM {table} WHERE interval_seconds=? AND segment_id=?",
                        ((interval, row[0]) for row in segments),
                    )
                connection.executemany(f"UPDATE monitor_segments SET retention_mask=retention_mask|{bit} WHERE id=?", segments)
        with self.database.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            policy = self.policy(connection)
            connection.execute("DELETE FROM monitor_summary_samples WHERE id IN ("
                               "SELECT id FROM monitor_summary_samples WHERE recorded_at<? ORDER BY id LIMIT 256)",
                               (now - min(policy.seconds_days, 1) * 86400,))
            connection.execute("DELETE FROM detection_features WHERE id IN ("
                               "SELECT id FROM detection_features WHERE created_at<? ORDER BY id LIMIT 128)",
                               (now - policy.seconds_days * 86400,))
            alerts = connection.execute(
                "SELECT id,capture_id FROM alerts WHERE created_at<? ORDER BY created_at,id LIMIT 256",
                (now - policy.hours_days * 86400,),
            ).fetchall()
            connection.executemany("DELETE FROM alerts WHERE id=?", ((row["id"],) for row in alerts))
            connection.executemany(
                "UPDATE captures SET alert_count=(SELECT COUNT(*) FROM alerts WHERE capture_id=?) WHERE id=?",
                ((cid, cid) for cid in {row["capture_id"] for row in alerts}),
            )
            connection.execute(
                "DELETE FROM storage_events WHERE id IN (SELECT id FROM storage_events WHERE created_at<? ORDER BY created_at LIMIT 256)",
                (now - 365 * 86400,),
            )
    def close(self):
        with self.inflight_lock, self.metadata_lock:
            self.closed = True
        self.maintenance_executor.shutdown(wait=True)
        self.urgent_reclaim.shutdown(wait=True)
        self.capacity_executor.shutdown(wait=True)
        self.metadata_executor.shutdown(wait=True)
        self.executor.shutdown(wait=True)
        self.database.writer.close()
        self.database.writer = None


def create_storage_router(app):
    router = APIRouter(prefix="/api/v1/storage", tags=["存储策略"])

    @router.get("")
    async def storage_status(request: Request):
        return await run_analysis(
            request, lambda cancelled, timing: timing.response(app.state.storage.status(timing, cancelled)),
        )

    @router.put("")
    def storage_update(body: StoragePolicyUpdate):
        return app.state.storage.update_policy(body)

    @router.post("/maintenance", status_code=202)
    def storage_cleanup(body: StorageMaintenanceRequest | None = None):
        return app.state.storage.start_maintenance(body.request_id, body.preview_id) if body else app.state.storage.start_maintenance()

    @router.post("/metadata/preview")
    def storage_metadata_preview(body: MetadataCleanup):
        return app.state.storage.preview_metadata_cleanup(body)

    @router.post("/maintenance/{task_id}/cancel")
    def storage_metadata_cancel(task_id: UUID):
        return app.state.storage.cancel_metadata_cleanup(task_id)

    @router.get("/maintenance/{task_id}")
    def storage_maintenance_status(task_id: UUID):
        return app.state.storage.maintenance_status(task_id)

    return router
