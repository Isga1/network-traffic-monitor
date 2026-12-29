"""Storage manager lifecycle, policy changes and raw file accounting."""

import logging
import shutil
import sqlite3
import threading
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from uuid import uuid4

from ..http_utils import APIError
from ..performance import Performance
from .api import create_storage_router
from .assets import AssetOperationsMixin
from .capacity import CapacitySample, LayerRefresh, dbstat_missing
from .maintenance import MaintenanceMixin
from .metadata import MetadataBudgetMixin
from .policy import (
    DISK_MIN_FREE,
    DISK_MIN_PERCENT,
    DISK_RESUME_PERCENT,
    GIB,
    MIB,
    STORAGE_PAUSES,
    MetadataCleanup,
    StorageMaintenanceRequest,
    StoragePolicy,
    StoragePolicyUpdate,
)
from .publication import protect_alerts, publish_rollups
from .retention import MetadataRetentionMixin
from .status import StorageStatusMixin

# Keep the original imports available to clients and standalone maintenance tools.
__all__ = [
    "StorageManager", "StoragePolicy", "StoragePolicyUpdate", "StorageMaintenanceRequest",
    "MetadataCleanup", "create_storage_router", "protect_alerts", "publish_rollups",
    "DISK_MIN_FREE", "DISK_MIN_PERCENT", "DISK_RESUME_PERCENT", "GIB", "MIB", "STORAGE_PAUSES",
]

logger = logging.getLogger(__name__)


class StorageManager(
    AssetOperationsMixin,
    MetadataBudgetMixin,
    StorageStatusMixin,
    MetadataRetentionMixin,
    MaintenanceMixin,
):
    """Own the shared locks, executors and accounting state for one database."""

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
