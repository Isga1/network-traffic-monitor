"""Layered retention with durable file operations and accounted write budgets."""

import json
import logging
import shutil
import sqlite3
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, model_validator

from .http_utils import APIError, utc
from .insights import ensure_saved_insights
from .pcap import compress_capture, truncate_capture

logger = logging.getLogger(__name__)
GIB = 1024**3
MIB = 1024**2


class StoragePolicy(BaseModel):
    model_config = ConfigDict(extra="forbid")
    raw_quota_bytes: int = Field(default=2 * GIB, ge=1, le=5 * GIB)
    full_hours: int = Field(default=24, ge=1, le=168)
    truncated_days: int = Field(default=7, ge=1, le=30)
    truncate_bytes: int = Field(default=256, ge=64, le=2048)
    metadata_days: int = Field(default=30, ge=1, le=90)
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
        if not self.seconds_days <= self.minutes_days <= self.hours_days:
            raise ValueError("秒、分、小时保留目标必须按层递增")
        return self


class StoragePolicyUpdate(StoragePolicy):
    raw_quota_bytes: int = Field(default=2 * GIB, ge=131072, le=5 * GIB)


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
    def __init__(self, settings, database):
        self.settings, self.database = settings, database
        self.disk_usage = shutil.disk_usage
        self.executor = ThreadPoolExecutor(
            max_workers=1, thread_name_prefix="capture-retention"
        )
        self.inflight = set()
        self.inflight_lock = threading.Lock()
        self.closed = False
        self.last_cleanup = None
        self.last_error = None
        with database.connect() as connection:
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
        with database.connect() as connection:
            try:
                connection.execute("SELECT pgsize FROM dbstat LIMIT 1").fetchone()
                self.dbstat_available = True
            except sqlite3.OperationalError:
                self.dbstat_available = False
        self.register_existing()

    def policy(self):
        with self.database.connect() as connection:
            value = connection.execute(
                "SELECT configuration FROM storage_policy WHERE id=1"
            ).fetchone()[0]
        policy = StoragePolicy.model_validate_json(value)
        # Settings remains the authoritative in-process quota, including explicit
        # test/deployment overrides; API updates persist it and update Settings.
        return policy.model_copy(
            update={"raw_quota_bytes": self.settings.raw_quota_bytes}
        )

    def update_policy(self, body):
        with self.database.storage_lock:
            usage = self.usage()
            if body.raw_quota_bytes < usage["accounted_bytes"]:
                raise APIError(
                    409,
                    "STORAGE_RESERVED",
                    "新配额小于当前文件与预留空间，请先停止采集并清理原包",
                )
            if body.metadata_quota_bytes < self.metadata_bytes():
                raise APIError(
                    409,
                    "METADATA_QUOTA_IN_USE",
                    "新配额小于当前元数据用量，请先缩短保留目标并完成回收",
                )
            with self.database.connect() as connection:
                connection.execute(
                    "UPDATE storage_policy SET configuration=?,updated_at=? WHERE id=1",
                    (body.model_dump_json(), time.time()),
                )
                connection.execute(
                    "UPDATE storage_assets SET expires_at=created_at+CASE WHEN layer='L0' THEN ? ELSE ? END",
                    (body.full_hours * 3600, body.truncated_days * 86400),
                )
                connection.execute(
                    "UPDATE captures SET protected_until=MIN(protected_until,created_at+?)",
                    (body.full_hours * 3600,),
                )
            self.settings.raw_quota_bytes = body.raw_quota_bytes
            self.maintain()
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

    def register_asset(self, connection, capture_id):
        row = connection.execute(
            "SELECT * FROM captures WHERE id=?", (capture_id,)
        ).fetchone()
        if not row or not row["raw_path"]:
            return
        path = self.path(row["raw_path"])
        if not path.is_file():
            return
        policy = self.policy()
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
                path.stat().st_size,
                "zstd" if path.suffix == ".zst" else "plain",
                row["raw_snaplen"],
                row["created_at"],
                row["created_at"] + lifetime,
            ),
        )

    def usage(self):
        with self.database.connect() as connection:
            reservations = [
                dict(row)
                for row in connection.execute("SELECT * FROM storage_reservations")
            ]
            active = connection.execute(
                "SELECT c.raw_path,c.file_size,j.max_bytes,j.status AS job_status FROM captures c LEFT JOIN capture_jobs j ON j.capture_id=c.id AND j.status IN ('queued','capturing') WHERE c.raw_path IS NOT NULL AND c.status IN ('queued','analyzing') AND c.monitor_id IS NULL"
            ).fetchall()
            active_extra = connection.execute(
                "SELECT COALESCE(SUM(max_bytes),0) FROM capture_jobs WHERE status IN ('queued','capturing') AND capture_id IS NULL"
            ).fetchone()[0]
        prefixes = [r["path_prefix"] for r in reservations if r["path_prefix"]]
        active_paths = {r["raw_path"] for r in active}
        actual = 0
        for directory in ("captures", "rings"):
            base = self.settings.data_dir / directory
            if not base.exists():
                continue
            for path in base.rglob("*"):
                if not path.is_file():
                    continue
                relative = path.relative_to(self.settings.data_dir).as_posix()
                if relative in active_paths or any(
                    relative.startswith(prefix) for prefix in prefixes
                ):
                    continue
                try:
                    actual += path.stat().st_size
                except FileNotFoundError:
                    pass
        reserved = (
            sum(r["bytes"] for r in reservations)
            + active_extra
            + sum(r["max_bytes"] if r["job_status"] else r["file_size"] for r in active)
        )
        return {
            "used_bytes": actual,
            "reserved_bytes": reserved,
            "accounted_bytes": actual + reserved,
        }

    def disk(self):
        usage = self.disk_usage(self.settings.data_dir)
        return {
            "total_bytes": usage.total,
            "free_bytes": usage.free,
            "free_ratio": usage.free / usage.total if usage.total else 0,
            "safe": usage.free >= GIB and usage.free >= usage.total * 0.15,
        }

    def metadata_bytes(self):
        with self.database.connect() as connection:
            return self.metadata_size(connection)

    @staticmethod
    def metadata_size(connection, tables=("packets", "flows")):
        placeholders = ",".join("?" for _ in tables)
        try:
            return connection.execute(
                f"SELECT COALESCE(SUM(pgsize),0) FROM dbstat WHERE name IN (SELECT name FROM sqlite_master WHERE tbl_name IN ({placeholders}))",
                tables,
            ).fetchone()[0]
        except sqlite3.OperationalError:
            # CPython Windows can omit dbstat. All live database pages form a
            # conservative bound, including overflow pages and table indexes.
            pages = connection.execute("PRAGMA main.page_count").fetchone()[0]
            free = connection.execute("PRAGMA main.freelist_count").fetchone()[0]
            size = connection.execute("PRAGMA main.page_size").fetchone()[0]
            return (pages - free) * size

    def check_metadata(self, connection):
        if self.metadata_size(connection) > self.policy().metadata_quota_bytes:
            from .core.analyzer import AnalysisError

            raise AnalysisError(
                "METADATA_QUOTA_EXCEEDED",
                "逐包元数据容量不足，请调整配额或清理历史数据后重试",
            )

    def status(self):
        policy = self.policy()
        usage = self.usage()
        disk = self.disk()
        with self.database.connect() as connection:
            aggregate_bytes = self.metadata_size(
                connection,
                (
                    "traffic_buckets",
                    "traffic_rollups",
                    "monitor_buckets",
                    "alerts",
                    "capture_insights",
                ),
            )
            protected_bytes = connection.execute(
                "SELECT COALESCE(SUM(a.size),0) FROM storage_assets a JOIN captures c ON c.id=a.capture_id WHERE a.layer='L0' AND c.protected_until>?",
                (time.time(),),
            ).fetchone()[0]
            layers = [
                dict(row)
                for row in connection.execute(
                    "SELECT layer,COUNT(*) AS files,COALESCE(SUM(size),0) AS bytes FROM storage_assets GROUP BY layer"
                )
            ]
            pending = connection.execute(
                "SELECT COUNT(*) FROM storage_operations WHERE state!='completed'"
            ).fetchone()[0]
            events = [
                dict(row)
                for row in connection.execute(
                    "SELECT * FROM storage_events ORDER BY id DESC LIMIT 20"
                )
            ]
        return {
            "policy": policy.model_dump(),
            "usage": {
                **usage,
                "metadata_bytes": self.metadata_bytes(),
                "metadata_accounting": (
                    "table_pages"
                    if self.dbstat_available
                    else "database_active_page_upper_bound"
                ),
                "aggregate_bytes": aggregate_bytes,
                "protected_bytes": protected_bytes,
                "database_bytes": self.database.path.stat().st_size,
            },
            "layers": layers,
            "disk": disk,
            "limits": {
                "raw_quota_max_bytes": 5 * GIB,
                "truncate_max_bytes": 2048,
                "disk_min_free_bytes": GIB,
                "disk_min_free_ratio": 0.15,
            },
            "pending_operations": pending,
            "last_cleanup": utc(self.last_cleanup),
            "last_error": self.last_error,
            "events": events,
        }

    def reserve(self, reservation_id, owner, kind, prefix, amount, evict=True):
        with self.database.storage_lock:
            with self.database.connect() as connection:
                old = connection.execute(
                    "SELECT bytes FROM storage_reservations WHERE id=?",
                    (reservation_id,),
                ).fetchone()
            if old:
                return old[0] == amount
            if amount > self.policy().raw_quota_bytes:
                return False
            if evict:
                self._evict(amount)
            usage = self.usage()
            if (
                usage["accounted_bytes"] + amount > self.policy().raw_quota_bytes
                or not self.disk()["safe"]
            ):
                return False
            with self.database.connect() as connection:
                connection.execute(
                    "INSERT INTO storage_reservations VALUES (?,?,?,?,?,?)",
                    (reservation_id, owner, kind, prefix, amount, time.time()),
                )
            return True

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
        return (
            not row
            or row["status"] not in ("completed", "failed")
            or row["packet_index_status"] == "indexing"
            or pending is not None
        )

    def _delete(self, asset, reason):
        with self.database.raw_lock:
            if self._busy(asset["capture_id"]):
                return False
            with self.database.connect() as connection:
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
                source.unlink(missing_ok=True)
                with self.database.connect() as connection:
                    connection.execute(
                        "UPDATE storage_operations SET state='completed',error=NULL,completed_at=? WHERE id=?",
                        (time.time(), operation_id),
                    )
                return True
            if op["kind"] != "delete" and not target.is_file():
                temporary = Path(str(target) + ".part")
                temporary.unlink(missing_ok=True)
                if op["kind"] == "compress":
                    compress_capture(source, temporary, op["reserve_bytes"])
                else:
                    truncate_capture(
                        source,
                        temporary,
                        self.policy().truncate_bytes,
                        op["reserve_bytes"],
                    )
                temporary.replace(target)
            with self.database.raw_lock:
                if self.database.raw_readers.get(op["capture_id"]):
                    return False
                with self.database.connect() as connection:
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
                        source.unlink(missing_ok=True)
                        connection.execute(
                            "DELETE FROM storage_assets WHERE id=?", (op["asset_id"],)
                        )
                    elif op["kind"] == "compress":
                        connection.execute(
                            "UPDATE storage_assets SET path=?,size=?,encoding='zstd' WHERE id=?",
                            (op["target_path"], target.stat().st_size, op["asset_id"]),
                        )
                    elif op["kind"] == "truncate":
                        connection.execute(
                            "INSERT OR REPLACE INTO storage_assets VALUES (?,?,?,?,?,?,?,?,?)",
                            (
                                str(uuid4()),
                                op["capture_id"],
                                "L1",
                                op["target_path"],
                                target.stat().st_size,
                                "plain",
                                self.policy().truncate_bytes,
                                capture["created_at"],
                                capture["created_at"]
                                + self.policy().truncated_days * 86400,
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
                    connection.execute(
                        "DELETE FROM storage_reservations WHERE id=?", (operation_id,)
                    )
                # Conversion commits the new path before removing the immutable old
                # copy. A crash here is recovered from the completed operation.
                if op["kind"] == "compress" and source != target:
                    source.unlink(missing_ok=True)
                    with self.database.connect() as connection:
                        connection.execute(
                            "UPDATE storage_operations SET state='completed',error=NULL WHERE id=?",
                            (operation_id,),
                        )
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
                "SELECT * FROM storage_operations WHERE state!='completed'"
            ).fetchall()
        for op in pending:
            with self.inflight_lock:
                if op["capture_id"] in self.inflight:
                    continue
            if (
                retry
                or op["kind"] == "delete"
                or op["state"] == "published"
                or (op["target_path"] and self.path(op["target_path"]).exists())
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
            if not self.reserve(
                op, capture_id, "conversion", target, reserve, evict=False
            ):
                return False
            with self.database.connect() as connection:
                connection.execute(
                    "INSERT INTO storage_operations (id,capture_id,asset_id,kind,source_path,target_path,layer,state,reserve_bytes,created_at) VALUES (?,?,?,?,?,?,?,'pending',?,?)",
                    (
                        op,
                        capture_id,
                        asset["id"],
                        kind,
                        asset["path"],
                        target,
                        "L0" if kind == "compress" else "L1",
                        reserve,
                        time.time(),
                    ),
                )
        return self._execute(op)

    def schedule(self, capture_id):
        with self.inflight_lock:
            if self.closed or capture_id in self.inflight:
                return
            self.inflight.add(capture_id)

        def run():
            try:
                self.convert(capture_id, "compress")
            finally:
                with self.inflight_lock:
                    self.inflight.discard(capture_id)

        self.executor.submit(run)

    def _evict(self, reserve_bytes=0):
        policy = self.policy()
        with self.database.connect() as connection:
            rows = connection.execute(
                "SELECT a.*,c.protected_until FROM storage_assets a JOIN captures c ON c.id=a.capture_id ORDER BY a.created_at,a.layer"
            ).fetchall()
        for asset in rows:
            if (
                self.usage()["accounted_bytes"] + reserve_bytes
                <= policy.raw_quota_bytes
                and self.disk()["safe"]
            ):
                break
            if asset["layer"] == "L0" and asset["protected_until"] > time.time():
                continue
            self._delete(asset, "quota" if self.disk()["safe"] else "disk_watermark")

    def maintain(self, reserve_bytes=0):
        with self.database.storage_lock:
            self.register_existing()
            self.recover(retry=False)
            policy = self.policy()
            now = time.time()
            with self.database.connect() as connection:
                assets = connection.execute(
                    "SELECT a.*,c.protected_until FROM storage_assets a JOIN captures c ON c.id=a.capture_id ORDER BY a.created_at"
                ).fetchall()
            for asset in assets:
                if asset["expires_at"] > now or (
                    asset["layer"] == "L0" and asset["protected_until"] > now
                ):
                    continue
                if (
                    asset["layer"] == "L0"
                    and asset["created_at"] + policy.truncated_days * 86400 > now
                ):
                    self.convert(asset["capture_id"], "truncate")
                self._delete(asset, "target_retention")
            self.expire_metadata()
            self._evict(reserve_bytes)
            self.last_cleanup = now
            return (
                self.usage()["accounted_bytes"] + reserve_bytes
                <= policy.raw_quota_bytes
                and self.disk()["safe"]
            )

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
                if self.closed or capture_id in self.inflight:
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

    def expire_metadata(self, reserve_bytes=0):
        policy = self.policy()
        now = time.time()
        used = self.metadata_bytes()
        with self.database.connect() as connection:
            captures = connection.execute(
                "SELECT * FROM captures WHERE status='completed' ORDER BY completed_at,id"
            ).fetchall()
        for capture in captures:
            with self.database.raw_lock:
                if self.database.raw_readers.get(capture["id"]):
                    continue
                age = now - (capture["completed_at"] or capture["created_at"])
                expire = capture["metadata_available"] and (
                    age > policy.metadata_days * 86400
                    or used + reserve_bytes > policy.metadata_quota_bytes
                )
                with self.database.connect() as connection:
                    if expire:
                        connection.execute(
                            "DELETE FROM packets WHERE capture_id=?", (capture["id"],)
                        )
                        connection.execute(
                            "DELETE FROM flows WHERE capture_id=?", (capture["id"],)
                        )
                        connection.execute(
                            "UPDATE captures SET metadata_available=0,packet_index_status='unavailable' WHERE id=?",
                            (capture["id"],),
                        )
                    if age > policy.seconds_days * 86400:
                        connection.execute(
                            "DELETE FROM traffic_buckets WHERE capture_id=?",
                            (capture["id"],),
                        )
                    if age > policy.minutes_days * 86400:
                        connection.execute(
                            "DELETE FROM traffic_rollups WHERE capture_id=? AND interval_seconds=60",
                            (capture["id"],),
                        )
                    if age > policy.hours_days * 86400:
                        connection.execute(
                            "DELETE FROM traffic_rollups WHERE capture_id=?",
                            (capture["id"],),
                        )
                        connection.execute(
                            "DELETE FROM capture_insights WHERE capture_id=?",
                            (capture["id"],),
                        )
                if expire:
                    self.event(
                        (
                            "metadata_quota"
                            if age <= policy.metadata_days * 86400
                            else "metadata_retention"
                        ),
                        "逐包元数据与流记录已回收，聚合按各层目标保留",
                        capture["id"],
                        "L2",
                    )
                    used = self.metadata_bytes()
        with self.database.connect() as connection:
            connection.execute(
                "DELETE FROM alerts WHERE created_at<?",
                (now - policy.hours_days * 86400,),
            )
            for interval, days in (
                (1, policy.seconds_days),
                (60, policy.minutes_days),
                (3600, policy.hours_days),
            ):
                connection.execute(
                    "DELETE FROM monitor_buckets WHERE interval_seconds=? AND segment_id IN (SELECT id FROM monitor_segments WHERE closed_at<?)",
                    (interval, now - days * 86400),
                )
                connection.execute('DELETE FROM monitor_statistics WHERE interval_seconds=? AND segment_id IN (SELECT id FROM monitor_segments WHERE closed_at<?)',(interval,now-days*86400))
            connection.execute(
                "UPDATE captures SET alert_count=(SELECT COUNT(*) FROM alerts WHERE capture_id=captures.id)"
            )
            connection.execute(
                "DELETE FROM storage_events WHERE created_at<?", (now - 365 * 86400,)
            )
        return used + reserve_bytes <= policy.metadata_quota_bytes

    def close(self):
        self.closed = True
        self.executor.shutdown(wait=True)
