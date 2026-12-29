"""Durable raw file operations, conversion scheduling and quota eviction."""

import logging
import time
from pathlib import Path
from uuid import uuid4

from ..core.pcap import compress_capture, truncate_capture
from ..packets.insights import ensure_saved_insights

logger = logging.getLogger(__name__)


class AssetOperationsMixin:
    """Perform file operations against the manager's asset ledger and reservations."""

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
