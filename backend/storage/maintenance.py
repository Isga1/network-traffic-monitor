"""Maintenance scheduling, task progress and explicit metadata cleanup."""

import json
import logging
import time
from uuid import uuid4

from ..http_utils import APIError, utc
from .capacity import ledger_bytes

logger = logging.getLogger(__name__)


class MaintenanceMixin:
    """Run background maintenance and user-requested cleanup in bounded batches."""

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
