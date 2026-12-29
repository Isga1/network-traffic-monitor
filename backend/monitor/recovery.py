"""Replay interrupted segments and resume jobs after restart or pressure."""

import json
import math
import sqlite3
import threading
import time

from ..http_utils import APIError
from ..storage.policy import STORAGE_PAUSES
from ..storage.sqlite_writer import busy
from .adaptive_capture import SUMMARY_MODES
from .segments import PENDING_SEGMENTS


class MonitorRecoveryMixin:
    """Repair unfinished jobs and apply their configured recovery policy."""

    def recover(self):
        """Replay persisted transfer intents and drain the stopped writer's ring."""
        with self.database.connect() as connection:
            jobs = connection.execute("""
                SELECT j.* FROM monitor_jobs j WHERE status IN ('interrupted','paused')
                OR EXISTS(SELECT 1 FROM monitor_segments s WHERE s.monitor_id=j.id
                          AND s.status IN ('queued','transferring','analyzing'))
            """).fetchall()
        for job in jobs:
            job_id = job["id"]
            root = self.settings.data_dir / "rings" / job_id
            reservation = self._settle_ring(job_id, root)
            control = {"reason": None, "stop": threading.Event(), "done": threading.Event(),
                       "adaptive": self._adaptive_state(job)}
            with self.lock:
                self.controls[job_id] = control
            self.executor.submit(self._replay, job_id, root, reservation, control)

    def _replay(self, job_id, root, reservation, control):
        try:
            with self.database.connect() as connection:
                segments = connection.execute("""
                    SELECT s.id,s.capture_id,s.source_path,s.analysis_mode,c.raw_path FROM monitor_segments s
                    JOIN captures c ON c.id=s.capture_id WHERE s.monitor_id=?
                    AND s.status IN ('queued','transferring','analyzing') ORDER BY s.sequence
                """, (job_id,)).fetchall()
            queued_files = segments or any(root.glob("*.pcapng"))
            adaptive = control.get("adaptive")
            if queued_files and not (adaptive and adaptive.status()["mode"] in SUMMARY_MODES
                                     and all(segment["analysis_mode"] != "detail" for segment in segments)):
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
            pressure = reason in (*STORAGE_PAUSES, "queue_pressure", "coverage_write_busy") and policy.get("on_pressure")
            if not (restart or pressure) or (job["next_resume_at"] or 0) > now:
                continue
            with self.lock:
                control = self.controls.get(job["id"])
                if control and not control["done"].is_set():
                    continue
            drained = self._drained(job["id"])
            budget = self.storage.recovery_raw_budget
            disk = self.storage.disk()
            usage = self.storage.usage()
            quota = self.storage.policy()
            if drained and (not disk["resume_safe"] or usage["accounted_bytes"] + budget > quota.raw_quota_bytes):
                self.storage.reclaim_capacity(budget, recovery=job)
                disk = self.storage.disk()
                usage = self.storage.usage()
            target = self.storage.recovery_metadata_target(quota.metadata_quota_bytes, reason, job["metadata_required_bytes"])
            blocker = None
            if not drained:
                blocker = "pending_segments"
            elif not disk["resume_safe"]:
                blocker = "disk_watermark"
            elif usage["accounted_bytes"] + budget > quota.raw_quota_bytes:
                blocker = "raw_budget"
            elif job["analysis_mode"] in SUMMARY_MODES:
                # Summary publication never allocates L2 rows. Keep the raw quota
                # and disk safety checks above for every capture mode.
                target = None
            elif target <= 0:
                blocker = "metadata_demand_exceeds_quota"
            elif not self.storage.recovery_metadata_fits(target):
                blocker = "metadata_headroom"
                # The disk can reach its stop line in the same segment as L2.
                if reason in STORAGE_PAUSES:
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
