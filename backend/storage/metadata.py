"""L2 calibration, write admission, growth forecasts and recovery budgets."""

import logging
import time

from ..http_utils import APIError, utc
from .capacity import (
    accounting,
    active_page_bytes,
    calibration_mark,
    capacity_phase,
    ledger_bytes,
    set_balance,
    table_bytes,
    version,
)
from .policy import MIB, STORAGE_PAUSES

logger = logging.getLogger(__name__)


class MetadataBudgetMixin:
    """Coordinate calibration and admission for readers, writers and paused monitors."""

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
