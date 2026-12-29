"""Capacity snapshots and storage status for the panel and monitoring workers."""

import logging
import sqlite3
import time

from ..analysis.query import AnalysisTiming
from ..http_utils import APIError, utc
from .capacity import (
    AGGREGATE_TABLES,
    CapacitySample,
    accounting,
    active_page_bytes,
    calibration_mark,
    table_bytes,
    version,
)
from .policy import DISK_MIN_FREE, DISK_MIN_PERCENT, DISK_RESUME_PERCENT, GIB

logger = logging.getLogger(__name__)


class StorageStatusMixin:
    """Refresh L2/L3 measurements and report their age, coverage and accuracy."""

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
