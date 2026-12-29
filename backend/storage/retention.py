"""Expiration of packet indexes, flows and stored traffic rollups."""

import sqlite3
import time
from contextlib import contextmanager

from .capacity import accounting, active_page_bytes, ledger_bytes, metadata_write
from .compact import delete_packets
from .policy import STORAGE_PAUSES


class MetadataRetentionMixin:
    """Select and retire eligible metadata under the manager's retirement lock."""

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
