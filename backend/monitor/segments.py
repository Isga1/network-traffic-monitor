"""Register closed segments, dispatch analysis and publish job totals."""

import json
import logging
import sqlite3
import time
from uuid import uuid4

from ..storage.capacity import accounting, version
from ..storage.sqlite_writer import busy
from .adaptive_capture import SUMMARY_MODES

logger = logging.getLogger(__name__)
PENDING_SEGMENTS = "status IN ('transferring','queued','analyzing')"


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
        """UPDATE monitor_jobs SET processed_segments=processed_segments+1,processed_packets=processed_packets+?,
                   processed_bytes=processed_bytes+?,latest_analyzed_at=?,
                   direction_packet_count=direction_packet_count+?,direction_byte_count=direction_byte_count+?,
                   unknown_packet_count=unknown_packet_count+?,unknown_byte_count=unknown_byte_count+?
           WHERE id=?""",
        (
            capture["total_packet_count"], capture["total_byte_count"], now,
            capture["total_packet_count"] if capture["unknown_packet_count"] is not None else 0,
            capture["total_byte_count"] if capture["unknown_byte_count"] is not None else 0,
            capture["unknown_packet_count"] or 0, capture["unknown_byte_count"] or 0,
            segment["monitor_id"],
        ),
    )
    return segment["capture_run_id"]


class SegmentProcessingMixin:
    """Handle closed files from both live capture and recovery."""

    def _lost(self, job_id, path):
        relative = path.relative_to(self.settings.data_dir).as_posix()
        with self.database.connect() as connection:
            connection.execute(
                "UPDATE monitor_segments SET status='failed',error='source_missing' "
                "WHERE monitor_id=? AND source_path=? AND status!='completed'",
                (job_id, relative),
            )
            connection.execute("UPDATE monitor_jobs SET lost_segments=lost_segments+1 WHERE id=?", (job_id,))
        self.event(job_id, "segment_missing", "闭合分段文件已丢失", time.time())

    def _closed(self, job_id, path, ring_id, control, draining=False):
        """Persist ownership and quota before renaming a closed file."""
        started = time.monotonic()
        try:
            size = path.stat().st_size
        except FileNotFoundError:
            self._lost(job_id, path)
            control["reason"] = control["reason"] or "segment_missing"
            control["stop"].set()
            return
        source = path.relative_to(self.settings.data_dir).as_posix()
        capture_id = str(uuid4())
        relative = f"captures/{capture_id}.pcapng"
        policy = self.storage.policy()
        with self.database.storage_lock, self.database.connect() as connection:
            if not draining and not self.storage.has_capacity(size):
                control["reason"] = control["reason"] or "storage_pressure"
                control["stop"].set()
                self.storage.request_maintenance()
                return
            connection.execute("BEGIN IMMEDIATE")
            recorded = connection.execute(
                "SELECT id,sequence,capture_id,local_ips,local_ip_status FROM monitor_segments WHERE monitor_id=? AND source_path=?",
                (job_id, source),
            ).fetchone()
            if recorded and recorded["capture_id"]:
                return
            seq = recorded["sequence"] if recorded else connection.execute(
                "SELECT COALESCE(MAX(sequence),0)+1 FROM monitor_segments WHERE monitor_id=?", (job_id,)
            ).fetchone()[0]
            now = time.time()
            connection.execute("""
                INSERT INTO captures (id,import_id,filename,source_type,source_label,interface,local_ips,
                                      local_ip_status,raw_path,file_size,created_at,status,monitor_id,segment_index)
                SELECT ?,?,?,'monitor',source_label,interface,COALESCE(?,local_ips),
                       CASE WHEN ? IS NULL THEN local_ip_status ELSE ? END,?,?,?,'queued',id,?
                FROM monitor_jobs WHERE id=?
            """, (capture_id, str(uuid4()), f"monitor-{job_id[:8]}-{seq}.pcapng",
                  recorded["local_ips"] if recorded else None, recorded["local_ips"] if recorded else None,
                  recorded["local_ip_status"] if recorded else None, relative, size, now, seq, job_id))
            if recorded:
                segment_id = recorded["id"]
                connection.execute(
                    """UPDATE monitor_segments SET capture_id=?,status='transferring',
                       local_ips=(SELECT local_ips FROM captures WHERE id=?),
                       local_ip_status=(SELECT local_ip_status FROM captures WHERE id=?) WHERE id=?""",
                    (capture_id, capture_id, capture_id, segment_id),
                )
            else:
                segment_id = str(uuid4())
                connection.execute("""
                    INSERT INTO monitor_segments (id,monitor_id,sequence,capture_id,source_path,status,closed_at,local_ips,local_ip_status)
                    SELECT ?,?,?,id,?,'transferring',?,local_ips,local_ip_status FROM captures WHERE id=?
                """, (segment_id, job_id, seq, source, now, capture_id))
            self.storage.register_asset(connection, capture_id, size=size, policy=policy)
            if draining:
                connection.execute(
                    "UPDATE storage_reservations SET bytes=MAX(0,bytes-?) WHERE id=?", (size, ring_id)
                )
            connection.commit()
            try:
                path.replace(self.settings.data_dir / relative)
            except FileNotFoundError:
                connection.execute("DELETE FROM storage_assets WHERE capture_id=?", (capture_id,))
                connection.execute(
                    "UPDATE captures SET status='failed',raw_path=NULL,error_code='SEGMENT_MISSING' WHERE id=?",
                    (capture_id,),
                )
                connection.commit()
                self._lost(job_id, path)
                control["reason"] = control["reason"] or "segment_missing"
                control["stop"].set()
                return
            connection.execute("UPDATE monitor_segments SET status='queued' WHERE id=?", (segment_id,))
            connection.execute("UPDATE monitor_jobs SET latest_closed_at=? WHERE id=?", (now, job_id))
        return capture_id, time.monotonic() - started

    def _submit_segment(self, capture_id, control, receive=0):
        queued_at = time.monotonic()

        def analyze():
            started = time.monotonic()
            adaptive = control.get("adaptive")
            with self.database.connect(write_timeout=.25 if adaptive else None) as connection:
                capture = connection.execute("""
                    SELECT c.monitor_id,c.raw_path,c.local_ips,c.segment_index,s.analysis_mode,s.analysis_reason
                    FROM captures c JOIN monitor_segments s ON s.capture_id=c.id WHERE c.id=?
                """, (capture_id,)).fetchone()
                mode = capture["analysis_mode"] or "detail"
                reason = capture["analysis_reason"]
                if adaptive and not capture["analysis_mode"]:
                    pending = connection.execute(f"SELECT COUNT(*) FROM monitor_segments WHERE monitor_id=? AND {PENDING_SEGMENTS}",
                                                 (capture["monitor_id"],)).fetchone()[0]
                    mode, reason = adaptive.choose(started, pending, started - queued_at)
                    connection.execute("UPDATE monitor_segments SET analysis_mode=?,analysis_reason=? WHERE capture_id=?",
                                       (mode, reason, capture_id))
                    self._save_adaptive(connection, capture["monitor_id"], adaptive.status())
            phases = {"receive": receive, "queued": started - queued_at}
            kwargs = {"mode": mode} if mode in SUMMARY_MODES else {}
            result = self.imports.analyze_saved(
                capture_id, capture["raw_path"], json.loads(capture["local_ips"]), phases, **kwargs
            )
            diagnostic = None
            with self.database.connect() as connection:
                status = connection.execute(
                    "SELECT status,error_code FROM captures WHERE id=?", (capture_id,)
                ).fetchone()
                if time.monotonic() - queued_at + receive >= self.settings.monitor_segment_seconds:
                    owner = capture["monitor_id"]
                    segment = connection.execute(
                        "SELECT id FROM monitor_segments WHERE monitor_id=? AND sequence=?",
                        (owner, capture["segment_index"]),
                    ).fetchone()
                    balance = accounting(connection)
                    diagnostic = {
                        "segment_id": segment[0] if segment else None,
                        "capture_id": capture_id, "version": version(balance),
                        "metadata_bytes": balance["balance"],
                        "quota_bytes": self.storage.policy(connection).metadata_quota_bytes,
                        "pending_at_finish": connection.execute(
                            f"SELECT COUNT(*) FROM monitor_segments WHERE monitor_id=? AND {PENDING_SEGMENTS}",
                            (owner,),
                        ).fetchone()[0],
                    }
                if adaptive:
                    pending = connection.execute(f"SELECT COUNT(*) FROM monitor_segments WHERE monitor_id=? AND {PENDING_SEGMENTS}",
                                                 (capture["monitor_id"],)).fetchone()[0]
            ok = status["status"] == "completed"
            error_code = status["error_code"]
            metadata_error = error_code in ("METADATA_QUOTA_EXCEEDED", "METADATA_CALIBRATION_REQUIRED")
            recoverable = adaptive and ((mode == "detail" and metadata_error)
                                        or (mode == "summary" and error_code == "ANALYSIS_TIMEOUT"))
            if adaptive:
                now = time.monotonic()
                if now >= control.get("resource_check_at", 0):
                    # Reserve room for a detailed trial. This is advisory, the
                    # existing hard checks still run on actual publication.
                    disk = self.storage.disk()
                    healthy = disk["resume_safe"] and self.storage.has_capacity(self.settings.monitor_segment_bytes)
                    if healthy and (mode in SUMMARY_MODES or adaptive.status()["probing"]):
                        limit = self.storage.recovery_metadata_target(self.storage.policy().metadata_quota_bytes,
                                                                      "metadata_pressure", 0)
                        healthy = limit > 0 and self.storage.recovery_metadata_fits(limit)
                    control.update(resource_check_at=now + 5, resources_healthy=healthy)
                healthy = control["resources_healthy"]
                adaptive.finished(time.monotonic(), pending, time.monotonic() - started + receive, phases, ok,
                                  healthy_resources=healthy)
                if recoverable:
                    adaptive.pressure("metadata_pressure" if metadata_error else "decode_throughput", severe=True)
                    self.storage.request_maintenance()
                state = adaptive.status()
                if (state["mode"], state["reason"]) != (mode, reason):
                    with self.database.connect(write_timeout=.25) as connection:
                        self._save_adaptive(connection, capture["monitor_id"], state)
            if ok:
                self.storage.schedule(capture_id, "delete_summary" if mode in SUMMARY_MODES else "compress")
                self.storage.request_maintenance()
            elif status["status"] == "failed" and not recoverable:
                reason = ("metadata_pressure" if metadata_error else
                          "disk_watermark" if error_code == "SUMMARY_DISK_WATERMARK" else
                          "queue_pressure" if adaptive and error_code == "ANALYSIS_TIMEOUT" else "analysis_failed")
                control["reason"] = control["reason"] or reason
                control["stop"].set()
            if result is not None:
                self.storage.performance.segment(capture["monitor_id"], phases, *result,
                                                 sequence=capture["segment_index"], context=diagnostic)

        def finished(future):
            try:
                future.result()
            except Exception as error:
                if (adaptive := control.get("adaptive")) and isinstance(error, sqlite3.OperationalError) and busy(error):
                    adaptive.pressure("database_pressure")
                    control["reason"] = control["reason"] or "coverage_write_busy"
                    control["replay_needed"] = True
                else:
                    logger.exception("Segment worker interrupted: %s", capture_id)
                    control["reason"] = control["reason"] or "segment_failed"
                control["stop"].set()
            finally:
                if pool := control.get("pool"):
                    pool.release()

        future = self.imports.executor.submit(analyze)
        future.add_done_callback(finished)
        return future

    @staticmethod
    def _save_adaptive(connection, job_id, state):
        mode, reason = state["mode"], state["reason"]
        connection.execute("""UPDATE monitor_jobs SET analysis_mode=?,analysis_reason=?
                              WHERE id=? AND (analysis_mode!=? OR analysis_reason IS NOT ?)""",
                           (mode, reason, job_id, mode, reason))

    def _settle_ring(self, job_id, root):
        # The writer is gone. Its reservation now covers only files still in the ring.
        ring_id = f"ring-{job_id}"
        size = sum(path.stat().st_size for path in root.glob("*.pcapng"))
        with self.database.storage_lock, self.database.connect() as connection:
            if size:
                connection.execute("""
                    INSERT INTO storage_reservations VALUES (?,?,'ring',?,?,?)
                    ON CONFLICT(id) DO UPDATE SET bytes=excluded.bytes
                """, (ring_id, job_id, f"rings/{job_id}/", size, time.time()))
            else:
                connection.execute("DELETE FROM storage_reservations WHERE id=?", (ring_id,))
        return ring_id

    def _receive(self, job_id, path, reservation, control, draining=False):
        submitted = False
        try:
            received = self._closed(job_id, path, reservation, control, draining)
            if received:
                self._submit_segment(received[0], control, received[1])
                submitted = True
        finally:
            if not submitted and control.get("pool"):
                control["pool"].release()
