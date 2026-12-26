import logging
import json
import sqlite3
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from uuid import UUID

from ..config import Settings
from ..core.analyzer import AnalysisError, analyze_capture
from ..storage.db import Database
from ..packets.index import PacketStage
from .alerts import evaluate_capture
from ..packets.insights import save_insights, ensure_saved_insights
from ..storage.compact import delete_packets
from ..storage.sqlite_writer import busy
from ..detection.features import for_capture, store_features
from ..storage.capacity import CalibrationRequired, MetadataPressure, confirm_publication, metadata_write

logger = logging.getLogger(__name__)


def recover_orphan_files(settings: Settings, database: Database):
    """Remove an upload left between saving its UUID file and inserting its task."""
    with database.connect() as connection:
        known = {row[0] for row in connection.execute("SELECT raw_path FROM captures WHERE raw_path IS NOT NULL")}
        known.update(row[0] for row in connection.execute('SELECT path FROM storage_assets'))
        known.update(row[0] for row in connection.execute("SELECT source_path FROM storage_operations WHERE state!='completed'"))
    for path in (settings.data_dir / "captures").iterdir():
        if path.suffix not in (".pcap", ".pcapng") or f"captures/{path.name}" in known:
            continue
        try:
            UUID(path.stem)
        except ValueError:
            continue
        if path.is_file():
            path.unlink()
    for path in settings.data_dir.glob(".packet-index-*.sqlite*"):
        if path.is_file():
            path.unlink()


class ImportService:
    def __init__(self, settings: Settings, database: Database):
        self.settings, self.database = settings, database
        self.offline_executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="pcap-offline")
        self.executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="pcap-import")

    def submit(self, capture_id: str, raw_path: str, local_ips: list[str]):
        return self.executor.submit(self.analyze_saved, capture_id, raw_path, local_ips)

    def submit_offline(self, capture_id):
        from .offline_import import run_import
        return self.offline_executor.submit(run_import, self, capture_id)

    def close(self):
        self.offline_executor.shutdown(wait=True, cancel_futures=True)
        self.executor.shutdown(wait=True)

    def backfill_existing(self):
        with self.database.connect() as connection:
            rows = connection.execute("SELECT id FROM captures WHERE status='completed' AND raw_path IS NOT NULL "
                                      "AND packet_index_status IN ('pending','failed') ORDER BY created_at").fetchall()
        for row in rows:
            self.executor.submit(self._reindex, row["id"])

    def _reindex(self, capture_id: str):
        with self.database.file_lease(capture_id):
            try:
                with self.database.connect() as connection:
                    row = connection.execute("SELECT * FROM captures WHERE id=?", (capture_id,)).fetchone()
                    if not row or row["status"] != "completed" or row["raw_path"] is None:
                        return
                    connection.execute("UPDATE captures SET packet_index_status='indexing', packet_index_error=NULL WHERE id=?",
                                       (capture_id,))
                with PacketStage(self.settings.data_dir) as stage:
                    analysis = analyze_capture(self.settings.data_dir / row["raw_path"], self.settings.tshark_path,
                                               set(json.loads(row["local_ips"])), self.settings.analysis_timeout_seconds,
                                               packet_sink=stage.append)
                    if analysis.total_packets != row["total_packet_count"]:
                        raise AnalysisError("CAPTURE_CHANGED", "原始文件与历史统计不一致，请重新导入")
                    stage.finish()
                    self.database.storage._balance("reindex")
                    with self.database.connect() as connection:
                        connection.execute("BEGIN IMMEDIATE")
                        existing = connection.execute("SELECT * FROM flows WHERE capture_id=?", (capture_id,)).fetchall()
                        flow_map = {(flow["protocol"], (flow["a_ip"], flow["a_port"]), (flow["b_ip"], flow["b_port"])): flow["id"]
                                    for flow in existing}
                        mapping = [(flow.index, flow_map[key]) for key, flow in analysis.flows.items()]
                        quota = self.database.storage.policy(connection).metadata_quota_bytes
                        with metadata_write(connection, quota):
                            delete_packets(connection, capture_id)
                            stage.publish(connection, capture_id, mapping)
                        save_insights(connection, capture_id)
                        connection.execute("UPDATE captures SET packet_index_status='ready', packet_index_error=NULL WHERE id=?",
                                           (capture_id,))
                        confirm_publication(connection, quota)
            except Exception as error:
                logger.exception("Packet index backfill failed: %s", capture_id)
                with self.database.connect() as connection:
                    connection.execute("UPDATE captures SET packet_index_status='failed', packet_index_error=? WHERE id=?",
                                       (str(error) if isinstance(error, AnalysisError) else "逐包索引建立失败，请检查原始文件后重启服务或重新导入", capture_id))

    @contextmanager
    def _publication(self, stage, capture_id, flow_rows, phases, storage):
        for attempt in range(2):
            with self.database.connect() as connection:
                requested = time.monotonic()
                connection.execute("BEGIN IMMEDIATE")
                acquired = time.monotonic()
                phases["lock_wait"] = phases.get("lock_wait", 0) + acquired - requested
                pressure = None
                try:
                    if storage:
                        storage.performance.count("publication", "attempts")
                    policy = storage.policy(connection) if storage else None
                    with metadata_write(connection, policy.metadata_quota_bytes if policy else None, phases) as allocation:
                        started = time.monotonic()
                        flow_ids = []
                        for flow_index, values in flow_rows:
                            cursor = connection.execute(
                                "INSERT INTO flows (capture_id,protocol,a_ip,a_port,b_ip,b_port,start_time,end_time,"
                                "a_to_b_packets,a_to_b_bytes,b_to_a_packets,b_to_a_bytes,direction) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                                values,
                            )
                            flow_ids.append((flow_index, cursor.lastrowid))
                        stage.publish(connection, capture_id, flow_ids)
                        phases["insert"] = phases.get("insert", 0) + time.monotonic() - started
                    yield connection, policy, allocation
                    return
                except MetadataPressure as error:
                    pressure = error
                except CalibrationRequired:
                    if storage:
                        storage._request_calibration("publication")
                    raise
                finally:
                    if connection.in_transaction:
                        connection.rollback()
                    phases["lock_hold"] = phases.get("lock_hold", 0) + time.monotonic() - acquired
            if storage:
                storage.performance.count("publication", "rolled_back")
            if attempt or not storage or not storage.wait_for_metadata(pressure.growth, phases):
                raise pressure

    def analyze_saved(self, capture_id: str, raw_path: str, local_ips: list[str], phases=None, *, mode="detail"):
        from ..monitor.monitor import publish_segment
        from ..detection.api import protect_new_capture
        from ..core.pcap import interface_statistics
        from ..storage.storage import protect_alerts, publish_rollups

        storage = getattr(self.database, "storage", None)
        detector = getattr(self.database, "detector", None)
        if phases is None:
            phases = {}
        summarized = mode in ("summary", "lite")
        try:
            with self.database.connect(write_timeout=.25 if summarized else None) as connection:
                changed = connection.execute(
                    "UPDATE captures SET status='analyzing' WHERE id=? AND status IN ('queued','analyzing')",
                    (capture_id,),
                ).rowcount
                if not changed:
                    return
                connection.execute("UPDATE monitor_segments SET status='analyzing' WHERE capture_id=?", (capture_id,))

            if summarized:
                from ..monitor.summary import summarize_segment
                return summarize_segment(self, capture_id, raw_path, local_ips, phases, mode)

            def progress(count: int):
                with self.database.connect() as connection:
                    connection.execute("UPDATE captures SET processed_packets=? WHERE id=?", (count, capture_id))

            ips = set(local_ips)
            raw_file = self.settings.data_dir / raw_path
            with PacketStage(self.settings.data_dir) as stage:
                stage_time = 0.0

                def append(packet):
                    nonlocal stage_time
                    started = time.monotonic()
                    stage.append(packet)
                    stage_time += time.monotonic() - started

                started = time.monotonic()
                features = for_capture(self.database, capture_id)
                analysis = analyze_capture(
                    raw_file, self.settings.tshark_path, ips, self.settings.analysis_timeout_seconds,
                    progress if "receive" not in phases else None, packet_sink=append, feature_sink=features.observe,
                )
                feature_payload = features.pack()
                phases["decode"] = max(0, time.monotonic() - started - stage_time)
                started = time.monotonic()
                stage.flush()
                phases["stage"] = stage_time + time.monotonic() - started
                started = time.monotonic()
                insights = stage.insights(capture_id, local_ips)
                phases["aggregate"] = time.monotonic() - started
                started = time.monotonic()
                stage.finish()
                phases["stage"] += time.monotonic() - started

                phases.update(capacity=0, capacity_reclaim_wait=0, capacity_dbstat=0)
                if storage:
                    storage.prepare_metadata(phases)

                started = time.monotonic()
                stats = interface_statistics(raw_file)
                statistics = json.dumps({"source": "pcapng_isb", "interfaces": stats, "available": bool(stats), "estimated": False})
                flow_rows = [
                    (flow.index, (capture_id, flow.protocol, *flow.a, *flow.b, flow.start_time, flow.end_time,
                                  flow.a_to_b_packets, flow.a_to_b_bytes, flow.b_to_a_packets, flow.b_to_a_bytes,
                                  flow.direction(ips)))
                    for flow in analysis.flows.values()
                ]
                raw_size = raw_file.stat().st_size
                phases["prepare"] = time.monotonic() - started
                with self._publication(stage, capture_id, flow_rows, phases, storage) as publication:
                    connection, policy, allocation = publication
                    started = time.monotonic()
                    connection.executemany(
                        "INSERT INTO traffic_buckets VALUES (?,?,?,?,?)",
                        ((capture_id, second, direction, *counts) for (second, direction), counts in analysis.buckets.items()),
                    )
                    connection.execute(
                        "UPDATE captures SET status='completed',completed_at=?,start_time=?,end_time=?,"
                        "total_packet_count=?,analyzed_packet_count=?,total_byte_count=?,analyzed_byte_count=?,"
                        "flow_count=?,processed_packets=?,packet_index_status='ready',metadata_available=1,tool_statistics=?,"
                        "unknown_packet_count=?,unknown_byte_count=? WHERE id=?",
                        (time.time(), analysis.start_time, analysis.end_time, analysis.total_packets,
                         analysis.analyzed_packets, analysis.total_bytes, analysis.analyzed_bytes,
                         len(analysis.flows), analysis.total_packets, statistics,
                         analysis.total_packets - analysis.directed_packets,
                         analysis.total_bytes - analysis.directed_bytes, capture_id),
                    )
                    evaluate_capture(connection, capture_id)
                    save_insights(connection, capture_id, insights)
                    publish_rollups(connection, capture_id)
                    store_features(connection, capture_id, feature_payload)
                    protect_alerts(connection, capture_id, policy.full_hours if policy else 24)
                    run_id = publish_segment(connection, capture_id)
                    if storage:
                        storage.register_asset(connection, capture_id, size=raw_size, policy=policy)
                    if detector:
                        protect_new_capture(connection, capture_id, policy.full_hours)
                        detector.enqueue(connection, capture_id)
                    phases["aggregate"] += time.monotonic() - started
                    if policy:
                        confirm_publication(connection, policy.metadata_quota_bytes, phases)
                    started = time.monotonic()
                    connection.commit()
                    phases["commit"] = time.monotonic() - started
                if storage:
                    storage.performance.count("publication", "commits")
                    if run_id and allocation.growth is not None:
                        storage.observe_growth(run_id, allocation.growth)
                if detector:
                    detector.wake.set()
                return analysis.total_packets, analysis.total_bytes
        except Exception as error:
            if summarized and isinstance(error, sqlite3.OperationalError) and busy(error):
                # Replay the ledger-owned source after the writer is available.
                raise
            if isinstance(error, AnalysisError):
                code, message = error.code, str(error)
            else:
                logger.exception("Import failed: %s", capture_id)
                code, message = "ANALYSIS_FAILED", "导入失败，请检查文件或查看服务日志"
            with self.database.connect() as connection:
                if storage:
                    storage.register_asset(connection, capture_id)
                connection.execute(
                    "UPDATE captures SET status='failed',packet_index_status='unavailable',error_code=?,error_message=? WHERE id=?",
                    (code, message, capture_id),
                )
                segment = connection.execute(
                    "UPDATE monitor_segments SET status='failed',error=? WHERE capture_id=? RETURNING monitor_id",
                    (message, capture_id),
                ).fetchone()
                if segment:
                    connection.execute(
                        """UPDATE monitor_jobs SET failed_segments=failed_segments+1,
                            metadata_required_bytes=MAX(metadata_required_bytes,?) WHERE id=?""",
                        (error.growth if isinstance(error, MetadataPressure) else 0, segment[0]),
                    )
            return 0, 0


def maintain_storage(settings: Settings, database: Database, reserve_bytes: int = 0):
    if hasattr(database, "storage"):
        return database.storage.maintain(reserve_bytes)
    with database.storage_lock:
        from ..storage.removal import recover_removals

        recover_removals(settings, database)
        return _maintain_storage(settings, database, reserve_bytes)


def _maintain_storage(settings: Settings, database: Database, reserve_bytes: int = 0):
    """Expire raw files, then evict oldest finished raw files if the quota needs space."""
    if reserve_bytes > settings.raw_quota_bytes:
        return False
    now = time.time()
    with database.connect() as connection:
        rows = connection.execute(
            "SELECT id, raw_path, created_at FROM captures WHERE raw_path IS NOT NULL "
            "AND status IN ('completed','failed') AND id NOT IN (SELECT capture_id FROM capture_removals WHERE state='pending') ORDER BY created_at, id"
        ).fetchall()
        active = connection.execute("SELECT c.raw_path, c.file_size, j.max_bytes, j.status AS job_status FROM captures c "
                                    "LEFT JOIN capture_jobs j ON j.capture_id=c.id AND j.status IN ('queued','capturing') "
                                    "WHERE c.raw_path IS NOT NULL AND c.status IN ('queued','analyzing')").fetchall()
        reserved_paths = {row["raw_path"] for row in active}
        reserved = sum(row["max_bytes"] if row["job_status"] else row["file_size"] for row in active)
        reserved += connection.execute("SELECT COALESCE(SUM(max_bytes),0) FROM capture_jobs WHERE status IN ('queued','capturing') AND capture_id IS NULL").fetchone()[0]
        raw_dir = settings.data_dir / "captures"
        used = reserved + sum(path.stat().st_size for path in raw_dir.iterdir()
                              if path.is_file() and f"captures/{path.name}" not in reserved_paths)
        for row in rows:
            with database.raw_lock:
                if database.raw_readers.get(row["id"]):
                    continue
                path = settings.data_dir / row["raw_path"]
                expired = row["created_at"] < now - settings.raw_retention_days * 86400
                if expired or used + reserve_bytes > settings.raw_quota_bytes or not path.exists():
                    ensure_saved_insights(connection, row["id"])
                    if path.exists():
                        size = path.stat().st_size
                        path.unlink()
                        used -= size
                    delete_packets(connection, row["id"])
                    connection.execute("UPDATE captures SET raw_path=NULL, packet_index_status='unavailable', packet_index_error=NULL WHERE id=?",
                                       (row["id"],))
        return used + reserve_bytes <= settings.raw_quota_bytes
