import logging
import json
import time
from concurrent.futures import ThreadPoolExecutor
from uuid import UUID

from .config import Settings
from .core.analyzer import AnalysisError, analyze_capture
from .db import Database
from .packet_index import PacketStage
from .alerts import evaluate_capture
from .insights import save_insights, ensure_saved_insights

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
        self.executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="pcap-import")

    def submit(self, capture_id: str, raw_path: str, local_ips: list[str]):
        return self.executor.submit(self.analyze_saved, capture_id, raw_path, local_ips)

    def close(self):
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
                    with self.database.connect() as connection:
                        existing = connection.execute("SELECT * FROM flows WHERE capture_id=?", (capture_id,)).fetchall()
                        flow_map = {(flow["protocol"], (flow["a_ip"], flow["a_port"]), (flow["b_ip"], flow["b_port"])): flow["id"]
                                    for flow in existing}
                        mapping = [(flow.index, flow_map[key]) for key, flow in analysis.flows.items()]
                        connection.execute("DELETE FROM packets WHERE capture_id=?", (capture_id,))
                        stage.publish(connection, capture_id, mapping)
                        save_insights(connection, capture_id)
                        connection.execute("UPDATE captures SET packet_index_status='ready', packet_index_error=NULL WHERE id=?",
                                           (capture_id,))
            except Exception as error:
                logger.exception("Packet index backfill failed: %s", capture_id)
                with self.database.connect() as connection:
                    connection.execute("UPDATE captures SET packet_index_status='failed', packet_index_error=? WHERE id=?",
                                       (str(error) if isinstance(error, AnalysisError) else "逐包索引建立失败，请检查原始文件后重启服务或重新导入", capture_id))

    def analyze_saved(self, capture_id: str, raw_path: str, local_ips: list[str]):
        try:
            with self.database.connect() as connection:
                current=connection.execute('SELECT status FROM captures WHERE id=?',(capture_id,)).fetchone()
                if not current or current['status']=='completed':return
                connection.execute("UPDATE captures SET status='analyzing' WHERE id=?", (capture_id,))

            def progress(count: int):
                with self.database.connect() as connection:
                    connection.execute("UPDATE captures SET processed_packets=? WHERE id=?", (count, capture_id))

            with PacketStage(self.settings.data_dir) as stage:
                analysis = analyze_capture(self.settings.data_dir / raw_path, self.settings.tshark_path,
                                           set(local_ips), self.settings.analysis_timeout_seconds, progress,
                                           packet_sink=stage.append)
                stage.finish()
                if hasattr(self.database,'storage'):
                    self.database.storage.expire_metadata(stage.path.stat().st_size*2)
                from .pcap import interface_statistics
                statistics=interface_statistics(self.settings.data_dir/raw_path)
                # Flows, packet index, time buckets and success are committed together.
                with self.database.storage_lock,self.database.connect() as connection:
                    flow_ids = []
                    for flow in analysis.flows.values():
                        cursor = connection.execute(
                            "INSERT INTO flows (capture_id, protocol, a_ip, a_port, b_ip, b_port, start_time, end_time, "
                            "a_to_b_packets, a_to_b_bytes, b_to_a_packets, b_to_a_bytes, direction) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                            (capture_id, flow.protocol, *flow.a, *flow.b, flow.start_time, flow.end_time,
                             flow.a_to_b_packets, flow.a_to_b_bytes, flow.b_to_a_packets, flow.b_to_a_bytes,
                             flow.direction(set(local_ips))))
                        flow_ids.append((flow.index, cursor.lastrowid))
                    stage.publish(connection, capture_id, flow_ids)
                    if hasattr(self.database,'storage'):self.database.storage.check_metadata(connection)
                    connection.executemany(
                        "INSERT INTO traffic_buckets VALUES (?,?,?,?,?)",
                        ((capture_id, second, direction, *counts) for (second, direction), counts in analysis.buckets.items()))
                    connection.execute(
                        "UPDATE captures SET status='completed', completed_at=?, start_time=?, end_time=?, "
                        "total_packet_count=?, analyzed_packet_count=?, total_byte_count=?, analyzed_byte_count=?, "
                        "flow_count=?, processed_packets=?, packet_index_status='ready' WHERE id=?",
                        (time.time(), analysis.start_time, analysis.end_time, analysis.total_packets,
                         analysis.analyzed_packets, analysis.total_bytes, analysis.analyzed_bytes,
                         len(analysis.flows), analysis.total_packets, capture_id))
                    evaluate_capture(connection, capture_id)
                    save_insights(connection, capture_id)
                    from .storage import publish_rollups,protect_alerts
                    publish_rollups(connection,capture_id)
                    protect_alerts(connection,capture_id,self.database.storage.policy().full_hours if hasattr(self.database,'storage') else 24)
                    connection.execute('UPDATE captures SET metadata_available=1,tool_statistics=? WHERE id=?',(json.dumps({'source':'pcapng_isb','interfaces':statistics,'available':bool(statistics),'estimated':False}),capture_id))
                    from .monitor import publish_segment
                    publish_segment(connection,capture_id)
                    if hasattr(self.database,'storage'):self.database.storage.register_asset(connection,capture_id)
        except Exception as error:
            if isinstance(error, AnalysisError):
                code, message = error.code, str(error)
            else:
                logger.exception("Import failed: %s", capture_id)
                code, message = "ANALYSIS_FAILED", "导入失败，请检查文件或查看服务日志"
            with self.database.connect() as connection:
                connection.execute("UPDATE captures SET status='failed', packet_index_status='unavailable', error_code=?, error_message=? WHERE id=?",
                                   (code, message, capture_id))


def maintain_storage(settings: Settings, database: Database, reserve_bytes: int = 0):
    with database.storage_lock:
        from .removal import recover_removals
        recover_removals(settings, database)
        if hasattr(database,'storage'):
            return database.storage.maintain(reserve_bytes)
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
                    connection.execute("DELETE FROM packets WHERE capture_id=?", (row["id"],))
                    connection.execute("UPDATE captures SET raw_path=NULL, packet_index_status='unavailable', packet_index_error=NULL WHERE id=?",
                                       (row["id"],))
        return used + reserve_bytes <= settings.raw_quota_bytes
