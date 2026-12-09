import logging
import time
from concurrent.futures import ThreadPoolExecutor
from uuid import UUID

from .config import Settings
from .core.analyzer import AnalysisError, analyze_capture
from .db import Database

logger = logging.getLogger(__name__)


def recover_orphan_files(settings: Settings, database: Database):
    """Remove an upload left between saving its UUID file and inserting its task."""
    with database.connect() as connection:
        known = {row[0] for row in connection.execute("SELECT raw_path FROM captures WHERE raw_path IS NOT NULL")}
    for path in (settings.data_dir / "captures").iterdir():
        if path.suffix not in (".pcap", ".pcapng") or f"captures/{path.name}" in known:
            continue
        try:
            UUID(path.stem)
        except ValueError:
            continue
        if path.is_file():
            path.unlink()


class ImportService:
    def __init__(self, settings: Settings, database: Database):
        self.settings, self.database = settings, database
        self.executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="pcap-import")

    def submit(self, capture_id: str, raw_path: str, local_ips: list[str]):
        self.executor.submit(self._run, capture_id, raw_path, local_ips)

    def close(self):
        self.executor.shutdown(wait=True)

    def _run(self, capture_id: str, raw_path: str, local_ips: list[str]):
        try:
            with self.database.connect() as connection:
                connection.execute("UPDATE captures SET status='analyzing' WHERE id=?", (capture_id,))

            def progress(count: int):
                with self.database.connect() as connection:
                    connection.execute("UPDATE captures SET processed_packets=? WHERE id=?", (count, capture_id))

            analysis = analyze_capture(self.settings.data_dir / raw_path, self.settings.tshark_path,
                                       set(local_ips), self.settings.analysis_timeout_seconds, progress)
            # Derived rows and the successful status become visible in one transaction.
            with self.database.connect() as connection:
                connection.executemany(
                    "INSERT INTO flows (capture_id, protocol, a_ip, a_port, b_ip, b_port, start_time, end_time, "
                    "a_to_b_packets, a_to_b_bytes, b_to_a_packets, b_to_a_bytes, direction) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    ((capture_id, flow.protocol, *flow.a, *flow.b, flow.start_time, flow.end_time,
                      flow.a_to_b_packets, flow.a_to_b_bytes, flow.b_to_a_packets, flow.b_to_a_bytes,
                      flow.direction(set(local_ips))) for flow in analysis.flows.values()),
                )
                connection.executemany(
                    "INSERT INTO traffic_buckets VALUES (?,?,?,?,?)",
                    ((capture_id, second, direction, *counts) for (second, direction), counts in analysis.buckets.items()),
                )
                connection.execute(
                    "UPDATE captures SET status='completed', completed_at=?, start_time=?, end_time=?, "
                    "total_packet_count=?, analyzed_packet_count=?, total_byte_count=?, analyzed_byte_count=?, "
                    "flow_count=?, processed_packets=? WHERE id=?",
                    (time.time(), analysis.start_time, analysis.end_time, analysis.total_packets,
                     analysis.analyzed_packets, analysis.total_bytes, analysis.analyzed_bytes,
                     len(analysis.flows), analysis.total_packets, capture_id),
                )
        except Exception as error:
            if isinstance(error, AnalysisError):
                code, message = error.code, str(error)
            else:
                logger.exception("Import failed: %s", capture_id)
                code, message = "ANALYSIS_FAILED", "导入失败，请检查文件或查看服务日志"
            with self.database.connect() as connection:
                connection.execute("UPDATE captures SET status='failed', error_code=?, error_message=? WHERE id=?",
                                   (code, message, capture_id))


def maintain_storage(settings: Settings, database: Database, reserve_bytes: int = 0):
    """Expire raw files, then evict oldest finished raw files if the quota needs space."""
    if reserve_bytes > settings.raw_quota_bytes:
        return False
    now = time.time()
    with database.connect() as connection:
        rows = connection.execute(
            "SELECT id, raw_path, created_at FROM captures WHERE raw_path IS NOT NULL "
            "AND status IN ('completed','failed') ORDER BY created_at, id"
        ).fetchall()
        raw_dir = settings.data_dir / "captures"
        used = sum(path.stat().st_size for path in raw_dir.iterdir() if path.is_file())
        for row in rows:
            path = settings.data_dir / row["raw_path"]
            expired = row["created_at"] < now - settings.raw_retention_days * 86400
            if expired or used + reserve_bytes > settings.raw_quota_bytes or not path.exists():
                if path.exists():
                    size = path.stat().st_size
                    path.unlink()
                    used -= size
                connection.execute("UPDATE captures SET raw_path=NULL WHERE id=?", (row["id"],))
        return used + reserve_bytes <= settings.raw_quota_bytes
