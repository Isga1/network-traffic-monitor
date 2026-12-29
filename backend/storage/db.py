import sqlite3
import threading
import time
from contextlib import contextmanager
from pathlib import Path

from .migrations import COMPACT_VERSION, DEFAULT_VERSION, SCHEMA, STORAGE_INDEXES, migrate

# Keep the original schema imports available to existing tools.
__all__ = ["Database", "SCHEMA", "STORAGE_INDEXES", "COMPACT_VERSION"]


class Database:
    def __init__(self, path: Path):
        self.path = path
        self.compact = False
        self.writer = None
        # Capacity changes acquire storage_lock before raw_lock, then SQLite.
        # Publication through SQLite alone never takes either process lock.
        self.raw_lock = threading.RLock()
        self.storage_lock = threading.RLock()
        self.capture_lock = threading.Lock()
        self.raw_readers: dict[str, int] = {}

    @contextmanager
    def file_lease(self, capture_id: str):
        with self.raw_lock:
            with self.connect() as connection:
                pending = connection.execute(
                    "SELECT 1 FROM capture_removals WHERE capture_id=? AND state='pending'",
                    (capture_id,),
                ).fetchone()
            if pending:
                from ..http_utils import APIError

                raise APIError(
                    409, "CAPTURE_REMOVAL_PENDING", "该批次正在清理，完成后可重试查询"
                )
            self.raw_readers[capture_id] = self.raw_readers.get(capture_id, 0) + 1
        try:
            yield
        finally:
            with self.raw_lock:
                count = self.raw_readers[capture_id] - 1
                if count:
                    self.raw_readers[capture_id] = count
                else:
                    del self.raw_readers[capture_id]

    def _open(self, *, shared=False):
        from ..query_order import ip_key

        connection = sqlite3.connect(self.path, timeout=30, check_same_thread=not shared)
        connection.row_factory = sqlite3.Row
        connection.create_function("ip_key", 1, ip_key, deterministic=True)
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA recursive_triggers = ON")
        return connection

    def start_writer(self):
        from .sqlite_writer import Writer

        self.writer = Writer(self._open(shared=True))

    @contextmanager
    def connect(self, *, reader=False, write_timeout=None):
        from .sqlite_writer import Session

        connection = self._open()
        try:
            with connection:
                if self.writer is None or reader:
                    yield connection
                else:
                    session = Session(connection, self.writer, write_timeout)
                    try:
                        yield session
                        session.commit()
                    finally:
                        if session.transaction:
                            session.rollback()
        finally:
            connection.close()

    @contextmanager
    def read(self, cancelled=None):
        """One bounded SQLite snapshot for a filtered count and its result page."""
        from ..http_utils import APIError

        deadline = time.monotonic() + 30
        with self.connect(reader=True) as connection:
            def interrupted():
                return (cancelled is not None and cancelled.is_set()) or time.monotonic() >= deadline

            connection.set_progress_handler(interrupted, 5000)
            try:
                connection.execute("BEGIN")
                yield connection
            except sqlite3.OperationalError as error:
                if getattr(error, "sqlite_errorcode", None) == getattr(sqlite3, "SQLITE_INTERRUPT", 9) or str(error) == "interrupted":
                    if cancelled is not None and cancelled.is_set():
                        raise APIError(499, "QUERY_CANCELLED", "查询已取消") from error
                    raise APIError(504, "QUERY_TIMEOUT", "查询超过时限，请缩短时间范围或增加筛选条件") from error
                raise
            finally:
                connection.set_progress_handler(None, 0)

    def initialize(self, *, new_schema=DEFAULT_VERSION):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.compact = migrate(self, new_schema=new_schema)

    def recover_interrupted(self):
        with self.connect() as connection:
            connection.execute(
                "UPDATE monitor_capture_runs SET ended_at=observed_until,status='interrupted' WHERE status='running'"
            )
            connection.execute(
                "UPDATE monitor_segments SET coverage_source='unconfirmed' WHERE coverage_end IS NULL AND capture_run_id IN (SELECT id FROM monitor_capture_runs WHERE status='interrupted')"
            )
            connection.execute("""
                UPDATE captures SET status='completed',completed_at=strftime('%s','now'),
                    analysis_reason='publication_interrupted',analysis_threshold_status=COALESCE(analysis_threshold_status,'unavailable')
                WHERE status='analyzing' AND import_mode IS NOT NULL AND analysis_level IS NOT NULL
            """)
            connection.execute(
                "UPDATE captures SET status='failed', error_code='IMPORT_INTERRUPTED', "
                "error_message='服务重启中断了导入，请重新上传文件' WHERE status IN ('queued','analyzing') AND monitor_id IS NULL"
            )
            connection.execute(
                "UPDATE captures SET packet_index_status='pending', packet_index_error=NULL "
                "WHERE status='completed' AND packet_index_status='indexing'"
            )
            connection.execute(
                "UPDATE captures SET packet_index_status='unavailable' "
                "WHERE metadata_available=0 OR status='failed'"
            )
            connection.execute(
                ("DELETE FROM packet_keys WHERE uuid" if self.compact else "DELETE FROM packets WHERE capture_id")
                + " IN (SELECT id FROM captures WHERE metadata_available=0)"
            )
            connection.execute(
                "UPDATE capture_jobs SET status='failed', end_reason='interrupted', error_code='CAPTURE_INTERRUPTED', "
                "error_message='Agent 重启中断了采集任务，请创建新任务', finished_at=strftime('%s','now') "
                "WHERE status IN ('queued','capturing','analyzing')"
            )
            connection.execute(
                "UPDATE monitor_jobs SET status='interrupted',pause_reason='service_restart',error_code='MONITOR_INTERRUPTED',error_message='服务重启中断采集，可恢复任务；已闭合分段仍可解析' WHERE status IN ('queued','running','stopping')"
            )
            connection.execute(
                "UPDATE captures SET status='queued',packet_index_status='pending',error_code=NULL,error_message=NULL WHERE monitor_id IS NOT NULL AND status IN ('queued','analyzing')"
            )
            connection.execute(
                "UPDATE monitor_segments SET status='queued' WHERE status='analyzing'"
            )
