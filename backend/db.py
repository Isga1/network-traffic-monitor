import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS captures (
    id TEXT PRIMARY KEY,
    import_id TEXT NOT NULL UNIQUE,
    filename TEXT NOT NULL,
    source_type TEXT NOT NULL DEFAULT 'import',
    source_label TEXT NOT NULL DEFAULT '',
    interface TEXT,
    local_ips TEXT NOT NULL DEFAULT '[]',
    raw_path TEXT,
    file_size INTEGER NOT NULL,
    created_at REAL NOT NULL,
    completed_at REAL,
    status TEXT NOT NULL CHECK(status IN ('queued','analyzing','completed','failed')),
    error_code TEXT,
    error_message TEXT,
    processed_packets INTEGER NOT NULL DEFAULT 0,
    start_time REAL,
    end_time REAL,
    total_packet_count INTEGER NOT NULL DEFAULT 0,
    analyzed_packet_count INTEGER NOT NULL DEFAULT 0,
    total_byte_count INTEGER NOT NULL DEFAULT 0,
    analyzed_byte_count INTEGER NOT NULL DEFAULT 0,
    flow_count INTEGER NOT NULL DEFAULT 0
    ,packet_index_status TEXT NOT NULL DEFAULT 'pending'
    ,packet_index_error TEXT
    ,alert_count INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS captures_status_created ON captures(status, created_at);
CREATE TABLE IF NOT EXISTS flows (
    id INTEGER PRIMARY KEY,
    capture_id TEXT NOT NULL REFERENCES captures(id) ON DELETE CASCADE,
    protocol TEXT NOT NULL,
    a_ip TEXT NOT NULL,
    a_port INTEGER NOT NULL,
    b_ip TEXT NOT NULL,
    b_port INTEGER NOT NULL,
    start_time REAL NOT NULL,
    end_time REAL NOT NULL,
    a_to_b_packets INTEGER NOT NULL,
    a_to_b_bytes INTEGER NOT NULL,
    b_to_a_packets INTEGER NOT NULL,
    b_to_a_bytes INTEGER NOT NULL,
    direction TEXT NOT NULL,
    UNIQUE(capture_id, protocol, a_ip, a_port, b_ip, b_port)
);
CREATE INDEX IF NOT EXISTS flows_capture_start ON flows(capture_id, start_time);
CREATE TABLE IF NOT EXISTS traffic_buckets (
    capture_id TEXT NOT NULL REFERENCES captures(id) ON DELETE CASCADE,
    bucket_start INTEGER NOT NULL,
    direction TEXT NOT NULL,
    packet_count INTEGER NOT NULL,
    byte_count INTEGER NOT NULL,
    PRIMARY KEY(capture_id, bucket_start, direction)
);
CREATE TABLE IF NOT EXISTS packets (
    capture_id TEXT NOT NULL REFERENCES captures(id) ON DELETE CASCADE,
    packet_id INTEGER NOT NULL,
    time_seconds INTEGER NOT NULL,
    time_nanoseconds INTEGER NOT NULL,
    frame_length INTEGER NOT NULL,
    captured_length INTEGER NOT NULL,
    source TEXT NOT NULL,
    destination TEXT NOT NULL,
    protocol TEXT NOT NULL,
    protocols TEXT NOT NULL,
    info TEXT NOT NULL,
    source_ip TEXT,
    destination_ip TEXT,
    source_port INTEGER,
    destination_port INTEGER,
    transport_protocol TEXT,
    direction TEXT NOT NULL,
    flow_id INTEGER REFERENCES flows(id) ON DELETE CASCADE,
    PRIMARY KEY(capture_id, packet_id)
);
CREATE INDEX IF NOT EXISTS packets_capture_time ON packets(capture_id, time_seconds, time_nanoseconds);
CREATE INDEX IF NOT EXISTS packets_capture_flow ON packets(capture_id, flow_id, packet_id);
CREATE TABLE IF NOT EXISTS capture_jobs (
    id TEXT PRIMARY KEY,
    request_id TEXT NOT NULL UNIQUE,
    parameters TEXT NOT NULL,
    interface TEXT NOT NULL,
    profile TEXT NOT NULL,
    duration_seconds INTEGER NOT NULL,
    max_bytes INTEGER NOT NULL,
    local_ips TEXT NOT NULL,
    source_label TEXT NOT NULL,
    created_at REAL NOT NULL,
    started_at REAL,
    finished_at REAL,
    status TEXT NOT NULL CHECK(status IN ('queued','capturing','analyzing','completed','failed','cancelled')),
    capture_id TEXT REFERENCES captures(id),
    stop_requested INTEGER NOT NULL DEFAULT 0,
    result_deleted INTEGER NOT NULL DEFAULT 0,
    end_reason TEXT,
    error_code TEXT,
    error_message TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS capture_jobs_single_active ON capture_jobs((1)) WHERE status IN ('queued','capturing','analyzing');
CREATE INDEX IF NOT EXISTS capture_jobs_created ON capture_jobs(created_at);
CREATE TABLE IF NOT EXISTS nodes (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    base_url TEXT NOT NULL UNIQUE,
    token TEXT NOT NULL,
    created_at REAL NOT NULL,
    checked_at REAL,
    reachability TEXT NOT NULL DEFAULT 'unknown',
    health_error TEXT,
    health_json TEXT
);
CREATE TABLE IF NOT EXISTS alert_rules (
    id TEXT PRIMARY KEY, name TEXT NOT NULL, metric TEXT NOT NULL, direction TEXT NOT NULL,
    comparison TEXT NOT NULL, threshold REAL NOT NULL, severity TEXT NOT NULL,
    enabled INTEGER NOT NULL, revision INTEGER NOT NULL, created_at REAL NOT NULL, updated_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS alerts (
    id TEXT PRIMARY KEY,
    capture_id TEXT NOT NULL REFERENCES captures(id) ON DELETE CASCADE,
    rule_id TEXT NOT NULL, rule_name TEXT NOT NULL, rule_revision INTEGER NOT NULL,
    metric TEXT NOT NULL, direction TEXT NOT NULL, comparison TEXT NOT NULL,
    threshold REAL NOT NULL, observed_value INTEGER NOT NULL, severity TEXT NOT NULL,
    window_start INTEGER NOT NULL, window_end INTEGER NOT NULL, created_at REAL NOT NULL,
    UNIQUE(capture_id, rule_id, rule_revision, window_start)
);
CREATE INDEX IF NOT EXISTS alerts_capture_time ON alerts(capture_id, window_start);
CREATE TABLE IF NOT EXISTS capture_removals (
    capture_id TEXT PRIMARY KEY, mode TEXT NOT NULL CHECK(mode IN ('raw','batch')),
    state TEXT NOT NULL CHECK(state IN ('pending','completed')), raw_path TEXT,
    error TEXT, created_at REAL NOT NULL, updated_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS capture_insights (
    capture_id TEXT PRIMARY KEY REFERENCES captures(id) ON DELETE CASCADE,
    summary_json TEXT NOT NULL
);
PRAGMA user_version = 4;
"""


class Database:
    def __init__(self, path: Path):
        self.path = path
        self.raw_lock = threading.RLock()
        self.storage_lock = threading.RLock()
        self.raw_readers: dict[str, int] = {}

    @contextmanager
    def file_lease(self, capture_id: str):
        with self.raw_lock:
            with self.connect() as connection:
                pending = connection.execute("SELECT 1 FROM capture_removals WHERE capture_id=? AND state='pending'", (capture_id,)).fetchone()
            if pending:
                from .http_utils import APIError
                raise APIError(409, "CAPTURE_REMOVAL_PENDING", "该批次正在清理，完成后可重试查询")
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

    @contextmanager
    def connect(self):
        connection = sqlite3.connect(self.path, timeout=30)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        try:
            with connection:
                yield connection
        finally:
            connection.close()

    def initialize(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as connection:
            connection.execute("PRAGMA journal_mode = WAL")
            connection.executescript(SCHEMA)
            columns = {row["name"] for row in connection.execute("PRAGMA table_info(captures)")}
            if "packet_index_status" not in columns:
                connection.execute("ALTER TABLE captures ADD COLUMN packet_index_status TEXT NOT NULL DEFAULT 'pending'")
            if "packet_index_error" not in columns:
                connection.execute("ALTER TABLE captures ADD COLUMN packet_index_error TEXT")
            if "alert_count" not in columns:
                connection.execute("ALTER TABLE captures ADD COLUMN alert_count INTEGER NOT NULL DEFAULT 0")
            job_columns = {row["name"] for row in connection.execute("PRAGMA table_info(capture_jobs)")}
            if "result_deleted" not in job_columns:
                connection.execute("ALTER TABLE capture_jobs ADD COLUMN result_deleted INTEGER NOT NULL DEFAULT 0")

    def recover_interrupted(self):
        with self.connect() as connection:
            connection.execute(
                "UPDATE captures SET status='failed', error_code='IMPORT_INTERRUPTED', "
                "error_message='服务重启中断了导入，请重新上传文件' WHERE status IN ('queued','analyzing')"
            )
            connection.execute("UPDATE captures SET packet_index_status='pending', packet_index_error=NULL "
                               "WHERE status='completed' AND packet_index_status='indexing'")
            connection.execute("UPDATE captures SET packet_index_status='unavailable' "
                               "WHERE raw_path IS NULL OR status='failed'")
            connection.execute("DELETE FROM packets WHERE capture_id IN (SELECT id FROM captures WHERE raw_path IS NULL)")
            connection.execute("UPDATE capture_jobs SET status='failed', end_reason='interrupted', error_code='CAPTURE_INTERRUPTED', "
                               "error_message='Agent 重启中断了采集任务，请创建新任务', finished_at=strftime('%s','now') "
                               "WHERE status IN ('queued','capturing','analyzing')")
