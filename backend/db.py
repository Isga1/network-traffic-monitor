import sqlite3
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
PRAGMA user_version = 1;
"""


class Database:
    def __init__(self, path: Path):
        self.path = path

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

    def recover_interrupted(self):
        with self.connect() as connection:
            connection.execute(
                "UPDATE captures SET status='failed', error_code='IMPORT_INTERRUPTED', "
                "error_message='服务重启中断了导入，请重新上传文件' WHERE status IN ('queued','analyzing')"
            )
