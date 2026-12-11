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
CREATE TABLE IF NOT EXISTS storage_policy (
    id INTEGER PRIMARY KEY CHECK(id=1), configuration TEXT NOT NULL, updated_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS storage_assets (
    id TEXT PRIMARY KEY, capture_id TEXT NOT NULL REFERENCES captures(id) ON DELETE CASCADE,
    layer TEXT NOT NULL CHECK(layer IN ('L0','L1')), path TEXT NOT NULL UNIQUE,
    size INTEGER NOT NULL, encoding TEXT NOT NULL, snaplen INTEGER,
    created_at REAL NOT NULL, expires_at REAL NOT NULL, UNIQUE(capture_id,layer)
);
CREATE TABLE IF NOT EXISTS storage_operations (
    id TEXT PRIMARY KEY, capture_id TEXT NOT NULL, asset_id TEXT, kind TEXT NOT NULL,
    source_path TEXT NOT NULL, target_path TEXT, layer TEXT NOT NULL,
    state TEXT NOT NULL, reserve_bytes INTEGER NOT NULL DEFAULT 0,
    error TEXT, created_at REAL NOT NULL, completed_at REAL, reason TEXT
);
CREATE TABLE IF NOT EXISTS storage_reservations (
    id TEXT PRIMARY KEY, owner TEXT NOT NULL, kind TEXT NOT NULL, path_prefix TEXT,
    bytes INTEGER NOT NULL, created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS storage_events (
    id INTEGER PRIMARY KEY, capture_id TEXT, layer TEXT, reason TEXT NOT NULL,
    byte_count INTEGER NOT NULL DEFAULT 0, message TEXT NOT NULL, created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS traffic_rollups (
    capture_id TEXT NOT NULL REFERENCES captures(id) ON DELETE CASCADE,
    interval_seconds INTEGER NOT NULL, bucket_start INTEGER NOT NULL, direction TEXT NOT NULL,
    packet_count INTEGER NOT NULL, byte_count INTEGER NOT NULL,
    PRIMARY KEY(capture_id,interval_seconds,bucket_start,direction)
);
CREATE TABLE IF NOT EXISTS monitor_jobs (
    id TEXT PRIMARY KEY, request_id TEXT NOT NULL UNIQUE, parameters TEXT NOT NULL,
    interface TEXT NOT NULL, profile TEXT NOT NULL, local_ips TEXT NOT NULL, source_label TEXT NOT NULL,
    status TEXT NOT NULL, created_at REAL NOT NULL, started_at REAL, stopped_at REAL,
    pause_reason TEXT, error_code TEXT, error_message TEXT,
    processed_segments INTEGER NOT NULL DEFAULT 0, processed_packets INTEGER NOT NULL DEFAULT 0,
    processed_bytes INTEGER NOT NULL DEFAULT 0, latest_closed_at REAL, latest_analyzed_at REAL,
    tool_statistics TEXT, process_starts INTEGER NOT NULL DEFAULT 0
);
CREATE UNIQUE INDEX IF NOT EXISTS monitor_single_active ON monitor_jobs((1)) WHERE status IN ('queued','running','paused','stopping');
CREATE TABLE IF NOT EXISTS monitor_segments (
    id TEXT PRIMARY KEY, monitor_id TEXT NOT NULL REFERENCES monitor_jobs(id) ON DELETE CASCADE,
    sequence INTEGER NOT NULL, capture_id TEXT REFERENCES captures(id) ON DELETE SET NULL,
    source_path TEXT NOT NULL, status TEXT NOT NULL, closed_at REAL NOT NULL, analyzed_at REAL,
    packet_count INTEGER NOT NULL DEFAULT 0, byte_count INTEGER NOT NULL DEFAULT 0,
    start_time REAL, end_time REAL, error TEXT, UNIQUE(monitor_id,sequence), UNIQUE(monitor_id,source_path)
);
CREATE TABLE IF NOT EXISTS monitor_buckets (
    segment_id TEXT NOT NULL REFERENCES monitor_segments(id) ON DELETE CASCADE,
    monitor_id TEXT NOT NULL REFERENCES monitor_jobs(id) ON DELETE CASCADE,
    interval_seconds INTEGER NOT NULL DEFAULT 1, bucket_start INTEGER NOT NULL,
    direction TEXT NOT NULL, packet_count INTEGER NOT NULL, byte_count INTEGER NOT NULL,
    PRIMARY KEY(segment_id,interval_seconds,bucket_start,direction)
);
CREATE INDEX IF NOT EXISTS monitor_buckets_time ON monitor_buckets(monitor_id,interval_seconds,bucket_start);
CREATE TABLE IF NOT EXISTS monitor_capture_runs (
    id TEXT PRIMARY KEY, monitor_id TEXT NOT NULL REFERENCES monitor_jobs(id) ON DELETE CASCADE,
    started_at REAL, ended_at REAL, observed_until REAL NOT NULL, status TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS monitor_runs_time ON monitor_capture_runs(monitor_id,started_at);
CREATE TABLE IF NOT EXISTS monitor_statistics (
    segment_id TEXT NOT NULL REFERENCES monitor_segments(id) ON DELETE CASCADE,
    interval_seconds INTEGER NOT NULL, PRIMARY KEY(segment_id,interval_seconds)
);
CREATE TABLE IF NOT EXISTS monitor_events (
    id INTEGER PRIMARY KEY, monitor_id TEXT NOT NULL REFERENCES monitor_jobs(id) ON DELETE CASCADE,
    kind TEXT NOT NULL, started_at REAL NOT NULL, ended_at REAL, message TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS enrollment_tokens (
    id TEXT PRIMARY KEY, token_hash TEXT NOT NULL UNIQUE, name TEXT NOT NULL, created_at REAL NOT NULL,
    expires_at REAL NOT NULL, used_at REAL, node_id TEXT REFERENCES nodes(id) ON DELETE SET NULL
);
CREATE TABLE IF NOT EXISTS agent_credentials (
    id INTEGER PRIMARY KEY CHECK(id=1), token TEXT NOT NULL, updated_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS credential_rotations (
    id TEXT PRIMARY KEY, node_id TEXT, token TEXT NOT NULL, state TEXT NOT NULL, created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS panel_admin (id INTEGER PRIMARY KEY CHECK(id=1),password_hash TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS panel_sessions (token_hash TEXT PRIMARY KEY,expires_at REAL NOT NULL);
PRAGMA user_version = 7;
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
                pending = connection.execute(
                    "SELECT 1 FROM capture_removals WHERE capture_id=? AND state='pending'",
                    (capture_id,),
                ).fetchone()
            if pending:
                from .http_utils import APIError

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
            version = connection.execute("PRAGMA user_version").fetchone()[0]
            # Publish the schema version only after idempotent column additions
            # and statistic markers have completed, so an interrupted upgrade
            # can safely run the backfill again.
            connection.executescript(SCHEMA.replace("PRAGMA user_version = 7;", ""))
            columns = {
                row["name"] for row in connection.execute("PRAGMA table_info(captures)")
            }
            if "packet_index_status" not in columns:
                connection.execute(
                    "ALTER TABLE captures ADD COLUMN packet_index_status TEXT NOT NULL DEFAULT 'pending'"
                )
            if "packet_index_error" not in columns:
                connection.execute(
                    "ALTER TABLE captures ADD COLUMN packet_index_error TEXT"
                )
            if "alert_count" not in columns:
                connection.execute(
                    "ALTER TABLE captures ADD COLUMN alert_count INTEGER NOT NULL DEFAULT 0"
                )
            job_columns = {
                row["name"]
                for row in connection.execute("PRAGMA table_info(capture_jobs)")
            }
            if "result_deleted" not in job_columns:
                connection.execute(
                    "ALTER TABLE capture_jobs ADD COLUMN result_deleted INTEGER NOT NULL DEFAULT 0"
                )
            additions = {
                "raw_layer": "TEXT DEFAULT 'L0'",
                "raw_snaplen": "INTEGER",
                "monitor_id": "TEXT",
                "segment_index": "INTEGER",
                "metadata_available": "INTEGER NOT NULL DEFAULT 1",
                "protected_until": "REAL NOT NULL DEFAULT 0",
                "tool_statistics": "TEXT",
            }
            for name, definition in additions.items():
                if name not in columns:
                    connection.execute(
                        f"ALTER TABLE captures ADD COLUMN {name} {definition}"
                    )
            if "metadata_available" not in columns:
                connection.execute(
                    "UPDATE captures SET metadata_available=CASE WHEN status='completed' THEN 1 ELSE 0 END"
                )
            packet_columns = {
                row["name"] for row in connection.execute("PRAGMA table_info(packets)")
            }
            if "tcp_flags" not in packet_columns:
                connection.execute("ALTER TABLE packets ADD COLUMN tcp_flags INTEGER")
            connection.execute(
                "CREATE INDEX IF NOT EXISTS captures_monitor_time ON captures(monitor_id,start_time,end_time)"
            )
            if version < 5:
                from .storage import publish_rollups

                for row in connection.execute(
                    "SELECT id FROM captures WHERE status='completed'"
                ).fetchall():
                    publish_rollups(connection, row["id"])
                connection.execute(
                    "UPDATE captures SET protected_until=created_at+86400 WHERE alert_count>0"
                )
            for table, additions in {
                "nodes": {
                    "transport": "TEXT NOT NULL DEFAULT 'http'",
                    "agent_version": "TEXT",
                    "installation_status": "TEXT",
                },
                "enrollment_tokens": {"transport": "TEXT NOT NULL DEFAULT 'http'"},
                "monitor_jobs": {
                    "recovery_policy": "TEXT NOT NULL DEFAULT '{}'",
                    "resume_attempts": "INTEGER NOT NULL DEFAULT 0",
                    "next_resume_at": "REAL",
                    "healthy_checks": "INTEGER NOT NULL DEFAULT 0",
                    "epoch_started_at": "REAL",
                },
                "monitor_segments": {
                    "capture_run_id": "TEXT REFERENCES monitor_capture_runs(id)",
                    "coverage_start": "REAL",
                    "coverage_end": "REAL",
                    "coverage_source": "TEXT",
                },
            }.items():
                existing = {
                    r["name"] for r in connection.execute(f"PRAGMA table_info({table})")
                }
                for name, definition in additions.items():
                    if name not in existing:
                        connection.execute(
                            f"ALTER TABLE {table} ADD COLUMN {name} {definition}"
                        )
            if version < 7:
                # Existing nonempty statistics are retained; packet timestamps do
                # not establish capture coverage, especially for empty files.
                connection.execute(
                    "INSERT OR IGNORE INTO monitor_statistics SELECT DISTINCT segment_id,interval_seconds FROM monitor_buckets"
                )
            connection.execute("PRAGMA user_version = 7")

    def recover_interrupted(self):
        with self.connect() as connection:
            connection.execute(
                "UPDATE monitor_capture_runs SET ended_at=observed_until,status='interrupted' WHERE status='running'"
            )
            connection.execute(
                "UPDATE monitor_segments SET coverage_source='unconfirmed' WHERE coverage_end IS NULL AND capture_run_id IN (SELECT id FROM monitor_capture_runs WHERE status='interrupted')"
            )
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
                "DELETE FROM packets WHERE capture_id IN (SELECT id FROM captures WHERE metadata_available=0)"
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
            connection.execute("DELETE FROM storage_reservations WHERE kind='ring'")
