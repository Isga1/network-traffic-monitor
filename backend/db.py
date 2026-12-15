import sqlite3
import threading
import time
from contextlib import ExitStack, contextmanager
from pathlib import Path

from .compact import VERSION as COMPACT_VERSION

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
CREATE TABLE IF NOT EXISTS import_requests (
    id TEXT PRIMARY KEY,
    fingerprint TEXT NOT NULL,
    capture_id TEXT REFERENCES captures(id) ON DELETE SET NULL
);
CREATE TABLE IF NOT EXISTS packet_coloring (
    id INTEGER PRIMARY KEY CHECK (id=1),
    configuration TEXT NOT NULL,
    revision INTEGER NOT NULL
);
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
CREATE TABLE IF NOT EXISTS storage_l2_ledger (
    id INTEGER PRIMARY KEY CHECK(id=1),
    used_bytes INTEGER CHECK(used_bytes>=0),
    schema_version INTEGER NOT NULL,
    revision INTEGER NOT NULL DEFAULT 0,
    aggregate_revision INTEGER NOT NULL DEFAULT 0,
    measured_at REAL,
    exact INTEGER NOT NULL CHECK(exact IN (0,1))
);
CREATE TABLE IF NOT EXISTS storage_maintenance_tasks (
    id TEXT PRIMARY KEY,
    state TEXT NOT NULL CHECK(state IN ('queued','running','completed','failed','interrupted')),
    phase TEXT NOT NULL,
    created_at REAL NOT NULL, started_at REAL, finished_at REAL,
    capacity_safe INTEGER, error TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS storage_maintenance_active ON storage_maintenance_tasks((1))
    WHERE state IN ('queued','running');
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
CREATE TABLE IF NOT EXISTS monitor_summary_samples (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    segment_id TEXT NOT NULL UNIQUE REFERENCES monitor_segments(id) ON DELETE CASCADE,
    monitor_id TEXT NOT NULL REFERENCES monitor_jobs(id) ON DELETE CASCADE,
    recorded_at REAL NOT NULL,
    payload TEXT NOT NULL CHECK(length(CAST(payload AS BLOB))<=16384)
);
CREATE INDEX IF NOT EXISTS monitor_summary_recent ON monitor_summary_samples(monitor_id,id DESC);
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
CREATE TABLE IF NOT EXISTS address_book (
    node_scope TEXT NOT NULL, address TEXT NOT NULL, note TEXT NOT NULL,
    labels TEXT NOT NULL, trust TEXT NOT NULL CHECK(trust IN ('neutral','trusted','watch')),
    updated_at REAL NOT NULL, PRIMARY KEY(node_scope,address)
);
CREATE TRIGGER IF NOT EXISTS address_book_node_deleted AFTER DELETE ON nodes
BEGIN DELETE FROM address_book WHERE node_scope=OLD.id; END;
CREATE TABLE IF NOT EXISTS detection_rules (
    id TEXT PRIMARY KEY, name TEXT NOT NULL, metric TEXT NOT NULL, threshold INTEGER NOT NULL,
    window_seconds INTEGER NOT NULL, severity TEXT NOT NULL, enabled INTEGER NOT NULL,
    revision INTEGER NOT NULL, updated_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS detection_rules_enabled ON detection_rules(id) WHERE enabled=1;
CREATE TABLE IF NOT EXISTS detection_capture_runs (
    run_id TEXT PRIMARY KEY REFERENCES monitor_capture_runs(id) ON DELETE CASCADE,
    unfiltered INTEGER NOT NULL CHECK(unfiltered IN (0,1))
);
CREATE TABLE IF NOT EXISTS detection_features (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    capture_id TEXT NOT NULL UNIQUE REFERENCES captures(id) ON DELETE CASCADE,
    created_at REAL NOT NULL, payload BLOB NOT NULL CHECK(length(payload)<=65536)
);
CREATE TABLE IF NOT EXISTS detection_policy_states (
    scope_id TEXT NOT NULL, kind TEXT NOT NULL, rule_id TEXT NOT NULL, revision INTEGER NOT NULL,
    subject TEXT NOT NULL, state TEXT NOT NULL, touched REAL NOT NULL,
    PRIMARY KEY(scope_id,kind,rule_id,revision,subject)
);
CREATE INDEX IF NOT EXISTS detection_state_touched ON detection_policy_states(touched);
CREATE TABLE IF NOT EXISTS detection_evaluations (
    scope_id TEXT NOT NULL, kind TEXT NOT NULL, start_at REAL NOT NULL, end_at REAL NOT NULL,
    result TEXT NOT NULL, updated_at REAL NOT NULL, PRIMARY KEY(scope_id,kind)
);
CREATE TABLE IF NOT EXISTS detection_queue (
    capture_id TEXT PRIMARY KEY REFERENCES captures(id) ON DELETE CASCADE,
    due_at REAL NOT NULL, attempts INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS detection_queue_due ON detection_queue(due_at,capture_id);
CREATE TABLE IF NOT EXISTS detection_runtime (
    id INTEGER PRIMARY KEY CHECK(id=1), skipped INTEGER NOT NULL DEFAULT 0,
    failed INTEGER NOT NULL DEFAULT 0
);
INSERT OR IGNORE INTO detection_runtime(id) VALUES (1);
CREATE TABLE IF NOT EXISTS detection_events (
    id TEXT PRIMARY KEY, scope_id TEXT NOT NULL, kind TEXT NOT NULL,
    rule_id TEXT NOT NULL, rule_name TEXT NOT NULL, rule_revision INTEGER NOT NULL, metric TEXT NOT NULL,
    threshold INTEGER NOT NULL, severity TEXT NOT NULL, source_ip TEXT NOT NULL, peer_ip TEXT, port INTEGER,
    period_end INTEGER NOT NULL, started_at INTEGER NOT NULL, ended_at INTEGER NOT NULL,
    peak INTEGER NOT NULL, matched_windows INTEGER NOT NULL, partial INTEGER NOT NULL,
    first_seen_at REAL NOT NULL, protected_until REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS detection_events_scope_end ON detection_events(scope_id,kind,ended_at);
CREATE INDEX IF NOT EXISTS detection_events_age ON detection_events(first_seen_at,id);
CREATE TABLE IF NOT EXISTS detection_hits (
    event_id TEXT NOT NULL REFERENCES detection_events(id) ON DELETE CASCADE,
    window_start INTEGER NOT NULL, observed INTEGER NOT NULL, partial INTEGER NOT NULL,
    PRIMARY KEY(event_id,window_start)
);
CREATE TRIGGER IF NOT EXISTS detection_policy_remove_capture AFTER DELETE ON captures
BEGIN
    DELETE FROM detection_policy_states WHERE kind='capture' AND scope_id=OLD.id;
    DELETE FROM detection_evaluations WHERE kind='capture' AND scope_id=OLD.id;
END;
CREATE TRIGGER IF NOT EXISTS detection_policy_remove_monitor AFTER DELETE ON monitor_jobs
BEGIN
    DELETE FROM detection_policy_states WHERE kind='monitor' AND scope_id=OLD.id;
    DELETE FROM detection_evaluations WHERE kind='monitor' AND scope_id=OLD.id;
END;
CREATE TRIGGER IF NOT EXISTS detection_remove_capture AFTER DELETE ON captures
BEGIN DELETE FROM detection_events WHERE kind='capture' AND scope_id=OLD.id; END;
CREATE TRIGGER IF NOT EXISTS detection_remove_monitor AFTER DELETE ON monitor_jobs
BEGIN DELETE FROM detection_events WHERE kind='monitor' AND scope_id=OLD.id; END;
"""

STORAGE_INDEXES = """
CREATE TABLE IF NOT EXISTS storage_ledger (
    id INTEGER PRIMARY KEY CHECK(id=1), assets INTEGER NOT NULL,
    reservations INTEGER NOT NULL, revision INTEGER NOT NULL DEFAULT 0,
    untracked INTEGER NOT NULL DEFAULT 0
);
INSERT OR IGNORE INTO storage_ledger(id,assets,reservations)
SELECT 1, (SELECT COALESCE(SUM(size),0) FROM storage_assets),
          (SELECT COALESCE(SUM(bytes),0) FROM storage_reservations)
WHERE NOT EXISTS(SELECT 1 FROM storage_ledger WHERE id=1);
CREATE INDEX IF NOT EXISTS storage_assets_expiry ON storage_assets(expires_at);
CREATE INDEX IF NOT EXISTS storage_assets_age ON storage_assets(created_at,layer,id);
CREATE INDEX IF NOT EXISTS storage_assets_compression ON storage_assets(created_at)
    WHERE layer='L0' AND encoding='plain';
CREATE INDEX IF NOT EXISTS storage_operations_pending ON storage_operations(capture_id)
    WHERE state!='completed';
CREATE INDEX IF NOT EXISTS storage_events_age ON storage_events(created_at);
CREATE INDEX IF NOT EXISTS storage_events_reason ON storage_events(reason,capture_id);
CREATE INDEX IF NOT EXISTS capture_removals_pending ON capture_removals(capture_id) WHERE state='pending';
CREATE INDEX IF NOT EXISTS captures_unpublished_raw ON captures(raw_path)
    WHERE status IN ('queued','analyzing') AND raw_path IS NOT NULL;
CREATE INDEX IF NOT EXISTS captures_retire_packets ON captures(COALESCE(completed_at,created_at),id)
    WHERE status='completed' AND metadata_available=1 AND packet_index_status!='indexing' AND packet_index_status!='unavailable';
CREATE INDEX IF NOT EXISTS captures_retire_flows ON captures(COALESCE(completed_at,created_at),id)
    WHERE status='completed' AND metadata_available=1 AND packet_index_status='unavailable';
CREATE INDEX IF NOT EXISTS capture_jobs_active_raw ON capture_jobs(capture_id)
    WHERE status IN ('queued','capturing');
CREATE INDEX IF NOT EXISTS captures_retention_metadata ON captures(COALESCE(completed_at,created_at),id)
    WHERE status='completed' AND metadata_available=1;
CREATE INDEX IF NOT EXISTS monitor_segments_pending ON monitor_segments(monitor_id,sequence)
    WHERE status IN ('transferring','queued','analyzing');
CREATE INDEX IF NOT EXISTS monitor_segments_capture ON monitor_segments(capture_id);
CREATE INDEX IF NOT EXISTS monitor_segments_run_writing ON monitor_segments(capture_run_id) WHERE status='writing';
CREATE INDEX IF NOT EXISTS monitor_run_pending ON monitor_segments(capture_run_id)
    WHERE status IN ('writing','transferring','queued','analyzing');
CREATE INDEX IF NOT EXISTS monitor_events_recent ON monitor_events(monitor_id,id DESC);
CREATE INDEX IF NOT EXISTS alerts_retention ON alerts(created_at,id);
CREATE INDEX IF NOT EXISTS alerts_windows ON alerts(window_start,window_end);
CREATE INDEX IF NOT EXISTS captures_missing_protection ON captures(protected_until) WHERE raw_path IS NULL;
CREATE INDEX IF NOT EXISTS captures_protected ON captures(protected_until,id) WHERE protected_until>0;
CREATE INDEX IF NOT EXISTS monitor_segments_closed ON monitor_segments(monitor_id,closed_at);
CREATE INDEX IF NOT EXISTS monitor_segments_coverage_end ON monitor_segments(monitor_id,coverage_end)
    WHERE coverage_end IS NOT NULL;
CREATE INDEX IF NOT EXISTS monitor_segments_open_coverage ON monitor_segments(monitor_id,coverage_start)
    WHERE coverage_end IS NULL AND coverage_start IS NOT NULL;
CREATE INDEX IF NOT EXISTS monitor_segments_legacy_coverage ON monitor_segments(monitor_id,start_time,end_time)
    WHERE coverage_start IS NULL;
CREATE INDEX IF NOT EXISTS monitor_detection_range ON monitor_segments(monitor_id,COALESCE(coverage_start,start_time))
    WHERE status='completed';
CREATE INDEX IF NOT EXISTS monitor_segments_scope_end
    ON monitor_segments(monitor_id,COALESCE(coverage_end,end_time,closed_at)) WHERE status='completed';
CREATE INDEX IF NOT EXISTS captures_monitor_packet_end
    ON captures(monitor_id,end_time) WHERE status='completed' AND metadata_available=1;
CREATE TRIGGER IF NOT EXISTS monitor_segment_revision AFTER UPDATE OF status,coverage_start,coverage_end,coverage_source,capture_id ON monitor_segments
WHEN OLD.status IS NOT NEW.status OR OLD.coverage_start IS NOT NEW.coverage_start OR
     OLD.coverage_end IS NOT NEW.coverage_end OR OLD.coverage_source IS NOT NEW.coverage_source OR
     OLD.capture_id IS NOT NEW.capture_id
BEGIN UPDATE monitor_jobs SET data_version=data_version+1 WHERE id=NEW.monitor_id; END;
CREATE TRIGGER IF NOT EXISTS monitor_segment_insert_revision AFTER INSERT ON monitor_segments
BEGIN UPDATE monitor_jobs SET data_version=data_version+1 WHERE id=NEW.monitor_id; END;
CREATE TRIGGER IF NOT EXISTS monitor_capture_revision AFTER UPDATE OF raw_path,raw_layer,raw_snaplen,metadata_available,packet_index_status,alert_count ON captures
WHEN NEW.monitor_id IS NOT NULL AND NEW.status='completed' AND
    ((OLD.raw_path IS NULL) != (NEW.raw_path IS NULL) OR OLD.raw_layer IS NOT NEW.raw_layer OR
     OLD.raw_snaplen IS NOT NEW.raw_snaplen OR OLD.metadata_available IS NOT NEW.metadata_available OR
     OLD.packet_index_status IS NOT NEW.packet_index_status OR OLD.alert_count IS NOT NEW.alert_count)
BEGIN UPDATE monitor_jobs SET data_version=data_version+1 WHERE id=NEW.monitor_id; END;
CREATE TRIGGER IF NOT EXISTS monitor_status_revision AFTER UPDATE OF status ON monitor_jobs
WHEN OLD.status IS NOT NEW.status
BEGIN UPDATE monitor_jobs SET data_version=data_version+1 WHERE id=NEW.id; END;
CREATE TRIGGER IF NOT EXISTS monitor_statistics_revision AFTER DELETE ON monitor_statistics
BEGIN UPDATE monitor_jobs SET data_version=data_version+1
    WHERE id=(SELECT monitor_id FROM monitor_segments WHERE id=OLD.segment_id); END;
CREATE TRIGGER IF NOT EXISTS monitor_gap_insert_revision AFTER INSERT ON monitor_events WHEN NEW.kind='gap'
BEGIN UPDATE monitor_jobs SET data_version=data_version+1 WHERE id=NEW.monitor_id; END;
CREATE TRIGGER IF NOT EXISTS monitor_gap_update_revision AFTER UPDATE OF ended_at ON monitor_events
WHEN NEW.kind='gap' AND NEW.ended_at IS NOT OLD.ended_at
BEGIN UPDATE monitor_jobs SET data_version=data_version+1 WHERE id=NEW.monitor_id; END;
"""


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

    def _open(self, *, shared=False):
        from .query_order import ip_key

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
        from .http_utils import APIError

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

    def initialize(self, *, new_schema=14):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        from .storage_capacity import install_accounting, migration_baseline

        # Keep the optional header descriptor open until SQLite releases its
        # own locks. Closing another descriptor early can drop POSIX file locks.
        with ExitStack() as resources, self.connect() as connection:
            version = connection.execute("PRAGMA user_version").fetchone()[0]
            handoff = None
            if version == COMPACT_VERSION and connection.execute("PRAGMA journal_mode").fetchone()[0] == "delete":
                handoff = migration_baseline(connection, resources.enter_context(self.path.open("rb")))
            if handoff is None:
                connection.execute("PRAGMA journal_mode = WAL")
            # Publish the schema version only after idempotent column additions
            # and statistic markers have completed, so an interrupted upgrade
            # can safely run the backfill again.
            self.compact = version == COMPACT_VERSION
            if version > COMPACT_VERSION:
                raise RuntimeError("unsupported newer database schema")
            new_compact = (new_schema == COMPACT_VERSION and version == 0 and not connection.execute(
                "SELECT 1 FROM sqlite_schema WHERE type='table' AND name NOT LIKE 'sqlite_%'"
            ).fetchone())
            if self.compact or new_compact:
                start = SCHEMA.index("CREATE TABLE IF NOT EXISTS packets (")
                end = SCHEMA.index("CREATE TABLE IF NOT EXISTS capture_jobs (", start)
                base = SCHEMA[:start] + SCHEMA[end:]
                if new_compact:
                    from .compact import create
                    connection.executescript("BEGIN IMMEDIATE;\n" + base)
                    create(connection)
                    connection.execute(f"PRAGMA user_version={COMPACT_VERSION}")
                    connection.commit()
                    self.compact = True
                    version = COMPACT_VERSION
                else:
                    connection.executescript(base)
            else:
                connection.executescript(SCHEMA)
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
                    "agent_build": "TEXT",
                    "installation_status": "TEXT",
                },
                "enrollment_tokens": {"transport": "TEXT NOT NULL DEFAULT 'http'", "local_only": "INTEGER NOT NULL DEFAULT 0"},
                "detection_rules": {"policy": "TEXT", "preset": "TEXT"},
                "detection_events": {"policy_snapshot": "TEXT", "observation": "TEXT", "lifecycle": "TEXT",
                                     "recovered_at": "REAL", "suppressed_windows": "INTEGER NOT NULL DEFAULT 0"},
                "capture_jobs": {"local_ip_status": "TEXT"},
                "monitor_jobs": {
                    "local_ip_status": "TEXT",
                    "direction_packet_count": "INTEGER NOT NULL DEFAULT 0",
                    "direction_byte_count": "INTEGER NOT NULL DEFAULT 0",
                    "unknown_packet_count": "INTEGER NOT NULL DEFAULT 0",
                    "unknown_byte_count": "INTEGER NOT NULL DEFAULT 0",
                    "recovery_policy": "TEXT NOT NULL DEFAULT '{}'",
                    "resume_attempts": "INTEGER NOT NULL DEFAULT 0",
                    "next_resume_at": "REAL",
                    "healthy_checks": "INTEGER NOT NULL DEFAULT 0",
                    "metadata_required_bytes": "INTEGER NOT NULL DEFAULT 0",
                    "recovery_blocker": "TEXT",
                    "recovery_metadata_target": "INTEGER",
                    "epoch_started_at": "REAL",
                    "adaptive_summary": "INTEGER NOT NULL DEFAULT 0",
                    "analysis_mode": "TEXT NOT NULL DEFAULT 'detail'",
                    "analysis_reason": "TEXT",
                    "data_version": "INTEGER NOT NULL DEFAULT 0",
                    "lost_segments": "INTEGER NOT NULL DEFAULT 0",
                    "failed_segments": "INTEGER NOT NULL DEFAULT 0",
                    "queue_pauses": "INTEGER NOT NULL DEFAULT 0",
                },
                "monitor_segments": {
                    "local_ips": "TEXT",
                    "local_ip_status": "TEXT",
                    "analysis_mode": "TEXT",
                    "analysis_reason": "TEXT",
                    "capture_run_id": "TEXT REFERENCES monitor_capture_runs(id)",
                    "coverage_start": "REAL",
                    "coverage_end": "REAL",
                    "coverage_source": "TEXT",
                    "retention_mask": "INTEGER NOT NULL DEFAULT 0",
                },
                "captures": {
                    "retention_mask": "INTEGER NOT NULL DEFAULT 0",
                    "packet_index_changed_at": "REAL NOT NULL DEFAULT 0",
                    "local_ip_status": "TEXT",
                    "unknown_packet_count": "INTEGER",
                    "unknown_byte_count": "INTEGER",
                    "local_networks": "TEXT NOT NULL DEFAULT '[]'",
                    "import_mode": "TEXT",
                    "import_reclaim": "INTEGER NOT NULL DEFAULT 0",
                    "analysis_level": "TEXT",
                    "analysis_reason": "TEXT",
                    "analysis_traffic_grain": "INTEGER NOT NULL DEFAULT 1",
                    "analysis_threshold_status": "TEXT",
                    "l2_packet_bytes": "INTEGER",
                    "l2_flow_bytes": "INTEGER",
                },
                "storage_operations": {"snaplen": "INTEGER"},
                "storage_maintenance_tasks": {"request": "TEXT", "result": "TEXT", "cancel_requested": "INTEGER NOT NULL DEFAULT 0"},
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
            connection.execute("""CREATE INDEX IF NOT EXISTS monitor_adaptive_coverage
                                  ON monitor_segments(monitor_id,COALESCE(coverage_start,start_time,closed_at))
                                  WHERE analysis_mode IN ('summary','lite') AND status='completed'""")
            connection.execute("""CREATE INDEX IF NOT EXISTS captures_offline_pressure
                                  ON captures(COALESCE(completed_at,created_at),id)
                                  WHERE status='completed' AND metadata_available=1
                                    AND import_mode IS NOT NULL AND import_reclaim=0""")
            connection.executescript(STORAGE_INDEXES)
            connection.execute("""
                CREATE TRIGGER IF NOT EXISTS captures_packet_index_changed
                AFTER UPDATE OF packet_index_status ON captures
                WHEN old.packet_index_status IS NOT new.packet_index_status
                BEGIN
                    UPDATE captures SET packet_index_changed_at=(julianday('now')-2440587.5)*86400.0
                    WHERE id=new.id;
                END
            """)
            for table, total, column in (
                ("storage_assets", "assets", "size"),
                ("storage_reservations", "reservations", "bytes"),
            ):
                for action, delta in (
                    ("INSERT", f"NEW.{column}"),
                    ("DELETE", f"-OLD.{column}"),
                    ("UPDATE", f"NEW.{column}-OLD.{column}"),
                ):
                    connection.execute(f"""
                        CREATE TRIGGER IF NOT EXISTS {table}_ledger_{action.lower()}
                        AFTER {action} ON {table}
                        BEGIN
                            UPDATE storage_ledger SET {total}={total}+({delta}),
                                revision=revision+1 WHERE id=1;
                        END
                    """)
            for bit in (1, 2, 4):
                connection.execute(f"""
                    CREATE INDEX IF NOT EXISTS captures_retention_{bit}
                    ON captures(COALESCE(completed_at,created_at),id)
                    WHERE status='completed' AND (retention_mask & {bit})=0
                """)
                connection.execute(f"""
                    CREATE INDEX IF NOT EXISTS monitor_segments_retention_{bit}
                    ON monitor_segments(closed_at,id) WHERE (retention_mask & {bit})=0
                """)
            # The flow FK cascade looks up packets by flow_id alone. Put that
            # column first in the existing index and reuse pages from its old
            # layout. Keep the index and version change atomic on upgrade.
            connection.execute("SAVEPOINT packet_flow_index")
            connection.execute("DROP INDEX IF EXISTS packets_capture_flow")
            if not self.compact:
                connection.execute("CREATE INDEX IF NOT EXISTS packets_flow_capture ON packets(flow_id,capture_id,packet_id)")
            install_accounting(connection, handoff=handoff)
            if not self.compact:
                connection.execute("PRAGMA user_version = 14")
            connection.execute("RELEASE packet_flow_index")
            if handoff is not None:
                connection.commit()
                connection.execute("PRAGMA journal_mode = WAL")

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
