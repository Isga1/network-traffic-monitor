"""Shared schema. Version 15 substitutes a view for the v14 packets table."""

DEFAULT_VERSION = 14
COMPACT_VERSION = 15

_BASE = """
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
"""

_PACKETS = """CREATE TABLE IF NOT EXISTS packets (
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
"""

_JOBS_AND_STORAGE = """CREATE TABLE IF NOT EXISTS capture_jobs (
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

SCHEMA = _BASE + _PACKETS + _JOBS_AND_STORAGE
COMPACT_SCHEMA = _BASE + _JOBS_AND_STORAGE
