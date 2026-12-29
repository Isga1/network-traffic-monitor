"""Indexes, revision triggers and the raw file ledger, installed after column upgrades."""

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


def install_indexes(connection):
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
