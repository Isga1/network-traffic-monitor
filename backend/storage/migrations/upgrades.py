"""Idempotent column upgrades and version-specific backfills for existing databases."""

from ..publication import publish_rollups


def _upgrade_captures(connection):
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


def _backfill_rollups(connection):
    for row in connection.execute(
        "SELECT id FROM captures WHERE status='completed'"
    ).fetchall():
        publish_rollups(connection, row["id"])
    connection.execute(
        "UPDATE captures SET protected_until=created_at+86400 WHERE alert_count>0"
    )


def _upgrade_tables(connection):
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


def apply_upgrades(connection, version):
    _upgrade_captures(connection)
    if version < 5:
        _backfill_rollups(connection)
    _upgrade_tables(connection)
    if version < 7:
        # Existing nonempty statistics are retained; packet timestamps do
        # not establish capture coverage, especially for empty files.
        connection.execute(
            "INSERT OR IGNORE INTO monitor_statistics SELECT DISTINCT segment_id,interval_seconds FROM monitor_buckets"
        )
