"""Roll up traffic and protect capture files within the caller's transaction."""

import time


def publish_rollups(connection, capture_id):
    for interval in (60, 3600):
        connection.execute(
            "INSERT OR REPLACE INTO traffic_rollups SELECT capture_id,?,(bucket_start / ?) * ?,direction,SUM(packet_count),SUM(byte_count) FROM traffic_buckets WHERE capture_id=? GROUP BY capture_id,(bucket_start / ?),direction",
            (interval, interval, interval, capture_id, interval),
        )


def protect_alerts(connection, capture_id, full_hours=24):
    capture = connection.execute(
        "SELECT * FROM captures WHERE id=?", (capture_id,)
    ).fetchone()
    if not capture:
        return
    windows = connection.execute(
        "SELECT window_start,window_end FROM alerts WHERE capture_id=?",
        (capture_id,),
    ).fetchall()
    lifetime = full_hours * 3600
    for window in windows:
        if capture["monitor_id"]:
            connection.execute(
                "UPDATE captures SET protected_until=MAX(protected_until,created_at+?) WHERE monitor_id=? AND start_time<? AND end_time>=?",
                (
                    lifetime,
                    capture["monitor_id"],
                    window["window_end"] + 30,
                    window["window_start"] - 30,
                ),
            )
        else:
            connection.execute(
                "UPDATE captures SET protected_until=MAX(protected_until,created_at+?) WHERE id=?",
                (lifetime, capture_id),
            )
    if capture["monitor_id"] and capture["start_time"] is not None:
        matched = connection.execute(
            "SELECT 1 FROM alerts a JOIN captures c ON c.id=a.capture_id WHERE c.monitor_id=? AND a.window_start<=? AND a.window_end>? LIMIT 1",
            (
                capture["monitor_id"],
                capture["end_time"] + 30,
                capture["start_time"] - 30,
            ),
        ).fetchone()
        if matched:
            connection.execute(
                "UPDATE captures SET protected_until=MAX(protected_until,created_at+?) WHERE id=?",
                (lifetime, capture_id),
            )
    connection.execute(
        "INSERT INTO storage_events (capture_id,layer,reason,byte_count,message,created_at) SELECT id,'L0','protection_missing',0,?,? FROM captures WHERE protected_until>? AND raw_path IS NULL AND (id=? OR monitor_id=?) AND NOT EXISTS(SELECT 1 FROM storage_events WHERE reason='protection_missing' AND capture_id=captures.id)",
        (
            "异常窗口关联的部分原包已不可用，保护不能恢复此前已丢失的内容",
            time.time(),
            time.time(),
            capture_id,
            capture["monitor_id"],
        ),
    )
