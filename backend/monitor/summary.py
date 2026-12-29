"""Publish a bounded summary using the existing monitor and raw-file ledgers."""
import json
import time
from uuid import uuid4

from ..ingest.alerts import evaluate_capture
from ..core.analyzer import AnalysisError, analyze_capture
from ..detection.features import for_capture, store_features
from ..storage.publication import publish_rollups

MAX_KEYS = 48
MAX_SAMPLES = 2048
DIMENSIONS = ("source_ip", "destination_ip", "source_port", "destination_port", "protocol", "tcp_flags")


class SegmentSketch:
    """Counts for admitted keys and an exact overflow counter in each dimension."""
    def __init__(self):
        self.tables = {dimension: {} for dimension in DIMENSIONS}
        self.overflow = {dimension: [0, 0] for dimension in DIMENSIONS}

    def add(self, packet):
        label = packet.protocol if packet.protocol != "UNKNOWN" else (
            packet.transport_protocol or packet.protocols.rsplit(":", 1)[-1] or "UNKNOWN"
        )
        transport = packet.transport_protocol
        pairs = (
            ("source_ip", packet.source_ip),
            ("destination_ip", packet.destination_ip),
            ("source_port", f"{transport}/{packet.source_port}" if packet.source_port is not None else None),
            ("destination_port", f"{transport}/{packet.destination_port}" if packet.destination_port is not None else None),
            ("protocol", label.encode("utf-8")[:48].decode("utf-8", "ignore")),
            ("tcp_flags", hex(packet.tcp_flags) if packet.tcp_flags is not None else None),
        )
        for dimension, key in pairs:
            if key is None:
                continue
            table = self.tables[dimension]
            if key in table or len(table) < MAX_KEYS:
                count = table.setdefault(key, [0, 0])
            else:
                count = self.overflow[dimension]
            count[0] += 1
            count[1] += packet.frame_length

    def payload(self):
        return dict(counts=self.tables, overflow=self.overflow, max_keys_per_dimension=MAX_KEYS,
                    partial=any(count[0] for count in self.overflow.values()))


def summarize_segment(service, capture_id, raw_path, local_ips, phases, mode):
    from .monitor import publish_segment

    settings, db = service.settings, service.database
    sketch = SegmentSketch()
    features = for_capture(db, capture_id, http=mode != "lite")
    started = time.monotonic()
    with db.file_lease(capture_id):
        result = analyze_capture(settings.data_dir / raw_path, settings.tshark_path, set(local_ips),
                                 min(settings.analysis_timeout_seconds, max(12, 3 * settings.monitor_segment_seconds)),
                                 packet_sink=sketch.add, aggregate_only=True, fields_only=mode == "lite", feature_sink=features.observe)
    phases["decode"] = time.monotonic() - started
    if not db.storage.disk()["safe"]:
        raise AnalysisError("SUMMARY_DISK_WATERMARK", "磁盘水位不足，暂时只保留独立网卡趋势")
    feature_payload = features.pack()
    payload = json.dumps(sketch.payload(), separators=(",", ":"), ensure_ascii=False)
    started = time.monotonic()
    with db.connect(write_timeout=.25) as c:
        c.execute("BEGIN IMMEDIATE")
        acquired = time.monotonic()
        phases["lock_wait"] = acquired - started
        segment = c.execute("SELECT id,monitor_id FROM monitor_segments WHERE capture_id=?", (capture_id,)).fetchone()
        stamp = time.time()
        c.executemany("INSERT INTO traffic_buckets VALUES (?,?,?,?,?)",
                      ((capture_id, second, direction, *counts) for (second, direction), counts in result.buckets.items()))
        c.execute("""UPDATE captures SET status='completed',completed_at=?,start_time=?,end_time=?,
                     flow_count=0,total_packet_count=?,analyzed_packet_count=?,total_byte_count=?,analyzed_byte_count=?,
                     processed_packets=?,packet_index_status='unavailable',metadata_available=0,
                     unknown_packet_count=?,unknown_byte_count=? WHERE id=?""",
                  (stamp, result.start_time, result.end_time, result.total_packets, result.analyzed_packets,
                   result.total_bytes, result.analyzed_bytes, result.total_packets,
                   result.total_packets - result.directed_packets, result.total_bytes - result.directed_bytes, capture_id))
        seq = c.execute("INSERT INTO monitor_summary_samples(segment_id,monitor_id,recorded_at,payload) VALUES (?,?,?,?)",
                        (segment[0], segment[1], stamp, payload)).lastrowid
        c.execute("DELETE FROM monitor_summary_samples WHERE id<=?", (seq - MAX_SAMPLES,))
        publish_rollups(c, capture_id)
        evaluate_capture(c, capture_id)
        publish_segment(c, capture_id)
        store_features(c, capture_id, feature_payload)
        if detector := getattr(db, "detector", None):
            detector.enqueue(c, capture_id)
        # The source stays quota-accounted until the existing deletion worker
        # retires it. Commit the cleanup intent atomically with publication.
        c.execute("""INSERT INTO storage_operations (id,capture_id,asset_id,kind,source_path,layer,state,created_at,reason)
                     SELECT ?,capture_id,id,'delete',path,layer,'pending',?,'summary_only'
                     FROM storage_assets WHERE capture_id=? AND layer='L0'""",
                  (str(uuid4()), stamp, capture_id))
        phases["aggregate"] = time.monotonic() - acquired
        started = time.monotonic()
        c.commit()
        phases["commit"] = time.monotonic() - started
    if detector:
        detector.wake.set()
    return result.total_packets, result.total_bytes
