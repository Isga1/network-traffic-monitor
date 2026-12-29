"""Bounded offline decoding and independent publication of each analysis layer."""
import json
import logging
import sqlite3
import time
from collections import Counter
from contextlib import ExitStack, contextmanager

from .alerts import evaluate_capture
from ..core.analyzer import AnalysisError, analyze_capture
from ..detection.api import protect_new_capture
from ..detection.features import Features, store_features
from ..packets.insights import save_insights
from .local_addresses import capture_local_addresses
from ..packets.index import PacketStage
from ..core.pcap import interface_statistics
from ..storage.sqlite_writer import busy
from ..storage.publication import protect_alerts, publish_rollups
from ..storage.capacity import CalibrationRequired, MetadataPressure, active_page_bytes, confirm_publication, ledger_bytes, metadata_write

logger = logging.getLogger(__name__)
MIB = 1024**2
MAX_STAGE_BYTES = 32 * MIB
MAX_DETAIL_BYTES = 32 * MIB
MAX_WAL_BYTES = 128 * MIB
MAX_FLOWS = 32_768
MAX_BUCKETS = 8192
MAX_RULE_WINDOWS = 8192
WRITE_SECONDS = 1.0
FLOW_INSERT = """INSERT INTO flows (capture_id,protocol,a_ip,a_port,b_ip,b_port,start_time,end_time,
                  a_to_b_packets,a_to_b_bytes,b_to_a_packets,b_to_a_bytes,direction) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)"""


class DetailUnavailable(Exception):
    pass


def sqlite_full(error):
    # Python 3.10 exposes neither sqlite_errorcode nor SQLITE_FULL.
    code = getattr(error, "sqlite_errorcode", 0) & 255
    return code == getattr(sqlite3, "SQLITE_FULL", 13) or str(error) == "database or disk is full"


class OfflineSummary:
    def __init__(self, row):
        self.row = row
        self.stacks, self.hosts, self.ports = {}, {}, {}
        self.overflow = {"protocol_stacks": [0, 0], "remote_hosts": [0, 0], "remote_ports": [0, 0]}
        self.remote_packets = self.remote_bytes = 0
        self.lengths = Counter()

    def add_count(self, field, table, key, length, limit):
        count = table.setdefault(key, [0, 0]) if key in table or len(table) < limit else self.overflow[field]
        count[0] += 1
        count[1] += length

    def add(self, packet):
        length = packet.frame_length
        stack = (packet.protocols[:256], packet.protocol[:64])
        self.add_count("protocol_stacks", self.stacks, stack, length, 512)
        if self.lengths is not None:
            self.lengths[length] += 1
            if len(self.lengths) > 4096:
                self.lengths = None
        if packet.direction == "unknown":
            return
        inbound = packet.direction == "inbound"
        host = packet.source_ip if inbound else packet.destination_ip
        port = packet.source_port if inbound else packet.destination_port
        self.remote_packets += 1
        self.remote_bytes += length
        self.add_count("remote_hosts", self.hosts, host, length, 1024)
        if port is not None:
            self.add_count("remote_ports", self.ports, f"{packet.transport_protocol}/{port}", length, 512)

    def result(self, analysis):
        def counts(value):
            return {"packet_count": value[0], "byte_count": value[1]}

        stacks = [{"protocols": key[0], "protocol": key[1], **counts(value)} for key, value in self.stacks.items()]
        if self.overflow["protocol_stacks"][0]:
            stacks.append({"protocols": "other", "protocol": "其他协议栈", **counts(self.overflow["protocol_stacks"])})
        return {
            "capture_id": self.row["id"], "local_ips": json.loads(self.row["local_ips"]),
            "local_networks": json.loads(self.row["local_networks"]),
            "total_packet_count": analysis.total_packets, "total_byte_count": analysis.total_bytes,
            "remote_packet_count": self.remote_packets, "remote_byte_count": self.remote_bytes,
            "unassigned_packet_count": analysis.total_packets - self.remote_packets,
            "protocol_stacks": stacks,
            "remote_hosts": [{"name": key, **counts(value)} for key, value in self.hosts.items()],
            "remote_ports": [{"name": key, **counts(value)} for key, value in self.ports.items()],
            "dimension_overflow": {key: counts(value) for key, value in self.overflow.items()},
            "byte_basis": "frame.len", "population": "all_captured_frames",
            **({"frame_lengths": sorted(self.lengths.items())} if self.lengths is not None else {}),
        }


def budget(db, c):
    quota = db.storage.policy(c).metadata_quota_bytes
    active = c.execute("SELECT 1 FROM monitor_jobs WHERE status IN ('queued','running','paused','stopping') LIMIT 1").fetchone()
    if active:
        with db.storage.metadata_lock:
            growth = db.storage._growth_estimate()
        quota -= min(quota // 4, max(quota // 10, 2 * growth))
    used = ledger_bytes(c)
    return quota, max(0, quota - (active_page_bytes(c) if used is None else used))


def estimated_unit(c, level):
    column = "l2_packet_bytes" if level == "packets" else "l2_flow_bytes"
    population = "total_packet_count" if level == "packets" else "flow_count"
    rows = c.execute(f"""SELECT {column},{population} FROM captures
                         WHERE status='completed' AND {column}>0 AND {population}>=64
                         ORDER BY completed_at DESC LIMIT 24""").fetchall()
    costs = sorted((size + units - 1) // units for size, units in rows)
    return max(384, costs[(95 * len(costs) - 1) // 100] if costs else 0) * 5 // 4


def estimate(c, count, level):
    return count * estimated_unit(c, level) + 4096 if count else 0


@contextmanager
def bounded_writer(db):
    with db.connect(write_timeout=.25) as c:
        c.execute("BEGIN IMMEDIATE")
        deadline = time.monotonic() + WRITE_SECONDS
        c.set_progress_handler(lambda: time.monotonic() >= deadline, 2000)
        try:
            yield c
            if time.monotonic() >= deadline:
                raise DetailUnavailable("writer_budget")
        finally:
            c.set_progress_handler(None, 0)


def publish_aggregates(db, row, analysis, summary, raw_path, feature_payload):
    cid = row["id"]
    stats = interface_statistics(raw_path, limit=64)
    with db.connect() as c:
        c.execute("BEGIN IMMEDIATE")
        c.execute("""UPDATE captures SET analysis_level='summary', metadata_available=0,packet_index_status='unavailable',
                     start_time=?,end_time=?,total_packet_count=?,analyzed_packet_count=?,total_byte_count=?,
                     analyzed_byte_count=?,processed_packets=?,unknown_packet_count=?,unknown_byte_count=?,
                     tool_statistics=?,analysis_traffic_grain=? WHERE id=?""",
                  (analysis.start_time, analysis.end_time, analysis.total_packets, analysis.analyzed_packets,
                   analysis.total_bytes, analysis.analyzed_bytes, analysis.total_packets,
                   analysis.total_packets-analysis.directed_packets, analysis.total_bytes-analysis.directed_bytes,
                   json.dumps({"source": "pcapng_isb", "interfaces": stats, "available": bool(stats), "estimated": False}),
                   analysis.traffic_grain, cid))
        save_insights(c, cid, summary.result(analysis))
        store_features(c, cid, feature_payload)
        if analysis.traffic_grain == 1:
            c.executemany("INSERT INTO traffic_buckets VALUES (?,?,?,?,?)",
                          ((cid, stamp, direction, *counts) for (stamp, direction), counts in analysis.buckets.items()))
            publish_rollups(c, cid)
        elif analysis.traffic_grain:
            for grain in (60, 3600):
                if grain >= analysis.traffic_grain:
                    bins = {}
                    for (stamp, direction), counts in analysis.buckets.items():
                        target = bins.setdefault((stamp // grain * grain, direction), [0, 0])
                        target[0] += counts[0]
                        target[1] += counts[1]
                    c.executemany("INSERT INTO traffic_rollups VALUES (?,?,?,?,?,?)",
                                  ((cid, grain, stamp, direction, *counts) for (stamp, direction), counts in bins.items()))
        db.storage.register_asset(c, cid, size=raw_path.stat().st_size)


def publish_thresholds(db, cid, analysis):
    if analysis.traffic_grain != 1:
        return "unavailable"
    try:
        with bounded_writer(db) as c:
            rules = c.execute("SELECT COUNT(*) FROM alert_rules WHERE enabled=1").fetchone()[0]
            if rules * len(analysis.buckets) > MAX_RULE_WINDOWS:
                return "unavailable"
            evaluate_capture(c, cid)
            protect_alerts(c, cid, db.storage.policy(c).full_hours)
            c.execute("UPDATE captures SET analysis_threshold_status='available' WHERE id=?", (cid,))
        return "available"
    except (DetailUnavailable, sqlite3.OperationalError):
        logger.debug("Offline capture threshold publication deferred", exc_info=True)
        return "unavailable"


def check_detail(db, c, estimated):
    if estimated > MAX_DETAIL_BYTES:
        raise DetailUnavailable("write_volume")
    if not db.storage.disk()["safe"]:
        raise DetailUnavailable("disk_watermark")
    if c.execute("""SELECT 1 FROM monitor_segments WHERE status IN ('transferring','queued','analyzing') LIMIT 1""").fetchone():
        raise DetailUnavailable("live_backlog")
    wal = db.path.with_name(db.path.name + "-wal")
    try:
        if wal.stat().st_size + estimated > MAX_WAL_BYTES:
            raise DetailUnavailable("wal_budget")
    except FileNotFoundError:
        pass


def write_detail(db, row, analysis, local, stage, mapping, flows, packets):
    cid = row["id"]
    with db.read() as c:
        estimated = (estimate(c, len(analysis.flows), "flows") if flows else 0)
        if packets:
            estimated += max(estimate(c, analysis.total_packets, "packets"), stage.path.stat().st_size)
        check_detail(db, c, estimated)
        quota, free = budget(db, c)
        reserve = db.storage.policy(c).metadata_quota_bytes - quota
    if estimated > free:
        if not row["import_reclaim"] or estimated >= quota or not db.storage.wait_for_metadata(estimated + reserve, {}):
            raise DetailUnavailable("l2_estimate")
    with bounded_writer(db) as c:
        check_detail(db, c, estimated)
        quota, free = budget(db, c)
        if estimated > free:
            raise DetailUnavailable("l2_estimate")
        flow_cost = packet_cost = None
        if flows:
            with metadata_write(c, quota) as allocation:
                for flow in analysis.flows.values():
                    cursor = c.execute(FLOW_INSERT, (cid, flow.protocol, *flow.a, *flow.b, flow.start_time, flow.end_time,
                                                      flow.a_to_b_packets, flow.a_to_b_bytes, flow.b_to_a_packets,
                                                      flow.b_to_a_bytes, flow.direction(local)))
                    mapping.append((flow.index, cursor.lastrowid))
            flow_cost = allocation.growth
        if packets:
            with metadata_write(c, quota) as allocation:
                stage.publish(c, cid, mapping)
            packet_cost = allocation.growth
        growth = (flow_cost or 0) + (packet_cost or 0)
        if growth > MAX_DETAIL_BYTES:
            raise DetailUnavailable("write_volume")
        confirm_publication(c, quota)
        c.execute("""UPDATE captures SET analysis_level=?,flow_count=?,metadata_available=1,
                     packet_index_status=?,l2_flow_bytes=COALESCE(?,l2_flow_bytes),l2_packet_bytes=? WHERE id=?""",
                  ("full" if packets else "flows", len(analysis.flows), "ready" if packets else "unavailable",
                   flow_cost, packet_cost, cid))


def attempt_detail(db, row, analysis, local, stage, mapping, flows, packets):
    try:
        write_detail(db, row, analysis, local, stage, mapping, flows, packets)
        return None
    except DetailUnavailable as error:
        return str(error)
    except (MetadataPressure, CalibrationRequired):
        return "l2_quota"
    except sqlite3.OperationalError as error:
        code = getattr(error, "sqlite_errorcode", 0) & 255
        if busy(error) or code == getattr(sqlite3, "SQLITE_INTERRUPT", 9) or str(error) == "interrupted":
            return "writer_budget"
        if sqlite_full(error):
            return "disk_watermark"
        raise


def publish_detail(db, row, analysis, local, stage, failure):
    if row["import_mode"] == "summary":
        return None
    if not analysis.flows_complete:
        return "flow_limit"
    mapping = []
    if row["import_mode"] == "full":
        return attempt_detail(db, row, analysis, local, stage, mapping, True, True) if stage and failure is None else failure
    if analysis.flows:
        reason = attempt_detail(db, row, analysis, local, None, mapping, True, False)
        if reason:
            return reason
    return attempt_detail(db, row, analysis, local, stage, mapping, False, True) if stage and failure is None else failure


def finish(service, capture_id, reason, thresholds):
    db, detector = service.database, getattr(service.database, "detector", None)
    with db.connect() as c:
        c.execute("BEGIN IMMEDIATE")
        c.execute("""UPDATE captures SET status='completed',completed_at=?,analysis_reason=?,analysis_threshold_status=?
                     WHERE id=?""", (time.time(), reason, thresholds, capture_id))
        if detector:
            protect_new_capture(c, capture_id, db.storage.policy(c).full_hours)
            detector.enqueue(c, capture_id)
    if detector:
        detector.wake.set()


def run_import(service, capture_id):
    db = service.database
    published = False
    thresholds = "unavailable"
    try:
        with db.file_lease(capture_id), ExitStack() as stack:
            with db.connect() as c:
                row = c.execute("SELECT * FROM captures WHERE id=? AND status='queued'", (capture_id,)).fetchone()
                if not row:
                    return
                c.execute("UPDATE captures SET status='analyzing' WHERE id=?", (capture_id,))
            raw = service.settings.data_dir / row["raw_path"]
            local = capture_local_addresses(row)
            summary = OfflineSummary(row)
            features = Features()
            chosen = row["import_mode"]
            if chosen != "summary":
                db.storage.prepare_metadata({})
            free_disk = db.storage.disk()
            stage_budget = min(MAX_STAGE_BYTES, max(0, free_disk["free_bytes"] - free_disk["min_free_bytes"]) // 2)
            # Keep a page-sized staging DB only while there is a credible L2 path.
            with db.read() as c:
                quota, free = budget(db, c)
                packet_unit = estimated_unit(c, "packets")
            preflight_limit = min(MAX_DETAIL_BYTES, quota if row["import_reclaim"] else free)
            failure = None
            stage = None
            if chosen != "summary":
                if stage_budget < 16 * 1024:
                    failure = "disk_watermark"
                elif free < 4096 and not row["import_reclaim"]:
                    failure = "l2_estimate"
                else:
                    stage = stack.enter_context(PacketStage(service.settings.data_dir, max_bytes=stage_budget))

            def consume(packet):
                nonlocal failure
                summary.add(packet)
                if stage is not None and failure is None:
                    if packet.source_port is not None and packet.flow_index is None:
                        failure = "flow_limit"
                        return
                    if packet.packet_id % 1024 == 0 and packet.packet_id * packet_unit > preflight_limit:
                        failure = "l2_estimate"
                        return
                    try:
                        stage.append(packet)
                    except sqlite3.Error as error:
                        if not sqlite_full(error):
                            raise
                        failure = "stage_limit"

            last_progress = 0.0

            def progress(count):
                nonlocal last_progress
                now = time.monotonic()
                if now - last_progress < 1:
                    return
                last_progress = now
                try:
                    with db.connect(write_timeout=.05) as c:
                        c.execute("UPDATE captures SET processed_packets=? WHERE id=?", (count, capture_id))
                except sqlite3.OperationalError as error:
                    if not busy(error):
                        raise

            analysis = analyze_capture(raw, service.settings.tshark_path, local, service.settings.analysis_timeout_seconds,
                                       progress, packet_sink=consume,
                                       aggregate_only=chosen == "summary" or (failure == "l2_estimate" and not row["import_reclaim"]),
                                       flow_limit=MAX_FLOWS, bucket_limit=MAX_BUCKETS, background=True, feature_sink=features.observe)
            if stage is not None and failure is None:
                try:
                    stage.finish()
                except sqlite3.Error as error:
                    if not sqlite_full(error):
                        raise
                    failure = "stage_limit"
            publish_aggregates(db, row, analysis, summary, raw, features.pack())
            published = True
            thresholds = publish_thresholds(db, capture_id, analysis)
            reason = publish_detail(db, row, analysis, local, stage, failure)
            stack.close()
            finish(service, capture_id, reason, thresholds)
    except Exception as error:
        if published:
            logger.exception("Offline detail publication failed: %s", capture_id)
            finish(service, capture_id, "detail_publication_failed", thresholds)
            return
        if not isinstance(error, AnalysisError):
            logger.exception("Offline capture failed: %s", capture_id)
        with db.connect() as c:
            db.storage.register_asset(c, capture_id)
            c.execute("""UPDATE captures SET status='failed',packet_index_status='unavailable',error_code=?,error_message=?
                         WHERE id=?""",
                      (error.code if isinstance(error, AnalysisError) else "ANALYSIS_FAILED",
                       str(error) if isinstance(error, AnalysisError) else "导入失败，请检查文件或节点存储",
                       capture_id))
