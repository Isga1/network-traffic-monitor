"""Opt-in, node-local historical replay. Never attaches or writes the resident database."""
import json
import sqlite3
import threading
import time
from contextlib import ExitStack

from .core.analyzer import AnalysisError, analyze_capture
from .http_utils import APIError
from .packet_api import packet_summary
from .packet_index import PACKET_COLUMNS, PACKET_VALUES
from .query_order import ip_key
from .retention import participation

MAX_FILES = 4
MAX_BYTES = 16 * 1024**2
MAX_FRAMES = 25000
TTL = 60
COLUMNS = ["capture_id", *PACKET_COLUMNS[:-1], "flow_id"]
LIMIT = "回源最多 4 个分段、16 MiB、25000 包，请缩小选区或导出原包"


class Replay:
    def __init__(self, app):
        self.app = app
        self.db = app.state.database
        self.settings = app.state.settings
        self.lock = threading.Lock()
        self.index = self.key = self.timer = None
        self.expires = 0

    def clear(self):
        if self.timer:
            self.timer.cancel()
        if self.index:
            self.index.close()
        self.index = self.key = self.timer = None

    def close(self):
        with self.lock:
            self.clear()

    def expire(self):
        with self.lock:
            if time.monotonic() >= self.expires:
                self.clear()

    def check(self):
        with self.db.read() as c:
            if c.execute("""SELECT 1 FROM monitor_segments WHERE status IN
                ('transferring','queued','analyzing') LIMIT 1""").fetchone():
                raise APIError(503, "REPLAY_BUSY", "正在处理采集分段，请稍后回源")
        if not self.app.state.storage.disk()["safe"]:
            raise APIError(503, "REPLAY_BUSY", "磁盘低于安全水位，暂不回源")

    def identity(self, capture):
        if not capture or not capture["raw_path"]:
            raise APIError(410, "RAW_CAPTURE_EXPIRED", "原包不可用，请缩小选区")
        path = self.app.state.storage.path(capture["raw_path"])
        try:
            stat = path.stat()
        except OSError as exc:
            raise APIError(410, "RAW_CAPTURE_EXPIRED", "原包缺失") from exc
        return (capture["id"], path, stat.st_ino, stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns,
                capture["raw_layer"], capture["raw_snaplen"], capture["local_ips"], capture["packet_index_status"])

    def decode(self, capture, path, sink, deadline, frame=None):
        self.check()
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise APIError(504, "REPLAY_TIMEOUT", "回源超时，请缩小选区")
        if not self.settings.tshark_path:
            raise APIError(503, "TSHARK_UNAVAILABLE", "TShark 不可用")
        try:
            result = analyze_capture(path, self.settings.tshark_path, set(json.loads(capture["local_ips"])),
                                     timeout=remaining, packet_sink=sink, only_frame=frame)
        except AnalysisError as exc:
            raise APIError(504 if exc.code == "ANALYSIS_TIMEOUT" else 422,
                           exc.code, "无法从保留原包恢复，请缩小选区或导出原包") from exc
        expected = 1 if frame else capture["total_packet_count"]
        if result.total_packets != expected:
            raise APIError(409, "CAPTURE_CHANGED", "原包帧数变化，请重新查询")

    def single(self, capture, frame):
        # Caller holds the physical capture lease. Reuse an existing replay or
        # ask TShark for one frame without creating a segment index.
        if frame > capture["total_packet_count"]:
            raise APIError(404, "PACKET_NOT_FOUND", "没有此帧")
        if not self.lock.acquire(timeout=1):
            raise APIError(503, "REPLAY_BUSY", "回源忙，请稍后重试")
        try:
            key = self.identity(capture)
            if self.index and key in self.key and time.monotonic() < self.expires:
                row = self.index.execute("SELECT * FROM replay WHERE capture_id=? AND packet_id=?",
                                         (capture["id"], frame)).fetchone()
                if row:
                    return row
            if max(key[3], capture["file_size"]) > MAX_BYTES or frame > MAX_FRAMES:
                raise APIError(413, "REPLAY_LIMIT", LIMIT)
            rows = []
            self.decode(capture, key[1], rows.append,
                        time.monotonic()+min(10, self.settings.packet_query_timeout_seconds), frame)
            return dict(zip(COLUMNS, (capture["id"], *PACKET_VALUES(rows[0])[:-1], None)))
        finally:
            self.lock.release()

    def build(self, keys, captures, cancelled, deadline):
        self.clear()
        c = sqlite3.connect(":memory:", check_same_thread=False)
        try:
            c.row_factory = sqlite3.Row
            c.create_function("ip_key", 1, ip_key, deterministic=True)
            c.execute("PRAGMA temp_store=MEMORY")
            c.execute("PRAGMA page_size=4096")
            c.execute("PRAGMA max_page_count=4096")
            c.execute("CREATE TABLE replay (" + ",".join(COLUMNS) + ", PRIMARY KEY(capture_id,packet_id))")
            insert = "INSERT INTO replay VALUES (" + ",".join("?" for _ in COLUMNS) + ")"
            for cid, path, *_ in keys:
                def sink(packet):
                    if cancelled.is_set():
                        raise APIError(499, "QUERY_CANCELLED", "回源已取消")
                    if packet.packet_id > MAX_FRAMES:
                        raise APIError(413, "REPLAY_LIMIT", LIMIT)
                    if packet.packet_id % 1000 == 0:
                        self.check()
                    c.execute(insert, (cid, *PACKET_VALUES(packet)[:-1], None))
                self.decode(captures[cid], path, sink, deadline)
            c.commit()
        except BaseException:
            c.close()
            raise
        self.key, self.index = keys, c
        self.expires = time.monotonic() + TTL
        self.timer = threading.Timer(TTL, self.expire)
        self.timer.daemon = True
        self.timer.start()

    def page(self, scope, clauses, values, ordering, limit, offset, cancelled):
        if not scope.segments or len(scope.segments) > MAX_FILES:
            raise APIError(413, "REPLAY_LIMIT", LIMIT)
        deadline = time.monotonic()+min(12, self.settings.packet_query_timeout_seconds)
        if not self.lock.acquire(timeout=1):
            raise APIError(503, "REPLAY_BUSY", "已有回源任务，请稍后重试")
        try:
            with ExitStack() as stack:
                captures = {}
                for cid in sorted({r["capture_id"] or "" for r in scope.segments}):
                    stack.enter_context(self.db.file_lease(cid))
                    with self.db.read() as reader:
                        row = reader.execute("SELECT * FROM captures WHERE id=? AND monitor_id=? AND status='completed'",
                                             (cid,scope.job_id)).fetchone()
                    if not row:
                        raise APIError(410, "RAW_CAPTURE_EXPIRED", "部分原包已不可用，请缩小选区")
                    captures[cid] = row
                keys = tuple(self.identity(r) for r in captures.values())
                if (sum(max(k[3],captures[k[0]]["file_size"]) for k in keys) > MAX_BYTES or
                        sum(r["total_packet_count"] for r in captures.values()) > MAX_FRAMES):
                    raise APIError(413, "REPLAY_LIMIT", LIMIT)
                if self.key != keys or time.monotonic() >= self.expires:
                    self.build(keys, captures, cancelled, deadline)
                else:
                    scope.timing.cache_hits += 1
                c = self.index
                c.set_progress_handler(lambda: cancelled.is_set() or time.monotonic() >= deadline, 1000)
                try:
                    where = " AND ".join(clauses) or "1"
                    count = c.execute("SELECT COUNT(*) FROM replay WHERE "+where, values).fetchone()[0]
                    rows = c.execute(f"SELECT * FROM replay WHERE {where} ORDER BY {ordering} LIMIT ? OFFSET ?",
                                     (*values,limit,offset))
                    items = [packet_summary(r,captures[r["capture_id"]],replay=True) for r in rows]
                finally:
                    c.set_progress_handler(None, 0)
                source = "replay_l1" if any(r["raw_layer"] == "L1" for r in captures.values()) else "replay"
                return dict(items=items,total=count,limit=limit,offset=offset,
                            participation=participation(scope, source, lambda row: True))
        except sqlite3.OperationalError as exc:
            code = getattr(exc, "sqlite_errorcode", 0) & 255
            if code == getattr(sqlite3, "SQLITE_FULL", 13) or str(exc) == "database or disk is full":
                raise APIError(413, "REPLAY_LIMIT", LIMIT) from exc
            if code == getattr(sqlite3, "SQLITE_INTERRUPT", 9) or str(exc) == "interrupted":
                raise APIError(499 if cancelled.is_set() else 504, "REPLAY_INTERRUPTED", "回源中止，请缩小选区") from exc
            raise
        finally:
            self.lock.release()
