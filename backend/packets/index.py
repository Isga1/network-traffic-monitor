"""Bounded-memory packet indexing, staged off the public database until commit."""
import sqlite3
import tempfile
from collections import Counter
from dataclasses import fields
from operator import attrgetter
from pathlib import Path

from ..storage import compact
from ..core.analyzer import PacketRecord
from .insights import MAX_FRAME_LENGTH_BINS, aggregate_packets

PACKET_COLUMNS = [item.name for item in fields(PacketRecord)]
PACKET_VALUES = attrgetter(*PACKET_COLUMNS)


class PacketStage:
    def __init__(self, directory: Path, *, max_bytes=None):
        handle = tempfile.NamedTemporaryFile(prefix=".packet-index-", suffix=".sqlite", dir=directory, delete=False)
        self.path = Path(handle.name)
        handle.close()
        self.connection = sqlite3.connect(self.path)
        self.connection.execute("PRAGMA journal_mode=OFF")
        if max_bytes:
            page_size = self.connection.execute("PRAGMA page_size").fetchone()[0]
            self.connection.execute(f"PRAGMA max_page_count={max_bytes // page_size}")
            self.connection.execute("PRAGMA temp_store=FILE")
            self.connection.execute("PRAGMA cache_size=-4096")
        integer = {"packet_id", "time_seconds", "time_nanoseconds", "frame_length", "captured_length",
                   "source_port", "destination_port", "flow_index", "tcp_flags"}
        self.connection.execute("CREATE TABLE packets (" + ",".join(
            f"{name} {'INTEGER' if name in integer else 'TEXT'}" for name in PACKET_COLUMNS) + ")")
        self.buffer = []
        self.frame_lengths = Counter()

    def append(self, packet: PacketRecord):
        self.buffer.append(PACKET_VALUES(packet))
        if self.frame_lengths is not None:
            self.frame_lengths[packet.frame_length] += 1
            if len(self.frame_lengths) > MAX_FRAME_LENGTH_BINS:
                self.frame_lengths = None
        if len(self.buffer) >= 500:
            self.flush()

    def flush(self):
        if self.buffer:
            self.connection.executemany("INSERT INTO packets VALUES (" + ",".join("?" for _ in PACKET_COLUMNS) + ")", self.buffer)
            self.connection.commit()
            self.buffer.clear()

    def finish(self):
        self.flush()
        self.connection.close()
        self.connection = None

    def insights(self, capture_id, local_ips):
        self.connection.row_factory = sqlite3.Row
        result = aggregate_packets(self.connection, capture_id, "1", (), local_ips)
        if self.frame_lengths is not None:
            result["frame_lengths"] = sorted(self.frame_lengths.items())
        return result

    def publish(self, connection, capture_id: str, flow_ids: list[tuple[int, int]]):
        connection.execute("ATTACH DATABASE ? AS packet_stage", (str(self.path),))
        connection.execute("CREATE TEMP TABLE packet_flow_map (flow_index INTEGER PRIMARY KEY, flow_id INTEGER NOT NULL)")
        connection.executemany("INSERT INTO packet_flow_map VALUES (?,?)", flow_ids)
        if compact.compact(connection):
            compact.publish(connection, capture_id)
            return
        columns = PACKET_COLUMNS[:-1]
        connection.execute(
            f"INSERT INTO packets (capture_id,{','.join(columns)},flow_id) "
            f"SELECT ?,{','.join('p.' + name for name in columns)},m.flow_id FROM packet_stage.packets p "
            "LEFT JOIN packet_flow_map m ON p.flow_index=m.flow_index", (capture_id,))

    def __enter__(self):
        return self

    def __exit__(self, *_):
        if self.connection is not None:
            self.connection.close()
        self.path.unlink(missing_ok=True)
