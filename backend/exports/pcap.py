"""Copy selected frames into PCAPNG with their retained bytes and wire lengths."""

import struct
import time

from ..core.pcap import PCAP_ENDIAN, PrefixReader, block, blocks, exact


class ExportLimit(ValueError):
    pass


class ReadBudget:
    def __init__(self, size, seconds, max_record):
        self.remaining = size
        self.deadline = time.monotonic() + seconds
        self.max_record = max_record

    def read(self, source, count):
        if count > min(self.remaining, self.max_record) or time.monotonic() >= self.deadline:
            raise ExportLimit("Capture scan exceeded the export budget")
        data = source.read(count)
        self.remaining -= len(data)
        return data


class BoundedStream:
    def __init__(self, source, budget):
        self.source, self.budget = source, budget

    def read(self, count):
        return self.budget.read(self.source, count)


def pcap_frames(stream, magic, wanted):
    endian = PCAP_ENDIAN[magic]
    header = exact(stream, 24)
    snaplen, linktype = struct.unpack_from(endian + "II", header, 16)
    nanoseconds = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
    precision = 9 if nanoseconds else 6
    yield None, block(endian, 0x0A0D0D0A, struct.pack(endian + "IHHq", 0x1A2B3C4D, 1, 0, -1))
    resolution = struct.pack(endian + "HHB3xHH", 9, 1, precision, 0, 0)
    yield None, block(endian, 1, struct.pack(endian + "HHI", linktype & 0xFFFF, 0, snaplen) + resolution)
    for number in range(1, max(wanted) + 1):
        record = stream.read(16)
        if not record:
            break
        seconds, fraction, captured, original = struct.unpack(endian + "IIII", record)
        if fraction >= 10**precision:
            raise ValueError("Invalid PCAP subsecond timestamp")
        payload = exact(stream, captured)
        if number not in wanted:
            continue
        ticks = seconds * 10**precision + fraction
        body = struct.pack(endian + "IIIII", 0, ticks >> 32, ticks & 0xFFFFFFFF, captured, original)
        timestamp = seconds, fraction * 10**(9 - precision)
        yield (number, original, captured, timestamp, True), block(endian, 6, body + payload + bytes((-captured) % 4))


def pcapng_frames(stream, wanted):
    number, interfaces = 0, []
    last_packet = max(wanted)
    for endian, kind, body in blocks(stream):
        if kind == 0x0A0D0D0A:
            interfaces.clear()
            yield None, block(endian, kind, body[:8] + struct.pack(endian + "q", -1) + body[16:])
        elif kind == 1:
            interfaces.append(struct.unpack_from(endian + "I", body, 4)[0])
            yield None, block(endian, kind, body)
        elif kind in (2, 3, 6):
            if kind == 3:
                original = struct.unpack_from(endian + "I", body)[0]
                if not interfaces:
                    raise ValueError("Simple Packet Block without an interface")
                captured, prefix = min(original, interfaces[0] or original), 4
            else:
                interface = struct.unpack_from(endian + ("H" if kind == 2 else "I"), body)[0]
                if interface >= len(interfaces):
                    raise ValueError("Unknown packet interface")
                captured, original = struct.unpack_from(endian + "II", body, 12)
                prefix = 20
            if prefix + (captured + 3) // 4 * 4 > len(body):
                raise ValueError("Incomplete packet data")
            number += 1
            if number in wanted:
                yield (number, original, captured, None, kind != 3), block(endian, kind, body)
            if number >= last_packet:
                break
        elif kind == 9:
            raise ValueError("Unsupported systemd journal frame")


def copy_selected_frames(source, output, rows, snaplen, read_budget, write_limit):
    stream = BoundedStream(source, read_budget)
    magic = exact(stream, 4)
    stream = PrefixReader(magic, stream)
    if magic in PCAP_ENDIAN:
        frames = pcap_frames(stream, magic, rows)
    elif magic == b"\x0a\x0d\x0d\x0a":
        frames = pcapng_frames(stream, rows)
    else:
        raise ValueError("Unsupported capture format")
    written = {}
    for packet, encoded in frames:
        if packet is not None:
            number, original, captured, timestamp, timestamp_available = packet
            row = rows[number]
            retained = min(row["captured_length"], snaplen) if snaplen else row["captured_length"]
            if (original, captured) != (row["frame_length"], retained) or (
                timestamp is not None and timestamp != (row["time_seconds"], row["time_nanoseconds"])
            ):
                raise ValueError("Retained frame differs from its packet index")
            written[number] = (original, captured, timestamp_available)
        if output.tell() + len(encoded) > write_limit:
            raise ExportLimit("Selected frames exceeded the export budget")
        output.write(encoded)
    if len(written) != len(rows):
        raise ValueError("Retained capture is missing indexed frames")
    return written
