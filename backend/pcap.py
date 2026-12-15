"""Bounded record processing for retained PCAP/PCAPNG files and Zstd streams."""

import io
import struct
from contextlib import contextmanager
from pathlib import Path

import zstandard

MAX_BLOCK_BYTES = 128 * 1024**2
PCAP_ENDIAN = {
    b"\xd4\xc3\xb2\xa1": "<",
    b"\xa1\xb2\xc3\xd4": ">",
    b"\x4d\x3c\xb2\xa1": "<",
    b"\xa1\xb2\x3c\x4d": ">",
}


@contextmanager
def open_capture(path: Path):
    with path.open("rb") as source:
        magic = source.read(4)
        source.seek(0)
        if magic == b"\x28\xb5\x2f\xfd":
            with zstandard.ZstdDecompressor().stream_reader(
                source, read_across_frames=True
            ) as decoded:
                with io.BufferedReader(decoded) as buffered:
                    yield buffered
        else:
            yield source


def exact(stream, count):
    data = stream.read(count)
    if len(data) != count:
        raise ValueError("Incomplete capture record")
    return data


def blocks(stream):
    endian = None
    while True:
        header = stream.read(8)
        if not header:
            return
        if len(header) != 8:
            raise ValueError("Incomplete PCAPNG block header")
        prefix = b""
        if header[:4] == b"\x0a\x0d\x0d\x0a":
            prefix = exact(stream, 4)
            endian = {b"\x4d\x3c\x2b\x1a": "<", b"\x1a\x2b\x3c\x4d": ">"}.get(prefix)
        if endian is None:
            raise ValueError("PCAPNG section byte order missing")
        kind, length = struct.unpack(endian + "II", header)
        if (
            length < (28 if kind == 0x0A0D0D0A else 12)
            or length % 4
            or length > MAX_BLOCK_BYTES
        ):
            raise ValueError("Invalid or oversized PCAPNG block")
        tail = exact(stream, length - 8 - len(prefix))
        if struct.unpack(endian + "I", tail[-4:])[0] != length:
            raise ValueError("PCAPNG block lengths disagree")
        yield endian, kind, prefix + tail[:-4]


def block(endian, kind, body):
    length = 12 + len(body)
    return (
        struct.pack(endian + "II", kind, length)
        + body
        + struct.pack(endian + "I", length)
    )


class BudgetWriter:
    def __init__(self, output, limit):
        self.output, self.limit, self.written = output, limit, 0

    def write(self, data):
        if self.limit is not None and self.written + len(data) > self.limit:
            raise OSError("Capture conversion exceeds reserved capacity")
        count = self.output.write(data)
        self.written += count
        return count


def truncate_capture(
    source: Path, target: Path, snaplen: int, max_bytes: int | None = None
):
    if not 1 <= snaplen <= 65535 or source.resolve() == target.resolve():
        raise ValueError("Invalid truncation target or snapshot length")
    packets = 0
    created = False
    try:
        with open_capture(source) as stream, target.open("xb") as file_output:
            created = True
            output = BudgetWriter(file_output, max_bytes)
            magic = exact(stream, 4)
            stream.seek(0) if stream.seekable() else None
            # A Zstd buffered stream is forward-only; prefix its already read magic.
            if not stream.seekable():
                stream = PrefixReader(magic, stream)
            if magic in PCAP_ENDIAN:
                endian = PCAP_ENDIAN[magic]
                header = exact(stream, 24)
                original_snap = struct.unpack_from(endian + "I", header, 16)[0]
                output.write(
                    header[:16]
                    + struct.pack(endian + "I", min(original_snap or snaplen, snaplen))
                    + header[20:]
                )
                while True:
                    record = stream.read(16)
                    if not record:
                        break
                    if len(record) != 16:
                        raise ValueError("Incomplete PCAP packet header")
                    seconds, fraction, captured, original = struct.unpack(
                        endian + "IIII", record
                    )
                    if captured > MAX_BLOCK_BYTES:
                        raise ValueError("Oversized PCAP packet")
                    payload = exact(stream, captured)
                    retained = min(captured, snaplen)
                    output.write(
                        struct.pack(
                            endian + "IIII", seconds, fraction, retained, original
                        )
                        + payload[:retained]
                    )
                    packets += 1
            elif magic == b"\x0a\x0d\x0d\x0a":
                first_snap = None
                for endian, kind, body in blocks(stream):
                    if kind == 0x0A0D0D0A:
                        first_snap = None
                        body = body[:8] + struct.pack(endian + "q", -1) + body[16:]
                    elif kind == 1:
                        if len(body) < 8:
                            raise ValueError("Invalid interface block")
                        declared = struct.unpack_from(endian + "I", body, 4)[0]
                        if first_snap is None:
                            first_snap = declared or MAX_BLOCK_BYTES
                        body = (
                            body[:4]
                            + struct.pack(
                                endian + "I", min(declared or snaplen, snaplen)
                            )
                            + body[8:]
                        )
                    elif kind in (2, 6):
                        if len(body) < 20:
                            raise ValueError("Invalid packet block")
                        captured = struct.unpack_from(endian + "I", body, 12)[0]
                        padded = (captured + 3) // 4 * 4
                        if 20 + padded > len(body):
                            raise ValueError("Incomplete packet data")
                        retained = min(captured, snaplen)
                        body = (
                            body[:12]
                            + struct.pack(endian + "I", retained)
                            + body[16:20]
                            + body[20 : 20 + retained]
                            + b"\0" * ((-retained) % 4)
                            + body[20 + padded :]
                        )
                        packets += 1
                    elif kind == 3:
                        if len(body) < 4 or first_snap is None:
                            raise ValueError("Invalid simple packet block")
                        original = struct.unpack_from(endian + "I", body)[0]
                        captured = min(original, first_snap)
                        if 4 + (captured + 3) // 4 * 4 > len(body):
                            raise ValueError("Incomplete simple packet data")
                        retained = min(captured, snaplen)
                        body = (
                            body[:4]
                            + body[4 : 4 + retained]
                            + b"\0" * ((-retained) % 4)
                        )
                        packets += 1
                    output.write(block(endian, kind, body))
            else:
                raise ValueError("Unsupported capture magic")
        return {"packets": packets, "bytes": target.stat().st_size, "snaplen": snaplen}
    except BaseException:
        if created:
            target.unlink(missing_ok=True)
        raise


class PrefixReader:
    def __init__(self, prefix, source):
        self.prefix, self.source = prefix, source

    def read(self, count):
        head = self.prefix[:count]
        self.prefix = self.prefix[count:]
        return head + self.source.read(count - len(head))


def compress_capture(source: Path, target: Path, max_bytes: int | None = None):
    if source.resolve() == target.resolve():
        raise ValueError("Compression target must differ")
    created = False
    try:
        with source.open("rb") as input_file, target.open("xb") as output:
            created = True
            zstandard.ZstdCompressor(level=1, write_checksum=True).copy_stream(
                input_file, BudgetWriter(output, max_bytes)
            )
        return target.stat().st_size
    except BaseException:
        if created:
            target.unlink(missing_ok=True)
        raise


def interface_statistics(path: Path, *, limit=None):
    """Return tool-provided ISB values, leaving unavailable counters as None."""
    interfaces = {}
    with open_capture(path) as stream:
        if exact(stream, 4) != b"\x0a\x0d\x0d\x0a":
            return []
        stream = PrefixReader(b"\x0a\x0d\x0d\x0a", stream)
        section = -1
        for endian, kind, body in blocks(stream):
            if kind == 0x0A0D0D0A:
                section += 1
            if kind != 5 or len(body) < 12:
                continue
            interface = struct.unpack_from(endian + "I", body)[0]
            row = {
                "section": section,
                "interface_id": interface,
                "received": None,
                "interface_dropped": None,
                "os_dropped": None,
                "source": "pcapng_isb",
            }
            offset = 12
            while offset + 4 <= len(body):
                code, length = struct.unpack_from(endian + "HH", body, offset)
                offset += 4
                if code == 0:
                    break
                if offset + length > len(body):
                    raise ValueError("Invalid statistics option")
                if code in (4, 5, 7) and length == 8:
                    row[
                        {4: "received", 5: "interface_dropped", 7: "os_dropped"}[code]
                    ] = struct.unpack_from(endian + "Q", body, offset)[0]
                offset += (length + 3) // 4 * 4
            key = (section, interface)
            if limit is None or key in interfaces or len(interfaces) < limit:
                interfaces[key] = row
    return list(interfaces.values())
