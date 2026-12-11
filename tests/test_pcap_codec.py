import struct
import subprocess

import pytest

from backend.pcap import (
    block,
    compress_capture,
    interface_statistics,
    open_capture,
    truncate_capture,
)
from conftest import frame, write_pcap


def test_truncate_classic_preserves_original_length_and_nanoseconds(tmp_path):
    source = write_pcap(tmp_path / "source.pcap", [(1.2, frame() + b"x" * 600, 1000)])
    result = truncate_capture(source, tmp_path / "short.pcap", 256)
    raw = (tmp_path / "short.pcap").read_bytes()
    assert result["packets"] == 1 and result["snaplen"] == 256
    assert struct.unpack_from("<IIII", raw, 24) == (1, 200000, 256, 1000)
    assert raw[40:] == (frame() + b"x" * 600)[:256]


def test_real_pcapng_zstd_and_l1_are_readable_without_losing_frames(
    tmp_path, baseline, tshark
):
    compressed = tmp_path / "full.pcapng.zst"
    compress_capture(baseline, compressed)
    with open_capture(compressed) as stream:
        assert stream.read() == baseline.read_bytes()
    short = tmp_path / "short.pcapng"
    result = truncate_capture(compressed, short, 256)
    assert result["packets"] == 1379 and short.stat().st_size < baseline.stat().st_size
    output = subprocess.run(
        [
            tshark,
            "-n",
            "-r",
            str(short),
            "-T",
            "fields",
            "-e",
            "frame.len",
            "-e",
            "frame.cap_len",
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    rows = [tuple(map(int, line.split())) for line in output.stdout.splitlines()]
    assert len(rows) == 1379 and sum(row[0] for row in rows) == 597372
    assert rows[0] == (1570, 256) and all(captured <= 256 for _, captured in rows)
    assert (
        subprocess.run(
            [
                tshark,
                "-n",
                "-r",
                str(compressed),
                "-c",
                "1",
                "-T",
                "fields",
                "-e",
                "frame.cap_len",
            ],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
        == "1570"
    )


@pytest.mark.parametrize("endian", ["<", ">"])
def test_pcapng_endianness_options_and_measured_drop_counters(tmp_path, endian):
    pack = lambda fmt, *args: struct.pack(endian + fmt, *args)
    source = tmp_path / "stats.pcapng"
    source.write_bytes(
        block(endian, 0x0A0D0D0A, pack("IHHq", 0x1A2B3C4D, 1, 0, -1))
        + block(endian, 1, pack("HHI", 1, 0, 65535))
        + block(endian, 6, pack("IIIII", 0, 0, 1000000, 400, 1000) + b"x" * 400)
        + block(
            endian,
            5,
            pack("III", 0, 0, 1000000)
            + pack("HHQ", 4, 8, 100)
            + pack("HHQ", 5, 8, 0)
            + pack("HHQ", 7, 8, 3)
            + pack("HH", 0, 0),
        )
    )
    assert interface_statistics(source)[0]["interface_dropped"] == 0
    assert interface_statistics(source)[0]["os_dropped"] == 3
    short = tmp_path / "short.pcapng"
    truncate_capture(source, short, 256)
    assert interface_statistics(short) == interface_statistics(source)


def test_incomplete_or_invalid_files_never_leave_a_finished_output(tmp_path):
    source = tmp_path / "bad.pcap"
    source.write_bytes(b"broken")
    target = tmp_path / "short.pcap"
    with pytest.raises(ValueError):
        truncate_capture(source, target, 256)
    assert not target.exists()
    with pytest.raises(ValueError):
        truncate_capture(source, source, 256)
    assert source.read_bytes() == b"broken"
