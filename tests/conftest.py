import ipaddress
import struct
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend.config import ROOT, Settings, find_tshark
from backend.core.analyzer import check_tshark
from backend.main import create_app


@pytest.fixture(scope="session")
def tshark():
    executable = find_tshark()
    if not check_tshark(executable)["available"]:
        pytest.fail("验收测试需要真实 TShark，请安装 Wireshark 并配置 TSHARK_PATH")
    return executable


@pytest.fixture
def settings(tmp_path, tshark):
    return Settings(data_dir=tmp_path / "data", tshark_path=tshark)


@pytest.fixture
def client(settings):
    with TestClient(create_app(settings)) as instance:
        yield instance


@pytest.fixture
def baseline():
    return ROOT / "document/testdata/tcp-baseline.pcapng"


def import_file(client, path: Path, local_ips=("172.18.19.4",), name=None):
    with path.open("rb") as source:
        response = client.post("/api/v1/imports", files={"file": (name or path.name, source)},
                               data={"local_ips": list(local_ips), "source_label": "验收测试"})
    assert response.status_code == 202, response.text
    job = response.json()
    assert job["status"] == "queued"
    assert job["capture_id"] is None
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        job = client.get(f"/api/v1/imports/{job['import_id']}").json()
        if job["status"] in ("completed", "failed"):
            return job
        time.sleep(.03)
    pytest.fail("导入未在 30 秒内完成")


def frame(source="10.0.0.1", destination="10.0.0.2", source_port=50000, destination_port=443,
          protocol="TCP", flags=2):
    src, dst = ipaddress.ip_address(source), ipaddress.ip_address(destination)
    if protocol == "TCP":
        transport = struct.pack("!HHIIHHHH", source_port, destination_port, 1, 0, (5 << 12) | flags, 8192, 0, 0)
        next_header = 6
    else:
        transport = struct.pack("!HHHH", source_port, destination_port, 12, 0) + b"test"
        next_header = 17
    if src.version == 4:
        network = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(transport), 1, 0, 64, next_header, 0, src.packed, dst.packed)
        ethertype = 0x0800
    else:
        network = struct.pack("!IHBB16s16s", 6 << 28, len(transport), next_header, 64, src.packed, dst.packed)
        ethertype = 0x86DD
    return bytes.fromhex("00112233445566778899aabb") + struct.pack("!H", ethertype) + network + transport


def write_pcap(path: Path, records):
    with path.open("wb") as output:
        output.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for timestamp, packet, original_length in records:
            seconds = int(timestamp)
            output.write(struct.pack("<IIII", seconds, round((timestamp - seconds) * 1_000_000), len(packet), original_length or len(packet)))
            output.write(packet)
    return path
