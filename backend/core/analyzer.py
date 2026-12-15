import csv
import ipaddress
import math
import os
from contextlib import contextmanager
import subprocess
import tempfile
import threading
from dataclasses import dataclass, field
from decimal import Decimal, ROUND_FLOOR
from pathlib import Path
from typing import Callable

FIELDS = (
    "frame.time_epoch", "frame.len", "ip.src", "ip.dst", "ipv6.src", "ipv6.dst",
    "tcp.srcport", "tcp.dstport", "udp.srcport", "udp.dstport",
    "tcp.flags.syn", "tcp.flags.ack", "frame.protocols",
    "frame.number", "frame.cap_len", "_ws.col.Source", "_ws.col.Destination",
    "_ws.col.Protocol", "_ws.col.Info",
    "tcp.flags",
)


SUMMARY_FIELDS = tuple(name for name in FIELDS if not name.startswith("_ws.col."))


class AnalysisError(Exception):
    def __init__(self, code: str, message: str):
        self.code = code
        super().__init__(message)


def packet_direction(source: str, destination: str, local_ips: set[str]) -> str:
    source_local, destination_local = source in local_ips, destination in local_ips
    if source_local == destination_local:
        return "unknown"
    return "outbound" if source_local else "inbound"


def endpoint_key(endpoint: tuple[str, int]):
    address = ipaddress.ip_address(endpoint[0])
    return address.version, int(address), endpoint[1]


@dataclass
class Flow:
    protocol: str
    a: tuple[str, int]
    b: tuple[str, int]
    start_time: float
    end_time: float
    a_to_b_packets: int = 0
    a_to_b_bytes: int = 0
    b_to_a_packets: int = 0
    b_to_a_bytes: int = 0
    initiators: set[tuple[str, int]] = field(default_factory=set)
    index: int = 0

    def direction(self, local_ips: set[str]) -> str:
        if len(self.initiators) != 1:
            return "unknown"
        source = next(iter(self.initiators))
        target = self.b if source == self.a else self.a
        return packet_direction(source[0], target[0], local_ips)


@dataclass
class Analysis:
    total_packets: int = 0
    analyzed_packets: int = 0
    total_bytes: int = 0
    analyzed_bytes: int = 0
    directed_packets: int = 0
    directed_bytes: int = 0
    start_time: float | None = None
    end_time: float | None = None
    flows: dict = field(default_factory=dict)
    buckets: dict = field(default_factory=dict)
    flows_complete: bool = True
    traffic_grain: int = 1


@dataclass
class PacketRecord:
    packet_id: int
    time_seconds: int
    time_nanoseconds: int
    frame_length: int
    captured_length: int
    source: str
    destination: str
    protocol: str
    protocols: str
    info: str
    source_ip: str | None = None
    destination_ip: str | None = None
    source_port: int | None = None
    destination_port: int | None = None
    transport_protocol: str | None = None
    direction: str = "unknown"
    tcp_flags: int | None = None
    flow_index: int | None = None


def check_tshark(executable: str | None) -> dict:
    if not executable:
        return {"available": False, "version": None, "message": "未找到 TShark，请安装 Wireshark 或设置 TSHARK_PATH"}
    try:
        result = subprocess.run([executable, "--version"], capture_output=True, text=True,
                                encoding="utf-8", errors="replace", timeout=10)
        if result.returncode:
            raise OSError("TShark 无法启动")
        return {"available": True, "version": result.stdout.splitlines()[0], "message": None}
    except (OSError, subprocess.SubprocessError) as error:
        return {"available": False, "version": None, "message": f"TShark 不可用：{error}"}


@contextmanager
def capture_input(path, command):
    """Stream retained files on distributions whose TShark lacks Zstd."""
    if path.suffix != ".zst" or os.environ.get("MONITOR_STREAM_ZSTD") != "1":
        yield None
        return
    from ..pcap import open_capture

    command[command.index("-r") + 1] = "-"
    read_fd, write_fd = os.pipe()
    errors = []

    def pump():
        try:
            with os.fdopen(write_fd, "wb", buffering=0) as sink, open_capture(path) as source:
                while chunk := source.read(65536):
                    remaining = memoryview(chunk)
                    while remaining:
                        written = sink.write(remaining)
                        if not written:
                            raise BrokenPipeError
                        remaining = remaining[written:]
        except BrokenPipeError:
            pass  # Single-frame requests stop at -c before EOF.
        except Exception as error:
            errors.append(error)

    worker = threading.Thread(target=pump, daemon=True)
    worker.start()
    try:
        with os.fdopen(read_fd, "rb") as source:
            yield source
    finally:
        worker.join(timeout=1)
    if errors:
        raise AnalysisError("INVALID_CAPTURE", "无法解压原始抓包") from errors[0]


def analyze_capture(path: Path, executable: str, local_ips: set[str], timeout: float = 300,
                    progress: Callable[[int], None] | None = None,
                    packet_sink: Callable[[PacketRecord], None] | None = None, *, only_frame: int | None = None,
                    aggregate_only: bool = False, fields_only: bool = False,
                    flow_limit: int | None = None, bucket_limit: int | None = None,
                    display_filter: str | None = None, background: bool = False,
                    feature_sink=None) -> Analysis:
    command = [executable, "-n", "-r", str(path), "-T", "fields", "-E", "occurrence=l",
               "-E", "quote=d", "-o", "ip.defragment:FALSE", "-o", "ipv6.defragment:FALSE",
               "-o", "tcp.desegment_tcp_streams:FALSE"]
    if only_frame is not None:
        command.extend(["-c", str(only_frame), "-Y", f"frame.number == {only_frame}"])
    fields = SUMMARY_FIELDS if fields_only else FIELDS
    if feature_sink and not fields_only:
        from ..detection_features import HTTP_FIELDS
        fields += HTTP_FIELDS

    def emit(packet, frame):
        if feature_sink:
            feature_sink(packet, frame)
        if packet_sink:
            packet_sink(packet)

    if display_filter is not None:
        command.extend(["-Y", display_filter])
    for name in fields:
        command.extend(["-e", name])
    result = Analysis()
    timed_out = threading.Event()
    # stderr goes to disk to avoid a full pipe deadlocking the streaming reader.
    with tempfile.TemporaryFile() as stderr, capture_input(path, command) as source_stream:
        try:
            priority = {"creationflags": subprocess.BELOW_NORMAL_PRIORITY_CLASS} if background and os.name == "nt" else {}
            process = subprocess.Popen(command, stdin=source_stream, stdout=subprocess.PIPE, stderr=stderr,
                                       text=True, encoding="utf-8", errors="replace", **priority)
            if background and hasattr(os, "setpriority"):
                try:
                    os.setpriority(os.PRIO_PROCESS, process.pid, 10)
                except OSError:
                    pass
        except OSError as error:
            raise AnalysisError("TSHARK_UNAVAILABLE", f"TShark 无法启动：{error}") from error

        def expire():
            timed_out.set()
            try:
                process.kill()
            except OSError:
                pass

        timer = threading.Timer(timeout, expire)
        timer.daemon = True
        timer.start()
        try:
            assert process.stdout is not None
            for values in csv.reader(process.stdout, delimiter="\t", quotechar='"'):
                if len(values) != len(fields):
                    raise AnalysisError("INVALID_FRAME", "TShark 返回了不完整的帧信息")
                frame = dict(zip(fields, values))
                precise_time = Decimal(frame["frame.time_epoch"])
                timestamp, length = float(precise_time), int(frame["frame.len"])
                if not math.isfinite(timestamp) or length < 0:
                    raise AnalysisError("INVALID_FRAME", "抓包文件包含无效的帧时间或长度")
                second = int(precise_time.to_integral_value(rounding=ROUND_FLOOR))
                # A nanosecond timestamp can round up to the next second as a float.
                # Preserve the exact UTC bucket and keep persisted coverage in that second.
                if math.floor(timestamp) != second:
                    timestamp = math.nextafter(timestamp, -math.inf)
                result.total_packets += 1
                result.total_bytes += length
                result.start_time = timestamp if result.start_time is None else min(timestamp, result.start_time)
                result.end_time = timestamp if result.end_time is None else max(timestamp, result.end_time)
                if progress and result.total_packets % 1000 == 0:
                    progress(result.total_packets)
                layers = frame["frame.protocols"].split(":")
                packet = PacketRecord(
                    packet_id=int(frame["frame.number"]), time_seconds=second,
                    time_nanoseconds=int((precise_time - second) * 1_000_000_000),
                    frame_length=length, captured_length=int(frame["frame.cap_len"]),
                    source=frame.get("_ws.col.Source", ""), destination=frame.get("_ws.col.Destination", ""),
                    protocol=frame.get("_ws.col.Protocol") or "UNKNOWN", protocols=frame["frame.protocols"],
                    info=frame.get("_ws.col.Info", "")[:4096],
                    tcp_flags=int(frame['tcp.flags'],0) if frame['tcp.flags'] else None,
                )
                # Keep endpoints from the same, innermost IP layer for tunneled packets.
                network_index = next((index for index in range(len(layers) - 1, -1, -1)
                                      if layers[index] in ("ip", "ipv6")), None)
                if network_index is None:
                    emit(packet, frame)
                    continue
                network = layers[network_index]
                packet.source_ip = frame[f"{network}.src"] or None
                packet.destination_ip = frame[f"{network}.dst"] or None
                if packet.source_ip and packet.destination_ip:
                    packet.source_ip = str(ipaddress.ip_address(packet.source_ip))
                    packet.destination_ip = str(ipaddress.ip_address(packet.destination_ip))
                    packet.source, packet.destination = packet.source_ip, packet.destination_ip
                    packet.direction = packet_direction(packet.source_ip, packet.destination_ip, local_ips)
                    if packet.direction != "unknown":
                        result.directed_packets += 1
                        result.directed_bytes += length
                transport = next((layer for layer in layers[network_index + 1:] if layer in ("tcp", "udp")), None)
                if not transport:
                    emit(packet, frame)
                    continue
                packet.transport_protocol = transport.upper()
                source_ip, destination_ip = frame[f"{network}.src"], frame[f"{network}.dst"]
                source_port, destination_port = frame[f"{transport}.srcport"], frame[f"{transport}.dstport"]
                if not all((source_ip, destination_ip, source_port, destination_port)):
                    emit(packet, frame)
                    continue
                packet.source_port, packet.destination_port = int(source_port), int(destination_port)
                if not aggregate_only and result.flows_complete:
                    source = (str(ipaddress.ip_address(source_ip)), int(source_port))
                    destination = (str(ipaddress.ip_address(destination_ip)), int(destination_port))
                    a, b = sorted((source, destination), key=endpoint_key)
                    key = (transport.upper(), a, b)
                    flow = result.flows.get(key)
                    if flow is None and flow_limit is not None and len(result.flows) >= flow_limit:
                        result.flows.clear()
                        result.flows_complete = False
                    else:
                        if flow is None:
                            flow = result.flows[key] = Flow(transport.upper(), a, b, timestamp, timestamp)
                            flow.index = len(result.flows)
                        packet.flow_index = flow.index
                        flow.start_time, flow.end_time = min(flow.start_time, timestamp), max(flow.end_time, timestamp)
                        if source == a:
                            flow.a_to_b_packets += 1
                            flow.a_to_b_bytes += length
                        else:
                            flow.b_to_a_packets += 1
                            flow.b_to_a_bytes += length
                        if transport == "tcp" and frame["tcp.flags.syn"].lower() in ("1", "true") and frame["tcp.flags.ack"].lower() in ("0", "false"):
                            flow.initiators.add(source)
                if bucket_limit is not None:
                    while result.traffic_grain:
                        grain = result.traffic_grain
                        key = (second // grain * grain, packet.direction)
                        if key in result.buckets or len(result.buckets) < bucket_limit:
                            break
                        result.traffic_grain = {1: 60, 60: 3600, 3600: 0}[grain]
                        coarser = result.traffic_grain
                        merged = {}
                        if coarser:
                            for (stamp, direction), (count, size) in result.buckets.items():
                                totals = merged.setdefault((stamp // coarser * coarser, direction), [0, 0])
                                totals[0] += count
                                totals[1] += size
                        result.buckets = merged
                if result.traffic_grain:
                    grain = result.traffic_grain
                    key = (second // grain * grain, packet.direction)
                    if aggregate_only and bucket_limit is None and len(result.buckets) >= 120 and key not in result.buckets:
                        raise AnalysisError("SUMMARY_BUCKET_LIMIT", "分段时间跨度异常，无法保存有界摘要")
                    bucket = result.buckets.setdefault(key, [0, 0])
                    bucket[0] += 1
                    bucket[1] += length
                result.analyzed_packets += 1
                result.analyzed_bytes += length
                emit(packet, frame)
            return_code = process.wait()
            if timed_out.is_set():
                raise AnalysisError("ANALYSIS_TIMEOUT", f"解析超过 {timeout:g} 秒，请缩小文件或调整解析超时")
            if return_code:
                stderr.seek(0)
                detail = stderr.read(4096).decode("utf-8", errors="replace").strip()
                raise AnalysisError("INVALID_CAPTURE", f"抓包文件解析失败：{detail or 'TShark 异常退出'}")
            return result
        finally:
            timer.cancel()
            if process.poll() is None:
                process.kill()
            process.wait()
            if process.stdout:
                process.stdout.close()
