"""On-demand, bounded TShark dissection; raw bytes remain in the source capture."""
import json
import subprocess
import tempfile
import threading
import xml.etree.ElementTree as ET
from pathlib import Path

from .analyzer import AnalysisError


class PacketDissector:
    def __init__(self, executable: str | None, timeout: float):
        self.executable, self.timeout = executable, timeout
        self.slots = threading.BoundedSemaphore(2)

    def _query(self, path: Path, packet_id: int, output: str) -> bytes:
        if not self.executable:
            raise AnalysisError("TSHARK_UNAVAILABLE", "TShark 未就绪，暂时无法读取协议详情和原始字节")
        if not self.slots.acquire(timeout=1):
            raise AnalysisError("PACKET_QUERY_BUSY", "包详情查询繁忙，请稍后重试")
        try:
            command = [self.executable, "-n", "-r", str(path), "-c", str(packet_id),
                       "-Y", f"frame.number == {packet_id}", "-T", output,
                       "-o", "ip.defragment:FALSE", "-o", "ipv6.defragment:FALSE",
                       "-o", "tcp.desegment_tcp_streams:FALSE"]
            if output == "jsonraw":
                command += ["-j", "frame"]
            with tempfile.TemporaryFile() as stdout, tempfile.TemporaryFile() as stderr:
                try:
                    result = subprocess.run(command, stdout=stdout, stderr=stderr, timeout=self.timeout)
                except subprocess.TimeoutExpired as error:
                    raise AnalysisError("PACKET_QUERY_TIMEOUT", "包详情查询超时，请稍后重试或调整 PACKET_QUERY_TIMEOUT_SECONDS") from error
                except OSError as error:
                    raise AnalysisError("TSHARK_UNAVAILABLE", "TShark 无法启动，请检查服务配置") from error
                if result.returncode:
                    stderr.seek(0)
                    message = stderr.read(4096).decode("utf-8", errors="replace").strip()
                    raise AnalysisError("PACKET_QUERY_FAILED", f"无法读取原始抓包：{message}")
                if stdout.tell() > 16 * 1024**2:
                    raise AnalysisError("PACKET_DETAIL_TOO_LARGE", "单包解析结果超过 16 MiB，请使用 Wireshark 查看此包")
                stdout.seek(0)
                return stdout.read()
        finally:
            self.slots.release()

    def protocol_tree(self, path: Path, packet_id: int) -> list[dict]:
        def convert(element):
            def integer(name):
                try:
                    return int(element.get(name, ""))
                except ValueError:
                    return None
            return {"kind": "protocol" if element.tag == "proto" else "field",
                    "name": element.get("name", ""),
                    "label": element.get("showname") or element.get("show") or element.get("name", ""),
                    "display_value": element.get("show"), "raw_value": element.get("value"),
                    "position": integer("pos"), "length": integer("size"),
                    "attributes": dict(element.attrib),
                    "children": [convert(child) for child in element if child.tag in ("proto", "field")]}
        try:
            document = ET.fromstring(self._query(path, packet_id, "pdml"))
            packet = document.find("packet")
            if packet is None:
                raise ValueError("packet missing")
            return [convert(element) for element in packet if element.tag == "proto" and element.get("name") != "geninfo"]
        except (ET.ParseError, ValueError, RecursionError) as error:
            raise AnalysisError("INVALID_DISSECTION", "TShark 返回了无效或过深的协议字段") from error

    def raw_bytes(self, path: Path, packet_id: int, captured_length: int) -> bytes:
        try:
            document = json.loads(self._query(path, packet_id, "jsonraw"))
            data = bytes.fromhex(document[0]["_source"]["layers"]["frame_raw"][0])
            if len(data) != captured_length:
                raise ValueError("captured length changed")
            return data
        except (ValueError, KeyError, IndexError, TypeError) as error:
            raise AnalysisError("CAPTURE_CHANGED", "原始文件与逐包索引不一致，请重新导入") from error
