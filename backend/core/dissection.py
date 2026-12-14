"""On-demand, bounded TShark dissection; raw bytes remain in the source capture."""
import json
import re
import subprocess
import tempfile
import threading
import xml.etree.ElementTree as ET
from collections import OrderedDict
from pathlib import Path

from .analyzer import AnalysisError, capture_input


class PacketDissector:
    CACHE_BYTES = 8 * 1024**2
    CACHE_ENTRIES = 128

    def __init__(self, executable: str | None, timeout: float):
        self.executable, self.timeout = executable, timeout
        self.slots = threading.BoundedSemaphore(2)
        self.cache = OrderedDict()
        self.cache_bytes = 0
        self.cache_lock = threading.Lock()

    def _query(self, path: Path, packet_id: int, output: str) -> bytes:
        if not self.executable:
            raise AnalysisError("TSHARK_UNAVAILABLE", "TShark 未就绪，暂时无法读取协议详情和原始字节")
        try:
            stat = path.stat()
        except OSError as error:
            raise AnalysisError("CAPTURE_CHANGED", "原始抓包文件已变更，请重新查询") from error
        key = (path, stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns, packet_id, output)
        with self.cache_lock:
            if key in self.cache:
                self.cache.move_to_end(key)
                return self.cache[key]
        if not self.slots.acquire(timeout=1):
            raise AnalysisError("PACKET_QUERY_BUSY", "包详情查询繁忙，请稍后重试")
        try:
            command = [self.executable, "-n", "-r", str(path), "-c", str(packet_id),
                       "-Y", f"frame.number == {packet_id}", "-T", output,
                       "-o", "ip.defragment:FALSE", "-o", "ipv6.defragment:FALSE",
                       "-o", "tcp.desegment_tcp_streams:FALSE"]
            if output == "jsonraw":
                command += ["-j", "frame"]
            with tempfile.TemporaryFile() as stdout, tempfile.TemporaryFile() as stderr, capture_input(path, command) as source_stream:
                try:
                    result = subprocess.run(command, stdin=source_stream, stdout=stdout, stderr=stderr, timeout=self.timeout)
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
                data = stdout.read()
                if len(data) <= self.CACHE_BYTES:
                    with self.cache_lock:
                        self.cache_bytes -= len(self.cache.pop(key, b""))
                        self.cache[key] = data
                        self.cache_bytes += len(data)
                        while self.cache_bytes > self.CACHE_BYTES or len(self.cache) > self.CACHE_ENTRIES:
                            _, old = self.cache.popitem(last=False)
                            self.cache_bytes -= len(old)
                return data
        finally:
            self.slots.release()

    def protocol_tree(self, path: Path, packet_id: int) -> list[dict]:
        def convert(element):
            def integer(name):
                try:
                    return int(element.get(name, ""))
                except ValueError:
                    return None
            position, length = integer("pos"), integer("size")
            name = element.get("name", "")
            generated = element.get("generated", "").lower() in ("true", "1")
            external = element.get("datasource", element.get("data_source", "0")) != "0"
            reliable = position is not None and position >= 0 and length is not None and length > 0
            reliable = reliable and not generated and not external and "reassembled" not in name
            if element.tag != "proto" and not element.get("value") and not element.get("unmaskedvalue"):
                reliable = False
            bit_pattern = re.match(r"^([01. ]+)\s*=", element.get("showname", ""))
            bit_positions = []
            if bit_pattern and reliable:
                pattern = bit_pattern[1].replace(" ", "")
                # PDML may show a 16-bit mask for a one-byte field; use the trailing byte.
                pattern = pattern[-length * 8:]
                bit_positions = [index for index, value in enumerate(pattern) if value in "01"]
            mapping = {"available": bool(reliable), "reason": None if reliable else "派生、重组、无捕获字节或缺少可靠偏移的字段不可定位",
                       "bit_positions": bit_positions}
            return {"kind": "protocol" if element.tag == "proto" else "field",
                    "name": element.get("name", ""),
                    "label": element.get("showname") or element.get("show") or element.get("name", ""),
                    "display_value": element.get("show"), "raw_value": element.get("value"),
                    "position": position, "length": length, "byte_mapping": mapping,
                    "attributes": dict(element.attrib),
                    "children": [convert(child) for child in element if child.tag in ("proto", "field")]}
        try:
            document = ET.fromstring(self._query(path, packet_id, "pdml"))
            packet = document.find("packet")
            if packet is None:
                raise ValueError("packet missing")
            nodes = [convert(element) for element in packet if element.tag == "proto" and element.get("name") != "geninfo"]
            caplen = packet.find("./proto[@name='geninfo']/field[@name='caplen']")
            captured_length = int(caplen.get("show")) if caplen is not None else None
            def validate(node, parent_reliable=True):
                mapping = node["byte_mapping"]
                available = mapping["available"] and parent_reliable
                if captured_length is not None and node["position"] is not None and node["length"] is not None:
                    available = available and node["position"] + node["length"] <= captured_length
                if not available:
                    mapping.update(available=False, reason="派生、重组、超出捕获范围或缺少可靠偏移的字段不可定位", bit_positions=[])
                # Zero-length synthetic groups need not invalidate real child fields.
                inherit = (parent_reliable and "reassembled" not in node["name"]
                           and node["attributes"].get("generated", "").lower() not in ("true", "1")
                           and node["attributes"].get("datasource", node["attributes"].get("data_source", "0")) == "0")
                for child in node["children"]:
                    validate(child, inherit)
            for node in nodes:
                validate(node)
            return nodes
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
