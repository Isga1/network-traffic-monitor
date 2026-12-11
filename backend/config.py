import os
import shutil
import json
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def find_tshark() -> str | None:
    configured = os.getenv("TSHARK_PATH")
    if configured:
        return configured
    discovered = shutil.which("tshark")
    if discovered:
        return discovered
    windows_path = Path(os.getenv("ProgramFiles", "C:/Program Files")) / "Wireshark/tshark.exe"
    return str(windows_path) if windows_path.is_file() else None


def find_dumpcap() -> str | None:
    configured = os.getenv("DUMPCAP_PATH") or shutil.which("dumpcap")
    if configured:
        return configured
    tshark = find_tshark()
    sibling = Path(tshark).with_name("dumpcap.exe" if os.name == "nt" else "dumpcap") if tshark else None
    return str(sibling) if sibling and sibling.is_file() else None


@dataclass
class Settings:
    data_dir: Path = field(default_factory=lambda: Path(os.getenv("MONITOR_DATA_DIR", ROOT / "data")))
    tshark_path: str | None = field(default_factory=find_tshark)
    max_upload_bytes: int = field(default_factory=lambda: int(os.getenv("MAX_UPLOAD_BYTES", 128 * 1024**2)))
    raw_quota_bytes: int = field(default_factory=lambda: int(os.getenv("RAW_QUOTA_BYTES", 2 * 1024**3)))
    raw_retention_days: float = field(default_factory=lambda: float(os.getenv("RAW_RETENTION_DAYS", "7")))
    analysis_timeout_seconds: float = field(default_factory=lambda: float(os.getenv("ANALYSIS_TIMEOUT_SECONDS", "300")))
    packet_query_timeout_seconds: float = field(default_factory=lambda: float(os.getenv("PACKET_QUERY_TIMEOUT_SECONDS", "30")))
    mode: str = field(default_factory=lambda: os.getenv("MONITOR_MODE", "panel"))
    agent_token: str = field(default_factory=lambda: os.getenv("AGENT_TOKEN", ""))
    dumpcap_path: str | None = field(default_factory=find_dumpcap)
    capture_max_seconds: int = field(default_factory=lambda: int(os.getenv("CAPTURE_MAX_SECONDS", "60")))
    capture_max_bytes: int = field(default_factory=lambda: int(os.getenv("CAPTURE_MAX_BYTES", str(128 * 1024**2))))
    capture_interfaces: list[str] = field(default_factory=lambda: json.loads(os.getenv("CAPTURE_INTERFACES", "[]")))
    capture_profiles: dict[str, str] = field(default_factory=lambda: json.loads(os.getenv("CAPTURE_PROFILES", '{"all":"","tcp":"tcp","https-baseline":"tcp and port 443","dns":"port 53"}')))
    node_timeout_seconds: float = field(default_factory=lambda: float(os.getenv("NODE_TIMEOUT_SECONDS", "3")))
    node_query_timeout_seconds: float = field(default_factory=lambda: float(os.getenv("NODE_QUERY_TIMEOUT_SECONDS", "45")))
    node_ca_bundle: str | None = field(default_factory=lambda: os.getenv("NODE_CA_BUNDLE"))
    allow_insecure_node_http: bool = field(default_factory=lambda: os.getenv("ALLOW_INSECURE_NODE_HTTP", "0") == "1")
    web_enabled: bool = field(default_factory=lambda: os.getenv("MONITOR_NO_WEB", "0") != "1")
    monitor_segment_seconds: float = field(default_factory=lambda: float(os.getenv("MONITOR_SEGMENT_SECONDS", "10")))
    monitor_segment_bytes: int = field(default_factory=lambda: int(os.getenv("MONITOR_SEGMENT_BYTES", str(16 * 1024**2))))
    monitor_queue_size: int = field(default_factory=lambda: int(os.getenv("MONITOR_QUEUE_SIZE", "4")))
    node_health_interval_seconds: float = field(default_factory=lambda: float(os.getenv("NODE_HEALTH_INTERVAL_SECONDS", "15")))

    def __post_init__(self):
        if self.mode == "agent" and self.data_dir == ROOT / "data" and not os.getenv("MONITOR_DATA_DIR"):
            self.data_dir = ROOT / "agent-data"
        self.data_dir = self.data_dir.resolve()
        if min(self.max_upload_bytes, self.raw_quota_bytes, self.raw_retention_days, self.analysis_timeout_seconds, self.packet_query_timeout_seconds) <= 0:
            raise ValueError("存储限额、保留时间和解析超时必须大于 0")
        if self.mode not in ("panel", "agent"):
            raise ValueError("MONITOR_MODE 须为 panel 或 agent")
        if self.raw_quota_bytes > 5 * 1024**3:
            raise ValueError("原包配额不可超过 5 GiB 硬上限")
        if not .1 <= self.monitor_segment_seconds <= 10 or not 131072 <= self.monitor_segment_bytes <= 16 * 1024**2 or not 1 <= self.monitor_queue_size <= 8:
            raise ValueError("持续采集轮转时长须为 0.1–10 秒，容量为 128 KiB–16 MiB，队列为 1–8 项")
        if not 1 <= self.node_health_interval_seconds <= 300:
            raise ValueError("后台健康检查间隔须为 1–300 秒")
        if self.mode == "agent" and (not 24 <= len(self.agent_token) <= 512 or any(not 33 <= ord(char) <= 126 for char in self.agent_token)):
            raise ValueError("Agent 必须配置 24–512 个非空格 ASCII 字符的独立 AGENT_TOKEN")
        if min(self.capture_max_seconds, self.node_timeout_seconds, self.node_query_timeout_seconds) <= 0 or self.capture_max_bytes < 131072:
            raise ValueError("采集时长、节点超时须大于 0，采集容量至少 128 KiB")
        if not isinstance(self.capture_interfaces, list) or not all(isinstance(value, str) for value in self.capture_interfaces):
            raise ValueError("CAPTURE_INTERFACES 须为网卡名称的 JSON 数组")
        if not isinstance(self.capture_profiles, dict) or not self.capture_profiles or not all(isinstance(k, str) and isinstance(v, str) for k, v in self.capture_profiles.items()):
            raise ValueError("CAPTURE_PROFILES 须为预设名称到 BPF 字符串的 JSON 对象")
