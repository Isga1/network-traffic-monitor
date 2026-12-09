import os
import shutil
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


@dataclass
class Settings:
    data_dir: Path = field(default_factory=lambda: Path(os.getenv("MONITOR_DATA_DIR", ROOT / "data")))
    tshark_path: str | None = field(default_factory=find_tshark)
    max_upload_bytes: int = field(default_factory=lambda: int(os.getenv("MAX_UPLOAD_BYTES", 128 * 1024**2)))
    raw_quota_bytes: int = field(default_factory=lambda: int(os.getenv("RAW_QUOTA_BYTES", 1024**3)))
    raw_retention_days: float = field(default_factory=lambda: float(os.getenv("RAW_RETENTION_DAYS", "7")))
    analysis_timeout_seconds: float = field(default_factory=lambda: float(os.getenv("ANALYSIS_TIMEOUT_SECONDS", "300")))

    def __post_init__(self):
        self.data_dir = self.data_dir.resolve()
        if min(self.max_upload_bytes, self.raw_quota_bytes, self.raw_retention_days, self.analysis_timeout_seconds) <= 0:
            raise ValueError("存储限额、保留时间和解析超时必须大于 0")
