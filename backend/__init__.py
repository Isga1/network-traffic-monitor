"""Network traffic panel and shared analysis core."""

from pathlib import Path

VERSION = (Path(__file__).resolve().parents[1] / "VERSION").read_text(encoding="ascii").strip()

_build_file = Path(__file__).resolve().parents[1] / "BUILD_ID"
BUILD_ID = _build_file.read_text(encoding="ascii").strip() if _build_file.is_file() else "source"
