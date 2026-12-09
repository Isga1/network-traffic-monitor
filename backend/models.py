from typing import Generic, Literal, TypeVar

from pydantic import BaseModel

Direction = Literal["inbound", "outbound", "unknown"]
ImportState = Literal["queued", "analyzing", "completed", "failed"]
T = TypeVar("T")


class Page(BaseModel, Generic[T]):
    items: list[T]
    total: int
    limit: int
    offset: int


class ErrorDetail(BaseModel):
    code: str
    message: str


class ImportStatus(BaseModel):
    import_id: str
    status: ImportState
    capture_id: str | None = None
    filename: str
    created_at: str
    processed_packets: int
    error: ErrorDetail | None = None


class CaptureSummary(BaseModel):
    capture_id: str
    import_id: str
    filename: str
    source_type: str
    source_label: str
    interface: str | None
    local_ips: list[str]
    file_size: int
    raw_available: bool
    status: ImportState
    created_at: str
    completed_at: str | None
    start_time: str | None
    end_time: str | None
    total_packet_count: int
    analyzed_packet_count: int
    skipped_packet_count: int
    total_byte_count: int
    analyzed_byte_count: int
    flow_count: int


class FlowSummary(BaseModel):
    flow_id: int
    protocol: str
    a_ip: str
    a_port: int
    b_ip: str
    b_port: int
    start_time: str
    end_time: str
    a_to_b_packets: int
    a_to_b_bytes: int
    b_to_a_packets: int
    b_to_a_bytes: int
    packet_count: int
    byte_count: int
    direction: Direction


class TrafficPoint(BaseModel):
    bucket_start: str
    packet_count: int
    byte_count: int


class TrafficPage(Page[TrafficPoint]):
    coverage_start: str | None
    coverage_end: str | None
    direction: Direction | None
    interval_seconds: int = 1
