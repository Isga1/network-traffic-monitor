from typing import Generic, Literal, TypeVar

from pydantic import BaseModel, Field

Direction = Literal["inbound", "outbound", "unknown"]
ImportState = Literal["queued", "analyzing", "completed", "failed"]
T = TypeVar("T")


class Page(BaseModel, Generic[T]):
    items: list[T]
    total: int
    limit: int
    offset: int


class SortedPage(Page[T], Generic[T]):
    sort: str | None = None
    order: str | None = None
    count_scope: str | None = None
    geoip_status: dict | None = None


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
    offline_analysis: dict | None = None
    error: ErrorDetail | None = None


class CaptureSummary(BaseModel):
    analysis_kind: str = "capture"
    monitor_status: str | None = None
    coverage: dict | None = None
    analysis_statistics_available: bool = True
    traffic_resolutions: list[int] = Field(default_factory=lambda: [1, 60, 3600])
    raw_layer: str | None = None
    raw_snaplen: int | None = None
    metadata_available: bool = True
    monitor_id: str | None = None
    segment_index: int | None = None
    flow_identity: str = "batch_bidirectional_five_tuple"
    tool_statistics: dict | None = None
    protected_until: str | None = None
    capture_id: str
    import_id: str
    filename: str
    source_type: str
    source_label: str
    interface: str | None
    local_ips: list[str]
    local_networks: list[str] = Field(default_factory=list)
    offline_analysis: dict | None = None
    local_ip_status: dict | None = None
    direction_statistics: dict | None = None
    file_size: int
    raw_available: bool
    removal_pending: bool = False
    removal_mode: Literal["raw", "batch"] | None = None
    packet_index_status: Literal[
        "pending", "indexing", "ready", "unavailable", "failed"
    ]
    packet_index_error: str | None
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
    alert_count: int


class MonitorHistoryRetention(BaseModel):
    segments: int
    packet_index_segments: int
    packet_index_packets: int
    packet_index_frame_bytes: int
    full_raw_segments: int
    truncated_raw_segments: int
    raw_file_bytes: int
    flow_only_segments: int = 0
    aggregate_only_segments: int
    unavailable_statistics_segments: int


class MonitorHistorySummary(CaptureSummary):
    analysis_kind: Literal["monitor"]
    count_basis: Literal["cumulative_published_segments"]
    data_version: int
    processed_segments: int
    monitor_started_at: str | None
    latest_closed_at: str | None
    latest_analyzed_at: str | None
    retained: MonitorHistoryRetention
    analyzed_packet_count: None
    analyzed_byte_count: None
    skipped_packet_count: None
    flow_count: None


HistoryPage = SortedPage[CaptureSummary | MonitorHistorySummary]


class FlowSummary(BaseModel):
    address_notes: dict | None = None
    address_geo: dict | None = None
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
    inbound_packets: int | None = None
    inbound_bytes: int | None = None
    outbound_packets: int | None = None
    outbound_bytes: int | None = None
    unknown_packets: int | None = None
    unknown_bytes: int | None = None
    bucket_start: str
    packet_count: int
    byte_count: int


class TrafficPage(Page[TrafficPoint]):
    coverage_start: str | None
    coverage_end: str | None
    direction: Direction | None
    interval_seconds: int = 1


class PacketSummary(BaseModel):
    address_notes: dict | None = None
    address_geo: dict | None = None
    original_captured_length: int | None = 0
    replay: bool = False
    raw_layer: str | None = None
    tcp_flags: int | None = None
    packet_id: int
    capture_id: str
    timestamp: str
    timestamp_epoch: str
    frame_length: int
    captured_length: int
    source: str
    destination: str
    source_ip: str | None
    destination_ip: str | None
    source_port: int | None
    destination_port: int | None
    protocol: str
    transport_protocol: str | None
    protocols: list[str]
    info: str
    direction: Direction
    flow_id: int | None


class ProtocolNode(BaseModel):
    kind: Literal["protocol", "field"]
    name: str
    label: str
    display_value: str | None
    raw_value: str | None
    position: int | None
    length: int | None
    attributes: dict[str, str]
    byte_mapping: dict
    children: list["ProtocolNode"] = Field(default_factory=list)


class PacketDetail(PacketSummary):
    protocol_tree: list[ProtocolNode]
