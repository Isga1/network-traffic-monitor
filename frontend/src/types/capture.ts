import type { DirectionStatistics, LocalIpStatus } from "./addresses";
import type { AddressGeo, AddressNote, Direction, Page } from "./common";
import type { OfflineAnalysis } from "./offline";

export type { DirectionStatistics, LocalIpStatus };
export interface Capture {
  analysis_kind?: "capture" | "monitor";
  monitor_status?: string | null;
  data_version?: number;
  analysis_statistics_available?: boolean;
  coverage?: AnalysisCoverage | null;
  traffic_resolutions?: number[];
  raw_layer?: string | null;
  raw_snaplen?: number | null;
  metadata_available?: boolean;
  flow_identity?: string;
  tool_statistics?: {
    available: boolean;
    interfaces: {
      received: number | null;
      interface_dropped: number | null;
      os_dropped: number | null;
    }[];
  } | null;
  capture_id: string;
  import_id: string;
  filename: string;
  source_type: string;
  source_label: string;
  interface?: string | null;
  local_ips: string[];
  local_networks?: string[];
  offline_analysis?: OfflineAnalysis | null;
  local_ip_status?: LocalIpStatus | null;
  direction_statistics?: DirectionStatistics | null;
  file_size: number;
  raw_available: boolean;
  removal_pending: boolean;
  removal_mode: "raw" | "batch" | null;
  packet_index_status:
    "pending" | "indexing" | "ready" | "unavailable" | "failed";
  packet_index_error: string | null;
  created_at: string;
  start_time: string | null;
  end_time: string | null;
  total_packet_count: number;
  analyzed_packet_count: number;
  skipped_packet_count: number;
  total_byte_count: number;
  analyzed_byte_count: number;
  flow_count: number | null;
  alert_count: number;
}
export interface HistoryCapture extends Omit<Capture, "analyzed_packet_count" | "analyzed_byte_count" | "skipped_packet_count" | "flow_count"> {
  analyzed_packet_count: number | null;
  analyzed_byte_count: number | null;
  skipped_packet_count: number | null;
  flow_count: number | null;
  count_basis?: "cumulative_published_segments";
  retained?: {
    segments: number;
    packet_index_segments: number;
    packet_index_packets: number;
    packet_index_frame_bytes: number;
    full_raw_segments: number;
    truncated_raw_segments: number;
    raw_file_bytes: number;
    flow_only_segments?: number;
    aggregate_only_segments: number;
    unavailable_statistics_segments: number;
  };
}
export interface AnalysisCoverage {
  totals_available?: boolean;
  totals_from_aggregates?: boolean;
  aggregate_resolutions?: number[];
  capture_modes?: Record<string, number>;
  layers: Record<string, number>;
  partial_metadata: boolean;
  retention_version?: string;
  unavailable_ranges: {
    start: string | null;
    end: string | null;
    kind: string;
    reason: string;
  }[];
  unavailable_count: number;
  gap_count?: number;
  detail_included?: boolean;
  gaps: {
    id: number;
    started_at: string | null;
    ended_at: string | null;
    message: string;
  }[];
  pending: boolean;
  latest_analyzed_at: string | null;
}
export interface ImportJob {
  import_id: string;
  offline_analysis?: OfflineAnalysis | null;
  capture_id: string | null;
  filename: string;
  created_at: string;
  status: "queued" | "analyzing" | "completed" | "failed";
  processed_packets: number;
  error: { code: string; message: string } | null;
}
export interface Flow {
  address_notes?: Record<string, AddressNote> | null;
  address_geo?: Record<string, AddressGeo> | null;
  flow_id: number;
  protocol: string;
  a_ip: string;
  a_port: number;
  b_ip: string;
  b_port: number;
  start_time: string;
  end_time: string;
  a_to_b_packets: number;
  a_to_b_bytes: number;
  b_to_a_packets: number;
  b_to_a_bytes: number;
  packet_count: number;
  byte_count: number;
  direction: Direction;
}
export interface TrafficPoint {
  rx_packets?: number | null;
  rx_bytes?: number | null;
  tx_packets?: number | null;
  tx_bytes?: number | null;
  inbound_packets?: number | null;
  inbound_bytes?: number | null;
  outbound_packets?: number | null;
  outbound_bytes?: number | null;
  unknown_packets?: number | null;
  unknown_bytes?: number | null;
  source?: "interface_counters";
  capture_modes?: string[];
  coverage_end?: string;
  duration_seconds?: number;
  bucket_start: string;
  packet_count: number | null;
  byte_count: number | null;
  state?:
    | "observed"
    | "zero"
    | "pending"
    | "gap"
    | "expired"
    | "unavailable"
    | "observed_partial";
  reason?: string | null;
  connect_prev?: boolean;
  partial_packet_count?: number;
  partial_byte_count?: number;
}
export interface TrafficPage extends Page<TrafficPoint> {
  direction?: Direction | null;
  retention?: Record<string, [number, number][]>;
  retention_truncated?: boolean;
  interval_seconds?: number;
  coverage_start: string | null;
  coverage_end: string | null;
}
export interface Health {
  mode: "panel" | "agent";
  capture_ready: boolean;
  capture_error?: string | null;
  dumpcap?: { available: boolean; message?: string | null } | null;
  analysis_ready: boolean;
  tshark: { version: string | null; message: string | null };
  limits: {
    max_upload_bytes: number;
    capture_max_bytes?: number;
    raw_quota_bytes: number;
    raw_retention_days: number;
  };
}
