import type { OfflineAnalysis } from "./offline-analysis";
import type { DirectionStatistics, LocalIpStatus } from "./local-addresses";
export type Direction = "inbound" | "outbound" | "unknown";
export type Trust = "neutral" | "trusted" | "watch";
export interface AddressNote {
  address: string;
  node_id: string | null;
  note: string;
  trust: Trust;
  labels: string[];
}
export interface AddressGeo {
  kind: "public" | "unknown" | "private" | "loopback" | "link_local" | "reserved" | "multicast" | "unspecified" | "shared";
  country_code?: string;
  country_name?: string;
  asn?: number;
  organization?: string;
}
interface GeoIpDataset {
  state: "disabled" | "unavailable" | "ready" | "stale";
  version: string | null;
  updated_at: string | null;
}
export interface GeoIpStatus {
  country: GeoIpDataset;
  asn: GeoIpDataset;
}
export interface IPStats {
  ip: string;
  local: boolean;
  flow_count: number;
  packet_count: number;
  byte_count: number;
  first_seen: string;
  last_seen: string;
  inbound_packets: number;
  outbound_packets: number;
  inbound_bytes: number;
  outbound_bytes: number;
  unknown_packets: number;
  address_notes?: Record<string, AddressNote> | null;
  address_geo?: Record<string, AddressGeo> | null;
}
export interface Participation {
  requested: [string | null, string | null];
  source: string;
  grain?: number | null;
  ranges: [number, number][];
  truncated: boolean;
  known_count: number;
  missing_count: number;
  unknown_count: number;
  status: "complete" | "partial" | "unavailable" | "unknown";
}
export interface Page<T> {
  participation?: Participation;
  coverage?: AnalysisCoverage;
  geoip_status?: GeoIpStatus | null;
  sort?: string | null;
  order?: "asc" | "desc" | null;
  count_scope?: "window" | null;
  window_applied?: boolean;
  data_version?: number;
  items: T[];
  total: number;
  limit: number;
  offset: number;
}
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
export interface PacketSummary {
  address_notes?: Record<string, AddressNote> | null;
  address_geo?: Record<string, AddressGeo> | null;
  raw_layer?: string | null;
  original_captured_length?: number | null;
  replay?: boolean;
  tcp_flags?: number | null;
  packet_id: number;
  capture_id: string;
  timestamp: string;
  timestamp_epoch: string;
  frame_length: number;
  captured_length: number;
  source: string;
  destination: string;
  source_ip: string | null;
  destination_ip: string | null;
  source_port: number | null;
  destination_port: number | null;
  protocol: string;
  transport_protocol: string | null;
  protocols: string[];
  info: string;
  direction: Direction;
  flow_id: number | null;
}
export interface ProtocolNode {
  kind: "protocol" | "field";
  name: string;
  label: string;
  display_value: string | null;
  raw_value: string | null;
  position: number | null;
  length: number | null;
  attributes: Record<string, string>;
  byte_mapping: {
    available: boolean;
    reason: string | null;
    bit_positions: number[];
  };
  children: ProtocolNode[];
}
export interface PacketDetail extends PacketSummary {
  protocol_tree: ProtocolNode[];
}
export interface InsightCount {
  name: string;
  packet_count: number;
  byte_count: number;
}
export interface CaptureInsights {
  participation?: Participation;
  capture_id: string;
  total_packet_count: number;
  total_byte_count: number;
  capture_total_packet_count: number;
  capture_total_byte_count: number;
  distribution: InsightCount[];
  classification_order: string[];
  classification_version: string;
  distribution_exclusive: boolean;
  remote_hosts: InsightCount[];
  remote_ports: InsightCount[];
  remote_hosts_remainder: Omit<InsightCount, "name">;
  remote_ports_remainder: Omit<InsightCount, "name">;
  remote_packet_count: number;
  unassigned_packet_count: number;
  local_ips: string[];
  local_networks?: string[];
  dimension_overflow?: Record<string, { packet_count: number; byte_count: number }>;
  hierarchy: (InsightCount & {
    path: string;
    parent: string | null;
    depth: number;
  })[];
  filtered: boolean;
  byte_basis: string;
}
export class APIError extends Error {
  constructor(
    message: string,
    public code: string,
    public status: number,
  ) {
    super(message);
  }
}
export function checkCloudflareChallenge(response: Response) {
  if (response.headers.get("cf-mitigated")?.trim().toLowerCase() === "challenge") {
    const ray = response.headers.get("cf-ray");
    const reference = ray && /^[a-f0-9]{8,40}(?:-[a-z0-9]{2,12})?$/i.test(ray) ? `（CF-Ray ${ray}）` : "";
    throw new APIError(`Cloudflare 要求浏览器验证${reference}。请打开或刷新面板首页完成验证，再手动重试。`,
      "CLOUDFLARE_CHALLENGE", response.status);
  }
}
async function checked(response: Response): Promise<Response> {
  checkCloudflareChallenge(response);
  if (!response.ok) {
    const body = await response.json().catch(() => null);
    if (response.status === 401 && body?.error?.code === "LOGIN_REQUIRED")
      window.dispatchEvent(new Event("monitor-login-required"));
    const detail = body?.error?.details
      ?.map(
        (item: { field: string; message: string }) =>
          `${item.field}: ${item.message}`,
      )
      .join("；");
    throw new APIError(
      detail || body?.error?.message || `请求失败（${response.status}）`,
      body?.error?.code || "HTTP_ERROR",
      response.status,
    );
  }
  return response;
}
export async function requestBytes(
  path: string,
  signal: AbortSignal,
): Promise<Uint8Array> {
  const response = await checked(await fetch(`/api/v1${path}`, { signal }));
  return new Uint8Array(await response.arrayBuffer());
}
export interface TrafficPage extends Page<TrafficPoint> {
  retention?: Record<string, [number, number][]>;
  retention_truncated?: boolean;
  interval_seconds?: number;
  coverage_start: string | null;
  coverage_end: string | null;
}
export interface Health {
  mode: "panel" | "agent";
  capture_ready: boolean;
  analysis_ready: boolean;
  tshark: { version: string | null; message: string | null };
  limits: {
    max_upload_bytes: number;
    raw_quota_bytes: number;
    raw_retention_days: number;
  };
}
export interface NodeInfo {
  transport?: "http" | "wss";
  agent_version?: string | null;
  agent_build?: string | null;
  installation_status?: string | null;
  node_id: string;
  name: string;
  base_url: string;
  reachability: string;
  checked_at: string | null;
  error: string | null;
  health: Health | null;
}
export interface CaptureJob {
  result_deleted: boolean;
  job_id: string;
  request_id: string;
  status:
    "queued" | "capturing" | "analyzing" | "completed" | "failed" | "cancelled";
  interface: string;
  profile: string;
  duration_seconds: number;
  max_bytes: number;
  local_ips: string[];
  local_ip_status?: LocalIpStatus | null;
  source_label: string;
  created_at: string;
  capture_id: string | null;
  stop_requested: boolean;
  end_reason: string | null;
  error: { code: string; message: string } | null;
}
export interface CaptureInterface {
  name: string;
  index: number;
  description: string;
  addresses: string[];
  address_reason?: string | null;
  loopback: boolean;
}
export interface CaptureOptions {
  adaptive_summary?: boolean;
  items: CaptureInterface[];
  profiles: { name: string; filter: string }[];
  limits: { duration_seconds: number; max_bytes: number };
}
export interface AlertRule {
  rule_id: string;
  name: string;
  metric: "packets_per_second" | "bytes_per_second";
  direction: "all" | Direction;
  comparison: "gt" | "gte";
  threshold: number;
  severity: "warning" | "critical";
  enabled: boolean;
  revision: number;
}
export interface TrafficAlert {
  alert_id: string;
  capture_id: string;
  rule_id: string;
  rule_name: string;
  rule_revision: number;
  metric: string;
  direction: "all" | Direction;
  comparison: "gt" | "gte";
  threshold: number;
  observed_value: number;
  severity: string;
  window_start: string;
  window_end: string;
}
export const captureStates = {
  queued: "等待采集",
  capturing: "正在采集",
  analyzing: "正在解析",
  completed: "已完成",
  failed: "失败",
  cancelled: "已取消",
};
export const directions = {
  inbound: "入站",
  outbound: "出站",
  unknown: "未知",
};
export const states = {
  queued: "等待解析",
  analyzing: "正在解析",
  completed: "导入完成",
  failed: "导入失败",
};
export async function request<T>(
  path: string,
  options?: RequestInit,
): Promise<T> {
  const response = await fetch(`/api/v1${path}`, {
    signal: AbortSignal.timeout(30000),
    ...options,
  });
  return (await (await checked(response)).json()) as T;
}
export const querySignal = (signal: AbortSignal) => AbortSignal.any([signal, AbortSignal.timeout(30000)]);
export function newRequestId(): string {
  if (typeof crypto.randomUUID === "function") return crypto.randomUUID();
  const buffer = crypto.getRandomValues(new Uint8Array(16));
  buffer[6] = (buffer[6]! & 15) | 64;
  buffer[8] = (buffer[8]! & 63) | 128;
  const hex = Array.from(buffer, (value) => value.toString(16).padStart(2, "0")).join("");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}
export async function requestArchive(path: string, body: unknown): Promise<Blob> {
  const response = await checked(await fetch(`/api/v1${path}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(60000),
  }));
  if (!response.headers.get("content-type")?.startsWith("application/zip"))
    throw new Error("服务没有返回抓包归档");
  return response.blob();
}
export function query(
  values: Record<string, string | number | null | undefined>,
): string {
  const params = new URLSearchParams();
  Object.entries(values).forEach(([key, value]) => {
    if (value !== "" && value != null) params.set(key, String(value));
  });
  return `?${params}`;
}
export function number(value: number): string {
  return value.toLocaleString("zh-CN");
}
export function bytes(value: number): string {
  const units = ["B", "KiB", "MiB", "GiB"];
  const index =
    value > 0 ? Math.min(3, Math.floor(Math.log(value) / Math.log(1024))) : 0;
  return `${(value / 1024 ** index).toLocaleString("zh-CN", { maximumFractionDigits: index ? 2 : 0 })} ${units[index]}`;
}
export function date(value: string | null, timeOnly = false): string {
  if (!value) return "—";
  return new Date(value).toLocaleString(
    "zh-CN",
    timeOnly
      ? { hour12: false, hour: "2-digit", minute: "2-digit", second: "2-digit" }
      : {
          hour12: false,
          month: "2-digit",
          day: "2-digit",
          hour: "2-digit",
          minute: "2-digit",
          second: "2-digit",
        },
  );
}
