export type Direction = "inbound" | "outbound" | "unknown";
export interface Page<T> {
  items: T[];
  total: number;
  limit: number;
  offset: number;
}
export interface Capture {
  capture_id: string;
  import_id: string;
  filename: string;
  source_type: string;
  source_label: string;
  local_ips: string[];
  file_size: number;
  raw_available: boolean;
  created_at: string;
  start_time: string | null;
  end_time: string | null;
  total_packet_count: number;
  analyzed_packet_count: number;
  skipped_packet_count: number;
  total_byte_count: number;
  analyzed_byte_count: number;
  flow_count: number;
}
export interface ImportJob {
  import_id: string;
  capture_id: string | null;
  filename: string;
  created_at: string;
  status: "queued" | "analyzing" | "completed" | "failed";
  processed_packets: number;
  error: { code: string; message: string } | null;
}
export interface Flow {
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
  bucket_start: string;
  packet_count: number;
  byte_count: number;
}
export interface TrafficPage extends Page<TrafficPoint> {
  coverage_start: string | null;
  coverage_end: string | null;
}
export interface Health {
  analysis_ready: boolean;
  tshark: { version: string | null; message: string | null };
  limits: {
    max_upload_bytes: number;
    raw_quota_bytes: number;
    raw_retention_days: number;
  };
}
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
  const body = await response.json();
  if (!response.ok) {
    const detail = body.error?.details
      ?.map(
        (item: { field: string; message: string }) =>
          `${item.field}: ${item.message}`,
      )
      .join("；");
    throw new Error(
      detail || body.error?.message || `请求失败（${response.status}）`,
    );
  }
  return body as T;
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
