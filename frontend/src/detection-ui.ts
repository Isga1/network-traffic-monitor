export const detectionNames = {
  port_scan: "端口扫描迹象",
  host_scan: "主机扫描迹象",
  syn_burst: "SYN 异常",
  tcp_failures: "TCP 建连失败",
};
export type DetectionMetric = keyof typeof detectionNames;

export interface DetectionEvent {
  event_id: string;
  metric: DetectionMetric;
  rule_name: string;
  rule_revision: number;
  started_at: string;
  ended_at: string;
  threshold: number;
  peak: number;
  matched_windows: number;
  status: "active" | "ended";
  severity: "warning" | "critical";
  source_ip: string;
  peer_ip: string | null;
  port: number | null;
  partial: boolean;
  evidence: {
    start: string; end: string; full: number; truncated: number;
    protected: number; metadata: number; associated_segments: number;
  };
}
