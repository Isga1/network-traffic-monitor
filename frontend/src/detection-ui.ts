export const detectionNames = {
  port_scan: "端口扫描迹象",
  host_scan: "水平主机扫描",
  syn_burst: "SYN Flood 迹象",
  tcp_failures: "TCP 建连异常",
  bytes_spike: "带宽突增",
  pps_spike: "PPS 突增",
  ssh_suspicious: "SSH 端口可疑连接",
  http_path_scan: "HTTP 路径扫描迹象",
};
export type DetectionMetric = keyof typeof detectionNames;
export type DetectionSeverity = "info" | "warning" | "critical";
export const severityNames = { info: "提示", warning: "警告", critical: "严重" };
export type DetectionScope = {
  kind: "all" | "capture" | "monitor";
  direction: "all" | "inbound" | "outbound" | "unknown";
  sources: string[];
  destinations: string[];
  ports: number[];
};
export type DetectionPolicy = {
  minimum_samples: number;
  duration_seconds: number;
  minimum_failure_ratio: number;
  baseline_multiplier: number;
  recovery_ratio: number;
  recovery_seconds: number;
  suppress_seconds: number;
  escalate_after_seconds: number;
  whitelist: string[];
  scope: DetectionScope;
};
export type DetectionRule = {
  name: string; metric: DetectionMetric; threshold: number; window_seconds: number;
  severity: DetectionSeverity; enabled: boolean; policy?: DetectionPolicy | null;
};
export type DetectionPreset = { id: string; name: string; calibration: string; rules: DetectionRule[] };
export type DetectionEvaluation = {
  rule_id: string; rule_name: string; metric: DetectionMetric;
  status: "evaluated" | "partial" | "not_evaluable";
  evaluated_windows: number; unavailable: Record<string, number>; actions: Record<string, number>;
};
export const evidenceReasons: Record<string, string> = {
  coverage: "覆盖缺口或窗口尚未闭合", window_alignment: "选区内没有对齐的完整窗口", features: "特征缺失或达到容量上限",
  plaintext_http_unavailable: "未观测到可评估的明文 HTTP",
  legacy_policy: "旧版规则需保存为新版策略后回测", baseline: "连续基线窗口不足", outcomes: "可确认结果的样本不足",
  window_budget: "选区超过特征读取预算", key_budget: "统计键达到上限", state_budget: "告警状态达到上限",
};
export const actionNames: Record<string, string> = { opened: "触发", hit: "聚合", recovered: "恢复", suppressed: "抑制" };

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
  status: "active" | "ended" | "recovered";
  severity: DetectionSeverity;
  source_ip: string;
  peer_ip: string | null;
  port: number | null;
  partial: boolean;
  recovered_at?: string | null;
  suppressed_windows?: number;
  policy_snapshot?: (DetectionPolicy & { threshold: number; window_seconds: number; severity: DetectionSeverity }) | null;
  observation?: { observed: number; samples: number; failures: number; confirmed: number; baseline: number | null;
    failure_ratio: number | null; examples: (string | number)[]; capture_ids: string[] } | null;
  evidence: {
    start: string; end: string; full: number; truncated: number;
    protected: number; metadata: number; associated_segments: number;
  };
}
