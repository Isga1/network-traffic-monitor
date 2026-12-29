import type { TimeRange } from "./analysis";
import type { Page } from "./common";

export type DetectionMetric =
  | "port_scan" | "host_scan" | "syn_burst" | "tcp_failures"
  | "bytes_spike" | "pps_spike" | "ssh_suspicious" | "http_path_scan";
export type DetectionSeverity = "info" | "warning" | "critical";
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
export type SavedDetectionRule = DetectionRule & { rule_id: string; revision: number; preset?: string };

type EvaluationCoverage = { status: string; reason: string };
type Visibility = { http_requests: number; http_responses: number; encrypted_web: number };
export type EvaluationResult = {
  changed_windows: number; limited: boolean; evaluation_coverage?: EvaluationCoverage;
  evaluation_rules?: DetectionEvaluation[]; dry_run?: boolean; visibility?: Visibility;
  preview?: { rule_name: string; metric: DetectionMetric; action: string; window_start: string;
    source_ip: string; peer_ip: string | null; port: number | null; observed: number; severity: DetectionSeverity | null }[];
};
export type EventPage = Page<DetectionEvent> & { evaluation_coverage?: EvaluationCoverage | null; evaluation_rules?: DetectionEvaluation[]; evaluation_range?: TimeRange | null; evaluation_visibility?: Visibility | null; runtime: { pending: number; skipped: number; failed: number } };
