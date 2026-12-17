import type { Direction } from "./common";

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
