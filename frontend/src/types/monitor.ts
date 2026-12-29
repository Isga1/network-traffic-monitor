import type { DirectionStatistics, LocalIpStatus } from "./addresses";
import type { TrafficPoint } from "./capture";

export interface Timing {
  samples: number;
  latest_ms: number;
  average_ms: number;
  p95_ms: number;
  p99_ms?: number;
  max_ms?: number;
  over_period?: number;
}
export interface MonitorJob {
  data_version?: number;
  local_ips: string[];
  local_ip_status?: LocalIpStatus | null;
  direction_statistics?: DirectionStatistics | null;
  adaptive_summary?: boolean;
  analysis_mode?: string;
  analysis_reason?: string | null;
  adaptive?: { probing: boolean; retry_seconds: number; observed_arrival_seconds: number; latest_processing_seconds: number | null } | null;
  lost_segments?: number;
  failed_segments?: number;
  queue_pauses?: number;
  performance?: {
    stages: Record<string, Timing>;
    background: Record<string, Timing>;
    segments: number;
    segment_seconds?: number;
    processing?: Timing | null;
    capacity_counters?: Record<string, number>;
    slow_operations?: {
      at: string;
      scope: "segment" | "background";
      stage: string;
      duration_ms: number;
      sequence: number | null;
      segment_id?: string;
      pending_at_finish?: number;
    }[];
    packets_per_second: number | null;
    bytes_per_second: number | null;
  };
  recovery_policy: { on_restart?: boolean; on_pressure?: boolean };
  resume_attempts: number;
  next_resume_at: string | null;
  recovery_blocker?: string | null;
  recovery_metadata_target?: number | null;
  recovery_reclaim?: { state: string; next_attempt_at: string; released_bytes: number } | null;
  interface?: string;
  profile?: string;
  source_label?: string;
  job_id: string;
  status: string;
  pause_reason: string | null;
  processed_segments: number;
  processed_packets: number;
  processed_bytes: number;
  pending_segments: number;
  process_starts: number;
  latest_closed_at: string | null;
  latest_analyzed_at: string | null;
  lag_seconds: number | null;
  tool_statistics: {
    run_id?: string;
    process_exited_at?: string;
    coverage_ended_at?: string;
    drained_at?: string;
    drain_ms?: number;
    resume_gap_ms?: number;
    unregistered_at_stop?: number;
    pending_at_stop?: number;
    heartbeat_retries?: number;
    available: boolean;
    received: number | null;
    dropped: number | null;
  } | null;
  events: {
    id: number;
    kind: string;
    message: string;
    started_at: number;
    ended_at: number | null;
  }[];
}
export interface MonitorSegment {
  local_ips?: string[] | null;
  local_ip_status?: LocalIpStatus | null;
  direction_statistics?: DirectionStatistics | null;
  analysis_mode?: string;
  analysis_reason?: string | null;
  coverage_start?: number | null;
  coverage_end?: number | null;
  id: string;
  sequence: number;
  capture_id: string | null;
  status: string;
  packet_count: number;
  byte_count: number;
  error: string | null;
}
export type JobListItem = Pick<MonitorJob, "job_id" | "status" | "source_label">;

export type SummarySample = {
  sequence: number; mode: string; reason?: string; coverage_start: string | null; coverage_end: string | null;
  counts: Record<string, Record<string, [number, number]>>;
  overflow: Record<string, [number, number]>; partial: boolean;
};

export interface InterfaceTraffic {
  items: TrafficPoint[]; interval_seconds: number; coverage_start: string | null; coverage_end: string | null;
  available: boolean; reason: string | null;
}
