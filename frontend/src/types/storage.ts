export interface StoragePolicy {
  raw_quota_bytes: number;
  full_hours: number;
  truncated_days: number;
  truncate_bytes: number;
  metadata_days: number;
  flow_days?: number | null;
  flow_soft_quota_percent?: number;
  metadata_quota_bytes: number;
  seconds_days: number;
  minutes_days: number;
  hours_days: number;
}
export interface LayerStatus {
  state: "fresh" | "stale" | "refreshing" | "failed";
  measured_at: string | null;
  exact: boolean | null;
  retry_seconds: number;
  error: { message: string } | null;
}
export interface StorageStatus {
  policy: StoragePolicy;
  usage: {
    used_bytes: number;
    reserved_bytes: number;
    accounted_bytes: number;
    metadata_bytes: number | null;
    flow_bytes?: number | null;
    packet_bytes?: number | null;
    retained_spans?: Record<string, [string | null, string | null, number]>;
    retained_windows?: Record<string, { indexed_seconds: number | null; estimated_seconds: number | null }>;
    metadata_accounting?: string;
    aggregate_bytes: number | null;
    protected_bytes: number;
    database_bytes: number;
  };
  layers: { layer: string; files: number; bytes: number }[];
  disk: {
    free_bytes: number; free_ratio: number; safe: boolean;
    min_free_bytes?: number; resume_free_bytes?: number; resume_safe?: boolean;
  };
  pending_operations: number;
  reclamation?: {
    batches: number; released_bytes: number; bytes_per_second: number | null;
    delete_ms: { p95_ms: number; max_ms: number } | null;
    rollbacks: number; attempts: number; rollback_ratio: number | null;
  };
  capacity?: {
    state: "fresh" | "stale" | "refreshing" | "failed";
    stale: boolean;
    measured_at: string | null;
    layers?: Record<"l2" | "l3", LayerStatus>;
    metadata_live?: boolean;
    metadata_at?: string | null;
    metadata_exact?: boolean | null;
    attempted_at: string | null;
    error: { message: string } | null;
  };
  maintenance?: MaintenanceTask | null;
  watermarks?: { high_bytes: number; low_bytes: number; growth_bytes: number; estimated_seconds: number | null };
  last_cleanup: string | null;
  last_error: string | null;
  events: { id: number; reason: string; message: string; created_at: number }[];
}
export interface MaintenanceTask {
  task_id: string;
  state: "queued" | "running" | "completed" | "failed" | "interrupted";
  phase: string;
  capacity_safe: boolean | null;
  cancel_requested?: boolean;
  targeted_cleanup?: boolean;
  cleanup?: { removed: number; skipped: number; released_bytes: number; outcome?: string } | null;
  error: string | null;
}
export interface CleanupPreview {
  preview_id: string;
  batches: number;
  oldest: string | null;
  newest: string | null;
  cutoff: string;
  estimated_bytes: number | null;
}
