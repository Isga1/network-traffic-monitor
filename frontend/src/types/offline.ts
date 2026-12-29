export type OfflineMode = "full" | "auto" | "summary";

export interface OfflineAnalysis {
  requested: OfflineMode;
  published: "full" | "flows" | "summary" | null;
  reason: string | null;
  thresholds: "available" | "unavailable" | null;
  retained: { packets: boolean; flows: boolean; raw: "L0" | "L1" | null } | null;
}

export interface UploadOptions {
  label: string;
  ips: string[];
  networks: string[];
  mode: OfflineMode;
  reclaim: boolean;
}
