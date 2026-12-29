import type { LocalIpStatus } from "./addresses";
import type { Health } from "./capture";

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

export interface AgentRelease {
  version: string;
  source?: string;
  update_command: string | null;
  uninstall_command: string | null;
  local_update_command: string | null;
  local_available: boolean;
  remote_available: boolean;
}
