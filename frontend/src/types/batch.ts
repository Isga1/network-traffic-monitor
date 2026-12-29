export interface BatchResult {
  capture_id: string;
  packet_id?: number;
  status: "completed" | "failed" | "skipped";
  filename?: string;
  message?: string;
}

export type RemovalMode = "raw" | "batch";
