import type { CaptureJob, CaptureOptions, HistoryCapture, Page } from "@/types";
import type { BatchResult, RemovalMode } from "@/types/batch";
import { query, request, requestJSON, type Query } from "./client.ts";

export function fetchHistoryPage(prefix: string, params: Query, options?: RequestInit) {
  return request<Page<HistoryCapture>>(prefix + "/captures" + query(params), options);
}

export function fetchCaptureOptions(prefix: string, options?: RequestInit) {
  return request<CaptureOptions>(prefix + "/capture/interfaces", options);
}

export function fetchCaptureJobs(prefix: string, offset: number, limit = 10) {
  return request<Page<CaptureJob>>(prefix + "/capture/jobs" + query({ limit, offset }));
}

export function startCapture(prefix: string, body: Record<string, unknown>) {
  return requestJSON<CaptureJob>(prefix + "/capture/jobs", "POST", body);
}

export function stopCapture(prefix: string, id: string) {
  return request(`${prefix}/capture/jobs/${id}/stop`, { method: "POST" });
}

export function removeCaptures(prefix: string, mode: RemovalMode, ids: string[]) {
  return requestJSON<{ mode: RemovalMode; items: BatchResult[] }>(
    prefix + "/captures/batch", "POST", { mode, capture_ids: ids }, { signal: AbortSignal.timeout(60000) },
  );
}

export function removeCapture(prefix: string, mode: RemovalMode, id: string) {
  return request<{ mode: RemovalMode }>(`${prefix}/captures/${id}${mode === "raw" ? "/raw" : ""}`,
    { method: "DELETE" });
}
