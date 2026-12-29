import type { ImportJob, Page } from "@/types";
import type { UploadOptions } from "@/types/offline";
import { query, request } from "./client.ts";

export function fetchImportJobs(offset: number, limit = 10) {
  return request<Page<ImportJob>>(`/imports${query({ limit, offset })}`);
}

export function fetchImportJob(id: string) {
  return request<ImportJob>(`/imports/${id}`);
}

export function uploadCapture(file: File, requestId: string, options: UploadOptions) {
  const data = new FormData();
  data.append("file", file);
  data.append("request_id", requestId);
  data.append("source_label", options.label);
  options.ips.forEach((ip) => data.append("local_ips", ip));
  options.networks.forEach((network) => data.append("local_networks", network));
  data.append("analysis_mode", options.mode);
  data.append("reclaim_metadata", String(options.reclaim));
  return request<ImportJob>("/imports", { method: "POST", body: data, signal: AbortSignal.timeout(180000) });
}
