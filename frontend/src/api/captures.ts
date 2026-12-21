import { query, request } from "./client";
import type { Health, HistoryCapture, ImportJob, Page } from "../types";

export function fetchHealth(options?: RequestInit) {
  return request<Health>("/health", options);
}

export function fetchHistoryPage(path: string) {
  return request<Page<HistoryCapture>>(path);
}

export function fetchImportJobs(offset: number, limit = 10) {
  return request<Page<ImportJob>>(`/imports${query({ limit, offset })}`);
}
