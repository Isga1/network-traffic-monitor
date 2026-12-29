import type { AnalysisCoverage, Capture, CaptureInsights, Flow, Page, TrafficPage } from "@/types";
import type { IPPage } from "@/types/analysis";
import { query, request, requestJSON, type Query } from "./client.ts";

export const monitorAnalysisPath = (id: string) => `/analysis/monitors/${id}`;

export function analysisPath(prefix: string, captureId: string, queryBase?: string) {
  return prefix + (queryBase || "/captures/" + captureId);
}

export function monitorSummaryPath(root: string, time: Query) {
  return root + query({ ...time, light: "true" });
}

export function coveragePath(root: string, time: Query) {
  return root + "/coverage" + query(time);
}

export function fetchCoverage(path: string, options: RequestInit) {
  return request<AnalysisCoverage>(path, options);
}

export function fetchAnalysis(path: string, options: RequestInit) {
  return request<Capture>(path, options);
}

export function fetchFlows(root: string, params: Query, options: RequestInit) {
  return request<Page<Flow>>(root + "/flows" + query(params), options);
}

export function fetchTraffic(root: string, params: Query, options: RequestInit) {
  return request<TrafficPage>(root + "/traffic" + query(params), options);
}

export function fetchInsights(root: string, params: Query, options: RequestInit) {
  return request<CaptureInsights>(root + "/insights" + query(params), options);
}

export function queryIps(root: string, filters: Query, signal: AbortSignal) {
  return requestJSON<IPPage>(root + "/ips/query", "POST", filters, { signal });
}
