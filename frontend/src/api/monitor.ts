import type { Page, TrafficPoint } from "@/types";
import type { InterfaceTraffic, JobListItem, MonitorJob, MonitorSegment, SummarySample } from "@/types/monitor";
import { query, request, requestJSON } from "./client.ts";

export const monitorPath = (prefix: string, id: string) => `${prefix}/monitor/jobs/${id}`;

export function fetchMonitorJobs(prefix: string, limit?: number, options?: RequestInit) {
  const params = limit === undefined ? "" : query({ limit });
  return request<Page<JobListItem>>(prefix + "/monitor/jobs" + params, options);
}

export function fetchMonitorJob(prefix: string, id: string) {
  return request<MonitorJob>(monitorPath(prefix, id));
}

export function fetchMonitorVersion(prefix: string, id: string, options?: RequestInit) {
  return request<{ data_version: number; status: string }>(monitorPath(prefix, id) + "?light=true", options);
}

export function fetchMonitorTraffic(prefix: string, id: string, interval: number) {
  return request<{ items: TrafficPoint[] }>(monitorPath(prefix, id) + "/traffic" + query({ interval_seconds: interval }));
}

export function fetchSegments(prefix: string, id: string) {
  return request<Page<MonitorSegment>>(monitorPath(prefix, id) + "/segments");
}

export function fetchSummarySamples(prefix: string, id: string) {
  return request<{ items: SummarySample[] }>(monitorPath(prefix, id) + "/summary-samples");
}

export function fetchInterfaceTraffic(prefix: string, name: string, interval: number, options: RequestInit) {
  return request<InterfaceTraffic>(prefix + "/monitor/interface-traffic" +
    query({ interface: name, interval_seconds: interval, limit: 300 }), options);
}

export function startMonitor(prefix: string, body: Record<string, unknown>) {
  return requestJSON<MonitorJob>(prefix + "/monitor/jobs", "POST", body);
}

export function controlMonitor(prefix: string, id: string, action: string) {
  return request(monitorPath(prefix, id) + "/" + action, { method: "POST" });
}

export function setRecoveryPolicy(prefix: string, id: string, policy: MonitorJob["recovery_policy"]) {
  return requestJSON(monitorPath(prefix, id) + "/recovery", "PUT", policy);
}
