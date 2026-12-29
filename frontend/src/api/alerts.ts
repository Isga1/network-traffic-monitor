import type { AlertRule, Page, TrafficAlert } from "@/types";
import { query, request, requestJSON, type Query } from "./client.ts";

export function fetchAlertRules(prefix: string) {
  return request<{ items: AlertRule[] }>(prefix + "/alert-rules");
}

export function saveAlertRule(prefix: string, id: string, rule: Omit<AlertRule, "rule_id" | "revision">) {
  return requestJSON(prefix + "/alert-rules" + (id ? "/" + id : ""), id ? "PUT" : "POST", rule);
}

export function deleteAlertRule(prefix: string, id: string) {
  return request(prefix + "/alert-rules/" + id, { method: "DELETE" });
}

export function fetchAlerts(root: string, params: Query, options: RequestInit) {
  return request<Page<TrafficAlert>>(root + "/alerts" + query(params), options);
}

export function evaluateAlerts(root: string) {
  return request<{ new_alerts: number; total_alerts: number }>(root + "/alerts/evaluate", { method: "POST" });
}
