import type { TimeRange } from "@/types/analysis";
import type {
  DetectionPreset,
  DetectionRule,
  EvaluationResult,
  EventPage,
  SavedDetectionRule,
} from "@/types/detection";
import { query, request, requestJSON, type Query } from "./client.ts";

export function fetchDetectionRules(prefix: string) {
  return request<{ items: SavedDetectionRule[] }>(prefix + "/detection/rules");
}

export function saveDetectionRule(prefix: string, id: string, rule: DetectionRule) {
  return requestJSON(prefix + "/detection/rules" + (id ? "/" + id : ""), id ? "PUT" : "POST", rule);
}

export function deleteDetectionRule(prefix: string, id: string) {
  return request(prefix + "/detection/rules/" + id, { method: "DELETE" });
}

export function fetchPresets(prefix: string) {
  return request<{ items: DetectionPreset[] }>(prefix + "/detection/presets");
}

export function applyDetectionPreset(prefix: string, id: string) {
  return request<{ created: number }>(prefix + "/detection/presets/" + id, { method: "POST" });
}

export function fetchEvents(root: string, params: Query, options: RequestInit) {
  return request<EventPage>(root + "/events" + query(params), options);
}

export function evaluateEvents(
  root: string, scope: TimeRange, dryRun: boolean, rules: DetectionRule[] | undefined, signal: AbortSignal,
) {
  return requestJSON<EvaluationResult>(root + "/events/evaluate", "POST", {
    start: scope.start || null, end: scope.end || null, dry_run: dryRun, rules,
  }, { signal });
}
