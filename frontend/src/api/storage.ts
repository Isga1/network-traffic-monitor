import type { CleanupPreview, MaintenanceTask, StoragePolicy, StorageStatus } from "@/types/storage";
import { querySignal, request, requestJSON } from "./client.ts";

export function fetchStorage(prefix: string, options?: RequestInit) {
  return request<StorageStatus>(prefix + "/storage", options);
}

export function updateStorage(prefix: string, policy: StoragePolicy, signal: AbortSignal) {
  return requestJSON<StorageStatus>(prefix + "/storage", "PUT", policy, { signal: querySignal(signal) });
}

export function fetchMaintenance(prefix: string, id: string, options?: RequestInit) {
  return request<MaintenanceTask>(prefix + "/storage/maintenance/" + id, options);
}

export function previewCleanup(
  prefix: string,
  body: { layer: string; mode: string; before?: string; target_bytes?: number },
  signal: AbortSignal,
) {
  return requestJSON<CleanupPreview>(prefix + "/storage/metadata/preview", "POST", body, { signal: querySignal(signal) });
}

export function startCleanup(prefix: string, requestId: string, previewId: string, signal: AbortSignal) {
  return requestJSON<MaintenanceTask>(prefix + "/storage/maintenance", "POST",
    { request_id: requestId, preview_id: previewId }, { signal: querySignal(signal) });
}

export function cancelCleanup(prefix: string, taskId: string, signal: AbortSignal) {
  return requestJSON<MaintenanceTask>(prefix + "/storage/maintenance/" + taskId + "/cancel", "POST", {},
    { signal: querySignal(signal) });
}

export function startMaintenance(prefix: string, requestId: string, signal: AbortSignal) {
  return requestJSON<MaintenanceTask | StorageStatus>(prefix + "/storage/maintenance", "POST",
    { request_id: requestId }, { signal: querySignal(signal) });
}
