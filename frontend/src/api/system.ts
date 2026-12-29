import type { Health } from "@/types";
import type { Dataset, Runtime } from "@/types/system";
import { request } from "./client.ts";

export function fetchHealth(options?: RequestInit) {
  return request<Health>("/health", options);
}

export function fetchRuntime() {
  return request<Runtime>("/runtime");
}

export function fetchGeoStatus() {
  return request<Record<string, Dataset>>("/geoip/status");
}

export function updateGeoDataset(kind: string, file?: File) {
  return request("/geoip/" + kind + (file ? "/import" : "/update"), {
    method: "POST", body: file, signal: AbortSignal.timeout(125000),
  });
}
