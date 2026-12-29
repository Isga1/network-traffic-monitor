import type { NodeInfo } from "@/types/node";
import { request, requestJSON } from "./client.ts";

export function fetchNodes(refresh = true, options?: RequestInit) {
  return request<{ items: NodeInfo[] }>(refresh ? "/nodes" : "/nodes?refresh=false", options);
}

export const nodePrefix = (id?: string) => id ? `/nodes/${id}` : "";

export function saveNodeInfo(id: string, node: { name: string; base_url?: string; token?: string }) {
  return requestJSON<NodeInfo>(id ? nodePrefix(id) : "/nodes", id ? "PUT" : "POST", node);
}

export function deleteNode(id: string) {
  return request(`/nodes/${id}`, { method: "DELETE" });
}

export function rotateCredentials(id: string) {
  return request(`/nodes/${id}/credentials/rotate`, { method: "POST" });
}
