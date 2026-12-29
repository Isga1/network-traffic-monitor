import type { AgentRelease } from "@/types/node";
import { request, requestJSON } from "./client.ts";

export function fetchAgentRelease() {
  return request<AgentRelease>("/agent-release");
}

export function createEnrollment(name: string, local: boolean) {
  return requestJSON<{ install_command: string; expires_at: string; enrollment_id: string }>(
    "/enrollments", "POST", { name, transport: "wss", local },
  );
}

export function revokeEnrollment(id: string) {
  return request("/enrollments/" + id, { method: "DELETE" });
}

export function fetchEnrollment(id: string) {
  return request<{ state: string }>("/enrollments/" + id);
}
