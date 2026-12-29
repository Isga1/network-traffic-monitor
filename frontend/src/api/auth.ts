import { checkCloudflareChallenge } from "./client.ts";

// Auth probes inspect the HTTP status before a workspace session exists.
export async function fetchAuthStatus() {
  const response = await fetch("/api/v1/auth/status");
  checkCloudflareChallenge(response);
  if (!response.ok) throw new Error("无法读取登录状态");
  return response.json() as Promise<{ configured: boolean; required: boolean }>;
}

export async function loginRequired() {
  const health = await fetch("/api/v1/health");
  checkCloudflareChallenge(health);
  return health.status === 401 || health.status === 503;
}

export function submitLogin(password: string) {
  return fetch("/api/v1/auth/login", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ password }),
  });
}

export async function checkLogin(response: Response) {
  checkCloudflareChallenge(response);
  const body = await response.json();
  if (!response.ok) throw new Error(body.error?.message || "登录失败");
}

export function logout() {
  return fetch("/api/v1/auth/logout", { method: "POST" });
}
