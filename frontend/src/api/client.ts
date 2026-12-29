export class APIError extends Error {
  code: string;
  status: number;

  constructor(message: string, code: string, status: number) {
    super(message);
    this.code = code;
    this.status = status;
  }
}

export function checkCloudflareChallenge(response: Response) {
  if (response.headers.get("cf-mitigated")?.trim().toLowerCase() === "challenge") {
    const ray = response.headers.get("cf-ray");
    const reference = ray && /^[a-f0-9]{8,40}(?:-[a-z0-9]{2,12})?$/i.test(ray) ? `（CF-Ray ${ray}）` : "";
    throw new APIError(`Cloudflare 要求浏览器验证${reference}。请打开或刷新面板首页完成验证，再手动重试。`,
      "CLOUDFLARE_CHALLENGE", response.status);
  }
}
async function checked(response: Response): Promise<Response> {
  checkCloudflareChallenge(response);
  if (!response.ok) {
    const body = await response.json().catch(() => null);
    if (response.status === 401 && body?.error?.code === "LOGIN_REQUIRED")
      window.dispatchEvent(new Event("monitor-login-required"));
    const detail = body?.error?.details
      ?.map(
        (item: { field: string; message: string }) =>
          `${item.field}: ${item.message}`,
      )
      .join("；");
    throw new APIError(
      detail || body?.error?.message || `请求失败（${response.status}）`,
      body?.error?.code || "HTTP_ERROR",
      response.status,
    );
  }
  return response;
}
export async function requestBytes(
  path: string,
  signal: AbortSignal,
): Promise<Uint8Array> {
  const response = await checked(await fetch(`/api/v1${path}`, { signal }));
  return new Uint8Array(await response.arrayBuffer());
}
export async function request<T>(
  path: string,
  options?: RequestInit,
): Promise<T> {
  const response = await fetch(`/api/v1${path}`, {
    signal: AbortSignal.timeout(30000),
    ...options,
  });
  return (await (await checked(response)).json()) as T;
}
export function requestJSON<T>(
  path: string,
  method: "POST" | "PUT" | "PATCH",
  body: unknown,
  options?: RequestInit,
): Promise<T> {
  return request<T>(path, {
    ...options,
    method,
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
}

export const querySignal = (signal: AbortSignal) => AbortSignal.any([signal, AbortSignal.timeout(30000)]);
export function newRequestId(): string {
  if (typeof crypto.randomUUID === "function") return crypto.randomUUID();
  const buffer = crypto.getRandomValues(new Uint8Array(16));
  buffer[6] = (buffer[6]! & 15) | 64;
  buffer[8] = (buffer[8]! & 63) | 128;
  const hex = Array.from(buffer, (value) => value.toString(16).padStart(2, "0")).join("");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}
export async function requestArchive(path: string, body: unknown): Promise<Blob> {
  const response = await checked(await fetch(`/api/v1${path}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(60000),
  }));
  if (!response.headers.get("content-type")?.startsWith("application/zip"))
    throw new Error("服务没有返回抓包归档");
  return response.blob();
}
export type Query = Record<string, string | number | null | undefined>;

export function query(values: Query): string {
  const params = new URLSearchParams();
  Object.entries(values).forEach(([key, value]) => {
    if (value !== "" && value != null) params.set(key, String(value));
  });
  return `?${params}`;
}
