import { request } from "./client";
import type { NodeInfo } from "../types/node";

export function fetchNodes(refresh = true) {
  return request<{ items: NodeInfo[] }>(refresh ? "/nodes" : "/nodes?refresh=false");
}
