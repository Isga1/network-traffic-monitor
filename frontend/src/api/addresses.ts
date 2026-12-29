import type { AddressNote, Trust } from "@/types";
import { query, request, requestJSON } from "./client.ts";

export function lookupAddress(address: string, nodeId: string) {
  return request<{ global: AddressNote | null; node: AddressNote | null }>(
    "/address-book" + query({ address, node_id: nodeId }),
  );
}

export function deleteAddress(address: string, nodeId: string) {
  return request("/address-book" + query({ address, node_id: nodeId }), { method: "DELETE" });
}

export function saveAddress(entry: {
  address: string; node_id: string | null; note: string; labels: string[]; trust: Trust;
}) {
  return requestJSON("/address-book", "PUT", entry);
}
