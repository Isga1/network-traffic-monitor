import type { PacketDetail, PacketSummary, Page } from "@/types";
import type { PacketColorSettings } from "@/types/coloring";
import { query, request, requestBytes, requestJSON, type Query } from "./client.ts";

export function fetchPacketColors() {
  return request<PacketColorSettings>("/packet-coloring");
}

export function updatePacketColors(settings: PacketColorSettings) {
  return requestJSON<PacketColorSettings>("/packet-coloring", "PUT", settings);
}

export function fetchPackets(root: string, params: Query, signal: AbortSignal) {
  return request<Page<PacketSummary>>(root + "/packets" + query(params), { signal });
}

// A monitor result still refers to a packet in its original capture.
export function packetPath(prefix: string, packet: Pick<PacketSummary, "capture_id" | "packet_id">) {
  return `${prefix}/captures/${packet.capture_id}/packets/${packet.packet_id}`;
}

export function fetchPacketDetail(path: string, replay: boolean, signal: AbortSignal) {
  return request<PacketDetail>(path + (replay ? "?replay=true" : ""), { signal });
}

export function fetchPacketBytes(path: string, replay: boolean, signal: AbortSignal) {
  return requestBytes(path + "/bytes" + (replay ? "?replay=true" : ""), signal);
}
