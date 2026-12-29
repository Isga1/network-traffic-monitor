import type { PacketSummary } from "@/types";
import { requestArchive } from "./client.ts";

export function exportCaptures(prefix: string, ids: string[]) {
  return requestArchive(prefix + "/captures/export", { capture_ids: ids });
}

export function exportPackets(root: string, packets: Pick<PacketSummary, "capture_id" | "packet_id">[]) {
  return requestArchive(root + "/packets/export", { packets });
}
