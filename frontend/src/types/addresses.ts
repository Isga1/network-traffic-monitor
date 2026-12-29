export type LocalIpMode = "auto" | "manual";

export interface LocalIpStatus {
  mode: LocalIpMode;
  reason: string | null;
  message?: string;
}

export interface DirectionStatistics {
  unknown_packets: number;
  unknown_bytes: number;
  accounted_packets: number;
  accounted_bytes: number;
  unknown_packet_ratio: number | null;
  unknown_byte_ratio: number | null;
}
