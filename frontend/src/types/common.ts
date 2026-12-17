import type { AnalysisCoverage } from "./capture";
export type { AnalysisCoverage };

export type Direction = "inbound" | "outbound" | "unknown";
export type Trust = "neutral" | "trusted" | "watch";
export interface AddressNote {
  address: string;
  node_id: string | null;
  note: string;
  trust: Trust;
  labels: string[];
}
export interface AddressGeo {
  kind: "public" | "unknown" | "private" | "loopback" | "link_local" | "reserved" | "multicast" | "unspecified" | "shared";
  country_code?: string;
  country_name?: string;
  asn?: number;
  organization?: string;
}
interface GeoIpDataset {
  state: "disabled" | "unavailable" | "ready" | "stale";
  version: string | null;
  updated_at: string | null;
}
export interface GeoIpStatus {
  country: GeoIpDataset;
  asn: GeoIpDataset;
}
export interface IPStats {
  ip: string;
  local: boolean;
  flow_count: number;
  packet_count: number;
  byte_count: number;
  first_seen: string;
  last_seen: string;
  inbound_packets: number;
  outbound_packets: number;
  inbound_bytes: number;
  outbound_bytes: number;
  unknown_packets: number;
  address_notes?: Record<string, AddressNote> | null;
  address_geo?: Record<string, AddressGeo> | null;
}
export interface Participation {
  requested: [string | null, string | null];
  source: string;
  grain?: number | null;
  ranges: [number, number][];
  truncated: boolean;
  known_count: number;
  missing_count: number;
  unknown_count: number;
  status: "complete" | "partial" | "unavailable" | "unknown";
}
export interface Page<T> {
  participation?: Participation;
  coverage?: AnalysisCoverage;
  geoip_status?: GeoIpStatus | null;
  sort?: string | null;
  order?: "asc" | "desc" | null;
  count_scope?: "window" | null;
  window_applied?: boolean;
  data_version?: number;
  items: T[];
  total: number;
  limit: number;
  offset: number;
}
