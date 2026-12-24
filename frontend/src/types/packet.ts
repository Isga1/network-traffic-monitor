import type { AddressGeo, AddressNote, Direction, Participation } from "./common";

export interface PacketSummary {
  address_notes?: Record<string, AddressNote> | null;
  address_geo?: Record<string, AddressGeo> | null;
  raw_layer?: string | null;
  original_captured_length?: number | null;
  replay?: boolean;
  tcp_flags?: number | null;
  packet_id: number;
  capture_id: string;
  timestamp: string;
  timestamp_epoch: string;
  frame_length: number;
  captured_length: number;
  source: string;
  destination: string;
  source_ip: string | null;
  destination_ip: string | null;
  source_port: number | null;
  destination_port: number | null;
  protocol: string;
  transport_protocol: string | null;
  protocols: string[];
  info: string;
  direction: Direction;
  flow_id: number | null;
}
export interface ProtocolNode {
  kind: "protocol" | "field";
  name: string;
  label: string;
  display_value: string | null;
  raw_value: string | null;
  position: number | null;
  length: number | null;
  attributes: Record<string, string>;
  byte_mapping: {
    available: boolean;
    reason: string | null;
    bit_positions: number[];
  };
  children: ProtocolNode[];
}
export interface PacketDetail extends PacketSummary {
  protocol_tree: ProtocolNode[];
}
export interface InsightCount {
  name: string;
  packet_count: number;
  byte_count: number;
}
export interface CaptureInsights {
  participation?: Participation;
  capture_id: string;
  total_packet_count: number;
  total_byte_count: number;
  capture_total_packet_count: number;
  capture_total_byte_count: number;
  distribution: InsightCount[];
  classification_order: string[];
  classification_version: string;
  distribution_exclusive: boolean;
  remote_hosts: InsightCount[];
  remote_ports: InsightCount[];
  remote_hosts_remainder: Omit<InsightCount, "name">;
  remote_ports_remainder: Omit<InsightCount, "name">;
  remote_packet_count: number;
  unassigned_packet_count: number;
  local_ips: string[];
  temporary_local_ips?: string[];
  indexed_segments_available?: boolean;
  local_networks?: string[];
  dimension_overflow?: Record<string, { packet_count: number; byte_count: number }>;
  hierarchy: (InsightCount & {
    path: string;
    parent: string | null;
    depth: number;
  })[];
  filtered: boolean;
  byte_basis: string;
}
