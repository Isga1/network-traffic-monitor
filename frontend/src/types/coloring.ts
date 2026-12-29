import type { Direction } from "./common";

export type TcpFlag = "FIN" | "SYN" | "RST" | "PSH" | "ACK" | "URG" | "ECE" | "CWR";
export interface ColorConditions {
  protocol: string | null;
  source_ip: string | null;
  destination_ip: string | null;
  source_port: number | null;
  destination_port: number | null;
  direction: Direction | null;
  min_length: number | null;
  max_length: number | null;
  tcp_flags: TcpFlag[];
}

export interface PacketColorRule {
  name: string;
  enabled: boolean;
  color: string;
  conditions: ColorConditions;
}
export interface PacketColorSettings {
  enabled: boolean;
  revision: number;
  rules: PacketColorRule[];
}
