import type { Direction, PacketSummary } from "./api/index";

export const tcpFlagBits = { FIN: 1, SYN: 2, RST: 4, PSH: 8, ACK: 16, URG: 32, ECE: 64, CWR: 128 };
export type TcpFlag = keyof typeof tcpFlagBits;
export const tcpFlagNames = Object.keys(tcpFlagBits) as TcpFlag[];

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
export const maxColorRules = 24;
export const emptyColorSettings = (): PacketColorSettings => ({ enabled: true, revision: 0, rules: [] });

export function newColorRule(): PacketColorRule {
  return { name: "", enabled: true, color: "#568d79", conditions: {
    protocol: null, source_ip: null, destination_ip: null, source_port: null, destination_port: null,
    direction: null, min_length: null, max_length: null, tcp_flags: [],
  } };
}

// Keep protocol precedence aligned with the exclusive distribution in backend/packets/insights.py.
export const packetColors = [
  { label: "TCP RST", color: "#fae4e5", layers: [] },
  { label: "TCP SYN", color: "#fcefdc", layers: [] },
  { label: "DNS", color: "#e5f2fc", layers: ["dns", "mdns"] },
  { label: "HTTP", color: "#eee8fa", layers: ["http", "http2", "http3"] },
  { label: "QUIC", color: "#e9eefc", layers: ["quic"] },
  { label: "TLS", color: "#e1f3ed", layers: ["tls", "ssl"] },
  { label: "TCP", color: "#f0f5ed", layers: ["tcp"] },
  { label: "UDP", color: "#f4eff9", layers: ["udp"] },
  { label: "ICMP", color: "#fbf3d9", layers: ["icmp", "icmpv6"] },
  { label: "ARP", color: "#ecf3d8", layers: ["arp"] },
];

export function defaultPacketColor(packet: PacketSummary) {
  if (packet.transport_protocol === "TCP" && packet.tcp_flags != null) {
    if (packet.tcp_flags & 0x04) return packetColors[0];
    if ((packet.tcp_flags & 0x12) === 0x02) return packetColors[1];
  }
  const layers = new Set(packet.protocols.map((protocol) => protocol.toLowerCase()));
  return packetColors.find((rule) => rule.layers.some((layer) => layers.has(layer)));
}

function canonicalAddress(value: string) {
  if (value.includes(":")) {
    if (!/^[\da-f:.]+$/i.test(value)) return null;
    try { return new URL(`http://[${value}]/`).hostname.slice(1, -1); }
    catch { return null; }
  }
  if (!/^(0|[1-9]\d{0,2})(\.(0|[1-9]\d{0,2})){3}$/.test(value)) return null;
  return value.split(".").every((part) => Number(part) <= 255) ? value : null;
}

function ruleMatch(rule: PacketColorRule) {
  if (!rule.enabled || !/^#[\da-f]{6}$/i.test(rule.color)) return undefined;
  return { label: rule.name.trim() || "未命名规则", color: `color-mix(in srgb, ${rule.color} 24%, white)` };
}

export function coloringLegend(settings: PacketColorSettings) {
  const custom = settings.enabled ? settings.rules.map(ruleMatch).filter((rule) => rule != null) : [];
  return [...custom, ...packetColors];
}

export function packetColorMatcher(settings: PacketColorSettings) {
  if (!settings.enabled || !settings.rules.length) return defaultPacketColor;
  const prepared = settings.rules.flatMap((rule) => {
    const match = ruleMatch(rule);
    const { source_ip: from, destination_ip: to, protocol, tcp_flags: flags, ...conditions } = rule.conditions;
    const source = from ? canonicalAddress(from) : null;
    const destination = to ? canonicalAddress(to) : null;
    if (!match || (from && !source) || (to && !destination)) return [];
    const mask = flags.reduce((bits, flag) => bits | tcpFlagBits[flag], 0);
    if (!source && !destination && !protocol && !mask && Object.values(conditions).every((value) => value == null)) return [];
    return [{ ...conditions, source, destination, protocol: protocol?.toLowerCase(), mask, match }];
  });
  return (packet: PacketSummary) => {
    const layers = new Set([packet.protocol, ...packet.protocols].map((protocol) => protocol.toLowerCase()));
    for (const rule of prepared) {
      if (rule.protocol && !layers.has(rule.protocol)) continue;
      if (rule.source && packet.source_ip !== rule.source) continue;
      if (rule.destination && packet.destination_ip !== rule.destination) continue;
      if (rule.source_port != null && packet.source_port !== rule.source_port) continue;
      if (rule.destination_port != null && packet.destination_port !== rule.destination_port) continue;
      if (rule.direction && packet.direction !== rule.direction) continue;
      if (rule.min_length != null && packet.frame_length < rule.min_length) continue;
      if (rule.max_length != null && packet.frame_length > rule.max_length) continue;
      if (rule.mask && (packet.transport_protocol !== "TCP" || packet.tcp_flags == null || (packet.tcp_flags & rule.mask) !== rule.mask)) continue;
      return rule.match;
    }
    return defaultPacketColor(packet);
  };
}
