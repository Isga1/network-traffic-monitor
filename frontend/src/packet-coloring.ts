import type { PacketSummary } from "./api";

// Keep protocol precedence aligned with the exclusive distribution in backend/insights.py.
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
