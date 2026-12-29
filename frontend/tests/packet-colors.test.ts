import type { ColorConditions } from "../src/types/coloring.ts";
import assert from "node:assert/strict";
import { test } from "node:test";
import type { PacketSummary } from "../src/types/index.ts";
import { emptyColorSettings, newColorRule, packetColorMatcher } from "../src/utils/packets/coloring.ts";

const packet: PacketSummary = {
  capture_id: "sample", packet_id: 1, timestamp: "2026-01-01T00:00:00Z", timestamp_epoch: "1767225600",
  source: "2001:db8::1", source_ip: "2001:db8::1", source_port: 0, destination: "192.0.2.1",
  destination_ip: "192.0.2.1", destination_port: 443, frame_length: 95, captured_length: 54, info: "",
  protocols: ["eth", "ipv6", "tcp", "tls"], protocol: "TLS", transport_protocol: "TCP", tcp_flags: 2,
  direction: "outbound", flow_id: 5,
};

function rule(name: string, conditions: Partial<ColorConditions>) {
  const base = newColorRule();
  return { ...base, name, conditions: { ...base.conditions, ...conditions } };
}

test("ordered custom rules combine metadata and fall back to defaults when disabled", () => {
  const fallback = rule("Broad TCP", { protocol: "TCP" });
  const exact = rule("Exact match", {
    protocol: "TLS", source_ip: "2001:0DB8:0::0001", destination_ip: "192.0.2.1", source_port: 0,
    direction: "outbound", min_length: 95, max_length: 95, tcp_flags: ["SYN"],
  });
  assert.equal(packetColorMatcher({ ...emptyColorSettings(), rules: [fallback, exact] })(packet)?.label, "Broad TCP");
  assert.equal(packetColorMatcher({ ...emptyColorSettings(), rules: [exact, fallback] })(packet)?.label, "Exact match");
  assert.equal(packetColorMatcher({ ...emptyColorSettings(), rules: [{ ...exact, enabled: false }, fallback] })(packet)?.label, "Broad TCP");
  assert.equal(packetColorMatcher({ ...emptyColorSettings(), enabled: false, rules: [exact] })(packet)?.label, "TCP SYN");
  const exactOnly = packetColorMatcher({ ...emptyColorSettings(), rules: [exact] });
  assert.equal(exactOnly({ ...packet, tcp_flags: null })?.label, "TLS");
  assert.equal(exactOnly({ ...packet, source_port: null })?.label, "TCP SYN");
  assert.equal(exactOnly({ ...packet, frame_length: 96 })?.label, "TCP SYN");
});

test("UDP labels cannot be inferred from flags and incomplete rules do not color the preview", () => {
  const matcher = packetColorMatcher({ ...emptyColorSettings(), rules: [newColorRule(), rule("Needs both flags", { tcp_flags: ["SYN", "ACK"] })] });
  assert.equal(matcher(packet)?.label, "TCP SYN");
  assert.equal(matcher({ ...packet, tcp_flags: 18 })?.label, "Needs both flags");
  assert.equal(matcher({ ...packet, protocols: ["ip", "udp", "dns"], transport_protocol: "UDP", tcp_flags: 18 })?.label, "DNS");
});
