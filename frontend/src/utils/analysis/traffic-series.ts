import type { TrafficPoint } from "@/types/capture";
import type { Direction } from "@/types/common";

type Metric = "packets" | "bytes";
type Key = Direction | "total";
export const labels = { inbound: "入向", outbound: "出向", unknown: "方向未知", total: "总量" };

export function trafficSeries(points: TrafficPoint[], metric: Metric, filter?: Direction | null) {
  const counter = points[0]?.source === "interface_counters";
  const incoming = counter ? "rx" : "inbound";
  const outgoing = counter ? "tx" : "outbound";
  const total = metric === "bytes" ? "byte_count" : "packet_count";
  const keys = [incoming, outgoing, "unknown"] as const;
  const hasFields = points.some(p => keys.some(k => `${k}_${metric}` in p));
  const read = (p: TrafficPoint, key: Key) => {
    if (p[total] == null || (p.state && !["zero", "observed", "observed_partial"].includes(p.state))) return null;
    if (key === "total" || (filter === key && !hasFields)) return p[total];
    const prefix = key === "inbound" ? incoming : key === "outbound" ? outgoing : key;
    return p[`${prefix}_${metric}`] ?? null;
  };
  const make = (key: Key) => ({ key, label: labels[key], values: points.map(p => read(p, key)) });
  if (filter) return [make(filter)];
  if (!hasFields) return [make("total")];
  const result = [make("inbound"), make("outbound")];
  if (!counter && points.some(p => (p.unknown_packets ?? 0) > 0 || (p.unknown_bytes ?? 0) > 0)) {
    if (result.every(s => s.values.every(v => v == null || v === 0))) return [make("unknown")];
    result.push(make("unknown"));
  }
  return result;
}

export function bucketEnd(point: TrafficPoint, grainMs: number) {
  if (point.coverage_end) return Date.parse(point.coverage_end);
  return Date.parse(point.bucket_start) + (point.duration_seconds == null ? grainMs : point.duration_seconds * 1000);
}

export function adjacent(previous: TrafficPoint, point: TrafficPoint, grainMs: number) {
  if (point.connect_prev === false || previous.state === "observed_partial" || point.state === "observed_partial")
    return false;
  return bucketEnd(previous, grainMs) === Date.parse(point.bucket_start);
}
