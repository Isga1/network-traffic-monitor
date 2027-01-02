import assert from "node:assert/strict";
import test from "node:test";
import { adjacent, bucketEnd, trafficSeries } from "../src/utils/analysis/traffic-series.ts";
import type { TrafficPoint } from "../src/types/capture.ts";

const point: TrafficPoint = {
  bucket_start: "2026-01-01T00:00:00Z", packet_count: 7, byte_count: 1000,
};

test("网卡按实际区间读取 RX/TX 总量，重置、缺测和时序断点不连接", () => {
  const sample: TrafficPoint = {
    ...point, source: "interface_counters", duration_seconds: 5.25,
    rx_packets: 5, rx_bytes: 850, tx_packets: 2, tx_bytes: 150,
  };
  assert.deepEqual(trafficSeries([sample], "bytes").map(s => s.values), [[850], [150]]);
  assert.deepEqual(trafficSeries([sample], "packets").map(s => s.values), [[5], [2]]);
  const next = { ...point, bucket_start: "2026-01-01T00:00:05.250Z" };
  assert.equal(bucketEnd(sample, 5000), Date.parse(next.bucket_start));
  assert.ok(adjacent(sample, next, 5000));
  assert.ok(!adjacent(sample, { ...next, connect_prev: false }, 5000));
  assert.ok(!adjacent(point, next, 5000));
  assert.ok(!adjacent(next, sample, 5000));
});

test("旧节点只展示总量，未知方向、缺字段、中断和实测零分开", () => {
  assert.deepEqual(trafficSeries([point], "packets").map(s => s.key), ["total"]);
  const unknown = { ...point, unknown_packets: 7, inbound_packets: null, outbound_packets: null };
  assert.deepEqual(trafficSeries([unknown], "packets").map(s => s.key), ["unknown"]);
  const known = { ...point, inbound_packets: 7, outbound_packets: 0, unknown_packets: 0 };
  const series = trafficSeries([known, unknown, point, { ...known, state: "gap" }], "packets");
  assert.deepEqual(series.map(s => s.values), [[7, null, null, null], [0, null, null, null], [0, 7, null, null]]);
});
