import { test } from "node:test";
import assert from "node:assert/strict";
import { createFieldIndex, containsByte } from "../src/utils/packets/fields.ts";
import type { ProtocolNode } from "../src/types/index.ts";

function field(
  name: string,
  start: number,
  length: number,
  children: ProtocolNode[] = [],
  extra: Partial<ProtocolNode> = {},
): ProtocolNode {
  return {
    kind: "field",
    name,
    label: name,
    display_value: "value",
    raw_value: "00",
    position: start,
    length,
    attributes: {},
    byte_mapping: { available: true, reason: null, bit_positions: [] },
    children,
    ...extra,
  };
}

test("source and port fields beat aliases and containers without depending on declaration order", () => {
  const source = field("ip.src", 26, 4),
    port = field("tcp.srcport", 34, 2);
  const root = field(
    "frame",
    0,
    100,
    [field("ip.addr", 26, 4), source, field("tcp.port", 34, 2), port],
    { kind: "protocol" },
  );
  const index = createFieldIndex([root], 100);
  for (let offset = 26; offset < 30; offset++)
    assert.equal(index.match(offset).preferred?.node, source);
  assert.equal(index.match(34).preferred?.node, port);
  assert.equal(index.match(35).preferred?.node, port);
  assert.deepEqual(
    index.match(26).peers.map((e) => e.node.name),
    ["ip.src"],
  );
});
test("smallest reliable span, concrete type, depth and bit precision select a deterministic default", () => {
  const shallow = field("shallow", 10, 2),
    deep = field("deep", 10, 2);
  const index = createFieldIndex(
    [field("parent", 0, 100, [shallow, field("group", 10, 2, [deep])])],
    100,
  );
  assert.equal(index.match(10).preferred?.node, deep);
  assert.deepEqual(
    index.byNode.get(deep)?.ancestors.map((n) => n.name),
    ["parent", "group"],
  );
  const bits = ["reserved", "df", "mf"].map((name, i) =>
    field(name, 20, 1, [], {
      byte_mapping: { available: true, reason: null, bit_positions: [i] },
    }),
  );
  const match = createFieldIndex(bits, 64).match(20);
  assert.equal(match.preferred?.node, bits[0]);
  assert.equal(match.peers.length, 3);
});
test("unreliable, zero-length, out-of-capture and protocol-only matches do not claim bytes", () => {
  const nodes = [
    field("frame", 0, 64, [], { kind: "protocol" }),
    field("derived", 10, 1, [], {
      byte_mapping: {
        available: false,
        reason: "generated",
        bit_positions: [],
      },
    }),
    field("zero", 10, 0),
    field("outside", 63, 2),
    field("negative", -1, 2),
  ];
  const index = createFieldIndex(nodes, 64);
  assert.equal(index.match(10).preferred, null);
  assert.equal(index.match(63).preferred, null);
  assert.equal(index.match(64).preferred, null);
  assert.equal(index.byNode.get(nodes[0]!)?.range?.end, 64);
});
test("cross-page fields cover their entire range with exclusive end boundaries", () => {
  const payload = field("payload", 100, 500),
    index = createFieldIndex([payload], 1024);
  for (const offset of [100, 255, 256, 300, 599])
    assert.equal(index.match(offset).preferred?.node, payload);
  assert.equal(index.match(600).preferred, null);
  assert.equal(index.match(99).preferred, null);
  assert.ok(containsByte(index.byNode.get(payload)!.range, 300));
});
test("interval lookup agrees with brute-force matching for nested and overlapping ranges", () => {
  const nodes = Array.from({ length: 500 }, (_, i) =>
    field(`f${i}`, i % 211, 1 + ((i * 17) % 180)),
  );
  const index = createFieldIndex(nodes, 512);
  for (let offset = 0; offset < 512; offset++) {
    const expected = nodes
      .filter((n) => offset >= n.position! && offset < n.position! + n.length!)
      .map((n) => n.name)
      .sort();
    assert.deepEqual(
      index
        .match(offset)
        .candidates.map((e) => e.node.name)
        .sort(),
      expected,
    );
  }
});
test("hover/click lookups reuse the index without revisiting protocol-tree children", () => {
  let reads = 0;
  const node = field("ip.src", 26, 4);
  Object.defineProperty(node, "children", {
    get() {
      reads++;
      return [];
    },
  });
  const index = createFieldIndex([node], 64),
    afterBuild = reads;
  for (let i = 0; i < 1000; i++) index.match(26 + (i % 4));
  assert.equal(reads, afterBuild);
});
