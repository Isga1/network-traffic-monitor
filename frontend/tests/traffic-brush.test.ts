import assert from "node:assert/strict";
import { test } from "node:test";
import { localInput } from "../src/utils/analysis/time.ts";
import { trafficBrush } from "../src/utils/analysis/traffic-brush.ts";

const axis = { start: 1000, end: 11000 };
const brush = trafficBrush(axis, 1000);

test("a click centers 14 pixels, a 3 pixel drag anchors to the origin, and either edge clamps", () => {
  assert.deepEqual(brush.create(500, 502), { start: 5950, end: 6090 });
  assert.deepEqual(brush.create(500, 503), { start: 6000, end: 6140 });
  assert.deepEqual(brush.create(500, 497), { start: 5860, end: 6000 });
  assert.deepEqual(brush.create(2, 2), { start: 1000, end: 1140 });
  assert.deepEqual(brush.create(999, 999), { start: 10860, end: 11000 });
  assert.deepEqual(brush.create(700, 300), brush.create(300, 700));
  assert.deepEqual(brush.create(100, 1100), { start: 2000, end: 11000 });
});

test("wheel zoom is continuous and both edges scale about an anchor outside the selection", () => {
  const range = { start: 4000, end: 6000 };
  const result = brush.zoom(range, 900, 53);
  assert.ok(Math.abs(result.start - 3400) < 1e-8);
  assert.ok(Math.abs(result.end - 5600) < 1e-8);
  const half = brush.zoom(range, 900, 26.5);
  const other = brush.zoom(half, 900, 26.5);
  for (const edge of ["start", "end"] as const) {
    assert.ok(Math.abs(other[edge] - result[edge]) < 1e-8);
    assert.ok(Math.abs(brush.zoom(result, 900, -53)[edge] - range[edge]) < 1e-8);
  }
});

test("zoom stops at full width and at minimum width without translating at the limit", () => {
  assert.equal(brush.zoom(axis, 50, 100), axis);
  const narrow = brush.zoom(axis, 0, -10000);
  assert.deepEqual(narrow, { start: 1000, end: 1140 });
  assert.equal(brush.zoom(narrow, 850, -53), narrow);
  assert.deepEqual(brush.zoom(narrow, 1000, 10000), axis);
  assert.deepEqual(brush.zoom(narrow, 900, 53), { start: 1000, end: 1154 });
});

test("dragging the rail preserves duration and handles preserve the opposite boundary", () => {
  const range = { start: 3000, end: 5000 };
  assert.deepEqual(brush.adjust(range, "move", -5000), { start: 1000, end: 3000 });
  assert.deepEqual(brush.adjust(range, "move", 9000), { start: 9000, end: 11000 });
  assert.deepEqual(brush.adjust(range, "start", Infinity), { start: 4860, end: 5000 });
  assert.deepEqual(brush.adjust(range, "end", -Infinity), { start: 3000, end: 3140 });
});

test("a narrow selection survives millisecond rounding and local time input for short and long windows", () => {
  const start = Date.parse("2026-01-03T04:05:06Z");
  for (const duration of [1000, 300_000, 604_800_000]) {
    const scale = trafficBrush({ start, end: start + duration }, 1073);
    const range = scale.create(333, 333);
    assert.equal(Math.round(range.end) - Math.round(range.start), scale.minimum);
    for (const time of [range.start, range.end]) {
      const iso = new Date(Math.round(time)).toISOString();
      assert.equal(new Date(localInput(iso)).toISOString(), iso);
    }
  }
});
