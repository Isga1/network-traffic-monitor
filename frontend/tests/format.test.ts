import assert from "node:assert/strict";
import { test } from "node:test";
import { bytes, number } from "../src/utils/format.ts";

test("缺失或无效的指标显示占位符", () => {
  for (const value of [undefined, null, NaN, Infinity, -Infinity]) {
    assert.equal(number(value), "—");
    assert.equal(bytes(value), "—");
  }
});

test("真实零值、计数分隔符和二进制字节单位保留", () => {
  assert.equal(number(0), "0");
  assert.equal(bytes(0), "0 B");
  assert.equal(number(2048), "2,048");
  assert.equal(bytes(1536), "1.5 KiB");
  assert.equal(bytes(2097152), "2 MiB");
});
