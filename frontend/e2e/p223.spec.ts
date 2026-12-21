import { expect, test } from "@playwright/test";

function capture() {
  const header = Buffer.from("d4c3b2a1020004000000000000000000ffff000001000000", "hex");
  const records = [80, 443].flatMap((port, i) => {
    const frame = Buffer.from("00112233445566778899aabb08004500002800010000400600000a0000010a000002c35001bb00000001000000005002200000000000", "hex");
    frame.writeUInt16BE(port, 36);
    const record = Buffer.alloc(16);
    record.writeUInt32LE(1700000001 + i, 0);
    record.writeUInt32LE(frame.length, 8);
    record.writeUInt32LE(frame.length, 12);
    return [record, frame];
  });
  return Buffer.concat([header, ...records]);
}

test("检测事件可按证据时间和关联 IP 跳转报文", async ({ page }) => {
  const rule = await page.request.post("/api/v1/detection/rules", {
    data: { name: "P223 port pattern", metric: "port_scan", threshold: 2, window_seconds: 10 },
  });
  expect(rule.status()).toBe(201);
  const { rule_id: ruleId } = await rule.json();
  try {
    const started = await page.request.post("/api/v1/imports", {
      multipart: { file: { name: "P223 evidence.pcap", mimeType: "application/octet-stream", buffer: capture() } },
    });
    const job = await started.json();
    let id = "";
    await expect.poll(async () => {
      const earlier = await (await page.request.get(`/api/v1/imports/${job.import_id}`)).json();
      id = earlier.capture_id || "";
      return earlier.status;
    }).toBe("completed");
    await expect.poll(async () => (await (await page.request.get(`/api/v1/captures/${id}/events`)).json()).total).toBe(1);
    await page.goto("/admin/analysis");
    await page.getByRole("tab", { name: "异常事件", exact: true }).click();
    const table = page.getByRole("table", { name: "异常事件" });
    await expect(table).toContainText("P223 port pattern v1");
    await expect(table).toContainText("保护 1 段");
    const observed = page.waitForRequest((r) => /\/packets\?/.test(r.url()) && r.url().includes("ip=10.0.0.1"));
    await page.getByRole("button", { name: "查看证据", exact: true }).click();
    const params = new URL((await observed).url()).searchParams;
    expect(Date.parse(params.get("start")!)).toBe(Date.parse("2023-11-14T22:12:50Z"));
    await expect(page.getByLabel("包筛选 IP", { exact: true })).toHaveValue("10.0.0.1");
    await expect(page.getByRole("button", { name: "查看数据包 1", exact: true })).toBeVisible();
    await page.getByRole("button", { name: "返回异常事件", exact: true }).click();
    await expect(table).toBeVisible();
  } finally {
    await page.request.delete(`/api/v1/detection/rules/${ruleId}`);
  }
});
