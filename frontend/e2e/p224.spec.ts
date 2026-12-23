import { expect, test } from "@playwright/test";
import { readFileSync } from "node:fs";

const mimeType = "application/octet-stream";
const baseline = readFileSync(new URL("../../document/testdata/tcp-baseline.pcapng", import.meta.url));

test("多文件部分失败可单独重试，选包跨页和默认着色保持一致", async ({ page }) => {
  let rejections = 0;
  page.on("response", (response) => {
    if (response.request().method() === "POST" && response.url().endsWith("/api/v1/imports") && response.status() === 422)
      rejections++;
  });
  await page.goto("/admin/analysis");
  await page.getByRole("button", { name: "导入抓包文件", exact: true }).click();
  await page.locator("input[type=file]").setInputFiles([
    { name: "P224 damaged.pcap", mimeType, buffer: Buffer.from("invalid capture") },
    { name: "P224 real.pcapng", mimeType, buffer: baseline },
  ]);
  await page.getByRole("button", { name: "开始导入", exact: true }).click();
  const results = page.getByRole("list", { name: "逐文件导入进度" });
  await expect(results.locator('[data-filename="P224 damaged.pcap"]')).toContainText("文件头不是有效的");
  await expect(results.locator('[data-filename="P224 real.pcapng"]')).toContainText("导入完成", { timeout: 20000 });
  await page.getByRole("button", { name: "重试 P224 damaged.pcap" }).click();
  await expect.poll(() => rejections).toBe(2);
  await page.getByRole("button", { name: "查看 P224 real.pcapng" }).click();
  await page.getByRole("tab", { name: /数据包浏览/ }).click();
  const colorToggle = page.getByRole("checkbox", { name: "报文着色" });
  await expect(colorToggle).toBeChecked();
  const packets = page.locator(".packet-table tbody tr");
  await expect(packets.first()).toHaveAttribute("data-color-rule", /.+/);
  await expect(packets.first()).toHaveClass(/selected/);
  await page.getByLabel("数据包每页条数").selectOption("10");
  await page.getByRole("checkbox", { name: "选择报文 1", exact: true }).check();
  await page.getByRole("button", { name: "下一页数据包" }).click();
  await page.getByRole("checkbox", { name: "选择报文 11", exact: true }).check();
  await expect(page.getByText("已选 2 / 200 包 · 跨页保留")).toBeVisible();
  const archive = page.waitForEvent("download");
  await page.getByRole("button", { name: "导出所选报文", exact: true }).click();
  expect((await archive).suggestedFilename()).toBe("selected-packets.zip");
  await expect(page.getByLabel("报文导出结果")).toContainText("2 / 2 条已提取");
  const csv = page.waitForEvent("download");
  await page.getByRole("button", { name: "导出元数据 CSV" }).click();
  const contents = readFileSync((await (await csv).path())!, "utf8");
  expect(contents.split("\r\n")).toHaveLength(3);
  expect(contents).toContain("truncated");
  await colorToggle.uncheck();
  await expect(page.locator(".packet-table [data-color-rule]")).toHaveCount(0);
  await expect(packets.filter({ has: page.getByRole("button", { name: "查看数据包 11", exact: true }) })).toBeVisible();
  await page.reload();
  await page.getByRole("tab", { name: /数据包浏览/ }).click();
  await expect(colorToggle).not.toBeChecked();
});

test("从历史不同页选择批次并检查批量确认、导出和清理结果", async ({ page }) => {
  const global = Buffer.from("d4c3b2a1020004000000000000000000ffff000001000000", "hex");
  const frame = Buffer.from("00112233445566778899aabb08004500002800010000400600000a0000010a000002c35001bb00000001000000005002200000000000", "hex");
  const record = Buffer.alloc(16);
  record.writeUInt32LE(1700000001, 0);
  record.writeUInt32LE(frame.length, 8);
  record.writeUInt32LE(frame.length, 12);
  const jobs = [];
  for (let i = 0; i < 11; i++) {
    const response = await page.request.post("/api/v1/imports", { multipart: {
      file: { name: `P224 batch ${i}.pcap`, mimeType, buffer: Buffer.concat([global, record, frame]) },
    } });
    expect(response.status()).toBe(202);
    jobs.push((await response.json()).import_id);
  }
  await expect.poll(async () => (await (await page.request.get(`/api/v1/imports/${jobs[10]}`)).json()).status,
    { timeout: 20000 }).toBe("completed");
  await page.goto("/admin/analysis");
  await page.getByRole("button", { name: "批次管理", exact: true }).click();
  await page.getByLabel("批次每页条数").selectOption("10");
  await page.getByRole("checkbox", { name: "选择批次 P224 batch 10.pcap", exact: true }).check();
  await page.getByRole("button", { name: "下一页批次" }).click();
  await page.getByRole("checkbox", { name: "选择批次 P224 batch 0.pcap", exact: true }).check();
  await expect(page.getByText(/已选 2 \/ 50 个批次/)).toBeVisible();
  const archive = page.waitForEvent("download");
  await page.getByRole("button", { name: "导出所选抓包" }).click();
  expect((await archive).suggestedFilename()).toBe("captures.zip");
  await expect(page.getByLabel("批次处理结果")).toContainText("2 / 2 项完成");
  await page.getByRole("button", { name: "批量清理原包", exact: true }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog).toContainText("P224 batch 10.pcap");
  await expect(dialog).toContainText("P224 batch 0.pcap");
  await dialog.getByRole("button", { name: "确认清理原包", exact: true }).click();
  await expect(dialog).toHaveCount(0);
  await expect(page.getByLabel("批次处理结果")).toContainText("2 / 2 项完成");
  const item = page.locator(".history-panel tbody tr").filter({ hasText: "P224 batch 0.pcap" });
  await expect(item).toContainText("原包已清理");

  const node = "9530079d-56cd-48ff-81fa-7634f10dfdf3";
  await page.route(/\/api\/v1\/nodes(?:\?.*)?$/, (route) => route.fulfill({
    json: { items: [{ node_id: node, name: "P224 独立来源", reachability: "online" }] },
  }));
  await page.route(new RegExp(`/api/v1/nodes/${node}/captures\\?`), (route) => route.fulfill({
    json: { items: [], total: 0, limit: 10, offset: 0 },
  }));
  await page.reload();
  await page.getByRole("button", { name: "批次管理", exact: true }).click();
  await page.getByRole("checkbox", { name: "选择批次 P224 batch 10.pcap", exact: true }).check();
  const source = page.getByLabel("数据来源", { exact: true });
  await source.selectOption(node);
  await expect(page.getByText(/已选 0 \/ 50 个批次.*P224 独立来源/)).toBeVisible();
  await source.selectOption("");
  await expect(page.getByRole("checkbox", { name: "选择批次 P224 batch 10.pcap", exact: true })).not.toBeChecked();
});
