import { expect, test } from "@playwright/test";
import { readFileSync } from "node:fs";

test("IP 备注、全结果信任筛选与同一范围下钻", async ({ page }) => {
  const output = await page.request.post("/api/v1/imports", {
    multipart: {
      file: { name: "P222 ip analysis.pcapng", mimeType: "application/octet-stream",
        buffer: readFileSync(new URL("../../document/testdata/tcp-baseline.pcapng", import.meta.url)) },
      local_ips: "172.18.19.4",
    },
  });
  expect(output.ok()).toBeTruthy();
  const session = await output.json();
  await expect.poll(async () => (await (await page.request.get(`/api/v1/imports/${session.import_id}`)).json()).status)
    .toBe("completed");
  await page.goto("/admin/analysis");
  await page.getByRole("tab", { name: "IP 维度" }).click();
  const table = page.getByRole("table", { name: "IP 统计" });
  const first = table.locator("tbody tr").first();
  const address = await first.getByRole("button", { name: /编辑 IP/ }).textContent();
  const ip = address!.trim();
  await first.getByRole("button", { name: /编辑 IP/ }).click();
  const dialog = page.getByRole("dialog", { name: "IP 地址簿" });
  await expect(dialog).toBeVisible();
  await dialog.getByLabel("备注", { exact: true }).fill("本次验收 <tag>");
  await dialog.getByLabel("信任标记").selectOption("trusted");
  await dialog.getByRole("button", { name: "保存备注" }).click();
  await expect(table).toContainText("本次验收 <tag>");
  await page.getByLabel("信任筛选").selectOption("trusted");
  const ipFilter = page.getByLabel("聚合 IP 精确筛选");
  await ipFilter.fill(ip);
  await page.getByRole("button", { name: "筛选 IP", exact: true }).click();
  await expect(table.locator("tbody tr")).toHaveCount(1);
  const drill = page.waitForRequest((req) => new URL(req.url()).searchParams.get("ip_side") === "remote"
    && new URL(req.url()).pathname.endsWith("/packets"));
  await first.getByRole("button", { name: "查看报文", exact: true }).click();
  expect(new URL((await drill).url()).searchParams.get("ip")).toBe(ip);
  await expect(page.getByLabel("包筛选 IP", { exact: true })).toHaveValue(ip);
  await page.getByRole("button", { name: "返回 IP 列表" }).click();
  await expect(table).toBeVisible();
  await expect(ipFilter).toHaveValue(ip);
  await page.request.delete("/api/v1/address-book", { params: { address: ip } });
});
