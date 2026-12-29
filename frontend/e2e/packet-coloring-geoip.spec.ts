import { expect, test, type Page } from "@playwright/test";

async function importSample(page: Page, name: string) {
  const header = Buffer.from("d4c3b2a1020004000000000000000000ffff000001000000", "hex");
  const packet = Buffer.from("00112233445566778899aabb08004500002800010000400600000a00000108080808c35001bb00000001000000005002200000000000", "hex");
  const record = Buffer.alloc(16);
  record.writeUInt32LE(1700000001, 0);
  record.writeUInt32LE(packet.length, 8);
  record.writeUInt32LE(packet.length, 12);
  const response = await page.request.post("/api/v1/imports", { multipart: {
    file: { name, mimeType: "application/octet-stream", buffer: Buffer.concat([header, record, packet]) }, local_ips: "10.0.0.1",
  } });
  expect(response.status()).toBe(202);
  const id = (await response.json()).import_id;
  let capture = "";
  await expect.poll(async () => {
    const job = await (await page.request.get(`/api/v1/imports/${id}`)).json();
    capture = job.capture_id;
    return job.status;
  }).toBe("completed");
  return capture;
}

test("规则编辑器预览、重排、停用和恢复默认", async ({ page }) => {
  const path = "/api/v1/packet-coloring";
  const existing = await (await page.request.get(path)).json();
  expect((await page.request.put(path, { data: { revision: existing.revision, rules: [] } })).ok()).toBeTruthy();
  try {
    await importSample(page, "P225 coloring.pcap");
    await page.goto("/admin/analysis");
    await page.getByRole("tab", { name: /数据包浏览/ }).click();
    const row = page.locator(".packet-table tbody tr").first();
    await expect(row).toHaveAttribute("data-color-rule", "TCP SYN");
    const open = page.getByRole("button", { name: "编辑着色规则" });
    await open.click();
    const editor = page.getByRole("dialog", { name: "报文着色规则" });
    const add = editor.getByRole("button", { name: "添加着色规则" });
    await add.click();
    await editor.getByLabel("规则名称").fill("全部 TCP");
    await editor.getByLabel("协议", { exact: true }).fill("tcp");
    await add.click();
    await editor.getByLabel("规则名称").fill("出站 SYN");
    await editor.getByLabel("目的 IP").fill("8.8.8.8");
    await editor.getByLabel("方向").selectOption("outbound");
    await editor.getByRole("checkbox", { name: "SYN", exact: true }).check();
    await expect(editor.getByRole("status")).toContainText("全部 TCP");
    await editor.getByRole("button", { name: "上移" }).click();
    await expect(editor.getByRole("status")).toContainText("出站 SYN");
    await editor.getByRole("button", { name: "保存着色规则" }).click();
    await expect(editor).toHaveCount(0);
    await expect(row).toHaveAttribute("data-color-rule", "出站 SYN");

    await page.reload();
    await page.getByRole("tab", { name: /数据包浏览/ }).click();
    await expect(row).toHaveAttribute("data-color-rule", "出站 SYN");
    await open.click();
    await editor.getByRole("checkbox", { name: "启用此规则", exact: true }).uncheck();
    await expect(editor.getByRole("status")).toContainText("全部 TCP");
    await editor.getByRole("checkbox", { name: "启用自定义规则" }).uncheck();
    await expect(editor.getByRole("status")).toContainText("TCP SYN");
    await editor.getByRole("button", { name: "恢复默认着色" }).click();
    await editor.getByRole("button", { name: "保存着色规则" }).click();
    await expect(editor).toHaveCount(0);
    await expect(row).toHaveAttribute("data-color-rule", "TCP SYN");
    expect((await (await page.request.get(path)).json()).rules).toEqual([]);
  } finally {
    const current = await (await page.request.get(path)).json();
    await page.request.put(path, { data: { ...existing, revision: current.revision } });
  }
});

test("本地地理信息在会话、IP 聚合与包列表显示同一来源", async ({ page }) => {
  const status = await (await page.request.get("/api/v1/geoip/status")).json();
  test.skip(status.country?.state !== "ready" || status.asn?.state !== "ready", "需要已配置的本地 DB-IP Country 与 ASN 数据库");
  const id = await importSample(page, "P225 address location.pcap");
  const packets = await (await page.request.get(`/api/v1/captures/${id}/packets`)).json();
  const address = packets.items[0].address_geo["8.8.8.8"];
  expect(address.kind).toBe("public");
  const label = `${address.country_code} · AS${address.asn}`;
  await page.goto("/admin/analysis");
  const flow = page.locator(".flows-panel");
  await expect(flow.locator(".ip-geo").filter({ hasText: label })).toBeVisible();
  await expect(flow.getByText("私有地址", { exact: true })).toBeVisible();
  await expect(flow.getByLabel("IP 数据来源")).toContainText(status.country.version);
  await page.getByRole("tab", { name: "IP 维度", exact: true }).click();
  const ips = page.locator(".ip-explorer");
  await expect(ips.locator(".ip-geo").filter({ hasText: label })).toBeVisible();
  await expect(ips.getByRole("link", { name: "IP Geolocation by DB-IP" })).toHaveAttribute("href", "https://db-ip.com");
  await page.getByRole("tab", { name: /数据包浏览/ }).click();
  await expect(page.locator(".packets-panel .ip-geo").filter({ hasText: label })).toBeVisible();
});
