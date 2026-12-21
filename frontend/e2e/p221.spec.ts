import { expect, test, type Page, type Request } from "@playwright/test";
import { readFileSync } from "node:fs";

async function importCapture(page: Page) {
  const imported = await page.request.post("/api/v1/imports", {
    multipart: {
      file: { name: "P221 time range.pcapng", mimeType: "application/octet-stream",
        buffer: readFileSync(new URL("../../document/testdata/tcp-baseline.pcapng", import.meta.url)) },
      local_ips: "172.18.19.4",
    },
  });
  expect(imported.ok()).toBeTruthy();
  const job = await imported.json();
  await expect.poll(async () => (await (await page.request.get(`/api/v1/imports/${job.import_id}`)).json()).status)
    .toBe("completed");
  return (await (await page.request.get(`/api/v1/imports/${job.import_id}`)).json()).capture_id as string;
}

test("时间游标提交一次并联动报文，排序和跳页查询完整结果", async ({ page }) => {
  const capture = await importCapture(page);
  const windows: URL[] = [];
  page.on("request", (request) => {
    const url = new URL(request.url());
    if (url.pathname === `/api/v1/captures/${capture}/flows` && url.searchParams.has("windowed")) windows.push(url);
  });
  await page.goto("/admin/analysis");
  const left = page.getByRole("slider", { name: "时间选区起点" });
  const right = page.getByRole("slider", { name: "时间选区终点" });
  await expect(left).toBeVisible();
  await left.scrollIntoViewIfNeeded();
  const box = (await left.boundingBox())!;
  const upper = await right.getAttribute("aria-valuemax");
  await page.mouse.move(box.x + box.width / 2, box.y + box.height / 2);
  await page.mouse.down();
  await page.mouse.move(box.x + 110, box.y + box.height / 2, { steps: 14 });
  expect(windows).toHaveLength(0);
  await page.mouse.up();
  await expect.poll(() => windows.length).toBe(1);
  await expect(right).toHaveAttribute("aria-valuemax", upper!);
  const filter = windows[0]!.searchParams;
  const result = await page.request.get(`/api/v1/captures/${capture}/packets`, {
    params: { start: filter.get("start")!, end: filter.get("end")!, limit: 10,
      sort: "frame_length", order: "desc" },
  });
  const expected = await result.json();
  expect(expected.total).toBeGreaterThan(10);
  await page.getByRole("tab", { name: /数据包浏览/ }).click();
  await page.getByLabel("数据包每页条数").selectOption("10");
  const sort = page.getByRole("button", { name: "帧长 / 捕获", exact: true });
  await sort.click();
  await sort.click();
  await expect(sort.locator("..")).toHaveAttribute("aria-sort", "descending");
  await expect(page.locator(".packet-table tbody tr").first()
    .getByRole("button", { name: `查看数据包 ${expected.items[0].packet_id}` })).toBeVisible();
  await page.getByLabel("数据包跳转页码").fill("3");
  await page.locator(".packets-panel").getByRole("button", { name: "跳页", exact: true }).click();
  await expect(page.locator(".packets-panel .pagination span")).toHaveText(new RegExp("^3 / "));
});

test("离线选区只更新当前分析标签，时间精度与输入框一致", async ({ page }) => {
  const root = `/api/v1/captures/${await importCapture(page)}/`;
  const queries: Request[] = [];
  const endpoint = (req: Request) => new URL(req.url()).pathname.slice(root.length);
  page.on("request", (req) => {
    if (new URL(req.url()).pathname.startsWith(root) &&
        ["traffic", "flows", "packets", "ips/query", "insights", "alerts"].includes(endpoint(req)))
      queries.push(req);
  });
  await page.goto("/admin/analysis");
  const plot = page.locator(".brush-plot");
  await expect(plot).toBeVisible();
  for (const [tab, path, position] of [
    [/IP 维度/, "ips/query", .2], [/协议分布/, "insights", .4],
    [/阈值告警/, "alerts", .6], [/数据包浏览/, "packets", .8],
  ] as const) {
    const opened = page.waitForResponse((res) => new URL(res.url()).pathname === root + path);
    await page.getByRole("tab", { name: tab }).click();
    expect((await opened).ok()).toBeTruthy();
    await plot.scrollIntoViewIfNeeded();
    const bounds = (await plot.boundingBox())!;
    const before = queries.length;
    const selected = page.waitForResponse((res) => new URL(res.url()).pathname === root + path);
    await page.mouse.click(bounds.x + bounds.width * position, bounds.y + 60);
    expect((await selected).ok()).toBeTruthy();
    expect(queries.slice(before).map(endpoint)).toEqual([path]);
    const req = queries[before]!;
    const params = req.method() === "POST" ? req.postDataJSON() : Object.fromEntries(new URL(req.url()).searchParams);
    const times = await page.locator(".time-range input").evaluateAll((fields: HTMLInputElement[]) =>
      fields.map((input) => new Date(input.value).toISOString()));
    expect([params.start, params.end]).toEqual(times);
  }
  expect(queries.filter((req) => endpoint(req) === "traffic")).toHaveLength(1);
  expect(queries.filter((req) => endpoint(req) === "flows")).toHaveLength(1);
});
