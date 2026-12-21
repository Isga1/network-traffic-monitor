import { expect, test, type Page } from "@playwright/test";

async function openMonitor(page: Page) {
  const node = "b0506af2-2963-49da-8575-30619f7206f2";
  const job = "72b81037-09a0-4208-87d0-e4fe699c7067";
  const root = `/api/v1/nodes/${node}`;
  const detail = `${root}/analysis/monitors/${job}`;
  const item = {
    analysis_kind: "monitor", monitor_status: "running", source_type: "monitor_session",
    capture_id: job, filename: "游标测试", local_ips: [], data_version: 23,
    created_at: "2025-01-01T00:00:00Z", start_time: "2025-01-01T00:00:00Z",
    total_packet_count: 300, total_byte_count: 27000, raw_available: true,
    analyzed_packet_count: 300, analyzed_byte_count: 27000, skipped_packet_count: 0,
    analysis_statistics_available: true, traffic_resolutions: [1, 60],
  };
  const requests: URL[] = [];
  await page.route(/\/api\/v1\/nodes(?:\?.*)?$/, (route) => route.fulfill({
    json: { items: [{ node_id: node, name: "监控节点", reachability: "online" }] },
  }));
  await page.route("**" + root + "/**", (route) => {
    const url = new URL(route.request().url());
    const list = { items: [], limit: 10, offset: 0, total: 0 };
    if (url.pathname === root + "/captures")
      return route.fulfill({ json: { ...list, items: [item], total: 1 } });
    if (url.pathname === root + "/monitor/jobs/" + job)
      return route.fulfill({ json: { data_version: item.data_version, status: "running" } });
    requests.push(url);
    if (url.pathname === detail) return route.fulfill({ json: item });
    if (url.pathname === detail + "/packets") {
      const replay = url.searchParams.get("replay") === "true";
      return route.fulfill({ json: {
        ...list, coverage: { partial_metadata: true, retention_version: "first", layers: { L1: 1 },
          unavailable_ranges: [], unavailable_count: 0, gaps: [] },
        participation: { requested: [url.searchParams.get("start"), url.searchParams.get("end")],
          status: replay ? "partial" : "unavailable", source: replay ? "replay_l1" : "packets",
          known_count: replay ? 1 : 0, ranges: [[1, 2]], missing_count: 0, unknown_count: 0 },
      } });
    }
    if (url.pathname === detail + "/traffic") {
      const start = Date.parse(url.searchParams.get("start")!);
      const items = Array.from({ length: 300 }, (_, i) => ({
        bucket_start: new Date(start + i * 1000).toISOString(), packet_count: 1,
        byte_count: 90 + Math.round(45 * Math.sin(i / 5)), state: "observed",
      }));
      const t = start / 1000;
      return route.fulfill({ json: { ...list, items, total: items.length, interval_seconds: 1,
        retention: { packets: [[t,t+60],[t+120,t+300]], flows: [[t,t+300]], L1: [[t,t+60]], gap: [[t+70,t+80]] },
      } });
    }
    return route.fulfill({ json: { ...list, count_scope: "window" } });
  });
  await page.goto("/admin/analysis");
  await page.getByRole("button", { name: "历史批次", exact: true }).click();
  await page.getByLabel("数据来源", { exact: true }).selectOption(node);
  const row = page.locator(".history-panel tbody tr").filter({ hasText: "游标测试" });
  await row.getByRole("button", { name: "查看分析" }).click();
  const plot = page.locator(".brush-plot");
  await expect(plot).toBeVisible();
  await plot.scrollIntoViewIfNeeded();
  const box = async () => (await plot.boundingBox())!;
  const count = (suffix: string) => requests.filter((url) => url.pathname === detail + suffix).length;
  const geometry = () => plot.evaluate((rect) => {
    const bounds = rect.getBoundingClientRect();
    const edges = document.querySelectorAll(".brush-edge line");
    const start = edges[0]!.getBoundingClientRect().left - bounds.left;
    const end = edges[1]!.getBoundingClientRect().left - bounds.left;
    return { start, end, width: end - start };
  });
  const series = async () => ({
    path: await page.locator(".traffic-series").getAttribute("d"),
    ticks: await page.locator(".traffic-chart .axis-label").allTextContents(),
  });
  return { box, count, geometry, series, plot, requests };
}

test("逐包缺失时按需回源，切回常驻索引不重载曲线", async ({ page }) => {
  const { requests, count } = await openMonitor(page);
  await page.getByRole("tab", { name: /数据包浏览/ }).click();
  await expect(page.locator(".participation summary").filter({ hasText: "常驻逐包索引" })).toBeVisible();
  await page.getByRole("button", { name: "从原包临时解析" }).click();
  await expect(page.locator(".participation summary").filter({ hasText: "截断原包临时解析" })).toBeVisible();
  await page.getByRole("button", { name: "返回常驻索引" }).click();
  await expect(page.locator(".participation summary").filter({ hasText: "常驻逐包索引" })).toBeVisible();
  expect(requests.filter(u => u.searchParams.get("replay") === "true")).toHaveLength(1);
  expect(count("/traffic")).toBe(1);
});

test("普通与 Ctrl 滚轮以整个绘图区为基准缩放，仅提交最后一次选区", async ({ page }) => {
  const { box, count, geometry, series, plot, requests } = await openMonitor(page);
  const initial = await series();
  const bands = page.getByLabel("视窗留存分布");
  await expect(bands.locator(".packets i")).toHaveCount(2);
  await bands.getByRole("button").click();
  await expect(bands.locator(".L1 i")).toHaveCount(1);
  await expect(bands.locator(".gap i")).toHaveCount(1);
  await plot.scrollIntoViewIfNeeded();
  const { x, y, width } = await box();
  await page.mouse.move(x + width * .25, y + 70);
  await page.mouse.wheel(0, -53);
  await expect.poll(async () => (await geometry()).width).toBeLessThan(width);
  const first = await geometry();
  expect(first.width).toBeCloseTo(width / 1.1, 1);
  expect(Math.abs(first.start - width * .25 / 11)).toBeLessThan(.2);
  await expect.poll(() => count("/flows")).toBe(2);
  await expect(page.getByLabel("自动刷新分析")).toBeDisabled();
  const prevented = await plot.evaluate((rect) => {
    const bounds = rect.getBoundingClientRect();
    return Array.from({ length: 12 }, (_, i) => {
      const event = new WheelEvent("wheel", {
        clientX: bounds.left + bounds.width * .99, clientY: bounds.top + 50,
        ctrlKey: i % 2 === 0, deltaY: -26.5, cancelable: true, bubbles: true,
      });
      rect.dispatchEvent(event);
      return event.defaultPrevented;
    });
  });
  expect(prevented.every(Boolean)).toBe(true);
  const zoomed = await geometry();
  const anchor = width * .99;
  for (const edge of ["start", "end"] as const)
    expect(Math.abs(zoomed[edge] - (anchor + (first[edge] - anchor) / 1.1 ** 6))).toBeLessThan(1);
  await expect.poll(() => count("/flows")).toBe(3);
  expect(count("")).toBe(3);
  expect(count("/traffic")).toBe(1);
  expect(requests).toHaveLength(7);
  await expect(bands.locator(".packets i")).toHaveCount(2);
  expect(await series()).toEqual(initial);
  await page.getByRole("button", { name: "回到实时" }).click();
  await expect.poll(() => count("/traffic")).toBe(2);
  await expect(page.getByLabel("自动刷新分析")).toBeChecked();
  await expect.poll(async () => (await geometry()).width).toBeCloseTo(width, 1);
});

test("单击、反向框选、顶栏平移、手柄、键盘和双击不改动流量曲线", async ({ page }) => {
  const { box, count, geometry, series, requests } = await openMonitor(page);
  const initial = await series();
  const plot = await box();
  await page.mouse.click(plot.x + plot.width / 2, plot.y + 80);
  await expect.poll(async () => (await geometry()).width).toBeCloseTo(14, 1);
  await expect(page.locator(".brush-chart")).toHaveCSS("outline-style", "none");
  await expect.poll(() => count("/flows")).toBe(2);
  const first = await geometry();
  expect(Math.abs((first.start + first.end - plot.width) / 2)).toBeLessThan(1);
  await expect(page.locator(".brush-shade")).toHaveCount(2);
  await expect(page.locator(".brush-grip")).toHaveCount(2);
  const range = requests.findLast((url) => url.pathname.endsWith("/flows"))!.searchParams;
  const input = page.getByLabel("工作区开始时间");
  expect(await input.evaluate((el: HTMLInputElement) => new Date(el.value).toISOString())).toBe(range.get("start"));
  const { x, y, width } = await box();
  await page.mouse.move(x + width * .75, y + 60);
  await page.mouse.down();
  await page.mouse.move(x + width * .25, y + 60, { steps: 12 });
  await page.waitForTimeout(230);
  expect(count("/flows")).toBe(2);
  expect(Math.abs((await geometry()).width - width / 2)).toBeLessThan(1);
  await page.mouse.up();
  await expect.poll(() => count("/flows")).toBe(3);
  const before = await geometry();
  await page.mouse.move(x + width / 2, y - 10);
  await page.mouse.down();
  await page.mouse.move(x + width / 2 + 50, y - 10, { steps: 5 });
  await page.mouse.up();
  await expect.poll(() => count("/flows")).toBe(4);
  const moved = await geometry();
  expect(moved.start).toBeCloseTo(before.start + 50, 1);
  expect(moved.width).toBeCloseTo(before.width, 1);
  await page.mouse.move(x + moved.end, y - 10);
  await page.mouse.down();
  await page.mouse.move(x + moved.end - 24, y + 30, { steps: 5 });
  await page.mouse.up();
  await expect.poll(() => count("/flows")).toBe(5);
  expect((await geometry()).start).toBeCloseTo(moved.start, 1);
  expect((await geometry()).end).toBeCloseTo(moved.end - 24, 1);
  const left = page.getByRole("slider", { name: "时间选区起点" });
  await left.press("ArrowRight");
  await expect.poll(() => count("/flows")).toBe(6);
  expect((await geometry()).start).toBeCloseTo(moved.start + width / 300, 1);
  await expect(left).toHaveCSS("outline-style", "none");
  await page.mouse.dblclick(x + width / 2, y + 100);
  await expect.poll(() => count("/flows")).toBe(7);
  expect((await geometry()).width).toBeCloseTo(width, 1);
  expect(count("/traffic")).toBe(1);
  expect(await series()).toEqual(initial);
});

test("窄屏深色模式下可取消拖动，在边缘单击和到达最小宽度时不重复提交", async ({ page }) => {
  await page.emulateMedia({ colorScheme: "dark" });
  await page.setViewportSize({ width: 390, height: 844 });
  const { box, geometry, count, plot } = await openMonitor(page);
  const { x, y, width } = await box();
  await page.mouse.move(x + 50, y + 40);
  await page.mouse.down();
  await page.mouse.move(x + 100, y + 40, { steps: 6 });
  await expect.poll(async () => (await geometry()).width).toBeCloseTo(50, 1);
  await page.keyboard.press("Escape");
  await page.mouse.up();
  await expect.poll(async () => (await geometry()).width).toBeCloseTo(width, 1);
  await page.mouse.click(x + 2, y + 60);
  await expect.poll(() => count("/flows")).toBe(2);
  const narrow = await geometry();
  expect(narrow.start).toBeCloseTo(0, 1);
  expect(narrow.width).toBeCloseTo(14, 1);
  await plot.scrollIntoViewIfNeeded();
  const updated = await box();
  await page.mouse.move(updated.x + 85, updated.y + 35);
  await page.mouse.wheel(0, -106);
  await page.waitForTimeout(260);
  expect(count("/flows")).toBe(2);
  expect(count("/traffic")).toBe(1);
  expect(await geometry()).toEqual(narrow);
});

test("离开工作区会丢弃未提交的滚轮预览，图外滚轮照常滚动", async ({ page }) => {
  const { plot, count } = await openMonitor(page);
  const outside = await plot.evaluate((rect) => {
    const { left, top } = rect.getBoundingClientRect();
    const options = { clientX: left + 50, clientY: top + 50, deltaY: -100, cancelable: true, bubbles: true };
    const wheel = new WheelEvent("wheel", options);
    document.body.dispatchEvent(wheel);
    rect.dispatchEvent(new WheelEvent("wheel", options));
    document.querySelector<HTMLButtonElement>(".change-capture")!.click();
    return wheel.defaultPrevented;
  });
  expect(outside).toBe(false);
  await expect(page.locator(".history-panel")).toBeVisible();
  await page.waitForTimeout(250);
  expect(count("/flows")).toBe(1);
  expect(count("")).toBe(1);
  expect(count("/traffic")).toBe(1);
});
