import { test, expect } from "@playwright/test";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

test("P2.1.1 自动刷新保留分页、物理报文定位、筛选、字段和布局", async ({
  page,
}) => {
  const ids: string[] = [];
  for (let i = 0; i < 2; i++) {
    const response = await page.request.post("/api/v1/imports", {
      multipart: {
        file: {
          name: `p211-${i}.pcapng`,
          mimeType: "application/octet-stream",
          buffer: readFileSync(
            fileURLToPath(
              new URL(
                "../../document/testdata/tcp-baseline.pcapng",
                import.meta.url,
              ),
            ),
          ),
        },
        local_ips: "172.18.19.4",
        source_label: "P211 browser",
      },
    });
    const job = await response.json();
    await expect
      .poll(
        async () =>
          (
            await (
              await page.request.get("/api/v1/imports/" + job.import_id)
            ).json()
          ).status,
      )
      .toBe("completed");
    ids.push(
      (
        await (
          await page.request.get("/api/v1/imports/" + job.import_id)
        ).json()
      ).capture_id,
    );
  }
  const capture = await (
    await page.request.get("/api/v1/captures/" + ids[0])
  ).json();
  const insights = await (
    await page.request.get("/api/v1/captures/" + ids[0] + "/insights")
  ).json();
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(e.message));
  const packetPages = await Promise.all(
    ids.map(
      async (id) =>
        (
          await (
            await page.request.get(
              "/api/v1/captures/" + id + "/packets?limit=20",
            )
          ).json()
        ).items,
    ),
  );
  const monitor = crypto.randomUUID();
  const coverage = {
    layers: { L0: 2 },
    partial_metadata: false,
    unavailable_ranges: [],
    unavailable_count: 0,
    gaps: [],
    pending: true,
    latest_analyzed_at: new Date().toISOString(),
    totals_available: true,
  };
  const summary = {
    ...capture,
    capture_id: monitor,
    analysis_kind: "monitor",
    monitor_status: "running",
    filename: "P211 unified",
    coverage,
  };
  let refreshes = 0, version = 1, versionChecks = 0, holdPackets = false;
  let releasePackets: (() => void) | undefined;
  let releaseSummary: (() => void) | undefined;
  await page.route(`**/api/v1/monitor/jobs/${monitor}?light=true`, (route) => {
    versionChecks++;
    return route.fulfill({ json: { data_version: version, status: "running" } });
  });
  const packetQueries: URL[] = [];
  const flowQueries: URL[] = [];
  const trafficQueries: URL[] = [];
  const cancelledPackets: URL[] = [];
  page.on("requestfailed", (r) => {
    const url = new URL(r.url());
    if (url.pathname.endsWith(`${monitor}/packets`)) cancelledPackets.push(url);
  });
  const detailPaths: string[] = [];
  page.on("request", (r) => {
    if (/\/packets\/\d+(\/bytes)?$/.test(new URL(r.url()).pathname))
      detailPaths.push(new URL(r.url()).pathname);
  });
  await page.route(/\/api\/v1\/captures\?/, (r) =>
    r.fulfill({ json: { items: [summary], total: 1, limit: 10, offset: 0 } }),
  );
  await page.route("**/api/v1/analysis/monitors/**", async (r) => {
    const url = new URL(r.request().url()),
      suffix = url.pathname.split(monitor)[1];
    if (suffix === "/packets") {
      packetQueries.push(url);
      if (holdPackets) await new Promise<void>((resolve) => { releasePackets = resolve; });
      const offset = Number(url.searchParams.get("offset") || 0);
      return r.fulfill({
        json: {
          items: packetPages[offset ? 1 : 0],
          total: 40,
          limit: 20,
          offset,
          coverage,
        },
      }).catch(() => {});
    }
    if (suffix === "/flows" || suffix === "/traffic") {
      (suffix === "/flows" ? flowQueries : trafficQueries).push(url);
      return r.fulfill({
        json: { items: [], total: 0, limit: 10, offset: 0, coverage },
      });
    }
    if (suffix === "/insights")
      return r.fulfill({
        json: { ...insights, capture_id: monitor, coverage },
      });
    refreshes++;
    expect(url.searchParams.get("light")).toBe("true");
    if (refreshes === 1) await new Promise<void>((resolve) => { releaseSummary = resolve; });
    return r.fulfill({ json: { ...summary, data_version: version } });
  });
  await page.goto("/admin/analysis");
  await expect.poll(() => Boolean(releaseSummary) && flowQueries.length > 0 && trafficQueries.length > 0).toBe(true);
  releaseSummary?.();
  await expect(page.getByLabel("分析时间范围")).toHaveValue("300");
  await page.getByRole("tab", { name: /数据包浏览/ }).click();
  await expect(page.locator(".hex-row").first()).toBeVisible();
  await page.getByLabel("包筛选协议", { exact: true }).fill("tcp");
  await page.getByRole("button", { name: "筛选数据包", exact: true }).click();
  await page.getByRole("button", { name: "下一页数据包", exact: true }).click();
  await expect(page.locator(".packets-panel .pagination span")).toHaveText(
    "2 / 2",
  );
  await page.getByRole("button", { name: "查看数据包 2", exact: true }).click();
  await expect(page.locator(".protocol-tree").first()).toBeVisible();
  await page.locator('.tree-leaf[title="ip.src"]').click();
  await expect(page.locator(".selected-field")).toContainText("偏移 26");
  const handle = page.getByRole("separator", {
    name: "调整协议与字节宽度",
    exact: true,
  });
  await handle.focus();
  await handle.press("ArrowRight");
  const width = await handle.getAttribute("aria-valuenow");
  const before = refreshes,
    requests = detailPaths.length;
  const checksBefore = versionChecks;
  await expect.poll(() => versionChecks).toBeGreaterThan(checksBefore);
  expect(refreshes).toBe(before);
  holdPackets = true;
  version++;
  await expect.poll(() => refreshes).toBeGreaterThan(before);
  await expect.poll(() => Boolean(releasePackets)).toBe(true);
  await expect(page.locator(".packets-panel .table-wrap[aria-busy=true]")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "上一页数据包", exact: true })).toBeEnabled();
  holdPackets = false;
  releasePackets?.();
  await expect(page.locator(".packets-panel .pagination span")).toHaveText(
    "2 / 2",
  );
  await expect(page.locator(".selected-field")).toContainText("偏移 26");
  await expect(handle).toHaveAttribute("aria-valuenow", width!);
  expect(detailPaths.length).toBe(requests);
  expect(
    detailPaths.some(
      (path) => path.includes(ids[1]!) && path.endsWith("/packets/2/bytes"),
    ),
  ).toBe(true);
  expect(detailPaths.some((path) => path.includes(monitor))).toBe(false);
  expect(packetQueries.at(-1)?.searchParams.get("offset")).toBe("20");
  expect(packetQueries.at(-1)?.searchParams.get("protocol")).toBe("tcp");
  await expect(page.getByLabel("包筛选协议", { exact: true })).toHaveValue(
    "tcp",
  );
  await page.getByLabel("自动刷新分析", { exact: true }).uncheck();
  const overviewCalls = flowQueries.length;
  const url = packetQueries.at(-1)!;
  holdPackets = true;
  const packetCalls = packetQueries.length;
  await page.getByLabel("分析时间范围").selectOption("86400");
  await expect.poll(() => packetQueries.length).toBeGreaterThan(packetCalls);
  await expect.poll(() => trafficQueries.at(-1)?.searchParams.get("interval_seconds")).toBe("60");
  const superseded = packetQueries.at(-1)!;
  holdPackets = false;
  await page.getByLabel("分析时间范围").selectOption("604800");
  await expect.poll(() => trafficQueries.at(-1)?.searchParams.get("interval_seconds")).toBe("3600");
  await expect
    .poll(() => packetQueries.at(-1)?.searchParams.get("start"))
    .not.toBe(superseded.searchParams.get("start"));
  await expect.poll(() => cancelledPackets.some((request) => request.href === superseded.href)).toBe(true);
  releasePackets?.();
  expect(packetQueries.at(-1)?.searchParams.get("start")).not.toBe(url.searchParams.get("start"));
  expect(flowQueries).toHaveLength(overviewCalls);
  await page.getByLabel("自动刷新分析", { exact: true }).check();
  await page.getByLabel("分析时间范围").selectOption("custom");
  await page
    .getByLabel("工作区开始时间", { exact: true })
    .fill("2026-12-11T00:00");
  await page
    .getByLabel("工作区结束时间（不含）", { exact: true })
    .fill("2026-12-11T01:00");
  await page
    .getByRole("button", { name: "应用工作区时间", exact: true })
    .click();
  await expect
    .poll(() => packetQueries.at(-1)?.searchParams.get("start"))
    .toBe("2026-12-10T16:00:00.000Z");
  await expect(page.getByLabel("自动刷新分析", { exact: true })).toBeDisabled();
  await page
    .getByRole("tab", { name: "协议分布与 Top N", exact: true })
    .click();
  await expect(
    page.getByRole("img", { name: "互斥协议分布 饼图", exact: true }),
  ).toBeVisible();
  await page
    .getByRole("button", { name: "放大互斥协议分布", exact: true })
    .click();
  const legend = page
    .getByLabel("互斥协议分布图例", { exact: true })
    .getByRole("button", { name: /^TCP/ });
  await legend.click();
  const chartBefore = refreshes;
  const historicalChecks = versionChecks;
  version++;
  await page.waitForTimeout(2200);
  expect(versionChecks).toBe(historicalChecks);
  expect(refreshes).toBe(chartBefore);
  await page.getByRole("button", { name: "刷新分析", exact: true }).click();
  await expect.poll(() => refreshes).toBeGreaterThan(chartBefore);
  await expect(legend).toHaveAttribute("aria-pressed", "false");
  await expect(
    page.locator(".insight-chart").first().locator(".chart-actions"),
  ).toContainText("125%");
  expect(errors).toEqual([]);
});
