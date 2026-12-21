import { expect, test } from "@playwright/test";

test("P2.1 存储策略保存、有界校验与窄屏布局", async ({ page }) => {
  const original = await (await page.request.get("/api/v1/storage")).json();
  try {
    await page.goto("/admin/analysis");
    await page.getByRole("button", { name: "存储策略", exact: true }).click();
    await expect(
      page.getByRole("heading", { name: "存储策略", exact: true, level: 1 }),
    ).toBeVisible();
    await expect(page.getByLabel("截断长度", { exact: true })).toHaveValue(
      String(original.policy.truncate_bytes),
    );
    const quota = page.getByLabel("原包配额 MiB", { exact: true });
    const next = original.policy.raw_quota_bytes / 1048576 + 1;
    await quota.fill(String(next));
    await page.getByRole("button", { name: "保存策略", exact: true }).click();
    await expect(page.getByText("策略已保存，留存维护在后台执行")).toBeVisible();
    expect(
      (await (await page.request.get("/api/v1/storage")).json()).policy
        .raw_quota_bytes,
    ).toBe(next * 1048576);
    await page.getByLabel("截断长度", { exact: true }).fill("2049");
    expect(
      await page
        .getByLabel("截断长度", { exact: true })
        .evaluate((el: HTMLInputElement) => el.checkValidity()),
    ).toBe(false);
    const rejected = await page.request.put("/api/v1/storage", {
      data: { ...original.policy, truncate_bytes: 2049 },
    });
    expect(rejected.status()).toBe(422);
    await page.getByLabel("截断长度", { exact: true }).fill("256");
    await page.screenshot({
      path: "../artifacts/p21-storage-desktop.png",
      fullPage: true,
    });
    await page.setViewportSize({ width: 390, height: 844 });
    expect(
      await page.evaluate(
        () => document.documentElement.scrollWidth <= window.innerWidth,
      ),
    ).toBe(true);
    await page.screenshot({
      path: "../artifacts/p21-storage-mobile.png",
      fullPage: true,
    });
  } finally {
    expect(
      (
        await page.request.put("/api/v1/storage", { data: original.policy })
      ).ok(),
    ).toBeTruthy();
  }
});

test("P2.1 实时累计、暂停恢复及节点切换隔离", async ({ page }) => {
  const a = "a0000000-0000-4000-8000-000000000001",
    b = "b0000000-0000-4000-8000-000000000002";
  const jobId = "c0000000-0000-4000-8000-000000000003";
  let submittedIps: unknown;
  let started = false,
    state = "running",
    starts = 1,
    delay = false;
  const job = (node: string) => ({
    job_id: jobId,
    status: node === b ? "completed" : state,
    pause_reason: state === "paused" ? "user_pause" : null,
    processed_segments: 1,
    processed_packets: node === b ? 2 : 10,
    processed_bytes: node === b ? 200 : 1000,
    pending_segments: 0,
    process_starts: starts,
    latest_closed_at: "2026-12-11T04:00:01Z",
    latest_analyzed_at: "2026-12-11T04:00:02Z",
    lag_seconds: state === "running" ? 5 : null,
    tool_statistics: state === "paused"
      ? { run_id: "first-run", available: true, received: 12, dropped: 2,
          process_exited_at: "2026-12-11T04:00:02Z", drain_ms: 375, pending_at_stop: 1 }
      : { run_id: "ongoing-run", available: false, received: null, dropped: null },
    performance: {
      segments: 1, packets_per_second: null, capacity_counters: { "watermark.batches": 3 },
      stages: { capacity_dbstat: { samples: 1, latest_ms: 0, p99_ms: 0, max_ms: 0 } },
      background: { capacity_dbstat: { samples: 1, latest_ms: 12345, p99_ms: 12345, max_ms: 12345 } },
    },
    events:
      state === "paused"
        ? [
            {
              id: 1,
              kind: "gap",
              message: "采集已暂停，恢复后继续",
              started_at: 1796961600,
              ended_at: null,
            },
          ]
        : [],
  });
  await page.route("**/api/v1/nodes", (route) =>
    route.fulfill({
      json: {
        items: [a, b].map((id, i) => ({
          node_id: id,
          name: `测试节点 ${i ? "B" : "A"}`,
          base_url: "https://agent.test",
          token_configured: true,
          reachability: "online",
          checked_at: "2026-12-11T04:00:00Z",
          health: { mode: "agent", capture_ready: true },
        })),
        total: 2,
      },
    }),
  );
  await page.route("**/api/v1/nodes/*/**", async (route) => {
    const path = new URL(route.request().url()).pathname;
    const node = path.includes(a) ? a : b;
    if (path.endsWith("/capture/interfaces"))
      return route.fulfill({
        json: {
          items: [
            { name: "lo", description: "Loopback", addresses: ["127.0.0.1"] },
            { name: "eth0", description: "Ethernet", addresses: ["192.0.2.10", "2001:db8::10"] },
          ],
          profiles: [{ name: "all", filter: "" }],
          limits: { duration_seconds: 60, max_bytes: 2097152 },
        },
      });
    if (path.endsWith("/monitor/jobs") && route.request().method() === "POST") {
      submittedIps = route.request().postDataJSON().local_ips;
      started = true;
      return route.fulfill({ status: 202, json: job(node) });
    }
    if (path.endsWith("/monitor/jobs"))
      return route.fulfill({
        json: {
          items: started || node === b ? [job(node)] : [],
          total: started ? 1 : 0,
          limit: 20,
          offset: 0,
        },
      });
    if (path.endsWith("/traffic")) {
      if (delay && node === a)
        await new Promise((resolve) => setTimeout(resolve, 1200));
      return route.fulfill({
        json: {
          items: [
            {
              bucket_start: "2026-12-11T04:00:00Z",
              packet_count: node === b ? 2 : 4,
              byte_count: 400,
            },
            {
              bucket_start: "2026-12-11T04:00:01Z",
              packet_count: node === b ? 0 : 6,
              byte_count: 600,
            },
          ],
          interval_seconds: 1,
        },
      });
    }
    if (path.endsWith("/segments"))
      return route.fulfill({
        json: {
          items: [
            {
              id: "segment",
              sequence: 1,
              capture_id: null,
              status: "completed",
              packet_count: node === b ? 2 : 10,
              byte_count: 1000,
            },
          ],
          total: 1,
          limit: 20,
          offset: 0,
        },
      });
    if (route.request().method() === "POST") {
      if (path.endsWith("/pause")) state = "paused";
      if (path.endsWith("/resume")) {
        state = "running";
        starts++;
      }
      if (path.endsWith("/stop")) state = "completed";
      return route.fulfill({ json: job(node) });
    }
    if (path.includes("/monitor/jobs/"))
      return route.fulfill({ json: job(node) });
    return route.fulfill({
      json: { items: [], total: 0, limit: 20, offset: 0 },
    });
  });
  await page.goto("/admin/analysis");
  await page.getByRole("button", { name: "持续监控", exact: true }).click();
  await page.getByLabel("数据来源", { exact: true }).selectOption(a);
  const ipMode = page.getByLabel("本机 IP 模式", { exact: true });
  const nic = page.getByLabel("监控网卡", { exact: true });
  await expect(page.getByText("127.0.0.1", { exact: true })).toBeVisible();
  await nic.selectOption("eth0");
  await expect(page.getByText("192.0.2.10、2001:db8::10", { exact: true })).toBeVisible();
  await ipMode.selectOption("manual");
  const manualIps = page.getByLabel("本机 IP", { exact: true });
  await manualIps.fill("198.51.100.12");
  await nic.selectOption("lo");
  await expect(manualIps).toHaveValue("198.51.100.12");
  await ipMode.selectOption("auto");
  await expect(page.getByText("127.0.0.1", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "启动持续监控", exact: true }).click();
  await expect.poll(() => submittedIps).toBeNull();
  await expect(page.locator(".iteration-stats").first()).toContainText("10 包");
  await expect(page.locator(".live-chart svg")).toBeVisible();
  await page.getByRole("button", { name: "刷新监控", exact: true }).click();
  await expect(page.locator(".iteration-stats").first()).toContainText("10 包");
  await page.getByRole("button", { name: "暂停采集", exact: true }).click();
  await expect(
    page.getByRole("button", { name: "恢复采集", exact: true }),
  ).toBeVisible();
  await expect(page.locator(".iteration-events")).toContainText("采集已暂停");
  const performance = page.locator(".monitor-performance");
  await performance.locator("summary").click();
  await expect(performance).toContainText("排空 375 ms");
  await expect(performance).toContainText("提前回收 3 批");
  await expect(performance.getByRole("row").filter({ hasText: "入库 dbstat" })).not.toContainText("12345");
  await expect(performance.getByRole("row").filter({ hasText: "后台 L2 dbstat" })).toContainText("12345");
  await page.getByRole("button", { name: "恢复采集", exact: true }).click();
  await expect(page.locator(".iteration-stats")).toContainText("启动 2 次");
  await expect(performance).not.toContainText("排空 375 ms");
  await page.getByRole("button", { name: "停止监控", exact: true }).click();
  await expect(page.locator(".status-pill")).toHaveText("已停止");
  delay = true;
  await page.getByRole("button", { name: "刷新监控", exact: true }).click();
  await page.getByLabel("数据来源", { exact: true }).selectOption(b);
  await expect(page.locator(".iteration-stats").first()).toContainText("2 包");
  await page.waitForTimeout(1300);
  await expect(page.locator(".iteration-stats").first()).toContainText("2 包");
  await page.screenshot({
    path: "../artifacts/p21-monitor-ui.png",
    fullPage: true,
  });
  await page.setViewportSize({ width: 390, height: 844 });
  expect(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= window.innerWidth,
    ),
  ).toBe(true);
});

test("P2.1.1 一键安装命令可生成和隐藏", async ({ page }) => {
  await page.goto("/admin/analysis");
  await page.getByRole("button", { name: "节点管理", exact: true }).click();
  await page.getByLabel("安装节点名称", { exact: true }).fill("浏览器安装验收");
  await page
    .getByRole("button", { name: "生成一键安装命令", exact: true })
    .click();
  await expect(page.getByLabel("一键安装命令")).toHaveValue(
    /sudo bash -c.*bootstrap-agent.sh/,
  );
  const command = await page.getByLabel("一键安装命令").inputValue();
  expect(command.includes("--enrollment")).toBe(true);
  expect(command.includes("--advertise")).toBe(false);
  await page.getByRole("button", { name: "隐藏命令", exact: true }).click();
  await expect(page.getByLabel("一键安装命令")).toHaveCount(0);
});
