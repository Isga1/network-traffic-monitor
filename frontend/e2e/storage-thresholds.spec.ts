import { expect, test } from "@playwright/test";

test("存储策略显示节点的清理线和自动恢复线，兼容旧节点", async ({ page }) => {
  const original = await (await page.request.get("/api/v1/storage")).json();
  const mib = 1024 ** 2;
  let legacy = false;
  await page.route("**/api/v1/storage", route => route.fulfill({ json: {
    ...original,
    disk: legacy ? { safe: true, free_bytes: 1100 * mib, free_ratio: .22 }
      : { safe: true, free_bytes: 800 * mib, free_ratio: .16, min_free_bytes: 750 * mib,
          resume_free_bytes: 900 * mib, resume_safe: false },
  }}));
  await page.goto("/storage");
  const panel = page.getByRole("region", { name: "存储策略" });
  await expect(panel.getByText("高于清理线，尚未达到恢复线")).toBeVisible();
  await expect(panel.getByText(/磁盘剩余低于 750 MiB.*自动恢复至少需要 900 MiB/)).toBeVisible();
  legacy = true;
  await panel.getByRole("button", { name: "刷新状态" }).click();
  await expect(panel.getByText(/磁盘剩余低于 15% 或 1 GiB/)).toBeVisible();
  await expect(panel.getByText("水位正常")).toBeVisible();
});

test("存储查询超时后退避，清理请求可从已受理任务恢复", async ({ page }) => {
  const original = await (await page.request.get("/api/v1/storage")).json();
  let reads = 0;
  let failRead = false;
  let task: { task_id: string; state: string; phase: string; capacity_safe: boolean | null } | null = null;
  const submitted: string[] = [];
  const snapshot = {
    ...original,
    capacity: { state: "fresh", measured_at: "2026-12-12T00:00:00Z", stale: false, error: null },
  };
  await page.route("**/api/v1/storage", (route) => {
    reads++;
    if (failRead) return route.abort("timedout");
    return route.fulfill({ json: { ...snapshot, maintenance: task } });
  });
  await page.route("**/api/v1/storage/maintenance", (route) => {
    const { request_id } = route.request().postDataJSON();
    submitted.push(request_id);
    task = { task_id: request_id, state: "running", phase: "metadata_retention", capacity_safe: null };
    if (submitted.length === 1) return route.abort("timedout");
    return route.fulfill({ status: 202, json: task });
  });
  await page.route("**/api/v1/storage/maintenance/*", (route) => {
    task = { ...task!, state: "completed", phase: "finished", capacity_safe: true };
    return route.fulfill({ json: task });
  });
  await page.clock.install();
  await page.goto("/admin/analysis");
  await page.getByRole("button", { name: "存储策略", exact: true }).click();
  const storage = page.getByRole("region", { name: "存储策略" });
  const refresh = storage.getByRole("button", { name: "刷新状态" });
  const cleanup = storage.getByRole("button", { name: "检查并清理" });
  const field = storage.getByLabel("截断长度", { exact: true });
  await expect(storage.getByText("容量统计 · 已更新")).toBeVisible();
  await field.fill("256");

  failRead = true;
  await refresh.click();
  await expect(storage.getByRole("alert")).toBeVisible();
  await page.clock.fastForward(9000);
  expect(reads).toBe(2);
  await expect(field).toHaveValue("256");
  failRead = false;
  await refresh.click();
  await expect(storage.getByRole("alert")).toHaveCount(0);
  await expect(field).toHaveValue("256");

  await cleanup.click();
  await expect(storage.getByText("清理任务 · 检查元数据与聚合留存")).toBeVisible();
  await expect(storage.getByRole("alert")).toHaveCount(0);
  await expect(cleanup).toBeDisabled();
  await page.clock.fastForward(1800);
  await expect(storage.getByText("清理任务 · 已完成")).toBeVisible();
  await cleanup.click();
  await expect.poll(() => submitted.length).toBe(2);
  expect(submitted[1]).not.toBe(submitted[0]);
});

test("L2 校准失败时保留旧值并显示独立的 L3 统计", async ({ page }) => {
  const original = await (await page.request.get("/api/v1/storage")).json();
  const stamp = "2026-12-12T00:00:00Z";
  const sample = { state: "fresh", measured_at: stamp, exact: true, retry_seconds: 0, error: null };
  await page.route("**/api/v1/storage", route => route.fulfill({ json: {
    ...original,
    usage: { ...original.usage, metadata_bytes: 1024, aggregate_bytes: 2048 },
    capacity: {
      state: "failed", metadata_live: false, metadata_at: stamp, metadata_exact: true,
      layers: {
        l2: { ...sample, state: "failed", retry_seconds: 15, error: { message: "校准异常" } },
        l3: sample,
      },
    },
  }}));
  await page.goto("/admin/analysis");
  await page.getByRole("button", { name: "存储策略", exact: true }).click();
  const panel = page.getByRole("region", { name: "存储策略" });
  await expect(panel.getByText(/L2 总量.*上次统计，仅供参考/)).toBeVisible();
  await expect(panel.getByText(/L2 逐包与会话分项.*校准异常.*15 秒后可重试/)).toBeVisible();
  await expect(panel.getByText(/L3 聚合与告警.*已更新/)).toBeVisible();
});


test("分层清理先预览，确认后只提交对应计划", async ({ page }) => {
  const submitted: unknown[] = [];
  const previewId = "686226ad-d578-4a79-8435-ca615afc05d8";
  await page.route("**/api/v1/storage/metadata/preview", async route => {
    expect(route.request().postDataJSON()).toEqual({ layer: "flows", mode: "all" });
    await route.fulfill({ json: { preview_id: previewId, batches: 2, oldest: null, newest: null,
      cutoff: "2026-12-15T00:00:00Z", estimated_bytes: 8192 } });
  });
  await page.route("**/api/v1/storage/maintenance", async route => {
    submitted.push(route.request().postDataJSON());
    await route.fulfill({ status: 202, json: { task_id: "sample", state: "completed", phase: "finished" } });
  });
  await page.goto("/admin/analysis");
  await page.getByRole("button", { name: "存储策略", exact: true }).click();
  const panel = page.getByRole("region", { name: "存储策略" });
  await panel.getByText("分层清理 L2", { exact: true }).click();
  await panel.getByLabel("清理对象").selectOption("flows");
  await panel.getByLabel("清理范围").selectOption("all");
  await panel.getByRole("button", { name: "预览清理" }).click();
  await expect(panel.getByText(/最多影响 2 批/)).toBeVisible();
  expect(submitted).toEqual([]);
  await panel.getByRole("button", { name: "确认清理选定层" }).click();
  await expect.poll(() => submitted.length).toBe(1);
  expect(submitted[0]).toMatchObject({ preview_id: previewId, request_id: expect.any(String) });
});
