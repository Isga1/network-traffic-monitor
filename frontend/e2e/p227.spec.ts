import { expect, test } from "@playwright/test";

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
  await page.goto("/");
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
