import { expect, test } from "@playwright/test";

test("持续监控历史区分累计与留存，并在打开分析时请求会话统计", async ({ page }) => {
  const node = "b0506af2-2963-49da-8575-30619f7206f2";
  const job = "72b81037-09a0-4208-87d0-e4fe699c7067";
  const root = `/api/v1/nodes/${node}`;
  const detail = `${root}/analysis/monitors/${job}`;
  const item = {
    analysis_kind: "monitor", monitor_status: "completed", source_type: "monitor_session",
    capture_id: job, filename: "长期监控", source_label: "留存验证", local_ips: [],
    created_at: "2025-01-01T00:00:00Z", start_time: "2025-01-01T00:00:00Z", end_time: "2025-01-01T00:00:10Z",
    total_packet_count: 12_000, total_byte_count: 81_920, raw_available: true,
    count_basis: "cumulative_published_segments", flow_count: null,
    retained: { segments: 4, packet_index_segments: 1, packet_index_packets: 320,
      packet_index_frame_bytes: 16_384, full_raw_segments: 0, truncated_raw_segments: 1,
      raw_file_bytes: 8_192, aggregate_only_segments: 2, unavailable_statistics_segments: 1 },
  };
  await page.route(/\/api\/v1\/nodes(?:\?.*)?$/, (route) => route.fulfill({
    json: { items: [{ node_id: node, name: "监控节点", reachability: "online" }] },
  }));
  await page.route((url) => url.pathname === root + "/captures", (route) => route.fulfill({
    json: { items: [item], total: 1, limit: 10, offset: 0 },
  }));
  let detailRequests = 0;
  await page.route((url) => url.pathname === detail, (route) => {
    detailRequests++;
    return route.fulfill({ json: { ...item, flow_count: 7, analyzed_packet_count: 290, analyzed_byte_count: 15_000,
      skipped_packet_count: 30, total_packet_count: 320, total_byte_count: 16_384,
      analysis_statistics_available: true, traffic_resolutions: [1, 60],
    } });
  });
  await page.route((url) => url.pathname === detail + "/flows", (route) => route.fulfill({
    json: { items: [], total: 0, limit: 10, offset: 0, count_scope: "window" },
  }));
  await page.route((url) => url.pathname === detail + "/traffic", (route) => route.fulfill({
    json: { items: [], total: 0, limit: 3600, offset: 0 },
  }));
  await page.goto("/admin/analysis");
  await page.getByRole("button", { name: "批次管理", exact: true }).click();
  await page.getByLabel("数据来源", { exact: true }).selectOption(node);
  const row = page.locator(".history-panel tbody tr").filter({ hasText: "长期监控" });
  await expect(row).toContainText("累计 12,000 包");
  await expect(row).toContainText("逐包留存 320 包");
  await expect(row).toContainText("截断 1 段");
  await expect(row).toContainText("仅聚合 2 段");
  await expect(row).toContainText("无统计 1 段");
  await expect(row).toContainText("打开分析查看");
  expect(detailRequests).toBe(0);
  await row.getByRole("button", { name: "查看分析" }).click();
  await expect.poll(() => detailRequests).toBe(1);
  await expect(page.locator(".metric-value").nth(2)).toHaveText("7组");
});
