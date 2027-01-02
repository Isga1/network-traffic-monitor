import { expect, test, type Page } from "@playwright/test";

const nodeId = "9c7af1a3-505c-4f39-b7be-36ef9f257c9c";
const jobId = "424ff2a6-6e62-40d0-b963-9df871339282";
const checked = "2026-12-20T06:00:00Z";
const agent = {
  node_id: nodeId, name: "上海采集节点", reachability: "online", transport: "wss",
  agent_version: "0.10.0", checked_at: checked,
  health: { mode: "agent", capture_ready: true, analysis_ready: true, tshark: { version: "4.6" } },
};
const offline = {
  node_id: "901b7212-7eec-43fa-b311-1ea21113b736", name: "离线测试节点",
  reachability: "timeout", checked_at: checked, error: "连接节点超时",
};
const storage = {
  disk: { free_ratio: 0.72, safe: true, free_bytes: 72000000 },
  policy: { raw_quota_bytes: 1048576 },
  usage: { used_bytes: 256, accounted_bytes: 512, database_bytes: 1024 },
};
const batch = {
  capture_id: jobId, analysis_kind: "monitor", monitor_status: "running", filename: "eth0 连续观测",
  created_at: checked, local_ips: [], total_byte_count: 2097152, total_packet_count: 2048, flow_count: null,
  count_basis: "cumulative_published_segments",
};

async function statusApi(page: Page) {
  const paths: string[] = [];
  await page.route("**/api/v1/**", route => {
    const url = new URL(route.request().url());
    const path = url.pathname.slice("/api/v1".length);
    paths.push(path);
    if (path === "/auth/status") return route.fulfill({ json: { required: false, configured: false } });
    if (path === "/health") return route.fulfill({ json: { mode: "panel", analysis_ready: true } });
    if (path === "/nodes") return route.fulfill({ json: { items: [offline, agent] } });
    if (path === "/runtime") return route.fulfill({ json: {
      version: "0.10.0", tshark: { available: true }, dumpcap: { available: true },
    } });
    if (path === "/geoip/status") return route.fulfill({ json: {} });
    if (path.endsWith("/capture/interfaces")) return route.fulfill({ json: {
      items: [], profiles: [], limits: { duration_seconds: 60, max_bytes: 1048576 },
    } });
    if (path.endsWith("/storage")) return route.fulfill({ json: storage });
    if (path.endsWith("/monitor/jobs")) return route.fulfill({ json: {
      items: [{ job_id: jobId, status: "running", source_label: "eth0" }], total: 1, offset: 0, limit: 5,
    } });
    if (path === `/nodes/${nodeId}/analysis/monitors/${jobId}`) return route.fulfill({ json: {
      ...batch, start_time: checked, end_time: checked, analyzed_packet_count: 100,
      analyzed_byte_count: 1024, skipped_packet_count: 0, flow_count: 3, traffic_resolutions: [1, 60],
    } });
    if (path === `/nodes/${nodeId}/captures`)
      return route.fulfill({ json: { items: [batch], total: 1, offset: 0, limit: 10 } });
    if (path === `/nodes/${nodeId}/monitor/jobs/${jobId}/traffic`) {
      return route.fulfill({ json: { items: [
        { bucket_start: checked, byte_count: 2048, packet_count: 3 },
        { bucket_start: "2026-12-20T06:00:01Z", byte_count: null, packet_count: null, state: "gap" },
        { bucket_start: "2026-12-20T06:00:02Z", byte_count: 1024, packet_count: 2 },
      ] } });
    }
    return route.fulfill({ json: { items: [], total: 0, offset: 0, limit: 10 } });
  });
  return paths;
}

test("节点首页只显示真实卡片，详情按需请求并保留节点来源", async ({ page }) => {
  const paths = await statusApi(page);
  await page.goto("/");
  await expect(page.locator(".status-card")).toHaveCount(2);
  await expect(page.getByRole("tab", { name: "全部 2" })).toBeVisible();
  await expect(page.getByRole("region", { name: "本地面板" })).toBeVisible();
  await expect(page.getByRole("article", { name: "本地面板" })).toHaveCount(0);
  await expect(page.getByRole("article", { name: offline.name })).toContainText(offline.error);
  const card = page.getByRole("article", { name: agent.name });
  await expect(card).toContainText("2 MiB");
  await expect(card).toContainText("28.0%");
  await expect(card).toContainText("2,048");
  await expect(card).toContainText("持续监控中");
  expect(await card.evaluate(el => getComputedStyle(el).backdropFilter)).toContain("blur");
  await expect(page.locator(".sidebar, .source-switch, form, input, select")).toHaveCount(0);
  expect(paths.some(path => /imports|traffic|interfaces|alert-rules/.test(path))).toBeFalsy();
  await card.getByRole("link", { name: "查看上海采集节点详情" }).focus();
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(`/node/${nodeId}`);
  await expect(page.getByRole("heading", { level: 1 })).toHaveText(agent.name);
  await expect(page.locator(".observed-point")).toHaveCount(2);
  await page.getByRole("button", { name: "包数" }).click();
  await expect(page.locator(".chart-unit")).toContainText("包");
  await expect(page.locator("form, input, .admin-rail")).toHaveCount(0);
  await expect(page.getByLabel("切换节点")).toHaveValue(nodeId);
  await page.getByRole("tab", { name: "历史批次" }).click();
  await expect(page).toHaveURL(`/node/${nodeId}?tab=history`);
  await expect(page.getByLabel("切换节点")).toHaveValue(nodeId);
  await expect(page.locator(".history-panel")).toContainText(batch.filename);
  await expect(page.getByText("批量删除批次")).toHaveCount(0);
  await page.getByRole("button", { name: "查看分析" }).click();
  await expect(page).toHaveURL(`/node/${nodeId}?tab=analysis`);
  await expect(page.locator(".capture-name")).toContainText(batch.filename);
  expect(paths.filter(p => p === `/nodes/${nodeId}/analysis/monitors/${jobId}`)).toHaveLength(1);
  await page.getByRole("link", { name: "返回节点首页" }).click();
  await page.getByRole("link", { name: "查看离线测试节点详情" }).click();
  await expect(page.getByText(offline.error)).toBeVisible();
  await expect(page.locator(".traffic-chart, .status-records")).toHaveCount(0);
  expect(paths.some(path => path.includes(offline.node_id))).toBeFalsy();
});

test("暗夜主题跟随系统，手动切换后在详情和后台保持选择，窄屏无横向溢出", async ({ page }) => {
  await statusApi(page);
  await page.setViewportSize({ width: 390, height: 844 });
  await page.emulateMedia({ colorScheme: "dark" });
  await page.goto("/");
  const html = page.locator("html");
  await expect(html).toHaveAttribute("data-theme", "dark");
  await page.getByRole("button", { name: "切换到亮色主题" }).click();
  await page.reload();
  await expect(html).toHaveAttribute("data-theme", "light");
  await page.getByRole("link", { name: "查看上海采集节点详情" }).click();
  await expect(page.locator(".traffic-chart")).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
  await page.getByRole("link", { name: "后台管理" }).click();
  await expect(page.locator(".node-card.selected")).toContainText(agent.name);
  await expect(page.getByRole("button", { name: "登记节点" })).toBeVisible();
  await expect(html).toHaveAttribute("data-theme", "light");
  await page.getByRole("button", { name: "批次管理", exact: true }).click();
  await expect(page.getByLabel("数据来源", { exact: true })).toHaveValue(nodeId);
  await page.getByRole("button", { name: "切换到暗夜主题" }).click();
  await page.getByRole("link", { name: "返回节点首页" }).click();
  await expect(html).toHaveAttribute("data-theme", "dark");
  await expect(page.locator(".status-card")).toHaveCount(2);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
});

test("两个节点在手机上按单列排列，旧地址仍能直接访问", async ({ page }) => {
  await statusApi(page);
  await page.setViewportSize({ width: 375, height: 812 });
  await page.goto("/");
  const cards = page.locator(".status-card");
  await expect(cards).toHaveCount(2);
  const [first, second] = await cards.evaluateAll(items => items.map(item => item.getBoundingClientRect()));
  expect(second!.top).toBeGreaterThan(first!.bottom);
  await page.goto("/history");
  await expect(page.getByRole("heading", { name: "历史批次", level: 1 })).toBeVisible();
  await page.goto("/admin");
  await expect(page.getByRole("heading", { name: "节点管理", level: 1 })).toBeVisible();
});

test("部分接口失败不影响其他记录，刷新可恢复，失效节点可返回首页", async ({ page }) => {
  await statusApi(page);
  await page.route(`**/nodes/${nodeId}/storage`, route =>
    route.fulfill({ status: 503, json: { error: { message: "存储读取超时" } } }), { times: 1 });
  await page.goto("/");
  const card = page.getByRole("article", { name: agent.name });
  await expect(card).toContainText("存储状态暂不可用");
  await expect(card).toContainText("2 MiB");
  await page.getByRole("button", { name: "刷新节点状态" }).click();
  await expect(card).toContainText("28.0%");
  await page.goto("/node/removed");
  await expect(page.getByText("节点不存在或已移除")).toBeVisible();
  await page.getByRole("link", { name: "返回节点首页" }).click();
  await expect(card).toBeVisible();
});

test("登录前不请求节点数据，退出后收起页面", async ({ page }) => {
  const paths = await statusApi(page);
  let authorized = false;
  await page.route("**/api/v1/auth/status", route => route.fulfill({ json: { required: true, configured: true } }));
  await page.route("**/api/v1/health", route => authorized ? route.fallback() : route.fulfill({ status: 401, json: {} }));
  await page.route("**/api/v1/auth/login", route => {
    authorized = true;
    return route.fulfill({ json: {} });
  });
  await page.goto("/");
  await expect(page.getByLabel("管理员密码")).toBeVisible();
  expect(paths).not.toContain("/nodes");
  await page.getByLabel("管理员密码").fill("test-session");
  await page.getByRole("button", { name: "登录" }).click();
  await expect(page.locator(".status-card")).toHaveCount(2);
  await page.getByRole("button", { name: "退出登录" }).click();
  await expect(page.getByLabel("管理员密码")).toBeVisible();
  await expect(page.locator(".status-card")).toHaveCount(0);
});

test("节点收藏、筛选、键盘搜索和卡片尺寸独立生效", async ({ page }) => {
  await statusApi(page);
  await page.goto("/");
  const cards = page.locator(".status-card");
  await expect(cards).toHaveCount(2);
  await page.getByRole("button", { name: "收藏 上海采集节点" }).click();
  await expect(page).toHaveURL("/");
  await expect(cards.first()).toContainText(agent.name);
  await page.getByRole("tab", { name: "离线 1" }).click();
  await expect(cards).toHaveCount(1);
  await expect(cards).toContainText(offline.name);
  await page.getByRole("tab", { name: "在线 1" }).click();
  await expect(cards).toHaveCount(1);
  await page.keyboard.press("/");
  const search = page.getByRole("textbox", { name: "搜索节点" });
  await expect(search).toBeFocused();
  await search.fill("wss");
  await expect(cards).toHaveCount(1);
  await expect(cards).toContainText(agent.name);
  await search.fill("不存在的节点");
  await expect(page.getByText("没有匹配的节点")).toBeVisible();
  await search.press("Escape");
  await expect(search).toHaveCount(0);
  await page.getByRole("button", { name: "紧凑" }).click();
  await page.reload();
  await expect(page.locator(".cards-grid")).toHaveClass(/grid-compact/);
  await page.getByRole("tab", { name: "收藏 1" }).click();
  await expect(cards).toHaveCount(1);
  await expect(cards).toContainText(agent.name);
  await page.getByRole("button", { name: "取消收藏 上海采集节点" }).click();
  await page.getByRole("button", { name: "重置筛选" }).click();
  await expect(cards).toHaveCount(2);
});

test("最近批次直达对应监控分析，切换节点时隔离请求和批次", async ({ page }) => {
  const paths = await statusApi(page);
  const root = `/nodes/${nodeId}`;
  await page.goto(`/node/${nodeId}`);
  await page.getByRole("button", { name: /eth0 连续观测/ }).click();
  await expect(page.locator(".capture-name")).toContainText(batch.filename);
  await expect(page.getByRole("tab", { name: "流量分析" })).toHaveAttribute("aria-selected", "true");
  expect(paths).toContain(`${root}/analysis/monitors/${jobId}`);
  await page.getByRole("button", { name: "切换批次" }).click();
  await expect(page.locator(".history-panel")).toContainText(batch.filename);
  await page.getByRole("tab", { name: "流量分析" }).click();
  await expect(page.locator(".capture-name")).toContainText(batch.filename);
  await page.getByLabel("切换节点").selectOption("local");
  await expect(page).toHaveURL("/node/local");
  await page.getByRole("tab", { name: "持续监控" }).click();
  await expect(page.getByText("本地面板仅支持离线分析")).toBeVisible();
  await page.getByRole("tab", { name: "历史批次" }).click();
  await expect(page.locator(".history-panel")).not.toContainText(batch.filename);
  await expect(page.locator(".history-panel")).toContainText("本地面板");
  await page.locator("h1").click();
  await page.keyboard.press("]");
  await expect(page.getByRole("heading", { level: 1 })).toHaveText(offline.name);
  await expect(page.getByRole("tab", { name: "历史批次" })).toBeDisabled();
  await page.keyboard.press("]");
  await expect(page.getByRole("heading", { level: 1 })).toHaveText(agent.name);
  await page.getByRole("tab", { name: "历史批次" }).click();
  await expect(page.locator(".history-panel")).toContainText(batch.filename);
  await page.getByRole("link", { name: "前往后台管理批次" }).click();
  await expect(page.getByLabel("数据来源", { exact: true })).toHaveValue(nodeId);
  await expect(page.getByText("批量删除批次")).toBeVisible();
  expect(paths.some(path => path.includes(offline.node_id))).toBeFalsy();
});

test("外观设置兼容旧主题偏好，隐藏本地入口后仍可通过后台恢复", async ({ page }) => {
  await statusApi(page);
  await page.addInitScript(() => localStorage.setItem("monitor-theme", "dark"));
  await page.goto("/");
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  await page.getByRole("link", { name: "后台管理" }).click();
  await page.getByRole("button", { name: "主题与外观" }).click();
  await page.getByRole("button", { name: /亮色玻璃/ }).click();
  await page.getByRole("button", { name: "午夜极光" }).click();
  await page.getByLabel(/首页显示本地面板入口/).uncheck();
  await page.getByLabel(/减少动态效果/).check();
  await page.reload();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "light");
  await expect(page.getByRole("button", { name: "午夜极光" })).toHaveAttribute("aria-pressed", "true");
  await page.getByRole("link", { name: "返回节点首页" }).click();
  await expect(page.locator(".status-card")).toHaveCount(2);
  await expect(page.getByRole("region", { name: "本地面板" })).toHaveCount(0);
  await expect(page.locator("html")).toHaveClass(/reduce-motion/);
  await page.goto("/admin/appearance");
  await page.getByLabel(/首页显示本地面板入口/).check();
  await page.getByRole("link", { name: "返回节点首页" }).click();
  await expect(page.locator(".status-card")).toHaveCount(2);
  await expect(page.getByRole("link", { name: "查看本地面板详情" })).toBeVisible();
});

test("监控和存储策略使用当前节点，存储高于清理线时仍提示恢复水位", async ({ page }) => {
  const original = await (await page.request.get("/api/v1/storage")).json();
  const paths = await statusApi(page);
  await page.route(`**/nodes/${nodeId}/monitor/jobs`, route => route.fulfill({
    json: { items: [], limit: 20, total: 0, offset: 0 },
  }));
  const remote = { ...original, disk: { ...original.disk, safe: true, resume_safe: false } };
  await page.route(`**/nodes/${nodeId}/storage`, route => route.fulfill({ json: remote }));
  await page.goto("/");
  const card = page.getByRole("article", { name: agent.name });
  await expect(card).toContainText("未达恢复线");
  await card.getByRole("link", { name: "查看上海采集节点详情" }).click();
  await page.getByRole("tab", { name: "持续监控" }).click();
  await expect(page.getByRole("button", { name: "启动持续监控" })).toBeVisible();
  expect(paths).toContain(`/nodes/${nodeId}/capture/interfaces`);
  await page.getByRole("tab", { name: "节点概览" }).click();
  await expect(page.getByText("未达恢复线")).toBeVisible();
  paths.length = 0;
  await page.getByRole("link", { name: "存储策略" }).click();
  await expect(page.getByLabel("数据来源", { exact: true })).toHaveValue(nodeId);
  await expect(page.getByRole("region", { name: "存储策略" })).toBeVisible();
  expect(paths).not.toContain("/storage");
});

test("监控查询失败不沿用历史运行状态，缺失指标与实测零值分开显示", async ({ page }) => {
  await statusApi(page);
  await page.route(`**/nodes/${nodeId}/monitor/jobs?*`, route =>
    route.fulfill({ status: 503, json: { error: { message: "任务查询超时" } } }), { times: 2 });
  await page.route(`**/nodes/${nodeId}/storage`, route => route.fulfill({ json: {
    ...storage, disk: { free_ratio: null, safe: false },
  } }));
  await page.route(`**/nodes/${nodeId}/captures?*`, route => route.fulfill({ json: {
    items: [{ ...batch, total_packet_count: 0, total_byte_count: null }], total: 1,
  } }));
  await page.goto("/");
  const card = page.getByRole("article", { name: agent.name });
  await expect(card).toContainText("任务查询超时");
  await expect(card).not.toContainText("持续监控中");
  await expect(card).toContainText("监控累计");
  await expect(card).toContainText("— · 0 包");
  await expect(card).toContainText("空间不足");
  await expect(card).not.toContainText(/0 B|NaN|%|undefined/);
  await card.getByRole("link", { name: "查看上海采集节点详情" }).click();
  await expect(page.locator(".summary")).toContainText("任务查询超时");
  await expect(page.locator(".recent")).toContainText(batch.filename);
  await expect(page.locator(".recent")).not.toContainText("实时更新");
  await page.getByRole("button", { name: "刷新节点状态" }).click();
  await expect(page.getByText("持续监控中", { exact: false })).toBeVisible();
  await expect(page.locator(".storage-meters")).toContainText("空间不足");
  await expect(page.locator(".storage-meters .disk")).toHaveCount(0);
  await expect(page.locator(".recent")).not.toContainText(/0 B|NaN/);
});

test("仅本地面板时保留导入和登记入口，面板显隐沿用用户偏好", async ({ page }) => {
  await statusApi(page);
  await page.route(url => url.pathname === "/api/v1/nodes", route => route.fulfill({ json: { items: [] } }));
  await page.goto("/");
  await expect(page.getByText("暂无采集节点")).toBeVisible();
  await expect(page.getByRole("link", { name: "登记节点" })).toHaveAttribute("href", "/admin/nodes");
  await expect(page.getByRole("link", { name: "导入抓包文件" })).toHaveAttribute("href", "/admin/tasks?upload=1");
  await expect(page.locator(".status-card, .filter-tabs, .density-group")).toHaveCount(0);
  await page.evaluate(() => localStorage.setItem("ntm.showLocalNode", "false"));
  await page.reload();
  await expect(page.getByText("暂无采集节点")).toBeVisible();
  await expect(page.getByRole("region", { name: "本地面板" })).toHaveCount(0);
  await page.goto("/node/local");
  await expect(page.getByRole("heading", { name: "本地面板" })).toBeVisible();
});

test("窄屏展示采集错误和旧版可查量，不把缺失列表视作空批次", async ({ page }) => {
  await statusApi(page);
  await page.setViewportSize({ width: 360, height: 800 });
  const name = "采集节点-" + "x".repeat(65);
  await page.route(url => url.pathname === "/api/v1/nodes", route => route.fulfill({ json: { items: [{
    ...agent, name, health: { ...agent.health, capture_ready: false, capture_error: "读取采集网卡失败" },
  }] } }));
  await page.route(`**/nodes/${nodeId}/monitor/jobs?*`, route => route.fulfill({ json: { items: [] } }));
  await page.route(`**/nodes/${nodeId}/captures?*`, route =>
    route.fulfill({ json: { items: [{ ...batch, count_basis: undefined }], total: 1 } }));
  await page.route(`**/nodes/${nodeId}/captures?*`, route => route.fulfill({ json: {} }), { times: 1 });
  await page.goto("/");
  const card = page.getByRole("article", { name });
  await expect(card).toContainText("采集未就绪");
  await expect(card.getByRole("alert").filter({ hasText: "读取采集网卡失败" })).toBeVisible();
  await expect(card).toContainText("批次读取失败");
  await expect(card).not.toContainText(/暂无抓包批次|历史批次 0/);
  await page.getByRole("button", { name: "刷新节点状态" }).click();
  await expect(card).toContainText("监控可查量");
  await expect(card).not.toContainText(/监控累计|持续监控中/);
  await expect(card.getByRole("link", { name: "管理节点" })).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(360);
});

test("暂停和批次异常独立可见，重试后显示已确认的空批次", async ({ page }) => {
  await statusApi(page);
  await page.route(`**/nodes/${nodeId}/monitor/jobs?*`, route =>
    route.fulfill({ json: { items: [{ status: "paused" }] } }));
  let failed = true;
  await page.route(`**/nodes/${nodeId}/captures?*`, route => failed
    ? route.fulfill({ status: 503, json: { error: { message: "批次查询超时" } } })
    : route.fulfill({ json: { items: [], total: 0 } }));
  await page.goto("/");
  const card = page.getByRole("article", { name: agent.name });
  await expect(card).toContainText("监控已暂停");
  await expect(card).toContainText("批次查询超时");
  await expect(card).not.toContainText(/暂无抓包批次|历史批次 0|采集就绪/);
  failed = false;
  await page.getByRole("button", { name: "刷新节点状态" }).click();
  await expect(card).toContainText("暂无抓包批次");
  await expect(card.getByRole("link", { name: "历史批次 0" })).toHaveAttribute("href", `/node/${nodeId}?tab=history`);
  await card.getByRole("link", { name: "持续监控" }).click();
  await expect(page).toHaveURL(`/node/${nodeId}?tab=monitor`);
});

test("本地入口独立，读取节点失败时不显示空节点结论，解析错误直接可见", async ({ page }) => {
  await statusApi(page);
  await page.route("**/api/v1/health", route => route.fulfill({ json: {
    analysis_ready: false, tshark: { message: "找不到 TShark" },
  } }));
  await page.route("**/api/v1/nodes?refresh=false", route => route.fulfill({
    status: 503, json: { error: { message: "服务暂不可用" } },
  }));
  await page.goto("/");
  await expect(page.getByRole("alert").filter({ hasText: "找不到 TShark" })).toBeVisible();
  await expect(page.getByRole("alert").filter({ hasText: "节点列表读取失败" })).toBeVisible();
  await expect(page.getByText("暂无采集节点")).toHaveCount(0);
  await expect(page.getByRole("link", { name: "导入抓包文件" })).toHaveCount(0);
  await page.getByRole("link", { name: "查看本地面板详情" }).click();
  await expect(page).toHaveURL("/node/local");
  await expect(page.locator(".status-card, .overview-kpis")).toHaveCount(0);
  await expect(page.getByRole("link", { name: "存储策略" })).toBeVisible();
});
