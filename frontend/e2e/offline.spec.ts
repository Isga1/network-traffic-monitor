import { expect, test } from "@playwright/test";
import { fileURLToPath } from "node:url";

test("上传、解析、曲线、筛选、分页、历史和窄屏布局", async ({ page }) => {
  const consoleErrors: string[] = [];
  page.on("pageerror", (error) => consoleErrors.push(error.message));
  await page.goto("/admin/analysis");
  await expect(
    page.getByRole("heading", { name: "离线流量分析" }),
  ).toBeVisible();
  await page.getByRole("button", { name: "导入抓包文件", exact: true }).click();
  await expect(page.getByRole("dialog")).toBeVisible();
  await page
    .locator("input[type=file]")
    .setInputFiles(
      fileURLToPath(
        new URL("../../document/testdata/tcp-baseline.pcapng", import.meta.url),
      ),
    );
  await page.getByLabel("来源标签").fill("浏览器验收");
  await page.getByLabel("本机 IP", { exact: false }).fill("172.18.19.4");
  await page.getByRole("button", { name: "开始导入" }).click();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(page.locator(".job-notice")).toContainText("导入完成", {
    timeout: 30000,
  });
  await expect(page.locator(".metric-value").first()).toContainText("1,379");
  await expect(page.locator(".metric-value").nth(2)).toContainText("36");
  await expect(page.locator(".flow-table tbody tr")).toHaveCount(10);
  await expect(page.locator(".traffic-chart svg")).toBeVisible();
  await page.getByRole("button", { name: "下一页会话" }).click();
  await expect(page.locator(".flows-panel .table-footer")).toContainText(
    "11–20",
  );
  await page.getByLabel("筛选协议", { exact: true }).selectOption("UDP");
  await page.getByRole("button", { name: "筛选", exact: true }).click();
  await expect(page.locator(".flows-panel .empty")).toContainText(
    "没有符合条件",
  );
  await page.getByRole("button", { name: "重置 1" }).click();
  await expect(page.locator(".flow-table tbody tr")).toHaveCount(10);
  await page.getByLabel("筛选 IP 地址", { exact: true }).fill("192.0.2.1");
  await page.getByRole("button", { name: "筛选", exact: true }).click();
  await expect(page.locator(".flows-panel .count-pill")).toHaveText("0");
  await page.getByRole("button", { name: "重置 1" }).click();
  const chart = page.locator(".traffic-chart");
  await expect(chart.locator('[data-series="inbound"]')).toHaveCount(1);
  await expect(chart.locator('[data-series="outbound"]')).toHaveCount(1);
  const outbound = chart.getByRole("button", { name: "出向" });
  await outbound.click();
  await expect(chart.locator('[data-series="outbound"]')).toHaveCount(0);
  await chart.getByRole("button", { name: "柱状" }).click();
  await outbound.click();
  await expect(chart.locator('[data-series="outbound"] path')).toHaveAttribute("d", /Z/);
  const svg = chart.locator(".brush-chart");
  await svg.press("ArrowRight");
  await expect(chart.locator(".chart-tooltip")).toContainText(/入向 .* B/);
  await expect(chart.locator(".chart-tooltip")).toContainText(/出向 .* B/);
  await chart.getByRole("button", { name: "折线" }).click();
  await expect(chart.locator('[data-series="inbound"] path')).toHaveAttribute("d", /L/);
  await page.getByLabel("曲线包方向").selectOption("inbound");
  await expect(page.locator(".chart-footer")).toContainText("入站");
  await page.getByRole("button", { name: "包数", exact: true }).click();
  await expect(page.locator(".chart-unit")).toHaveText("包 / 桶");
  await page.getByRole("button", { name: "批次管理", exact: true }).click();
  await expect(
    page.getByRole("heading", { name: "历史批次", exact: true }),
  ).toBeVisible();
  await expect(page.locator(".history-panel tbody tr").first()).toContainText(
    "浏览器验收",
  );
  await page
    .getByRole("button", { name: "查看分析", exact: true })
    .first()
    .click();
  await expect(page.locator(".metric-value").first()).toContainText("1,379");
  await page.reload();
  await expect(page.locator(".metric-value").first()).toContainText("1,379");
  await page.screenshot({
    path: "../artifacts/analysis-desktop.png",
    fullPage: true,
  });
  await page.setViewportSize({ width: 390, height: 844 });
  await expect(
    page.getByRole("heading", { name: "离线流量分析" }),
  ).toBeVisible();
  expect(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= window.innerWidth,
    ),
  ).toBeTruthy();
  await page.screenshot({
    path: "../artifacts/analysis-mobile.png",
    fullPage: true,
  });
  await page.getByRole("button", { name: "导入抓包文件", exact: true }).click();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog")).toHaveCount(0);
  expect(consoleErrors).toEqual([]);
});

test("离线摘要显示留存层级并可从原包回源", async ({ page }) => {
  const source = `summary-${crypto.randomUUID()}`;
  await page.goto("/admin/analysis");
  await page.getByRole("button", { name: "导入抓包文件", exact: true }).click();
  const modal = page.getByRole("dialog");
  await modal.locator("input[type=file]").setInputFiles(
    fileURLToPath(new URL("../../document/testdata/tcp-baseline.pcapng", import.meta.url)),
  );
  await modal.getByLabel("来源标签").fill(source);
  await modal.getByLabel("本机 IP 或本地网段").fill("172.18.19.0/24");
  await modal.getByLabel("分析模式").selectOption("summary");
  await expect(modal.getByRole("checkbox", { name: /允许为本次导入回收/ })).toHaveCount(0);
  await modal.getByRole("button", { name: "开始导入" }).click();
  await expect(page.getByRole("region", { name: "当前批次" })).toContainText(source, { timeout: 30000 });
  await expect(page.getByLabel("分析完整度")).toContainText("仅摘要", { timeout: 30000 });
  await expect(page.getByLabel("分析完整度")).toContainText("逐包索引 不可用");
  await page.getByRole("tab", { name: /数据包浏览/ }).click();
  await page.getByRole("button", { name: "从原包临时解析" }).click();
  await expect(page.getByRole("button", { name: "返回常驻索引" })).toBeVisible();
  await expect(page.locator(".packet-table tbody tr").first()).toBeVisible();
  await page.getByRole("tab", { name: "异常事件" }).click();
  await expect(page.getByText("当前批次缺少逐包顺序及会话证据，相关异常规则不可评估。")).toBeVisible();
});


test("摘要批次可以回测 Web 预设并应用独立节点策略", async ({ page }) => {
  const source = `web-${crypto.randomUUID()}`;
  await page.goto("/admin/analysis");
  await page.getByRole("button", { name: "导入抓包文件", exact: true }).click();
  const modal = page.getByRole("dialog");
  await modal.locator("input[type=file]").setInputFiles(
    fileURLToPath(new URL("../../document/testdata/tcp-baseline.pcapng", import.meta.url)),
  );
  await modal.getByLabel("分析模式").selectOption("summary");
  await modal.getByLabel("来源标签").fill(source);
  await modal.getByLabel("本机 IP 或本地网段").fill("172.18.19.4");
  await modal.getByRole("button", { name: "开始导入" }).click();
  await expect(page.getByRole("region", { name: "当前批次" })).toContainText(source, { timeout: 30000 });
  await expect(page.getByLabel("分析完整度")).toContainText("仅摘要", { timeout: 30000 });
  await page.getByRole("tab", { name: "异常事件" }).click();
  await page.getByLabel("回测策略").selectOption("web");
  await page.getByRole("button", { name: "回测选区" }).click();
  const http = page.getByRole("table", { name: "规则可评估性" }).getByRole("row").filter({ hasText: "HTTP 路径探测" });
  await expect(http).toContainText("不可评估");
  await expect(http).toContainText("未观测到可评估的明文 HTTP");
  await expect(page.getByRole("table", { name: "异常事件", exact: true }).locator("tbody tr")).toHaveCount(0);
  await page.getByRole("button", { name: "管理检测规则" }).click();
  await page.getByLabel("场景预设").selectOption("web");
  await page.getByRole("button", { name: "应用预设" }).click();
  await expect(page.getByRole("table", { name: "异常检测规则" }).locator("tbody tr")).toHaveCount(8);
});

test("首页直接导入，窄屏说明按钮支持键盘、点击和 Esc 分层关闭", async ({ page }) => {
  await page.setViewportSize({ width: 360, height: 800 });
  await page.goto("/");
  await page.getByRole("link", { name: "导入抓包文件" }).click();
  const dialog = page.getByRole("dialog", { name: "导入抓包文件", exact: true });
  await expect(dialog).toBeVisible();
  await expect(page).toHaveURL("/admin/tasks");
  const hint = dialog.getByRole("button", { name: "方向判定说明" });
  await expect(hint).toHaveAttribute("aria-expanded", "false");
  await hint.focus();
  await page.keyboard.press("Enter");
  await expect(hint).toHaveAttribute("aria-expanded", "true");
  await expect(hint).toHaveAccessibleDescription(/留空时方向记为未知/);
  const description = page.getByText(/多个 IP 或 CIDR/);
  await expect(description).toBeInViewport({ ratio: 1 });
  await page.keyboard.press("Escape");
  await expect(hint).toBeFocused();
  await expect(description).toHaveCount(0);
  await page.keyboard.press("Space");
  await expect(description).toBeVisible();
  await page.keyboard.press("Tab");
  await expect(dialog.getByLabel("本机 IP 或本地网段")).toBeFocused();
  await expect(description).toHaveCount(0);
  await dialog.getByLabel("分析模式").selectOption("summary");
  await dialog.getByRole("button", { name: "分析明细说明" }).click();
  await expect(page.getByText(/可按留存原包临时查包/)).toBeVisible();
  await dialog.getByLabel("来源标签").click();
  await expect(page.getByText(/可按留存原包临时查包/)).toHaveCount(0);
  await dialog.locator("input[type=file]").setInputFiles({
    name: "unsupported.txt", buffer: Buffer.from("invalid"), mimeType: "text/plain",
  });
  await expect(dialog.getByRole("status")).toContainText("请选择 PCAP 或 PCAPNG 文件");
  await expect(dialog.getByRole("button", { name: "开始导入" })).toBeDisabled();
  expect(await dialog.evaluate(el => el.scrollWidth <= el.clientWidth)).toBe(true);
  await page.keyboard.press("Escape");
  await expect(dialog).toHaveCount(0);
  await page.reload();
  await expect(page.getByRole("button", { name: "导入抓包文件" })).toBeEnabled();
  await expect(dialog).toHaveCount(0);
});

test("空分析页只有一个本地导入操作，单文件解析进度和失败原因保持可见", async ({ page }) => {
  const job = {
    import_id: "job-test", filename: "sample.pcap", processed_packets: 13,
    created_at: "2026-12-20T06:00:00Z", status: "analyzing",
  };
  let failed = false;
  await page.route("**/api/v1/captures?*", route =>
    route.fulfill({ json: { items: [], total: 0, offset: 0, limit: 10 } }));
  await page.route("**/api/v1/imports?*", route =>
    route.fulfill({ json: { items: [], total: 0, offset: 0, limit: 10 } }));
  await page.route("**/api/v1/imports", route => route.fulfill({ status: 202, json: job }));
  await page.route("**/api/v1/imports/job-test", route => route.fulfill({
    json: failed ? { ...job, status: "failed", error: { message: "解析中断" } } : job,
  }));
  await page.goto("/admin/analysis");
  await expect(page.getByText("暂无本地分析批次")).toBeVisible();
  await expect(page.getByRole("button", { name: /导入.*抓包文件/ })).toHaveCount(1);
  await expect(page.locator(".welcome-panel, .eyebrow, .glass-footer")).toHaveCount(0);
  await page.getByRole("button", { name: "导入抓包文件" }).click();
  await page.locator("input[type=file]").setInputFiles({
    name: job.filename, buffer: Buffer.from("fixture"), mimeType: "application/octet-stream",
  });
  await page.getByRole("button", { name: "开始导入" }).click();
  await expect(page.locator(".job-notice")).toContainText("已读取 13 个包");
  failed = true;
  await expect(page.locator(".job-notice")).toContainText("解析中断");
  await expect(page.locator(".job-notice")).toContainText("导入失败");
});

test("窄屏任务列表直接显示失败原因和读取进度，长文件名不挤出结果", async ({ page }) => {
  await page.setViewportSize({ width: 360, height: 800 });
  const job = {
    import_id: crypto.randomUUID(), filename: "file-" + "x".repeat(90) + ".pcap",
    status: "failed", error: { message: "抓包文件不完整" },
    processed_packets: 0, created_at: "2026-12-20T06:00:00Z",
  };
  await page.route("**/api/v1/imports?*", route =>
    route.fulfill({ json: { items: [job], total: 1, offset: 0, limit: 10 } }));
  await page.goto("/admin/tasks");
  const list = page.locator(".tasks-panel .table-scroll");
  await expect(list.getByText(job.error.message)).toBeInViewport({ ratio: 1 });
  await expect(list).toContainText("已读取包数 0");
  expect(await list.evaluate(el => el.scrollWidth <= el.clientWidth)).toBe(true);
});
