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
  await page.getByLabel("曲线包方向").selectOption("inbound");
  await expect(page.locator(".chart-footer")).toContainText("入站");
  await page.getByRole("button", { name: "包数", exact: true }).click();
  await expect(page.locator(".chart-unit")).toHaveText("包 / s");
  await page.getByRole("button", { name: "历史批次", exact: true }).click();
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
  await page.goto("/admin/analysis");
  await page.getByRole("button", { name: "导入抓包文件", exact: true }).click();
  const modal = page.getByRole("dialog");
  await modal.locator("input[type=file]").setInputFiles(
    fileURLToPath(new URL("../../document/testdata/tcp-baseline.pcapng", import.meta.url)),
  );
  await modal.getByLabel("本机 IP 或本地网段").fill("172.18.19.0/24");
  await modal.getByLabel("分析模式").selectOption("summary");
  await expect(modal.getByRole("checkbox", { name: /允许为本次导入回收/ })).toHaveCount(0);
  await modal.getByRole("button", { name: "开始导入" }).click();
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
  await page.goto("/admin/analysis");
  await page.getByRole("button", { name: "导入抓包文件", exact: true }).click();
  const modal = page.getByRole("dialog");
  await modal.locator("input[type=file]").setInputFiles(
    fileURLToPath(new URL("../../document/testdata/tcp-baseline.pcapng", import.meta.url)),
  );
  await modal.getByLabel("分析模式").selectOption("summary");
  await modal.getByLabel("本机 IP 或本地网段").fill("172.18.19.4");
  await modal.getByRole("button", { name: "开始导入" }).click();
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
