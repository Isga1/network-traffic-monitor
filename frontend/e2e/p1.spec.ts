import { expect, test, type Page } from "@playwright/test";
import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

interface AgentConfig {
  name: string;
  url: string;
  token: string;
  interface: string;
}
const configPath =
  process.env.P1_AGENT_CONFIG ||
  fileURLToPath(
    new URL("../../artifacts/p1-local-agents.json", import.meta.url),
  );
const agents: AgentConfig[] = existsSync(configPath)
  ? JSON.parse(readFileSync(configPath, "utf8")).agents
  : [];
test.describe("P1 两个独立本机 Agent", () => {
  test.skip(
    agents.length < 2,
    "设置 P1_AGENT_CONFIG，提供两个本机回环测试 Agent 的配置",
  );
  async function ensureNodes(page: Page) {
    const result = [];
    for (const agent of agents) {
      const listing = (await (await page.request.get("/api/v1/nodes")).json())
        .items;
      const existing = listing.find(
        (node: { base_url: string }) => node.base_url === agent.url,
      );
      const response = existing
        ? await page.request.put(`/api/v1/nodes/${existing.node_id}`, {
            data: { name: agent.name, base_url: agent.url, token: agent.token },
          })
        : await page.request.post("/api/v1/nodes", {
            data: { name: agent.name, base_url: agent.url, token: agent.token },
          });
      expect(response.ok()).toBeTruthy();
      result.push((await response.json()).node_id as string);
    }
    return result;
  }

  test("登记节点、跨节点包查询、快速切换与离线隔离", async ({ page }) => {
    await page.goto("/admin/analysis");
    await page.getByRole("button", { name: "节点管理", exact: true }).click();
    const ids: string[] = [];
    for (const agent of agents) {
      const listing = (await (await page.request.get("/api/v1/nodes")).json())
        .items;
      const existing = listing.find(
        (node: { base_url: string }) => node.base_url === agent.url,
      );
      if (existing) {
        await page
          .locator(".node-card")
          .filter({ hasText: agent.name })
          .getByRole("button", { name: "编辑", exact: true })
          .click();
      } else
        await page
          .getByRole("button", { name: "登记节点", exact: true })
          .click();
      await page.getByLabel("节点名称", { exact: true }).fill(agent.name);
      await page.getByLabel("Agent 地址", { exact: true }).fill(agent.url);
      const secret = page.getByLabel("节点令牌", { exact: true });
      await expect(secret).toBeVisible();
      await secret.evaluate((element, value) => {
        (element as HTMLInputElement).value = value;
        element.dispatchEvent(new Event("input", { bubbles: true }));
      }, agent.token);
      await page.getByRole("button", { name: "保存节点", exact: true }).click();
      await expect(
        page.locator(".node-card").filter({ hasText: agent.name }),
      ).toContainText("在线", { timeout: 15000 });
      ids.push(
        (await (await page.request.get("/api/v1/nodes")).json()).items.find(
          (node: { base_url: string }) => node.base_url === agent.url,
        ).node_id,
      );
    }
    const offline = await (
      await page.request.post("/api/v1/nodes", {
        data: {
          name: "Offline test node",
          base_url: "http://127.0.0.1:1",
          token: crypto.randomUUID(),
        },
      })
    ).json();
    await page.getByRole("button", { name: "检查状态", exact: true }).click();
    await expect(
      page.locator(".node-card").filter({ hasText: "Offline test node" }),
    ).toContainText("离线");
    await page.screenshot({
      path: "../artifacts/p1-nodes-desktop.png",
      fullPage: true,
    });
    await page.getByRole("button", { name: "流量分析", exact: true }).click();
    await page.getByLabel("数据来源", { exact: true }).selectOption(ids[0]!);
    await expect(
      page.getByRole("heading", { name: "节点流量分析", exact: true }),
    ).toBeVisible();
    await expect(page.locator(".metric-value").first()).toContainText("1,379");
    await page.getByRole("tab", { name: /数据包浏览/ }).click();
    await expect(page.locator(".packet-table tbody tr")).toHaveCount(20);
    await expect(page.locator(".hex-row").first()).toBeVisible({
      timeout: 15000,
    });
    await page.locator('.tree-leaf[title="ip.src"]').click();
    await expect(page.locator(".hex-bytes .highlighted")).toHaveCount(4);
    await page.getByLabel("数据来源", { exact: true }).selectOption("");
    await expect(page.locator(".metric-value").first()).toContainText("1,379");
    const b = (
      await (await page.request.get(`/api/v1/nodes/${ids[1]}/captures`)).json()
    ).items[0];
    const delayed = new RegExp(`/api/v1/nodes/${ids[0]}/captures\\?`);
    await page.route(delayed, async (route) => {
      await new Promise((resolve) => setTimeout(resolve, 350));
      await route.continue();
    });
    await page.getByLabel("数据来源", { exact: true }).selectOption(ids[0]!);
    await page.getByLabel("数据来源", { exact: true }).selectOption(ids[1]!);
    if (b)
      await expect(page.locator(".metric-value").first()).toContainText(
        b.total_packet_count.toLocaleString("zh-CN"),
      );
    else
      await expect(page.locator(".welcome-panel")).toContainText(
        "该节点暂无已完成的采集",
      );
    await page.waitForTimeout(600);
    await expect(page.getByLabel("数据来源", { exact: true })).toHaveValue(
      ids[1]!,
    );
    await expect(page.locator(".notice.error")).toHaveCount(0);
    await page.unroute(delayed);
    await page.request.delete(`/api/v1/nodes/${offline.node_id}`);
    await page.getByLabel("数据来源", { exact: true }).selectOption("");
    await expect(page.locator(".metric-value").first()).toContainText("1,379");
  });

  test("Web 管理节点规则与历史评估保留规则快照", async ({ page }) => {
    const [a, b] = await ensureNodes(page);
    await page.goto("/admin/analysis");
    await page.getByRole("button", { name: "告警规则", exact: true }).click();
    await expect(
      page.getByLabel("数据来源").locator(`option[value="${a}"]`),
    ).toHaveCount(1);
    await page.getByLabel("数据来源", { exact: true }).selectOption(a!);
    await expect(page.locator(".rules-panel")).toContainText(agents[0]!.name);
    const name = "P1 browser rule " + Date.now();
    await page.getByRole("button", { name: "新建规则", exact: true }).click();
    await page.getByLabel("规则名称", { exact: true }).fill(name);
    await page.getByLabel("规则阈值", { exact: true }).fill("1");
    await page.getByLabel("告警级别", { exact: true }).selectOption("critical");
    await page.getByRole("button", { name: "保存规则", exact: true }).click();
    const row = page.locator(".rules-panel tbody tr").filter({ hasText: name });
    await expect(row).toContainText("已启用");
    await page.getByRole("button", { name: "流量分析", exact: true }).click();
    await page.getByRole("tab", { name: /阈值告警/ }).click();
    await page
      .getByRole("button", { name: "按当前规则评估", exact: true })
      .click();
    await expect(page.locator(".alerts-panel tbody tr").first()).toContainText(
      name,
    );
    await expect(page.locator(".alerts-panel tbody tr").first()).toContainText(
      "严重",
    );
    await page
      .getByRole("button", { name: "按当前规则评估", exact: true })
      .click();
    await expect(page.getByRole("status")).toContainText("本次新增 0 条告警");
    await page.screenshot({
      path: "../artifacts/p1-alerts-desktop.png",
      fullPage: true,
    });
    await page.setViewportSize({ width: 390, height: 844 });
    expect(
      await page.evaluate(
        () => document.documentElement.scrollWidth <= innerWidth,
      ),
    ).toBeTruthy();
    await page.screenshot({
      path: "../artifacts/p1-alerts-mobile.png",
      fullPage: true,
    });
    await page.getByRole("button", { name: "管理规则", exact: true }).click();
    await expect(row).toContainText(name);
    await row
      .getByRole("button", { name: `停用规则 ${name}`, exact: true })
      .click();
    await expect(row).toContainText("已停用");
    await row.getByRole("button", { name: "删除", exact: true }).click();
    await expect(row).toHaveCount(0);
    const rules = (
      await (await page.request.get(`/api/v1/nodes/${b}/alert-rules`)).json()
    ).items;
    expect(
      rules.some((rule: { name: string }) => rule.name === name),
    ).toBeFalsy();
  });

  test("真实远程采集、超时后原请求重试和提前停止", async ({ page }) => {
    const [a, b] = await ensureNodes(page);
    const ruleBody = {
      name: "P1 capture threshold",
      metric: "packets_per_second",
      threshold: 1,
      severity: "warning",
      enabled: true,
    };
    const rules = (
      await (await page.request.get(`/api/v1/nodes/${b}/alert-rules`)).json()
    ).items;
    const existing = rules.find(
      (rule: { name: string }) => rule.name === ruleBody.name,
    );
    if (existing)
      await page.request.put(
        `/api/v1/nodes/${b}/alert-rules/${existing.rule_id}`,
        { data: ruleBody },
      );
    else
      await page.request.post(`/api/v1/nodes/${b}/alert-rules`, {
        data: ruleBody,
      });
    const before = (
      await (await page.request.get(`/api/v1/nodes/${b}/capture/jobs`)).json()
    ).total;
    await page.goto("/admin/analysis");
    await page.getByRole("button", { name: "节点管理", exact: true }).click();
    await page
      .getByRole("button", { name: `选择节点 ${agents[0]!.name}`, exact: true })
      .click();
    await expect(page.getByLabel("采集网卡", { exact: true })).toBeVisible();
    await page.route(`**/api/v1/nodes/${a}/capture/jobs`, (route) =>
      route.request().method() === "POST"
        ? route.fulfill({
            status: 504,
            contentType: "application/json",
            body: JSON.stringify({
              error: { code: "NODE_TIMEOUT", message: "模拟节点 A 超时" },
            }),
          })
        : route.continue(),
    );
    await page.getByRole("button", { name: "开始采集", exact: true }).click();
    await expect(
      page.getByRole("button", { name: "使用原请求重试", exact: true }),
    ).toBeVisible();
    await page
      .getByRole("button", { name: `选择节点 ${agents[1]!.name}`, exact: true })
      .click();
    await expect(page.getByLabel("采集网卡", { exact: true })).toBeVisible();
    await page.getByLabel("持续秒数", { exact: true }).fill("15");
    await page
      .getByLabel("采集来源标签", { exact: true })
      .fill("P1 browser live capture");
    let first = true;
    const requestIds: string[] = [];
    await page.route(`**/api/v1/nodes/${b}/capture/jobs`, async (route) => {
      if (route.request().method() !== "POST") return route.continue();
      requestIds.push(route.request().postDataJSON().request_id);
      if (!first) return route.continue();
      first = false;
      const response = await route.fetch();
      expect(response.status()).toBe(202);
      await route.fulfill({
        status: 504,
        contentType: "application/json",
        body: JSON.stringify({
          error: {
            code: "NODE_TIMEOUT",
            message: "模拟响应超时，请使用原请求重试",
          },
        }),
      });
    });
    await page.getByRole("button", { name: "开始采集", exact: true }).click();
    await expect(
      page.getByRole("button", { name: "使用原请求重试", exact: true }),
    ).toBeVisible();
    const pendingKeys = await page.evaluate(() =>
      Object.keys(
        JSON.parse(sessionStorage.getItem("monitor.capture.attempts") || "{}"),
      ),
    );
    expect(pendingKeys).toEqual(expect.arrayContaining([a, b]));
    await page.reload();
    await page.getByRole("button", { name: "节点管理", exact: true }).click();
    await page
      .getByRole("button", { name: `选择节点 ${agents[1]!.name}`, exact: true })
      .click();
    await page
      .getByRole("button", { name: "使用原请求重试", exact: true })
      .click();
    await expect(
      page.getByRole("button", { name: "停止采集", exact: true }),
    ).toBeVisible();
    await page.waitForTimeout(500);
    await page.getByRole("button", { name: "停止采集", exact: true }).click();
    await expect(
      page.getByRole("heading", { name: "节点流量分析", exact: true }),
    ).toBeVisible({ timeout: 20000 });
    await expect(page.getByLabel("数据来源", { exact: true })).toHaveValue(b!);
    await expect(page.locator(".metric-value").first()).not.toHaveText("0包");
    expect(requestIds).toHaveLength(2);
    expect(requestIds[0]).toBe(requestIds[1]);
    const remaining = await page.evaluate(() =>
      Object.keys(
        JSON.parse(sessionStorage.getItem("monitor.capture.attempts") || "{}"),
      ),
    );
    expect(remaining).toContain(a);
    expect(remaining).not.toContain(b);
    const after = await (
      await page.request.get(`/api/v1/nodes/${b}/capture/jobs`)
    ).json();
    expect(after.total).toBe(before + 1);
    expect(after.items[0].end_reason).toBe("stopped");
    expect(after.items[0].status).toBe("completed");
    await page.getByRole("tab", { name: /阈值告警/ }).click();
    await expect(page.locator(".alerts-panel tbody tr").first()).toContainText(
      "P1 capture threshold",
    );
    await page.getByRole("tab", { name: /数据包浏览/ }).click();
    await expect(page.locator(".hex-row").first()).toBeVisible({
      timeout: 15000,
    });
    await page.screenshot({
      path: "../artifacts/p1-live-packets.png",
      fullPage: true,
    });
  });
});
