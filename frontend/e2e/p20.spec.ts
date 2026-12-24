import { expect, test, type Page } from "@playwright/test";
import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

async function seed(page: Page, tiny = false, omitLocalIp = false) {
  const name = `p20-${crypto.randomUUID()}.${tiny ? "pcap" : "pcapng"}`;
  let buffer = readFileSync(
    fileURLToPath(
      new URL("../../document/testdata/tcp-baseline.pcapng", import.meta.url),
    ),
  );
  if (tiny) {
    const frame = Buffer.from(
      "00112233445566778899aabb08004500002800010000400600000a0000010a000002c35001bb00000001000000005002200000000000",
      "hex",
    );
    const header = Buffer.alloc(24);
    header.writeUInt32LE(0xa1b2c3d4);
    header.writeUInt16LE(2, 4);
    header.writeUInt16LE(4, 6);
    header.writeUInt32LE(65535, 16);
    header.writeUInt32LE(1, 20);
    const records = Array.from({ length: 21 }, (_, i) => {
      const record = Buffer.alloc(16);
      record.writeUInt32LE(1700000000 + i, 0);
      record.writeUInt32LE(frame.length, 8);
      record.writeUInt32LE(frame.length, 12);
      return Buffer.concat([record, frame]);
    });
    buffer = Buffer.concat([header, ...records]);
  }
  const response = await page.request.post("/api/v1/imports", {
    multipart: {
      file: { name, mimeType: "application/octet-stream", buffer },
      ...(omitLocalIp ? {} : { local_ips: tiny ? "10.0.0.1" : "172.18.19.4" }),
    },
  });
  expect(response.status()).toBe(202);
  const job = await response.json();
  await expect
    .poll(
      async () =>
        (
          await (
            await page.request.get(`/api/v1/imports/${job.import_id}`)
          ).json()
        ).status,
    )
    .toBe("completed");
  const completed = await (
    await page.request.get(`/api/v1/imports/${job.import_id}`)
  ).json();
  return { id: completed.capture_id as string, name };
}

test("P2.0 本地原包清理与整批删除有独立确认和反馈", async ({ page }) => {
  const capture = await seed(page);
  await page.goto("/admin/analysis");
  await page.getByRole("button", { name: "批次管理", exact: true }).click();
  const row = page
    .locator(".history-panel tbody tr")
    .filter({ hasText: capture.name });
  await row.getByRole("button", { name: "清理原包", exact: true }).click();
  await expect(page.getByRole("dialog")).toContainText("保留批次摘要");
  await page.getByRole("button", { name: "取消", exact: true }).click();
  expect(
    (await (await page.request.get(`/api/v1/captures/${capture.id}`)).json())
      .raw_available,
  ).toBeTruthy();
  await row.getByRole("button", { name: "清理原包", exact: true }).click();
  await page.getByRole("button", { name: "确认清理原包", exact: true }).click();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(row).toContainText("原包已清理");
  await expect(page.getByRole("status")).toContainText("汇总与告警已保留");
  expect(
    (await page.request.get(`/api/v1/captures/${capture.id}/packets`)).status(),
  ).toBe(410);
  await row.getByRole("button", { name: "删除批次", exact: true }).click();
  await expect(page.getByRole("dialog")).toContainText("将永久删除");
  await Promise.all([
    page.waitForResponse(
      (response) =>
        response.request().method() === "DELETE" &&
        new URL(response.url()).pathname === `/api/v1/captures/${capture.id}`,
    ),
    page.getByRole("button", { name: "确认删除批次", exact: true }).click(),
  ]);
  await expect(row).toHaveCount(0);
  await expect(page.getByRole("status")).toContainText("批次及其告警已删除");
  expect(
    (await page.request.get(`/api/v1/captures/${capture.id}`)).status(),
  ).toBe(404);
  expect(
    (await page.request.delete(`/api/v1/captures/${capture.id}`)).status(),
  ).toBe(200);
});

test("P2.0 字节反向候选、位字段和不可定位字段", async ({ page }) => {
  await seed(page);
  await page.goto("/admin/analysis");
  await page.getByRole("tab", { name: /数据包浏览/ }).click();
  await expect(
    page.getByRole("button", { name: "选择字节 26", exact: true }),
  ).toBeVisible();
  await page.getByRole("button", { name: "选择字节 26", exact: true }).click();
  await expect(page.locator(".byte-candidates")).toContainText("字节 26");
  await expect(page.locator(".selected-field code")).toHaveText("ip.src");
  await expect(page.locator(".selected-field")).toContainText("偏移 26");
  await expect(page.locator(".hex-bytes .highlighted")).toHaveCount(4);
  await page.getByRole("button", { name: "选择字节 20", exact: true }).click();
  await expect(page.locator(".selected-field code")).toContainText("ip.flags.");
  await page
    .locator(".candidate-list")
    .getByRole("button", { name: /^ip.flags.df ·/ })
    .click();
  await expect(page.locator(".selected-field")).toContainText("位索引 1");
  await expect(page.locator(".hex-bytes .highlighted")).toHaveCount(1);
  await page.locator('.tree-leaf[title="tcp.stream"]').click();
  await expect(page.locator(".selected-field")).toContainText("不可定位");
  await expect(page.locator(".hex-bytes .highlighted")).toHaveCount(0);
  await page.evaluate(() => window.scrollTo(0, 0));
  await page.screenshot({
    path: "../artifacts/p20-byte-mapping.png",
    fullPage: true,
  });
});

test("P2.0 末页仅一条记录、筛选后翻页和窄屏滚动稳定", async ({ page }) => {
  await seed(page, true);
  await page.goto("/admin/analysis");
  await page.getByRole("tab", { name: /数据包浏览/ }).click();
  await expect(page.locator(".packet-table tbody tr")).toHaveCount(20);
  const list = page.locator(".packet-list");
  const firstHeight = await list.evaluate(
    (e) => e.getBoundingClientRect().height,
  );
  await page.getByRole("button", { name: "末页数据包", exact: true }).click();
  await expect(page.locator(".packet-table tbody tr")).toHaveCount(1);
  await expect(page.locator(".packet-number")).toHaveText("21");
  expect(await list.evaluate((e) => e.getBoundingClientRect().height)).toBe(
    firstHeight,
  );
  await expect(
    page.getByRole("button", { name: "下一页数据包", exact: true }),
  ).toBeDisabled();
  await page.getByRole("button", { name: "首页数据包", exact: true }).click();
  await expect(page.locator(".packet-number").first()).toHaveText("1");
  await page.getByLabel("包筛选协议", { exact: true }).fill("TCP");
  await page.getByRole("button", { name: "筛选数据包", exact: true }).click();
  await expect(page.locator(".packets-panel .count-pill")).toHaveText("21");
  await page.getByRole("button", { name: "末页数据包", exact: true }).click();
  await expect(page.locator(".packet-table tbody tr")).toHaveCount(1);
  await expect(page.locator(".packet-number")).toHaveText("21");
  await page.setViewportSize({ width: 390, height: 844 });
  expect(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= innerWidth,
    ),
  ).toBeTruthy();
  await expect(
    page.getByRole("button", { name: "首页数据包", exact: true }),
  ).toBeEnabled();
  await expect(page.locator(".hex-row").first()).toBeVisible();
  await page.evaluate(() => window.scrollTo(0, 0));
  await page.screenshot({
    path: "../artifacts/p20-workspace-mobile.png",
    fullPage: true,
  });
});

test("P2.0 工作区支持拖动、键盘调整及刷新恢复", async ({ page }) => {
  await seed(page);
  await page.goto("/admin/analysis");
  await page.getByRole("tab", { name: /数据包浏览/ }).click();
  await expect(page.locator(".hex-row").first()).toBeVisible();
  const listHandle = page.getByRole("separator", {
    name: "调整数据包列表高度",
    exact: true,
  });
  await listHandle.scrollIntoViewIfNeeded();
  const box = (await listHandle.boundingBox())!;
  const original = Number(await listHandle.getAttribute("aria-valuenow"));
  await page.mouse.move(box.x + box.width / 2, box.y + box.height / 2);
  await page.mouse.down();
  await page.mouse.move(box.x + box.width / 2, box.y + box.height / 2 + 30, {
    steps: 5,
  });
  await page.mouse.up();
  await expect(listHandle).toHaveAttribute(
    "aria-valuenow",
    String(original + 30),
  );
  const tree = page.getByRole("separator", {
    name: "调整协议树高度",
    exact: true,
  });
  await tree.focus();
  await tree.press("ArrowDown");
  await expect(tree).toHaveAttribute("aria-valuenow", "390");
  const hex = page.getByRole("separator", {
    name: "调整 Hex 视图高度",
    exact: true,
  });
  await hex.focus();
  await hex.press("ArrowUp");
  await expect(hex).toHaveAttribute("aria-valuenow", "292");
  const split = page.getByRole("separator", {
    name: "调整协议与字节宽度",
    exact: true,
  });
  await split.focus();
  await split.press("ArrowRight");
  await expect(split).toHaveAttribute("aria-valuenow", "51");
  await page.reload();
  await page.getByRole("tab", { name: /数据包浏览/ }).click();
  await expect(
    page.getByRole("separator", { name: "调整数据包列表高度", exact: true }),
  ).toHaveAttribute("aria-valuenow", String(original + 30));
  await expect(
    page.getByRole("separator", { name: "调整协议与字节宽度", exact: true }),
  ).toHaveAttribute("aria-valuenow", "51");
  await expect(page.locator(".hex-row").first()).toBeVisible();
  await page.evaluate(() => window.scrollTo(0, 0));
  await page.screenshot({
    path: "../artifacts/p20-workspace-desktop.png",
    fullPage: true,
  });
});

test("缺少本机 IP 时说明原因，临时重算远端饼图并恢复历史统计", async ({ page }) => {
  const capture = await seed(page, false, true);
  await page.goto("/node/local?tab=analysis");
  await page.getByRole("tab", { name: "协议分布与 Top N", exact: true }).click();
  const charts = page.locator(".insight-chart");
  await expect(charts.nth(1)).toContainText("未记录本机 IP");
  await expect(charts.nth(2)).toContainText("无法确定远端");
  await expect(charts.locator("canvas")).toHaveCount(1);
  const input = page.getByLabel("临时本机 IP", { exact: true });
  const calculate = page.getByRole("button", { name: "临时重算", exact: true });
  await input.fill("bad");
  await calculate.click();
  await expect(page.locator(".insight-addresses [role=alert]")).toContainText("无效的 IP");
  await input.fill("172.18.19.4");
  await calculate.click();
  await expect(charts.locator("canvas")).toHaveCount(3);
  await expect(page.getByRole("img", { name: "远端主机 Top N 饼图" })).toBeVisible();
  await expect(page.getByRole("img", { name: "远端端口 Top N 饼图" })).toBeVisible();
  await expect(charts.nth(2).locator(".chart-legend")).toContainText("TCP/443");
  await page.getByLabel("统计指标", { exact: true }).selectOption("packets");
  await expect(charts.nth(2).locator(".chart-legend")).toContainText("1,108 包");
  const download = page.waitForEvent("download");
  await page.getByRole("button", { name: "导出远端端口 Top N CSV" }).click();
  expect(readFileSync((await (await download).path())!, "utf8")).toContain("temporary_local_ips");
  await page.setViewportSize({ width: 390, height: 844 });
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBeTruthy();
  const mobilePng = page.waitForEvent("download");
  await page.getByRole("button", { name: "导出远端主机 Top N PNG" }).click();
  const png = readFileSync((await (await mobilePng).path())!);
  expect(png.readUInt32BE(16)).toBeGreaterThan(1500);
  await page.getByRole("button", { name: "恢复原统计", exact: true }).click();
  await expect(charts.locator("canvas")).toHaveCount(1);
  await expect(charts.nth(2)).toContainText("无法确定远端");
  const original = await page.request.get(`/api/v1/captures/${capture.id}/insights`);
  expect((await original.json()).remote_packet_count).toBe(0);
});

test("P2.0 饼图柱状图、图例、缩放平移、PNG CSV 和筛选错误状态", async ({
  page,
}) => {
  const errors: string[] = [],
    external: string[] = [];
  page.on("pageerror", (e) => errors.push(e.message));
  page.on("request", (request) => {
    const url = new URL(request.url());
    if (
      /^https?:$/.test(url.protocol) &&
      !["127.0.0.1", "localhost"].includes(url.hostname)
    )
      external.push(url.href);
  });
  const capture = await seed(page);
  await page.goto("/admin/analysis");
  await page
    .getByRole("tab", { name: "协议分布与 Top N", exact: true })
    .click();
  await expect(page.locator(".insight-summary")).toContainText("1,379 包");
  await expect(
    page.getByRole("img", { name: "互斥协议分布 饼图", exact: true }),
  ).toBeVisible();
  await expect(page.locator(".insight-chart canvas")).toHaveCount(3);
  const distribution = page.locator(".insight-chart").first();
  const unknown = distribution
    .locator(".chart-legend")
    .getByRole("button", { name: /^未知/ });
  await expect(unknown).toBeVisible();
  await unknown.focus();
  await unknown.press("Space");
  await expect(unknown).toHaveAttribute("aria-pressed", "false");
  await unknown.press("Space");
  const csvEvent = page.waitForEvent("download");
  await page
    .getByRole("button", { name: "导出互斥协议分布 CSV", exact: true })
    .click();
  const csv = await csvEvent;
  const csvText = readFileSync((await csv.path())!, "utf8");
  expect(csvText).toContain(capture.id);
  expect(csvText).toContain("UNKNOWN");
  const values = csvText
    .trim()
    .split(/\r?\n/)
    .slice(1)
    .map((line) => line.match(/,"(\d+)","(\d+)"$/)!);
  expect(values.reduce((sum, m) => sum + Number(m[1]), 0)).toBe(1379);
  expect(values.reduce((sum, m) => sum + Number(m[2]), 0)).toBe(597372);
  const pngEvent = page.waitForEvent("download");
  await page
    .getByRole("button", { name: "导出互斥协议分布 PNG", exact: true })
    .click();
  const png = await pngEvent;
  expect(
    readFileSync((await png.path())!)
      .subarray(0, 8)
      .toString("hex"),
  ).toBe("89504e470d0a1a0a");
  await page.evaluate(() => window.scrollTo(0, 0));
  await page.screenshot({
    path: "../artifacts/p20-insights-pie.png",
    fullPage: true,
  });
  await page.getByLabel("图表类型", { exact: true }).selectOption("bar");
  await expect(
    page.getByRole("img", { name: "互斥协议分布 柱状图", exact: true }),
  ).toBeVisible();
  await page
    .getByRole("button", { name: "放大互斥协议分布", exact: true })
    .click();
  await expect(distribution.locator(".chart-actions")).toContainText("125%");
  await page
    .getByRole("button", { name: "向左平移互斥协议分布", exact: true })
    .click();
  await expect(distribution.locator(".echart-canvas")).toHaveCSS(
    "transform",
    /.*-40.*/,
  );
  await page
    .getByRole("button", { name: "重置互斥协议分布", exact: true })
    .click();
  await page.getByLabel("Top N 数量", { exact: true }).selectOption("20");
  await expect(page.locator(".insight-summary")).toContainText("1,379 包");
  await page.getByLabel("统计指标", { exact: true }).selectOption("packets");
  await expect(page.locator(".insight-summary")).toContainText("1,379 包");
  await page.getByLabel("图表纵向滚动", { exact: true }).check();
  await page.evaluate(() => window.scrollTo(0, 0));
  await page.screenshot({
    path: "../artifacts/p20-insights-bar.png",
    fullPage: true,
  });
  await page.setViewportSize({ width: 390, height: 844 });
  expect(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= innerWidth,
    ),
  ).toBeTruthy();
  await page.screenshot({
    path: "../artifacts/p20-insights-mobile.png",
    fullPage: true,
  });
  await page.getByLabel("统计筛选协议", { exact: true }).fill("UDP");
  await page.getByRole("button", { name: "筛选统计", exact: true }).click();
  await expect(page.locator(".insights-workspace")).toContainText(
    "没有符合筛选条件的数据包",
  );
  let fail = true;
  await page.route(
    new RegExp(`/api/v1/captures/${capture.id}/insights\\?`),
    (route) => {
      if (!fail) return route.continue();
      fail = false;
      return route.fulfill({
        status: 503,
        contentType: "application/json",
        body: JSON.stringify({
          error: { code: "TEST_BUSY", message: "统计暂时不可用，请重试" },
        }),
      });
    },
  );
  await page.getByRole("button", { name: "清空统计筛选", exact: true }).click();
  await expect(
    page.locator('.insights-workspace [role="alert"]'),
  ).toContainText("统计暂时不可用");
  await page.getByRole("button", { name: "重试统计", exact: true }).click();
  await expect(page.locator(".insight-summary")).toContainText("1,379 包");
  expect(errors).toEqual([]);
  expect(external).toEqual([]);
});

test("P2.0 节点协议统计切换时忽略旧来源的迟到响应", async ({ page }) => {
  const configPath =
    process.env.P1_AGENT_CONFIG ||
    fileURLToPath(
      new URL("../../artifacts/p1-local-agents.json", import.meta.url),
    );
  test.skip(!existsSync(configPath), "需要两个本机 Agent");
  const config = JSON.parse(readFileSync(configPath, "utf8")).agents;
  const nodes = (await (await page.request.get("/api/v1/nodes")).json()).items;
  const a = nodes.find(
      (n: { base_url: string }) => n.base_url === config[0].url,
    ),
    b = nodes.find((n: { base_url: string }) => n.base_url === config[1].url);
  const captureB = (
    await (await page.request.get(`/api/v1/nodes/${b.node_id}/captures`)).json()
  ).items[0];
  await page.goto("/admin/analysis");
  await page.getByLabel("数据来源", { exact: true }).selectOption(a.node_id);
  await expect(page.locator(".metric-value").first()).toContainText("1,379");
  await page
    .getByRole("tab", { name: "协议分布与 Top N", exact: true })
    .click();
  await expect(page.locator(".insight-summary")).toContainText("1,379 包");
  await page.route(
    new RegExp(`/api/v1/nodes/${a.node_id}/captures/.*/insights\\?`),
    async (route) => {
      await new Promise((resolve) => setTimeout(resolve, 600));
      await route.continue().catch(() => {});
    },
  );
  await page.getByLabel("统计指标", { exact: true }).selectOption("packets");
  await page.getByLabel("数据来源", { exact: true }).selectOption(b.node_id);
  await expect(page.locator(".metric-value").first()).toContainText(
    captureB.total_packet_count.toLocaleString("zh-CN"),
  );
  await page
    .getByRole("tab", { name: "协议分布与 Top N", exact: true })
    .click();
  await expect(page.locator(".insight-summary")).toContainText(
    captureB.total_packet_count.toLocaleString("zh-CN") + " 包",
  );
  await page.waitForTimeout(700);
  await expect(page.getByLabel("数据来源", { exact: true })).toHaveValue(
    b.node_id,
  );
  await expect(page.locator(".insight-summary")).toContainText(
    captureB.total_packet_count.toLocaleString("zh-CN") + " 包",
  );
});

test("P2.0 节点批次清理、失败反馈及重试不影响其他数据", async ({ page }) => {
  const configPath =
    process.env.P1_AGENT_CONFIG ||
    fileURLToPath(
      new URL("../../artifacts/p1-local-agents.json", import.meta.url),
    );
  test.skip(!existsSync(configPath), "需要本机测试 Agent 配置");
  const agent = JSON.parse(readFileSync(configPath, "utf8")).agents[0];
  const listing = (await (await page.request.get("/api/v1/nodes")).json())
    .items;
  const node = listing.find(
    (item: { base_url: string }) => item.base_url === agent.url,
  );
  expect(node).toBeTruthy();
  const name = `p20-node-removal-${crypto.randomUUID()}.pcapng`;
  const auth = { Authorization: `Bearer ${agent.token}` };
  const imported = await page.request.post(`${agent.url}/api/v1/imports`, {
    headers: auth,
    multipart: {
      file: {
        name,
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
    },
  });
  expect(imported.status()).toBe(202);
  const job = await imported.json();
  await expect
    .poll(
      async () =>
        (
          await (
            await page.request.get(
              `${agent.url}/api/v1/imports/${job.import_id}`,
              { headers: auth },
            )
          ).json()
        ).status,
    )
    .toBe("completed");
  const done = await (
    await page.request.get(`${agent.url}/api/v1/imports/${job.import_id}`, {
      headers: auth,
    })
  ).json();
  const root = `/api/v1/nodes/${node.node_id}/captures/${done.capture_id}`;
  await page.goto("/admin/analysis");
  await page.getByRole("button", { name: "批次管理", exact: true }).click();
  await page.getByLabel("数据来源", { exact: true }).selectOption(node.node_id);
  const row = page.locator(".history-panel tbody tr").filter({ hasText: name });
  await row.getByRole("button", { name: "清理原包", exact: true }).click();
  await expect(page.getByRole("dialog")).toContainText(agent.name);
  let fail = true;
  await page.route("**" + root + "/raw", (route) => {
    if (!fail) return route.continue();
    fail = false;
    return route.fulfill({
      status: 503,
      contentType: "application/json",
      body: JSON.stringify({
        error: {
          code: "NODE_UNAVAILABLE",
          message: "测试节点连接暂时中断，请重试",
        },
      }),
    });
  });
  await page.getByRole("button", { name: "确认清理原包", exact: true }).click();
  await expect(page.getByRole("dialog")).toContainText("测试节点连接暂时中断");
  expect(
    (await (await page.request.get(root)).json()).raw_available,
  ).toBeTruthy();
  await page.getByRole("button", { name: "确认清理原包", exact: true }).click();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(row).toContainText("原包已清理");
  await row.getByRole("button", { name: "删除批次", exact: true }).click();
  await page.screenshot({
    path: "../artifacts/p20-node-removal-dialog.png",
    fullPage: true,
  });
  await page.getByRole("button", { name: "确认删除批次", exact: true }).click();
  await expect(row).toHaveCount(0);
  expect((await page.request.get(root)).status()).toBe(404);
  expect(
    (
      await (
        await page.request.get(`/api/v1/nodes/${node.node_id}/captures`)
      ).json()
    ).total,
  ).toBeGreaterThan(0);
});
