import { expect, test, type Page } from "@playwright/test";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

async function seedCapture(page: Page) {
  const response = await page.request.post("/api/v1/imports", {
    multipart: {
      file: {
        name: "tcp-baseline.pcapng",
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
      source_label: "二期浏览器验收",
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
  return completed.capture_id as string;
}

test("包列表、协议树、真实字节、字段定位、筛选与会话联动", async ({ page }) => {
  const failures: string[] = [];
  page.on("pageerror", (error) => failures.push(error.message));
  const id = await seedCapture(page);
  const busyResponses = new Set<string>();
  await page.route(
    /\/api\/v1\/captures\/[^/]+\/packets\/1(?:\/bytes)?$/,
    (route) => {
      const url = route.request().url();
      if (busyResponses.has(url)) return route.continue();
      busyResponses.add(url);
      return route.fulfill({
        status: 503,
        contentType: "application/json",
        body: JSON.stringify({
          error: {
            code: "PACKET_QUERY_BUSY",
            message: "包详情查询繁忙，请稍后重试",
          },
        }),
      });
    },
  );
  await page.goto("/admin/analysis");
  await expect(page.locator(".metric-value").first()).toContainText("1,379");
  await page.getByRole("tab", { name: /数据包浏览/ }).click();
  await expect(page.locator(".packet-table tbody tr")).toHaveCount(20);
  await expect(page.locator(".packets-panel .count-pill")).toHaveText("1,379");
  await expect(page.locator(".protocol-tree").first()).toBeVisible({
    timeout: 15000,
  });
  await expect(page.locator(".hex-row").first()).toBeVisible();
  await expect(page.locator(".hex-bytes").first()).toContainText("ee");
  await page.locator('.tree-leaf[title="ip.src"]').click();
  await expect(page.locator(".selected-field")).toContainText("偏移 26");
  await expect(page.locator(".hex-bytes .highlighted")).toHaveCount(4);
  expect(
    await page.locator(".hex-bytes .highlighted").allTextContents(),
  ).toEqual(["ac", "12", "13", "04"]);
  await page.getByRole("button", { name: "下一页字节" }).click();
  await expect(page.locator(".hex-offset").first()).toHaveText("00000100");
  await page.locator('.tree-leaf[title="ip.src"]').click();
  await expect(page.locator(".hex-offset").first()).toHaveText("00000000");
  await page.getByRole("button", { name: "查看数据包 2", exact: true }).click();
  await page.getByRole("button", { name: "查看数据包 3", exact: true }).click();
  await expect(page.getByRole("heading", { name: /数据包 #3/ })).toBeVisible();
  await expect(page.locator(".protocol-tree").first()).toBeVisible({
    timeout: 15000,
  });
  await page.getByRole("button", { name: "下一页数据包" }).click();
  await expect(page.locator(".packet-number").first()).toHaveText("21");
  await page.getByRole("button", { name: "上一页数据包" }).click();
  await expect(page.locator(".packet-number").first()).toHaveText("1");
  await page.getByLabel("包筛选协议", { exact: true }).fill("UDP");
  await page.getByRole("button", { name: "筛选数据包", exact: true }).click();
  await expect(page.locator(".packets-panel .empty")).toContainText(
    "没有符合条件",
  );
  await expect(page.locator(".packet-inspector")).toHaveCount(0);
  await page.getByRole("button", { name: "清空筛选" }).click();
  await expect(page.locator(".packet-table tbody tr")).toHaveCount(20);
  await page.getByLabel("包筛选协议", { exact: true }).fill("TLS");
  await page.getByRole("button", { name: "筛选数据包", exact: true }).click();
  await expect(page.locator(".packet-table tbody tr").first()).toContainText(
    "TLS",
  );
  await page.getByRole("tab", { name: "流量概览" }).click();
  const flow = (
    await (
      await page.request.get(`/api/v1/captures/${id}/flows?limit=1`)
    ).json()
  ).items[0];
  await page
    .getByRole("button", {
      name: `查看会话 ${flow.flow_id} 的数据包`,
      exact: true,
    })
    .click();
  await expect(page.getByLabel("包筛选会话 ID")).toHaveValue(
    String(flow.flow_id),
  );
  await expect(page.locator(".packets-panel .count-pill")).toHaveText(
    String(flow.packet_count),
  );
  await page.getByRole("button", { name: "清空筛选" }).click();
  await expect(page.locator(".packets-panel .count-pill")).toHaveText("1,379");
  await expect(page.locator(".protocol-tree").first()).toBeVisible({
    timeout: 15000,
  });
  await expect(page.locator(".hex-row").first()).toBeVisible();
  await page.screenshot({
    path: "../artifacts/packets-desktop.png",
    fullPage: true,
  });
  await page.setViewportSize({ width: 390, height: 844 });
  expect(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= innerWidth,
    ),
  ).toBeTruthy();
  await page.screenshot({
    path: "../artifacts/packets-mobile.png",
    fullPage: true,
  });
  expect(failures).toEqual([]);
  expect(busyResponses.size).toBe(2);
});

test("原包过期时说明包查询不可用并保留汇总入口", async ({ page }) => {
  await seedCapture(page);
  await page.goto("/admin/analysis");
  await expect(page.locator(".metric-value").first()).toContainText("1,379");
  await page.route(/\/api\/v1\/captures\/[^/]+\/packets\?/, (route) =>
    route.fulfill({
      status: 410,
      contentType: "application/json",
      body: JSON.stringify({
        error: {
          code: "RAW_CAPTURE_EXPIRED",
          message: "原始抓包已清理，流与曲线汇总仍可查询",
        },
      }),
    }),
  );
  await page.getByRole("tab", { name: /数据包浏览/ }).click();
  await expect(page.locator(".packet-state")).toContainText("原始抓包已不可用");
  await expect(page.locator(".packet-state")).toContainText(
    "流与曲线汇总仍可查询",
  );
  await page.getByRole("tab", { name: "流量概览" }).click();
  await expect(page.locator(".traffic-chart")).toBeVisible();
  await expect(page.locator(".flow-table tbody tr")).toHaveCount(10);
});
