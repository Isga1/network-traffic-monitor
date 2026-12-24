import { expect, test, type Page } from "@playwright/test";
import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

async function seed(page: Page) {
  const name = `p201-${crypto.randomUUID()}.pcapng`;
  const response = await page.request.post("/api/v1/imports", {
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
  const done = await (
    await page.request.get(`/api/v1/imports/${job.import_id}`)
  ).json();
  return { id: done.capture_id as string, name };
}
async function openPackets(page: Page) {
  await page.getByRole("tab", { name: /数据包浏览/ }).click();
  await expect(page.locator(".hex-row").first()).toBeVisible();
  await expect(page.locator(".protocol-tree").first()).toBeVisible();
}
async function ready(page: Page) {
  const capture = await seed(page);
  await page.goto("/admin/analysis");
  await openPackets(page);
  return capture;
}
async function moveTo(page: Page, selector: string) {
  const target = page.locator(selector);
  await target.scrollIntoViewIfNeeded();
  const box = (await target.boundingBox())!;
  await page.mouse.move(
    box.x + Math.min(8, box.width / 2),
    box.y + box.height / 2,
  );
}
async function scrollState(page: Page) {
  return page.evaluate(() => ({
    window: [scrollX, scrollY],
    tree: [
      document.querySelector(".protocol-scroll")!.scrollLeft,
      document.querySelector(".protocol-scroll")!.scrollTop,
    ],
    hex: [
      document.querySelector(".hex-scroll")!.scrollLeft,
      document.querySelector(".hex-scroll")!.scrollTop,
    ],
    offset: document.querySelector(".hex-offset")!.textContent,
    opened: [...document.querySelectorAll(".protocol-scroll details")].map(
      (e) => (e as HTMLDetailsElement).open,
    ),
  }));
}

test("P2.0.1 IPv4 任意源地址字节和 TCP 端口自动定位，位字段默认选中并可快速切换", async ({
  page,
}) => {
  await ready(page);
  const sourceByte = page.getByRole("button", {
    name: "选择字节 26",
    exact: true,
  });
  await sourceByte.scrollIntoViewIfNeeded();
  const outerPosition = await page.evaluate(() => [scrollX, scrollY]);
  await sourceByte.click();
  expect(await page.evaluate(() => [scrollX, scrollY])).toEqual(outerPosition);
  for (const offset of [26, 27, 28, 29]) {
    await page
      .getByRole("button", { name: `选择字节 ${offset}`, exact: true })
      .click();
    await expect(page.locator(".selected-field code")).toHaveText("ip.src");
    await expect(page.locator(".hex-bytes .highlighted")).toHaveCount(4);
    await expect(page.locator(".hex-ascii .highlighted")).toHaveCount(4);
  }
  await page.screenshot({
    path: "../artifacts/p201-auto-selection.png",
    fullPage: false,
  });
  for (const offset of [34, 35]) {
    await page
      .getByRole("button", { name: `选择字节 ${offset}`, exact: true })
      .click();
    await expect(page.locator(".selected-field code")).toHaveText(
      "tcp.srcport",
    );
  }
  for (const offset of [36, 37]) {
    await page
      .getByRole("button", { name: `选择字节 ${offset}`, exact: true })
      .click();
    await expect(page.locator(".selected-field code")).toHaveText(
      "tcp.dstport",
    );
  }
  await page
    .getByRole("button", { name: "选择 ASCII 字节 27", exact: true })
    .click();
  await expect(page.locator(".selected-field code")).toHaveText("ip.src");
  await expect(page.locator(".selected-field")).toHaveAttribute(
    "data-selection-source",
    "ascii",
  );
  await page.getByRole("button", { name: "选择字节 20", exact: true }).click();
  await expect(page.locator(".selected-field code")).toContainText("ip.flags.");
  await expect(
    page.locator('.candidate-list [aria-pressed="true"]'),
  ).toHaveCount(1);
  await page
    .locator(".candidate-list")
    .getByRole("button", { name: /^ip.flags.df ·/ })
    .click();
  await expect(page.locator(".selected-field code")).toHaveText("ip.flags.df");
  await expect(page.locator(".selected-field")).toContainText("位索引");
});

test("P2.0.1 双向 Hover 预览与锁定独立，不请求、不展开、不翻页、不滚动", async ({
  page,
}) => {
  await ready(page);
  await page.getByRole("button", { name: "选择字节 26", exact: true }).click();
  const tcp = page.locator('summary[data-field-name="tcp"]');
  await tcp.evaluate(
    (e) => ((e.parentElement as HTMLDetailsElement).open = false),
  );
  const byte = page.getByRole("button", { name: "选择字节 34", exact: true });
  await byte.scrollIntoViewIfNeeded();
  await page.mouse.move(5, 5);
  let requests = 0;
  page.on("request", (r) => {
    if (/\/packets\/\d+(?:\/bytes)?$/.test(r.url())) requests++;
  });
  const before = await scrollState(page);
  const box = (await byte.boundingBox())!;
  await page.mouse.move(box.x + box.width / 2, box.y + box.height / 2);
  await expect(page.getByRole("tooltip")).toContainText("tcp.srcport");
  await expect(page.getByRole("tooltip")).toContainText("偏移 34");
  await expect(page.getByRole("tooltip")).toContainText("协议 tcp");
  await expect(page.locator(".hex-bytes .byte-preview")).toHaveCount(2);
  await expect(page.locator(".hex-ascii .byte-preview")).toHaveCount(2);
  await expect(page.locator(".hex-bytes .highlighted")).toHaveCount(4);
  await expect(page.locator(".selected-field code")).toHaveText("ip.src");
  expect(await scrollState(page)).toEqual(before);
  await expect(tcp.locator("..")).not.toHaveAttribute("open", "");
  await page.mouse.move(5, 5);
  await expect(page.getByRole("tooltip")).toHaveCount(0);
  await expect(page.locator(".byte-preview")).toHaveCount(0);
  await expect(page.locator(".protocol-scroll .field-preview")).toHaveCount(0);
  await expect(page.locator(".hex-bytes .highlighted")).toHaveCount(4);
  await page.getByRole("button", { name: "选择字节 35", exact: true }).click();
  await expect(tcp.locator("..")).toHaveAttribute("open", "");
  await expect(page.locator(".selected-field code")).toHaveText("tcp.srcport");
  await page.getByRole("button", { name: "选择字节 26", exact: true }).click();
  const dst = page.locator('.tree-leaf[title="ip.dst"]');
  await dst.scrollIntoViewIfNeeded();
  await page.mouse.move(5, 5);
  const treeBefore = await scrollState(page);
  const dstBox = (await dst.boundingBox())!;
  await page.mouse.move(dstBox.x + 10, dstBox.y + dstBox.height / 2);
  await expect(page.getByRole("tooltip")).toHaveAttribute(
    "data-source",
    "tree",
  );
  await expect(page.getByRole("tooltip")).toContainText("ip.dst");
  await expect(page.locator(".hex-bytes .byte-preview")).toHaveCount(4);
  await expect(page.locator(".hex-ascii .byte-preview")).toHaveCount(4);
  expect(await scrollState(page)).toEqual(treeBefore);
  await page.mouse.move(5, 5);
  await expect(page.locator(".hex-bytes .highlighted")).toHaveCount(4);
  await moveTo(page, '.hex-ascii [data-byte-offset="30"]');
  await expect(page.getByRole("tooltip")).toHaveAttribute(
    "data-source",
    "ascii",
  );
  await expect(page.getByRole("tooltip")).toContainText("ip.dst");
  await page.getByRole("button", { name: "选择字节 20", exact: true }).hover();
  await expect(page.getByRole("tooltip")).toContainText("同等精度");
  expect(requests).toBe(0);
  await page.screenshot({
    path: "../artifacts/p201-hover.png",
    fullPage: false,
  });
});

test("P2.0.1 Hex 相邻命中区域连续，字段下划线与单字节描边区分", async ({
  page,
}) => {
  await ready(page);
  const byte = (offset: number) =>
    page.locator(`.hex-bytes [data-byte-offset="${offset}"]`);
  await byte(26).click();
  await page.mouse.move(5, 5);
  const lockedBackground = await byte(26).evaluate(
    (element) => getComputedStyle(element).backgroundColor,
  );
  const normalBackground = await byte(30).evaluate(
    (element) => getComputedStyle(element).backgroundColor,
  );
  const underline = "rgb(215, 154, 50) 0px -2px 0px 0px inset";
  const outline = "rgb(206, 145, 49) 0px 0px 0px 1px inset";
  const outlineAndUnderline = `${outline}, ${underline}`;
  const previewBackground = "rgb(255, 240, 202)";
  await expect(byte(30)).toHaveCSS("background-color", normalBackground);
  await byte(30).hover();
  await expect(byte(30)).toHaveClass(/byte-preview/);
  await expect(byte(30)).toHaveCSS("background-color", previewBackground);
  await expect(byte(30)).toHaveCSS("box-shadow", outlineAndUnderline);
  await expect(byte(31)).toHaveCSS("box-shadow", underline);
  await byte(26).hover();
  await expect(byte(26)).toHaveClass(/byte-preview/);
  await expect(byte(26)).toHaveCSS("background-color", lockedBackground);
  await expect(byte(26)).toHaveCSS("box-shadow", outlineAndUnderline);
  await expect(byte(27)).toHaveCSS("box-shadow", underline);
  await expect(byte(27)).toHaveCSS("background-color", lockedBackground);
  const ascii = page.locator('.hex-ascii [data-byte-offset="26"]');
  await ascii.hover();
  await expect(ascii).toHaveCSS("box-shadow", outlineAndUnderline);
  await expect(byte(26)).toHaveCSS("box-shadow", underline);
  await expect(byte(26)).toHaveCSS("background-color", lockedBackground);

  // Check both a normal boundary and the eight-byte grouping boundary.
  for (const [left, right] of [[26, 27], [23, 24]] as const) {
    await byte(left).scrollIntoViewIfNeeded();
    const a = (await byte(left).boundingBox())!;
    const b = (await byte(right).boundingBox())!;
    expect(Math.abs(a.x + a.width - b.x)).toBeLessThan(1);
    await byte(left).hover();
    const y = a.y + a.height / 2;
    for (const x of [b.x - 1, b.x, b.x + 1]) {
      await page.mouse.move(x, y);
      await expect(page.getByRole("tooltip")).toBeVisible();
    }
  }
  await page.mouse.move(5, 5);
  await expect(page.getByRole("tooltip")).toHaveCount(0);
  await expect(byte(26)).toHaveCSS("background-color", lockedBackground);
});

test("P2.0.1 跨页反选保持 Hex 页码，Hover 长字段不跳到起点", async ({
  page,
}) => {
  await ready(page);
  await page.getByRole("button", { name: "下一页字节", exact: true }).click();
  await expect(page.locator(".hex-offset").first()).toHaveText("00000100");
  await page.getByRole("button", { name: "选择字节 300", exact: true }).click();
  await expect(page.locator(".selected-field code")).toHaveText("tls.app_data");
  await expect(page.locator(".hex-offset").first()).toHaveText("00000100");
  await expect(page.locator(".selected-field")).toHaveAttribute(
    "data-selection-source",
    "hex",
  );
  const appData = page.locator('.tree-leaf.selected[title="tls.app_data"]');
  await appData.scrollIntoViewIfNeeded();
  await page.mouse.move(5, 5);
  const before = await scrollState(page);
  const box = (await appData.boundingBox())!;
  await page.mouse.move(box.x + 10, box.y + Math.min(10, box.height / 2));
  await expect(page.getByRole("tooltip")).toContainText("tls.app_data");
  expect(await scrollState(page)).toEqual(before);
  await page.mouse.move(5, 5);
  await page
    .getByRole("button", { name: "选择 ASCII 字节 301", exact: true })
    .click();
  await expect(page.locator(".hex-offset").first()).toHaveText("00000100");
  await expect(page.locator(".selected-field")).toHaveAttribute(
    "data-selection-source",
    "ascii",
  );
  await appData.click();
  await expect(page.locator(".selected-field")).toHaveAttribute(
    "data-selection-source",
    "tree",
  );
  await expect(page.locator(".hex-offset").first()).toHaveText("00000000");
});

test("P2.0.1 无可靠匹配清除旧字段，只锁定目标字节", async ({ page }) => {
  const capture = await seed(page);
  const response = await page.request.get(
    `/api/v1/captures/${capture.id}/packets/1`,
  );
  const detail = await response.json();
  function find(nodes: any[]): any {
    for (const node of nodes) {
      if (node.name === "ip.src") return node;
      const child = find(node.children);
      if (child) return child;
    }
  }
  const source = find(detail.protocol_tree);
  detail.protocol_tree = [{ ...detail.protocol_tree[0], children: [source] }];
  await page.route(`**/api/v1/captures/${capture.id}/packets/1`, (r) =>
    r.fulfill({ json: detail }),
  );
  await page.goto("/admin/analysis");
  await openPackets(page);
  await page.getByRole("button", { name: "选择字节 26", exact: true }).click();
  await expect(page.locator(".selected-field code")).toHaveText("ip.src");
  await page.getByRole("button", { name: "选择字节 0", exact: true }).click();
  await expect(page.locator(".selected-field code")).toHaveCount(0);
  await expect(page.locator(".selected-field")).toContainText(
    "字节 0 未匹配可靠字段",
  );
  await expect(page.locator(".hex-bytes .highlighted")).toHaveCount(1);
  await expect(page.locator(".hex-bytes .highlighted")).toHaveAttribute(
    "data-byte-offset",
    "0",
  );
  await expect(page.locator(".hex-ascii .highlighted")).toHaveCount(1);
});

test("P2.0.1 切换包和批次清除锁定与预览，小屏 Tooltip 留在视口内", async ({
  page,
}) => {
  const a = await seed(page);
  await seed(page);
  await page.goto("/admin/analysis");
  await openPackets(page);
  await page.getByRole("button", { name: "选择字节 26", exact: true }).click();
  await page.getByRole("button", { name: "选择字节 27", exact: true }).hover();
  await expect(page.getByRole("tooltip")).toBeVisible();
  await page.getByRole("button", { name: "查看数据包 2", exact: true }).click();
  await expect(page.getByRole("heading", { name: /数据包 #2/ })).toBeVisible();
  await expect(page.locator(".hex-row").first()).toBeVisible();
  await expect(page.locator(".selected-field code")).toHaveCount(0);
  await expect(page.locator(".hex-bytes .highlighted")).toHaveCount(0);
  await expect(page.getByRole("tooltip")).toHaveCount(0);
  await page.getByRole("button", { name: "选择字节 26", exact: true }).click();
  await page.getByRole("button", { name: "批次管理", exact: true }).click();
  await page
    .locator(".history-panel tbody tr")
    .filter({ hasText: a.name })
    .getByRole("button", { name: "查看分析", exact: true })
    .click();
  await openPackets(page);
  await expect(page.locator(".selected-field code")).toHaveCount(0);
  await expect(page.locator(".hex-bytes .highlighted")).toHaveCount(0);
  await page.setViewportSize({ width: 390, height: 844 });
  await page.getByRole("button", { name: "选择字节 26", exact: true }).hover();
  const tooltip = page.getByRole("tooltip");
  await expect(tooltip).toBeVisible();
  const bounds = (await tooltip.boundingBox())!;
  expect(bounds.x).toBeGreaterThanOrEqual(0);
  expect(bounds.y).toBeGreaterThanOrEqual(0);
  expect(bounds.x + bounds.width).toBeLessThanOrEqual(390);
  expect(bounds.y + bounds.height).toBeLessThanOrEqual(844);
  expect(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= innerWidth,
    ),
  ).toBeTruthy();
  await page.screenshot({
    path: "../artifacts/p201-mobile-tooltip.png",
    fullPage: false,
  });
});

test("P2.0.1 切换节点清除选中与悬停状态", async ({ page }) => {
  const configPath =
    process.env.P1_AGENT_CONFIG ||
    fileURLToPath(
      new URL("../../artifacts/p1-local-agents.json", import.meta.url),
    );
  test.skip(!existsSync(configPath), "需要本机 Agent 配置");
  const configs = JSON.parse(readFileSync(configPath, "utf8")).agents;
  const nodes = (await (await page.request.get("/api/v1/nodes")).json()).items;
  const a = nodes.find(
      (n: { base_url: string }) => n.base_url === configs[0].url,
    ),
    b = nodes.find((n: { base_url: string }) => n.base_url === configs[1].url);
  await page.goto("/admin/analysis");
  await page.getByLabel("数据来源", { exact: true }).selectOption(a.node_id);
  await expect(page.locator(".metric-value").first()).toContainText("1,379");
  await openPackets(page);
  await page.getByRole("button", { name: "选择字节 26", exact: true }).click();
  await expect(page.locator(".selected-field code")).toHaveText("ip.src");
  await page.getByRole("button", { name: "选择字节 27", exact: true }).hover();
  await expect(page.getByRole("tooltip")).toBeVisible();
  await page.getByLabel("数据来源", { exact: true }).selectOption(b.node_id);
  await openPackets(page);
  await expect(page.locator(".selected-field code")).toHaveCount(0);
  await expect(page.locator(".hex-bytes .highlighted")).toHaveCount(0);
  await expect(page.getByRole("tooltip")).toHaveCount(0);
});
