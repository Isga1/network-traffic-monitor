import { expect, test } from "@playwright/test";

test("Cloudflare 验证提示保留手动重试入口", async ({ page }) => {
  await page.route("**/api/v1/auth/status", (route) => route.fulfill({
    status: 403,
    headers: { "content-type": "text/html", "cf-mitigated": "challenge", "cf-ray": "aabbccddeeff1234-SJC" },
    body: "<html>Challenge</html>",
  }), { times: 1 });
  await page.goto("/");
  await expect(page.getByRole("alert")).toContainText("CF-Ray aabbccddeeff1234-SJC");
  await expect(page.getByRole("link", { name: "打开面板首页进行验证" })).toHaveAttribute("href", "/");
  await page.getByRole("button", { name: "重新连接" }).click();
  await expect(page.getByRole("link", { name: "查看本地分析节点详情" })).toBeVisible();
});
