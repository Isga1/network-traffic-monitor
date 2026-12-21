import { test, expect } from "@playwright/test";

for (const idle of [false, true])
  test(`持续曲线${idle ? "全空闲区间连续补零" : "区分缺口、待解析与过期，不连线"}`, async ({
    page,
  }) => {
    const job = crypto.randomUUID();
    const errors: string[] = [];
    page.on("pageerror", (e) => errors.push(e.message));
    const current = () => Math.floor(Date.now() / 3600000) * 3600000;
    const summary = {
      capture_id: job,
      import_id: job,
      analysis_kind: "monitor",
      monitor_status: "running",
      filename: "Idle coverage",
      source_type: "monitor_session",
      source_label: "Regression",
      local_ips: ["127.0.0.1"],
      file_size: 0,
      raw_available: true,
      packet_index_status: "ready",
      status: "completed",
      created_at: new Date(current() - 10000).toISOString(),
      start_time: new Date(current() - 10000).toISOString(),
      end_time: new Date(current()).toISOString(),
      total_packet_count: idle ? 0 : 1,
      total_byte_count: idle ? 0 : 75,
      analyzed_packet_count: idle ? 0 : 1,
      analyzed_byte_count: idle ? 0 : 75,
      skipped_packet_count: 0,
      flow_count: 0,
      alert_count: 0,
      traffic_resolutions: [1, 60, 3600],
    };
    await page.route(/\/api\/v1\/captures\?/, (r) =>
      r.fulfill({ json: { items: [summary], total: 1, limit: 10, offset: 0 } }),
    );
    let last: URL | undefined;
    await page.route("**/api/v1/analysis/monitors/**", (r) => {
      const url = new URL(r.request().url()),
        suffix = url.pathname.split(job)[1];
      if (suffix === "/flows")
        return r.fulfill({
          json: { items: [], total: 0, limit: 10, offset: 0 },
        });
      if (suffix === "/traffic") {
        last = url;
        const grain = Number(url.searchParams.get("interval_seconds") || 1);
        const states = idle
          ? Array(300).fill("zero")
          : [
              "observed",
              "zero",
              "zero",
              "gap",
              "zero",
              "zero",
              "pending",
              "expired",
            ];
        const items = states.map((state: string, i: number) => {
          const valid = ["observed", "zero"].includes(state),
            count =
              state === "observed" && !url.searchParams.get("direction")
                ? 1
                : 0;
          return {
            bucket_start: new Date(
              current() + (i - states.length) * grain * 1000,
            ).toISOString(),
            packet_count: valid ? count : null,
            byte_count: valid ? count * 75 : null,
            state,
            connect_prev:
              i > 0 && valid && ["observed", "zero"].includes(states[i - 1]),
          };
        });
        return r.fulfill({
          json: {
            items,
            total: items.length,
            limit: 3600,
            offset: 0,
            interval_seconds: grain,
          },
        });
      }
      return r.fulfill({ json: summary });
    });
    await page.goto("/admin/analysis");
    const series = page.locator(".traffic-series");
    await expect(page.locator(".traffic-chart svg")).toBeVisible();
    await expect(series).toHaveAttribute("d", /^M/);
    await expect
      .poll(
        async () =>
          ((await series.getAttribute("d")) || "").match(/M/g)?.length,
      )
      .toBe(idle ? 1 : 2);
    const path = (await series.getAttribute("d"))!;
    expect(path).not.toContain("NaN");
    expect((path.match(/L/g) || []).length).toBe(idle ? 299 : 3);
    await expect(page.locator(".observed-point")).toHaveCount(0);
    await expect(page.getByLabel("时间桶状态")).toContainText("已确认零流量");
    if (!idle) {
      const svg = page.locator(".traffic-chart svg");
      await svg.focus();
      for (let i = 0; i < 3; i++) await svg.press("ArrowRight");
      await expect(page.locator(".chart-tooltip")).toContainText("采集中断");
      await expect(page.locator(".chart-tooltip")).toContainText(
        "完整统计不可用",
      );
      await svg.press("ArrowRight");
      await expect(page.locator(".chart-tooltip")).toContainText(
        "已确认零流量",
      );
      await expect(page.locator(".chart-tooltip")).toContainText("0 包");
      await page.getByLabel("历史曲线粒度", { exact: true }).selectOption("60");
      await page
        .getByLabel("曲线包方向", { exact: true })
        .selectOption("inbound");
      await expect
        .poll(() => last?.searchParams.get("direction"))
        .toBe("inbound");
      expect(last?.searchParams.get("interval_seconds")).toBe("60");
      await expect
        .poll(
          async () =>
            ((await series.getAttribute("d")) || "").match(/M/g)?.length,
        )
        .toBe(2);
    }
    expect(errors).toEqual([]);
  });
