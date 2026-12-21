import { expect, test } from "@playwright/test";
import type { BusinessAiStats, RequestDetail, TraceBusinessAi } from "../src/api/types.ts";
import { expectNoAxeViolations, setTheme } from "./helpers/axe.ts";
import { requestDetails, requestList, summary } from "./helpers/fixtures.ts";
import { servedRequests } from "./helpers/mock-api.ts";
import { IDS, useFixtures } from "./helpers/trace.ts";

const queued: TraceBusinessAi = {
  version: 1,
  mode: "async",
  status: "queued",
  action: "edit",
  hook: "conflict",
  targets: [
    {
      object: "0123456789abcdef",
      source: IDS.basketSource,
      origin: "allow",
      page: "disabled",
      conflict: true,
    },
  ],
  targets_omitted: 0,
  attempts: 0,
  batches: 1,
  partial: false,
  reason_source: "gateway",
  policy: "gateway_deny",
  references_supported: false,
  references_complete: false,
};

function decision(audit: TraceBusinessAi): RequestDetail {
  const sample = requestDetails.find((item) => item.summary.request_id === IDS.basket);
  if (!sample) throw new Error("missing detail fixture");
  return {
    ...sample,
    jev: null,
    trace: { v: 1, business_ai: audit },
    summary: {
      ...sample.summary,
      status: 403,
      outcome: "blocked",
      decision_path: "authorization_denied",
      business_ai_mode: audit.mode,
      business_ai_status: audit.status,
      jev: null,
    },
  };
}

for (const theme of ["light", "dark"] as const) {
  test(`business audit keeps the refusal when the analysis arrives (${theme})`, async ({
    page,
  }) => {
    await setTheme(page, theme);
    await useFixtures(page);
    let finished = false;
    await page.route(`**/api/requests/${IDS.basket}`, (route) =>
      route.fulfill({
        json: decision(
          finished
            ? {
                ...queued,
                status: "completed",
                model: "allow",
                attempts: 2,
                started_batches: 1,
                finished_batches: 1,
                reason: "origin_allow",
                references_supported: true,
                references_complete: true,
                queue_ms: 0,
                model_ms: 15,
              }
            : queued,
        ),
      }),
    );
    await page.goto(`/requests/${IDS.basket}`);
    const audit = page.locator(".rd-audit");
    await expect(audit).toContainText("排队中");
    await expect(audit).not.toContainText("重试");
    await expect(audit).toContainText("不可用 · 冲突");
    await expect(audit.getByRole("link")).toHaveAttribute("href", new RegExp(IDS.basketSource));
    finished = true;
    await expect(audit).toContainText("引用核对完整");
    await expect(audit).toContainText("2 次尝试 · 重试 1 次");
    await expect(audit).toContainText("计划 1 批 · 已发起 1 批 · 已解析回答 1 批 · 未发送 0 批");
    await expect(audit).toContainText("网关在转发前拦截请求");
    await expect(audit).toContainText("队列 0 ms · 模型 15 ms");
    await expectNoAxeViolations(page);
    await page.getByRole("tab", { name: "Jev 事后分析" }).click();
    await expect(page.getByRole("tabpanel")).toContainText("源站允许");
    await expect(page.getByRole("tabpanel")).toContainText("网关决定保持原样");
  });
}

test("the preview updates the list's pending status without polling other rows", async ({
  page,
}) => {
  const pending = decision(queued);
  const other = { ...pending.summary, request_id: IDS.search, id: pending.summary.id + 1 };
  await useFixtures(page, {
    overrides: {
      "/api/requests": { ...requestList, rows: [pending.summary, other], next_cursor: null },
      [`/api/requests/${IDS.basket}`]: decision({
        ...queued,
        status: "completed",
        model: "allow",
        attempts: 1,
      }),
    },
  });
  await page.goto("/requests");
  const row = page.locator(`#row-${IDS.basket}`);
  await expect(row).toContainText("事后分析 · 排队中");
  await row.getByText("授权拒绝").click();
  await expect(page.getByRole("complementary", { name: "预览" })).toContainText("模型回答允许");
  await expect(row).toContainText("事后分析 · 已完成");
  await expect(row).toContainText("拦截");
  await page.keyboard.press("Escape");
  await expect(row).toContainText("事后分析 · 已完成");
  await expect(page.locator(`#row-${IDS.search}`)).toContainText("事后分析 · 排队中");
  expect(servedRequests(page).some((call) => call.path === `/api/requests/${IDS.search}`)).toBe(
    false,
  );
});

test("a 503 before admission shows the queue failure and zero attempts throughout", async ({
  page,
}) => {
  const rejected = decision({
    ...queued,
    mode: "sync",
    status: "dropped",
    action: "unknown",
    hook: "missing",
    targets: [],
    partial: true,
    batches: 0,
    policy: "limited",
    failure: "JEV_QUEUE_TIMEOUT",
  });
  rejected.summary.status = 503;
  rejected.summary.decision_path = "jev_unavailable";
  rejected.trace.refused = "judging_unavailable";
  rejected.trace.timing = { queue_us: 1000100, judge_ms: 0, origin_ms: null, total_ms: 1001 };
  await useFixtures(page, {
    overrides: {
      "/api/requests": { ...requestList, rows: [rejected.summary], next_cursor: null },
      [`/api/requests/${IDS.basket}`]: rejected,
    },
  });
  await page.goto("/requests");
  const row = page.locator(`#row-${IDS.basket}`);
  await expect(row).toContainText("判定不可用");
  await expect(row).toContainText("同步判定 · 已丢弃");
  await row.getByText("判定不可用").click();
  const peek = page.getByRole("complementary", { name: "预览" });
  await expect(peek).toContainText("判定排队超时，网关返回 503，未转发请求");
  await peek.getByRole("button", { name: /打开详情/ }).click();
  const audit = page.locator(".rd-audit");
  await expect(audit).toContainText("0 次尝试");
  await expect(audit).toContainText("计划 0 批");
  await expect(audit).toContainText("判定队列不可用时拒绝");
  await expect(audit).toContainText("模型输入或分批覆盖不完整");
  await expect(page.getByRole("list", { name: "判定步骤" })).toContainText(
    "判定排队超时，未发起模型调用",
  );
  await expectNoAxeViolations(page);
  await page.getByRole("tab", { name: /Jev.*未调用/ }).click();
  await expect(page.getByRole("tabpanel")).toContainText("判定排队超时");
});

test("a 413 retains its refusal when the incomplete analysis finishes", async ({ page }) => {
  const refused = decision({
    ...queued,
    status: "completed",
    action: "unknown",
    hook: "missing",
    targets: [],
    attempts: 1,
    partial: true,
    policy: "body_not_inspectable",
    model: "unknown",
    reason: "incomplete",
  });
  refused.summary.status = 413;
  refused.summary.decision_path = "body_not_inspectable";
  refused.trace.refused = "body_not_inspectable";
  refused.trace.body_over_limit = true;
  await useFixtures(page, { overrides: { [`/api/requests/${IDS.basket}`]: refused } });
  await page.goto(`/requests/${IDS.basket}`);
  const audit = page.locator(".rd-audit");
  await expect(audit).toContainText("请求体超限，网关返回 413，未转发请求");
  await expect(audit).toContainText("无法判断（UNKNOWN）");
  await expect(audit).toContainText("计划 1 批 · 分批进度未记录");
  await expect(audit).not.toContainText("已解析回答");
  await expect(audit).toContainText("模型输入或分批覆盖不完整");
  await expect(page.getByRole("tab", { name: "Jev 事后分析" })).toBeVisible();
  await expect(page.getByRole("list", { name: "判定步骤" })).toContainText("事后分析");
});

test("business overview separates the analysis denominator from gateway outcomes", async ({
  page,
}) => {
  const stats: BusinessAiStats = {
    requests: 10,
    static_requests: 2,
    attempted: 9,
    unsent: 1,
    completed: 8,
    pre_decision_completed: 7,
    conclusive: 7,
    pre_decision: 6,
    late: 1,
    unknown: 1,
    partial: 0,
    failed: 1,
    dropped: 1,
    queued: 0,
    started: 0,
    allowed: 4,
    blocked: 4,
    would_block: 1,
    unjudged: 1,
  };
  await useFixtures(page, {
    overrides: { "/api/stats/summary": { ...summary, business_ai: stats } },
  });
  await page.goto("/");
  const coverage = page.locator(".ov-coverage");
  await expect(coverage).toContainText("90%");
  await expect(coverage).toContainText("60%");
  await expect(coverage).toContainText("事后收到回答 1");
  await expect(coverage).toContainText("例外放行 1");
  await expectNoAxeViolations(page);
});
