import { expect, test } from "@playwright/test";
import type { RequestDetail, SiteDetail } from "../src/api/types.ts";
import { scoreExample } from "./helpers/authorization-report.ts";
import { requestDetails, siteEmr } from "./helpers/fixtures.ts";
import {
  callsTo,
  expectDialogNoAxeViolations,
  impactWith,
  untilModalSettled,
} from "./helpers/sites-flow.ts";
import { IDS, useFixtures } from "./helpers/trace.ts";

const site: SiteDetail = {
  ...siteEmr,
  spec: {
    ...siteEmr.spec,
    entries: ["GET /", "POST /login"],
    bypass: ["/favicon.ico"],
    objects: {
      classes: [{ id: "order", name: "订单" }],
      slots: [
        { key: "PATCH /orders/{id} path[1]", class: "order", source: "rule" },
        { key: "GET /mine data[].id", class: "order", source: "rule", tier: "self" },
        { key: "GET /recent [].id", class: "order", source: "admin" },
        { key: "GET /shared data.id", class: "order", source: "rule", tier: "public" },
      ],
      functions: [{ key: "POST /export", source: "admin", tier: "admin" }],
    },
  },
};

test("offline report groups, intervals and gates remain local to the dialog", async ({ page }) => {
  await useFixtures(page);
  await page.goto("/");
  const open = page.getByRole("button", { name: /导入授权评分报告/ });
  await open.click();
  await untilModalSettled(page, "授权评分报告");
  const dialog = page.getByRole("dialog", { name: "授权评分报告" });
  const file = dialog.getByLabel("选择评分报告");
  const writes: string[] = [];
  page.on("request", (request) => {
    if (request.method() !== "GET") writes.push(request.method());
  });
  const load = (body: unknown) =>
    file.setInputFiles({
      name: "report.json",
      mimeType: "application/json",
      buffer: Buffer.from(JSON.stringify(body)),
    });
  await load(scoreExample());
  await expect(dialog).toContainText("合成样本 · 2 个独立样本");
  await expect(dialog).toContainText("报告门禁未通过");
  const table = dialog.getByRole("table", { name: "授权评分" });
  await expect(table).toContainText("20.655% – 100.000%");
  await dialog.getByRole("combobox", { name: "评分分组" }).selectOption("风险 · high");
  await expect(table.getByRole("row", { name: /正常误拦率/ })).toContainText("0 / 0");
  await dialog.getByText(/样本与类别覆盖/).click();
  await expect(dialog.getByRole("table", { name: "类别覆盖" })).toContainText("对象读取");
  await expectDialogNoAxeViolations(page);
  await load({ mode: "other" });
  await expect(dialog.getByRole("alert")).toContainText("文件格式或指标有误");
  await expect(table).toHaveCount(0);
  await page.keyboard.press("Escape");
  await open.click();
  await expect(dialog.getByRole("alert")).toHaveCount(0);
  expect(writes).toEqual([]);
});

test("method migration needs confirmation, preserves bypass and saves reviewed rules through YAML", async ({
  page,
}) => {
  await useFixtures(page, { overrides: { "POST /api/sites/emr/preview": impactWith([]) } });
  await page.goto("/sites/emr?tab=config&group=entries");
  const open = page.getByRole("button", { name: /查看方法入口迁移建议/ });
  await open.click();
  const dialog = page.getByRole("dialog", { name: "核对方法入口迁移建议" });
  await untilModalSettled(page, "核对方法入口迁移建议");
  await expect(dialog).toContainText("/static/*");
  await expectDialogNoAxeViolations(page);
  await dialog.getByText("取消", { exact: true }).click();
  await expect(dialog).toBeHidden();
  await expect(page.getByRole("region", { name: "未保存的改动" })).toHaveCount(0);
  await open.click();
  await untilModalSettled(page, "核对方法入口迁移建议");
  const proposal = dialog.getByRole("textbox");
  await expect(proposal).toHaveValue("POST /login\nGET /api/home\nGET /api/patients");
  await proposal.fill("POST /login\n/share/*");
  await expect(dialog.getByText("确认并写入草稿")).toBeDisabled();
  await proposal.fill("POST /login\nGET /\nGET /share/{id}");
  await dialog.getByText("确认并写入草稿").click();
  await page.getByLabel("规则测试").fill("GET /share/42");
  await expect(page.getByText(/命中入口 GET \/share/)).toBeVisible();
  const nav = page.getByRole("navigation", { name: "配置分组" });
  await nav.getByText("绕过").click();
  await expect(page.getByText(/方法入口仅支持精确静态文件/)).toBeVisible();
  await page.getByRole("button", { name: "删除 /static/*" }).click();
  await nav.getByText("授权规则").click();
  await page.getByRole("button", { name: /添加授权规则/ }).click();
  const rule = page.getByRole("region", { name: "授权规则 1" });
  await rule.getByLabel("方法和路径").fill("GET /share/42");
  await expect(rule).toContainText("与同方法的公开入口重叠");
  await rule.getByLabel("方法和路径").fill("PATCH /orders/{id}");
  await rule.getByLabel("操作").selectOption("update");
  await rule.getByLabel("所需角色").fill("editor");
  await rule.getByLabel("租户位置").fill("query.org");
  await rule.getByLabel("对象位置").fill("path[1]");
  await expect(rule).toContainText("一起填写");
  await rule.getByLabel("可信响应来源").fill("GET /mine data[].id");
  await rule.getByLabel("允许写入字段").fill("name\nprice");
  await rule.getByLabel("禁止响应字段").fill("data.email");
  await page.getByText("YAML", { exact: true }).click();
  await expect(page.getByRole("textbox", { name: "站点配置，YAML 或 JSON" })).toContainText(
    "authorization:",
  );
  await page.getByText("表单", { exact: true }).click();
  await expect(rule.getByLabel("所需角色")).toHaveValue("editor");
  await page.getByRole("button", { name: /预估影响并保存/ }).click();
  const save = page.getByRole("dialog", { name: "保存 emr 的配置" });
  await expect(save).toContainText("新增授权规则 PATCH /orders/{id} · 修改");
  await expect(save).toContainText("历史记录无法重放授权依据");
  await save.getByRole("button", { name: "保存为 v14" }).click();
  await expect(save).toBeHidden();
  expect(callsTo(page, "PUT", "/api/sites/emr").map((call) => call.body)).toMatchObject([
    {
      expected_version: 13,
      spec: {
        entries: ["POST /login", "GET /", "GET /share/{id}"],
        bypass: ["/favicon.ico"],
        authorization: {
          rules: [
            {
              key: "PATCH /orders/{id}",
              action: "update",
              role: "editor",
              tenant: "query.org",
              object: "path[1]",
              sources: ["GET /mine data[].id"],
              write_fields: ["name", "price"],
              deny_response_fields: ["data.email"],
            },
          ],
        },
      },
    },
  ]);
});

test("object and function candidates only enter a draft after confirmation", async ({ page }) => {
  await useFixtures(page, { overrides: { "GET /api/sites/emr": site } });
  await page.goto("/sites/emr?tab=config&group=authorization");
  const open = page.getByRole("button", { name: /从对象表选择/ });
  const dialog = page.getByRole("dialog");
  await open.click();
  await untilModalSettled(page, "从对象表选择授权规则");
  await dialog.getByLabel("候选接口或请求位置").selectOption("POST /export");
  await expect(dialog).toContainText("建议角色为 admin");
  await expect(dialog.getByRole("button", { name: "确认并写入草稿" })).toBeDisabled();
  await dialog.getByLabel("业务操作").selectOption("export");
  await dialog.getByRole("button", { name: /取.*消/ }).click();
  await expect(page.getByRole("region", { name: "未保存的改动" })).toHaveCount(0);
  await open.click();
  await untilModalSettled(page, "从对象表选择授权规则");
  await dialog.getByLabel("候选接口或请求位置").selectOption("PATCH /orders/{id} path[1]");
  await dialog.getByLabel("业务操作").selectOption("update");
  await expect(dialog.getByRole("checkbox", { checked: true })).toHaveCount(0);
  await expect(dialog).not.toContainText("GET /shared");
  await dialog.getByRole("checkbox", { name: /GET \/mine/ }).check();
  await dialog.getByRole("button", { name: "确认并写入草稿" }).click();
  const rule = page.getByRole("region", { name: "授权规则 1" });
  await expect(rule.getByLabel("对象位置")).toHaveValue("path[1]");
  await expect(rule.getByLabel("可信响应来源")).toHaveValue("GET /mine data[].id");
  await rule.getByRole("button", { name: /选择同类响应来源/ }).click();
  await untilModalSettled(page, "核对可信响应来源");
  await dialog.getByRole("checkbox", { name: /GET \/recent/ }).check();
  await dialog.getByRole("button", { name: "确认并写入草稿" }).click();
  await expect(rule.getByLabel("可信响应来源")).toHaveValue(
    "GET /mine data[].id\nGET /recent [].id",
  );
  expect(callsTo(page, "PUT", "/api/sites/emr")).toHaveLength(0);
  await rule.getByText("删除授权规则").click();
  await expect(page.getByRole("region", { name: "未保存的改动" })).toHaveCount(0);
});

test("site samples filter by authorization reason and trace a response refusal", async ({
  page,
}) => {
  const sample = requestDetails.find((detail) => detail.summary.request_id === IDS.search);
  if (!sample) throw new Error("missing search fixture");
  const detail: RequestDetail = {
    ...sample,
    summary: {
      ...sample.summary,
      decision_path: "authorization_denied",
      authorization_reason: "response_denied",
      total_ms: 135,
      outcome: "blocked",
      status: 403,
      jev: null,
    },
    trace: {
      v: 1,
      authorization: {
        rule: "POST /api/patients/search",
        action: "read",
        reason: "response_denied",
        response: "denied",
        high_risk: true,
        flow: "lookup",
        source: "GET /mine data[].id",
      },
    },
    jev: null,
  };
  const rows = [
    detail.summary,
    {
      ...sample.summary,
      request_id: IDS.basket,
      decision_path: "jev_allow",
      authorization_reason: "matched",
      total_ms: 300,
      outcome: "allowed",
    },
  ];
  await useFixtures(page, {
    overrides: {
      "GET /api/sites/emr": site,
      "GET /api/requests": { rows, next_cursor: "more" },
      [`GET /api/requests/${IDS.search}`]: detail,
    },
  });
  await page.goto("/sites/emr");
  await expect(page.getByText(/样本已截断/)).toBeVisible();
  await page.getByLabel("授权原因").selectOption("response_denied");
  await expect(page.getByText("135 ms", { exact: true })).toBeVisible();
  await page.getByRole("link", { name: "追溯同一原因的请求" }).click();
  await expect(page.getByRole("table", { name: "请求列表" })).toContainText("响应未通过授权检查");
  await expect(page.getByRole("table", { name: "请求列表" })).not.toContainText("授权条件已满足");
  await expect(page.getByText(/服务端返回了其他授权原因/)).toBeVisible();
  await expect(page.getByRole("button", { name: /^导\s*出$/ })).toBeDisabled();
  for (const path of ["/api/requests", "/api/requests/counts"])
    expect(
      callsTo(page, "GET", path).some((call) =>
        call.query.includes("authorization_reason=response_denied"),
      ),
    ).toBe(true);
  await page.getByRole("table", { name: "请求列表" }).getByText("授权拒绝").click();
  await expect(page.getByRole("complementary", { name: "预览" })).toContainText(
    "响应含有禁止返回的字段",
  );
  await page.getByRole("button", { name: /打开详情/ }).click();
  await expect(page.getByRole("region", { name: "请求概要" })).toContainText("请求已到达源站");
  await expect(page.getByRole("list", { name: "判定步骤" })).toContainText(
    /站点授权.*高风险.*response_denied.*GET \/mine data\[\].id.*lookup.*拦截源站响应/,
  );
  await expect(page.getByRole("link", { name: "查看站点授权规则" })).toHaveAttribute(
    "href",
    /group=authorization/,
  );
});
