import { expect, test } from "@playwright/test";
import type { RequestDetail, TraceAction } from "../src/api/types.ts";
import { newVisitorActions } from "../src/lib/visitor-actions.ts";
import { specToYaml } from "../src/lib/yaml.ts";
import { requestDetails, siteEmr } from "./helpers/fixtures.ts";
import { callsTo, impactWith } from "./helpers/sites-flow.ts";
import { IDS, useFixtures } from "./helpers/trace.ts";

const expired = `req_${"a".repeat(32)}`;
const visitor = "ab0123456789abcd";
const sample = requestDetails.find((item) => item.summary.request_id === IDS.basket);
if (!sample) throw new Error("missing basket fixture");
const action: TraceAction = {
  key: "POST /rest/chat",
  mode: "preview",
  reason: "action_matched",
  page_source: IDS.login,
  script_sources: [IDS.basketSource, expired],
  report: "late",
};
const detail: RequestDetail = {
  ...sample,
  summary: {
    ...sample.summary,
    path: "/rest/chat",
    logical_path: "/rest/chat",
    method: "POST",
    status: 401,
    decision_path: "no_session",
    outcome: "blocked",
    context: null,
    session: "",
    jev: null,
  },
  trace: { v: 1, visitor, action },
  jev: null,
  neighbors: { prev: null, next: null },
  sources: {
    [IDS.login]: {
      path: "/",
      method: "GET",
      decision_path: "fast_allow",
      status: 200,
      at_millis: sample.summary.at_millis - 100,
    },
    [IDS.basketSource]: {
      path: "/main.js",
      method: "GET",
      decision_path: "bypass",
      status: 200,
      at_millis: sample.summary.at_millis - 50,
    },
  },
};

test("preview preserves the 401, labels the visitor and links the original page and scripts", async ({
  page,
}) => {
  const script: RequestDetail = {
    ...detail,
    summary: {
      ...detail.summary,
      method: "GET",
      path: "/main.js",
      logical_path: "/main.js",
      request_id: IDS.basketSource,
      status: 200,
      decision_path: "bypass",
      outcome: "allowed",
    },
    trace: { v: 1, visitor, asset_source: IDS.login, bypass: "/main.js" },
  };
  await useFixtures(page, {
    overrides: {
      [`GET /api/requests/${IDS.basket}`]: detail,
      [`GET /api/requests/${IDS.basketSource}`]: script,
    },
  });
  await page.goto(`/requests?peek=${IDS.basket}`);
  const peek = page.getByRole("complementary", { name: "预览" });
  await expect(peek).toContainText(`访客 ${visitor}`);
  await expect(peek).toContainText("浏览器报告迟到");
  await expect(peek.getByRole("link", { name: /访客/ })).toHaveCount(0);
  await page.goto(`/requests/${IDS.basket}`);
  const head = page.getByRole("region", { name: "请求概要" });
  await expect(head).toContainText(`访客 ${visitor}`);
  await expect(head).toContainText(/预览.*可进入聊天判定.*原策略.*返回 401/);
  await expect(page.getByRole("list", { name: "判定步骤" })).toContainText(
    "浏览器报告迟到，仅用于诊断，不参与判定",
  );
  await expect(page.getByRole("link", { name: /查看访客功能配置/ })).toHaveAttribute(
    "href",
    /group=visitor_actions/,
  );
  await expect(page.getByText(/来源记录已过期/)).toContainText(expired);
  await expect(page.getByRole("link", { name: `GET / · ${IDS.login}` })).toHaveAttribute(
    "href",
    `/requests/${IDS.login}`,
  );
  await page.getByRole("tab", { name: "会话上下文" }).click();
  await expect(page.getByRole("tabpanel")).toContainText(visitor);
  await page.getByRole("link", { name: `GET /main.js · ${IDS.basketSource}` }).click();
  await expect(page.getByText("静态依赖来源")).toBeVisible();
  await expect(page.getByRole("link", { name: `GET / · ${IDS.login}` })).toBeVisible();
});

test("active policy conflict is a local visitor refusal, not a model verdict", async ({ page }) => {
  const rejected: RequestDetail = {
    ...detail,
    summary: {
      ...detail.summary,
      decision_path: "visitor_rejected",
      outcome: "would_block",
      status: 200,
    },
    trace: {
      v: 1,
      visitor,
      action: { ...action, mode: "active", reason: "policy_conflict", report: "matched" },
    },
  };
  await useFixtures(page, { overrides: { [`GET /api/requests/${IDS.basket}`]: rejected } });
  await page.goto(`/requests/${IDS.basket}`);
  const head = page.getByRole("region", { name: "请求概要" });
  await expect(head).toContainText("访客功能拒绝");
  await expect(head).toContainText(/生效.*访问限制冲突.*观察模式.*照常转发/);
  await page.getByRole("tab", { name: "Jev 上下文" }).click();
  await expect(page.getByRole("tabpanel")).toContainText("网关的本地检查");
});

test("an existing operation can preview and enable its continuation independently", async ({
  page,
}) => {
  const site = structuredClone(siteEmr);
  const actions = newVisitorActions();
  actions.mode = "active";
  actions.rules[0].from = {
    entry: "/api/home",
    html_sha256: "a".repeat(64),
    scripts: [{ path: "/main.js", sha256: "b".repeat(64) }],
  };
  const root = {
    key: "POST /create",
    from: actions.rules[0].from,
    json: { fields: [{ path: "name", kind: "string" as const }] },
  };
  actions.rules.push(root);
  site.spec.visitor_actions = actions;
  await useFixtures(page, {
    overrides: { "GET /api/sites/emr": site, "POST /api/sites/emr/preview": impactWith([]) },
  });
  await page.goto("/sites/emr?tab=config&group=visitor_actions");
  await page.getByText("导入录制候选").click();
  const continuation = {
    key: "POST /complete",
    mode: "active",
    created: "data.id",
    into: "UserId",
    fields: [{ path: "UserId", kind: "number" }],
  };
  await page
    .getByLabel("录制候选", { exact: true })
    .fill(JSON.stringify({ mode: "active", rules: [{ ...root, continuation }] }));
  await page.getByRole("button", { name: "加入预览" }).click();
  await expect(page.getByRole("radio", { name: "生效", exact: true })).toBeChecked();
  await expect(page.getByRole("radio", { name: "预览后继" })).toBeChecked();
  await page.getByText("启用后继", { exact: true }).click();
  await page.getByText("YAML", { exact: true }).click();
  await page.getByText("表单", { exact: true }).click();
  await page.getByRole("button", { name: /POST \/complete/ }).click();
  await expect(page.getByRole("radio", { name: "启用后继" })).toBeChecked();
  await page.getByRole("button", { name: /预估影响并保存/ }).click();
  await expect(page.getByRole("dialog", { name: "保存 emr 的配置" })).toBeVisible();
  expect(callsTo(page, "POST", "/api/sites/emr/preview").at(-1)?.body).toMatchObject({
    spec: {
      visitor_actions: {
        mode: "active",
        rules: [{ key: "POST /rest/chat" }, { ...root, continuation }],
      },
    },
  });
});

test("candidate review keeps chat and registration separate and requires preview", async ({
  page,
}) => {
  const site = structuredClone(siteEmr);
  site.spec.entries = ["/login", "/", "/join"];
  await useFixtures(page, {
    overrides: { "GET /api/sites/emr": site, "POST /api/sites/emr/preview": impactWith([]) },
  });
  await page.goto("/sites/emr?tab=config&group=visitor_actions");
  const actions = newVisitorActions();
  const from = {
    entry: "/",
    html_sha256: "a".repeat(64),
    scripts: [{ path: "/main.js", sha256: "b".repeat(64) }],
  };
  actions.rules[0].from = from;
  actions.rules.push({
    key: "POST /api/Users/",
    route: "#/register",
    from,
    json: {
      fields: [
        { path: "email", kind: "string" },
        { path: "password", kind: "string" },
      ],
    },
  });
  await page.getByText("导入录制候选").click();
  await page
    .getByLabel("录制候选", { exact: true })
    .fill(JSON.stringify({ visitor_actions: { ...actions, mode: "active", diagnostics: true } }));
  await page.getByRole("button", { name: "加入预览" }).click();
  await expect(page.getByRole("radio", { name: "预览", exact: true })).toBeChecked();
  await expect(page.getByRole("checkbox", { name: /开启浏览器诊断/ })).not.toBeChecked();
  await page.getByRole("button", { name: /POST \/api\/Users/ }).click();
  await expect(page.getByLabel("目标 POST 路径")).toHaveValue("/api/Users/");
  await expect(page.getByLabel("字段 2 路径")).toHaveValue("password");
  await page.getByRole("button", { name: "添加字段" }).click();
  await page.getByLabel("字段 3 路径").fill("question.id");
  await page.getByLabel("字段 3 类型").selectOption("number");
  await page.getByLabel("脚本 1 SHA-256").fill("c".repeat(64));
  await page.getByRole("button", { name: /POST \/rest\/chat/ }).click();
  await expect(page.getByLabel("脚本 1 SHA-256")).toHaveValue("c".repeat(64));
  await page.getByText("YAML", { exact: true }).click();
  const editor = page.getByRole("textbox", { name: "站点配置，YAML 或 JSON" });
  await expect(editor).toContainText("POST /api/Users/");
  await expect(editor).toContainText("POST /rest/chat");
  await page
    .locator(".cm-scroller")
    .evaluate((element) => element.scrollTo(0, element.scrollHeight));
  await expect(editor).toContainText("question.id");
  await page.getByText("表单", { exact: true }).click();
  await page.getByRole("button", { name: /POST \/api\/Users/ }).click();
  await expect(page.getByLabel("字段 3 路径")).toHaveValue("question.id");
  await expect(page.getByLabel("字段 3 类型")).toHaveValue("number");
  const entry = page.getByLabel("精确入口路径");
  await entry.fill("");
  await entry.fill("/join");
  await page.getByRole("button", { name: /POST \/rest\/chat/ }).click();
  await expect(entry).toHaveValue("/");
  await page.getByRole("button", { name: /POST \/api\/Users/ }).click();
  await expect(entry).toHaveValue("/join");
  await page.getByRole("button", { name: /预估影响并保存/ }).click();
  await expect(page.getByRole("dialog", { name: "保存 emr 的配置" })).toBeVisible();
  expect(callsTo(page, "POST", "/api/sites/emr/preview").at(-1)?.body).toMatchObject({
    spec: { visitor_actions: { rules: [{ from: { entry: "/" } }, { from: { entry: "/join" } }] } },
  });
});

test("the same visitor release edits in form and YAML, blocks stale saves and submits the reviewed version", async ({
  page,
}) => {
  await useFixtures(page, { overrides: { "POST /api/sites/emr/preview": impactWith([]) } });
  await page.goto("/sites/emr?tab=config&group=visitor_actions");
  await page.getByRole("button", { name: "添加访客规则" }).click();
  await expect(page.getByRole("radio", { name: "预览", exact: true })).toBeChecked();
  const diagnostics = page.getByRole("checkbox", { name: /开启浏览器诊断/ });
  await expect(diagnostics).not.toBeChecked();
  await expect(page.getByText(/页面 SHA-256 需要/)).toBeVisible();
  await page.getByLabel("精确入口路径").fill("/api/home");
  await page.getByLabel("页面 SHA-256").fill("a".repeat(64));
  await page.getByLabel("脚本 1 SHA-256").fill("b".repeat(64));
  await page.getByRole("button", { name: "添加脚本" }).click();
  await page.getByLabel("脚本 2 路径").fill("/main.js");
  await expect(page.getByText(/脚本 2 需要独立/)).toBeVisible();
  await page.getByRole("button", { name: "移除脚本 2" }).click();
  await diagnostics.check();
  await page.getByText("YAML", { exact: true }).click();
  const editor = page.getByRole("textbox", { name: "站点配置，YAML 或 JSON" });
  await expect(editor).toContainText("diagnostics: true");
  const actions = newVisitorActions();
  actions.mode = "active";
  actions.diagnostics = true;
  actions.rules[0].from = {
    entry: "/api/home",
    html_sha256: "a".repeat(64),
    scripts: [{ path: "/main.js", sha256: "c".repeat(64) }],
  };
  const yaml = specToYaml({
    ...siteEmr.spec,
    visitor_actions: actions,
    on_jev_unavailable: "allow",
  });
  await editor.fill(yaml.replace("POST /rest/chat", "POST /other"));
  await expect(page.getByText(/key 固定为/)).toBeVisible();
  const save = page.getByRole("button", { name: /预估影响并保存/ });
  await expect(save).toBeDisabled();
  await page.keyboard.press("Control+s");
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await editor.fill(
    specToYaml({
      ...siteEmr.spec,
      visitor_actions: actions,
      objects: {
        functions: [
          { key: "POST /rest/{name}", source: "admin", tier: "admin", reliability: "high" },
        ],
      },
    }),
  );
  await expect(
    page.getByText("聊天接口 POST /rest/chat 命中管理档功能 POST /rest/{name}"),
  ).toBeVisible();
  await save.click();
  await expect(
    page.getByRole("alert").filter({ hasText: "命中管理档功能 POST /rest/{name}" }),
  ).toBeVisible();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await editor.fill(yaml);
  await expect(page.getByText(/访客聊天可能未经判定/)).toBeVisible();
  await page.getByText("表单", { exact: true }).click();
  await expect(page.getByLabel("脚本 1 SHA-256")).toHaveValue("c".repeat(64));
  await expect(diagnostics).toBeChecked();
  await save.click();
  const dialog = page.getByRole("dialog", { name: "保存 emr 的配置" });
  await expect(dialog).toContainText("访客功能 POST /rest/chat 关闭 → 生效");
  await expect(dialog).toContainText("报告仅用于追溯");
  await dialog.getByRole("button", { name: "保存为 v14" }).click();
  await expect(dialog).toBeHidden();
  expect(callsTo(page, "PUT", "/api/sites/emr")[0]?.body).toMatchObject({
    spec: { visitor_actions: actions },
  });
});

test("an expired page after Jev ALLOW is refused at the gateway recheck", async ({ page }) => {
  const model = requestDetails.find((item) => item.jev?.failure === null)?.jev;
  if (!model) throw new Error("missing Jev exchange");
  const checked: RequestDetail = {
    ...detail,
    summary: {
      ...detail.summary,
      jev: { access: "ALLOW", attack: "BENIGN", confidence: 1, ms: 35, failure: null },
    },
    trace: { v: 1, visitor, action: { ...action, mode: "active", reason: "page_expired" } },
    jev: { ...model, access: { ALLOW: 1 }, attack: { BENIGN: 1 }, conclusion: "allow", millis: 35 },
  };
  await useFixtures(page, { overrides: { [`GET /api/requests/${IDS.basket}`]: checked } });
  await page.goto(`/requests/${IDS.basket}`);
  const head = page.getByRole("region", { name: "请求概要" });
  await expect(head).toContainText(/Jev 返回后.*页面依据已过期.*401/);
  const steps = page.getByRole("list", { name: "判定步骤" });
  await expect(steps).toContainText(/ALLOW.*依据复核.*过期.*拦截/);
  await steps.getByRole("button", { name: "查看 Jev 上下文" }).click();
  await expect(page.getByRole("tabpanel")).toContainText("已拦截，返回 401");
});
