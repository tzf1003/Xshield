import { expect, type Page, test } from "@playwright/test";
import fixture from "./fixtures/business-site.json" with { type: "json" };
import { expectNoAxeViolations, setTheme } from "./helpers/axe.ts";
import { siteEmr } from "./helpers/fixtures.ts";
import { mockApi } from "./helpers/mock-api.ts";
import { callsTo, freezeClock, impactWith, untilModalSettled } from "./helpers/sites-flow.ts";

async function openSetup(page: Page) {
  await freezeClock(page);
  await mockApi(page);
  await page.goto("/sites/new");
  await page.getByRole("button", { name: /四项接入/ }).click();
  await expect(page.getByLabel("站点名", { exact: true })).toHaveCount(0);
  await expect(page.getByRole("checkbox", { name: /确认对象表/ })).toHaveCount(0);
  await page.getByLabel("域名", { exact: true }).fill("orders.example.test");
  await page.getByLabel("源站地址", { exact: true }).fill(fixture.origin);
  await page.getByLabel("名称", { exact: true }).fill(fixture.session.cookie);
  await page.getByLabel("基础入口", { exact: true }).fill(fixture.entries.join("\n"));
}

test("the observing site form is accessible with the default settings", async ({ page }) => {
  await openSetup(page);
  await expectNoAxeViolations(page);
});

test("four inputs create an observing site with explicit method entries, ready for versioned edits and rollback", async ({
  page,
}) => {
  await openSetup(page);
  await expect(page.getByText("✓ 服务端校验通过")).toBeVisible();
  await page.getByRole("button", { name: "创建站点" }).click();
  await expect(page).toHaveURL(/\/sites\/orders-example-test$/);
  expect(callsTo(page, "POST", "/api/sites").map((call) => call.body)).toEqual([{ spec: fixture }]);
  expect(callsTo(page, "GET", "/api/sites/orders-example-test/objects/bootstrap")).toHaveLength(0);
  await expect(page.getByText("480 分钟", { exact: true })).toBeVisible();
  await page.getByRole("link", { name: "调整业务判定" }).click();
  await page.getByLabel("操作依据有效期（分钟）").fill("90");
  await page.getByLabel("Jev 无法判断时").selectOption("allow");
  await expect(page.getByLabel("Jev 服务故障时")).toHaveValue("deny");
  await page.getByText("YAML", { exact: true }).click();
  await expect(page.getByRole("textbox", { name: "站点配置，YAML 或 JSON" })).toContainText(
    "on_unknown: allow",
  );
  await page.getByText("表单", { exact: true }).click();
  await page.getByRole("button", { name: /预估影响并保存/ }).click();
  await untilModalSettled(page, "保存 orders-example-test 的配置");
  const save = page.getByRole("dialog");
  await expect(save.getByLabel("改动摘要")).toContainText("无法判断时放行");
  await save.getByRole("button", { name: "保存为 v2" }).click();
  await expect(save).toBeHidden();
  expect(callsTo(page, "PUT", "/api/sites/orders-example-test")[0]?.body).toMatchObject({
    expected_version: 1,
    spec: {
      business_ai: { on_unknown: "allow", evidence_ttl_minutes: 90 },
      on_jev_unavailable: "deny",
    },
  });
  await page.getByRole("tab", { name: "变更历史" }).click();
  await expect(page.getByRole("region", { name: "差异" })).toContainText(
    "evidence_ttl_minutes: 90",
  );
  await page.getByRole("button", { name: "以此版本回滚…" }).click();
  await untilModalSettled(page, "回滚 orders-example-test 到 v1");
  await page.getByRole("button", { name: "回滚，生成 v3（内容同 v1）" }).click();
  await expect(page.getByRole("dialog")).toBeHidden();
  await page.getByRole("tab", { name: "概览" }).click();
  await expect(page.getByText("480 分钟", { exact: true })).toBeVisible();
  expect(callsTo(page, "POST", "/api/sites/orders-example-test/rollback")[0]?.body).toMatchObject({
    to_version: 1,
    expected_version: 2,
  });
});

test("header and cookie are exclusive, the two drafts stay separate, and optional settings are checked", async ({
  page,
}) => {
  await setTheme(page, "dark");
  await openSetup(page);
  await page.getByRole("button", { name: "分步配置" }).click();
  await expect(page.getByLabel("站点名", { exact: true })).toHaveValue("");
  await page.getByRole("button", { name: /四项接入/ }).click();
  await page.getByLabel("域名", { exact: true }).fill("emr");
  await page.getByRole("button", { name: "Authorization" }).click();
  const credential = page.getByLabel("名称", { exact: true });
  await expect(credential).toHaveValue("Authorization");
  const create = page.getByRole("button", { name: "创建站点" });
  await credential.fill("X-Xshield-Page");
  await expect(create).toBeDisabled();
  await credential.fill("Authorization");
  await page.getByLabel("基础入口", { exact: true }).fill("/login");
  await expect(create).toBeDisabled();
  await page.getByLabel("基础入口", { exact: true }).fill("");
  await page.getByRole("button", { name: "＋ POST /login" }).click();
  await page.getByText("调整有效期和异常策略（可选）").click();
  await page.getByLabel("操作依据有效期（分钟）").fill("1441");
  await expect(create).toBeDisabled();
  await page.getByLabel("操作依据有效期（分钟）").fill("15");
  await page.getByLabel("Jev 服务故障时").selectOption("allow");
  await expect(page.getByLabel("Jev 无法判断时")).toHaveValue("deny");
  await expect(create).toBeEnabled();
  await expectNoAxeViolations(page);
  await create.click();
  await expect(page).toHaveURL(/\/sites\/emr-2$/);
  expect(callsTo(page, "POST", "/api/sites")[0]?.body).toEqual({
    spec: {
      ...fixture,
      name: "emr-2",
      hosts: ["emr"],
      entries: ["POST /login"],
      session: { header: "Authorization" },
      on_jev_unavailable: "allow",
      business_ai: { evidence_ttl_minutes: 15, on_unknown: "deny" },
    },
  });
});

test("legacy settings remain inactive until the administrator reviews migration", async ({
  page,
}) => {
  await mockApi(page);
  await page.goto("/sites/emr?tab=config&group=mode");
  const toggle = page.getByRole("checkbox", { name: "使用 Jev 逐次判定业务请求" });
  await expect(toggle).not.toBeChecked();
  await toggle.check();
  await expect(page.getByLabel("操作依据有效期（分钟）")).toHaveValue("480");
  await page.getByRole("button", { name: /预估影响并保存/ }).click();
  await expect(page.getByText(/逐次判定需要为每条基础入口/).first()).toBeVisible();
  expect(callsTo(page, "PUT", "/api/sites/emr")).toHaveLength(0);
});

test("importing and extending a list of public files each require explicit confirmation", async ({
  page,
}) => {
  await freezeClock(page);
  await mockApi(page);
  await page.goto("/sites/new?from=yaml");
  await page
    .getByRole("textbox", { name: "站点配置，YAML 或 JSON" })
    .fill(JSON.stringify({ ...fixture, bypass: ["/assets/app.js"] }));
  const review = page.getByRole("checkbox", { name: "我已确认这些文件对所有访客公开" });
  const files = page.getByLabel("待确认的公开静态文件");
  await expect(files).toHaveText("/assets/app.js");
  const create = page.getByRole("button", { name: "创建站点" });
  await expect(page.getByText("✓ 服务端校验通过")).toBeVisible();
  await expect(create).toBeDisabled();
  await review.check();
  await create.click();
  await expect(page).toHaveURL(/\/sites\/orders-example-test$/);
  await page.goto("/sites/orders-example-test?tab=config&group=bypass");
  const rule = page.getByRole("textbox", { name: "添加绕过规则" });
  await rule.fill("/assets/*");
  await rule.press("Enter");
  await expect(page.getByText(/方法入口仅支持精确静态文件绕过/).first()).toBeVisible();
  await rule.fill("/assets/print.css");
  await rule.press("Enter");
  await page.getByRole("button", { name: /预估影响并保存/ }).click();
  await untilModalSettled(page, "保存 orders-example-test 的配置");
  await expect(files).toHaveText("/assets/print.css");
  const save = page.getByRole("button", { name: "保存为 v2" });
  await expect(save).toBeDisabled();
  await review.check();
  await save.click();
  await expect(page.getByRole("dialog")).toBeHidden();
  expect(callsTo(page, "PUT", "/api/sites/orders-example-test")[0]?.body).toMatchObject({
    spec: { bypass: ["/assets/app.js", "/assets/print.css"] },
  });
});

test("activating business judgement on a method site reviews inherited files and preserves authorization on rollback", async ({
  page,
}) => {
  await freezeClock(page);
  await mockApi(page, {
    overrides: { "POST /api/sites/orders-example-test/preview": impactWith([], { warnings: [] }) },
  });
  const legacy = {
    ...fixture,
    business_ai: undefined,
    authorization: { rules: [{ key: "GET /mine", action: "read", role: "editor" }] },
    bypass: ["/assets/app.js"],
  };
  await page.goto("/sites/new?from=yaml");
  await page.getByRole("textbox", { name: "站点配置，YAML 或 JSON" }).fill(JSON.stringify(legacy));
  await page.getByRole("checkbox", { name: /创建后确认对象表起点/ }).uncheck();
  await page.getByRole("button", { name: "创建站点" }).click();
  await expect(page).toHaveURL(/\/sites\/orders-example-test$/);
  await page.goto("/sites/orders-example-test?tab=config&group=mode");
  await page.getByRole("checkbox", { name: "使用 Jev 逐次判定业务请求" }).check();
  await page.getByRole("button", { name: /预估影响并保存/ }).click();
  await untilModalSettled(page, "保存 orders-example-test 的配置");
  await expect(page.getByRole("dialog")).toContainText("历史记录无法重放");
  const save = page.getByRole("button", { name: "保存为 v2" });
  await expect(save).toBeDisabled();
  await page.getByRole("checkbox", { name: "我已确认这些文件对所有访客公开" }).check();
  await save.click();
  await expect(page.getByRole("dialog")).toBeHidden();
  expect(callsTo(page, "PUT", "/api/sites/orders-example-test")[0]?.body).toMatchObject({
    spec: { ...legacy, business_ai: fixture.business_ai },
  });
  await page.getByRole("tab", { name: "变更历史" }).click();
  await page.getByRole("button", { name: "以此版本回滚…" }).click();
  await untilModalSettled(page, "回滚 orders-example-test 到 v1");
  await expect(page.getByRole("dialog")).toContainText("历史记录无法重放");
  await page.getByRole("button", { name: "回滚，生成 v3（内容同 v1）" }).click();
  await expect(page.getByRole("dialog")).toBeHidden();
  await page.goto("/sites/orders-example-test?tab=config&group=mode");
  await expect(page.getByRole("checkbox", { name: "使用 Jev 逐次判定业务请求" })).not.toBeChecked();
  await page.getByText("YAML", { exact: true }).click();
  const yaml = page.getByRole("textbox", { name: "站点配置，YAML 或 JSON" });
  await expect(yaml).toContainText("GET /mine");
  await expect(yaml).not.toContainText("business_ai");
});

test("a policy change with no replayable requests explains the limits of the preview", async ({
  page,
}) => {
  await mockApi(page, {
    overrides: {
      "POST /api/sites/emr/preview": { ...impactWith([]), warnings: ["BUSINESS_AI_CHANGED"] },
      "GET /api/sites/emr": { ...siteEmr, spec: { ...fixture, name: "emr", mode: "enforce" } },
    },
  });
  await page.goto("/sites/emr?tab=config&group=mode");
  await page.getByLabel("Jev 无法判断时").selectOption("allow");
  await page.getByRole("button", { name: /预估影响并保存/ }).click();
  await untilModalSettled(page, "保存 emr 的配置");
  const dialog = page.getByRole("dialog");
  await expect(dialog).toContainText("影响（最近 24 小时");
  await expect(dialog).not.toContainText(/没有会改变判定的请求|未发现可量化的判定变化/);
  await expect(dialog.getByText(/历史记录无法重放/)).toHaveCount(1);
  await expect(dialog).not.toContainText("BUSINESS_AI_CHANGED");
});

for (const change of ["enabled", "rolled back"] as const) {
  test(`a restored draft keeps the policy ${change} since its base version`, async ({ page }) => {
    const enabled = { ...fixture, name: "emr", mode: "enforce" };
    const legacy = { ...enabled, business_ai: undefined };
    const [base, latest] = change === "enabled" ? [legacy, enabled] : [enabled, legacy];
    const origin = "https://updated.example.test";
    await mockApi(page, {
      overrides: {
        "GET /api/sites/emr": { ...siteEmr, spec: latest },
        "GET /api/sites/emr/versions": { versions: [{ version: 12, spec: base }] },
        "POST /api/sites/emr/preview": impactWith([], { warnings: [] }),
      },
    });
    await page.addInitScript(
      (draft) => {
        sessionStorage.setItem("xshield.console.site-draft.emr", JSON.stringify(draft));
      },
      { base: 12, spec: { ...base, origin } },
    );
    await page.goto("/sites/emr?tab=config&group=basics");
    await page.getByRole("button", { name: /预估影响并保存/ }).click();
    await untilModalSettled(page, "保存 emr 的配置");
    const dialog = page.getByRole("dialog");
    await dialog.getByRole("button", { name: /^保存为 v/ }).click();
    await expect.poll(() => callsTo(page, "PUT", "/api/sites/emr").length).toBe(1);
    expect(callsTo(page, "PUT", "/api/sites/emr")[0]).toMatchObject({
      status: 409,
      body: { expected_version: 12 },
    });
    await dialog.getByRole("button", { name: "在 v13 基础上重新应用我的改动" }).click();
    await expect(dialog.getByLabel("改动摘要")).not.toContainText("业务判定");
    await dialog.getByRole("button", { name: "保存为 v14" }).click();
    await expect(dialog).toBeHidden();
    const saved = callsTo(page, "PUT", "/api/sites/emr")[1];
    expect(saved).toMatchObject({
      status: 200,
      body: { expected_version: 13, spec: { origin } },
    });
    expect(saved?.body).toEqual({ expected_version: 13, spec: { ...latest, origin } });
  });
}

test("a missing draft base cannot be replaced with the active policy for a merge", async ({
  page,
}) => {
  const spec = { ...fixture, name: "emr", mode: "enforce" };
  await mockApi(page, {
    overrides: {
      "GET /api/sites/emr": { ...siteEmr, spec },
      "GET /api/sites/emr/versions": { versions: [{ version: 13, spec }] },
      "POST /api/sites/emr/preview": impactWith([], { warnings: [] }),
    },
  });
  await page.addInitScript(
    (draft) => {
      sessionStorage.setItem("xshield.console.site-draft.emr", JSON.stringify(draft));
    },
    { base: 1, spec: { ...spec, business_ai: undefined, origin: "https://updated.example.test" } },
  );
  await page.goto("/sites/emr?tab=config&group=basics");
  await page.getByRole("button", { name: /预估影响并保存/ }).click();
  await untilModalSettled(page, "保存 emr 的配置");
  const dialog = page.getByRole("dialog");
  const save = dialog.getByRole("button", { name: /^保存为 v/ });
  await save.click();
  await expect(dialog).toContainText("无法读取草稿的原始版本 v1");
  await expect(dialog.getByRole("button", { name: /重新应用我的改动/ })).toBeDisabled();
  await expect(save).toBeDisabled();
  expect(callsTo(page, "PUT", "/api/sites/emr").map(({ status }) => status)).toEqual([409]);
});
