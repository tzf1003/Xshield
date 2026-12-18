import { readFile } from "node:fs/promises";
import { expect, test } from "@playwright/test";
import { scoreExample } from "./helpers/authorization-report.ts";
import { expectDialogNoAxeViolations, untilModalSettled } from "./helpers/sites-flow.ts";
import { useFixtures } from "./helpers/trace.ts";

const file = (name: string, data: unknown) => ({
  name,
  mimeType: "application/json",
  buffer: Buffer.from(JSON.stringify(data)),
});

test.beforeEach(async ({ page }) => {
  await useFixtures(page);
  await page.goto("/");
  await page.getByRole("button", { name: /导入授权评分报告/ }).click();
  await untilModalSettled(page, "授权评分报告");
});

test("manual and imported labels download together as an independent oracle", async ({ page }) => {
  const dialog = page.getByRole("dialog");
  const writes: string[] = [];
  page.on("request", (req) => {
    if (req.method() !== "GET") writes.push(req.method());
  });
  await dialog.getByText(/授权样本人工标注/).click();
  const row = {
    request_id: "r1",
    case: "order1",
    business: "orders",
    source: "synthetic",
    category: "tenant",
    risk: "high",
    label: "deny",
    reason: "tenant_denied",
    status: "must",
    stage: "request",
  };
  for (const [name, value] of Object.entries(row)) {
    const control = dialog.locator(`[name="${name}"]`);
    if (["request_id", "case", "business", "reason"].includes(name)) await control.fill(value);
    else await control.selectOption(value);
  }
  await dialog.getByRole("button", { name: "添加标签" }).click();
  const other = { ...row, request_id: "r2", case: "order2", label: "allow", reason: null };
  await dialog.getByLabel("导入标签").setInputFiles(file("labels.jsonl", other));
  await expect(dialog.getByRole("table", { name: "独立业务标签" })).toContainText("r2");
  await dialog
    .getByLabel("导入标签")
    .setInputFiles(file("labels.jsonl", { ...other, source: "real" }));
  await expect(dialog.getByRole("alert")).toContainText("分开导出");
  const downloading = page.waitForEvent("download");
  await dialog.getByRole("button", { name: "导出 labels.jsonl" }).click();
  const download = await downloading;
  expect(download.suggestedFilename()).toBe("labels.jsonl");
  const text = await readFile(await download.path(), "utf8");
  expect(
    text
      .trim()
      .split("\n")
      .map((line) => JSON.parse(line)),
  ).toEqual([row, other]);
  await dialog.getByRole("button", { name: "删除标签 r1" }).click();
  await expect(dialog.getByRole("table")).not.toContainText("r1");
  await expectDialogNoAxeViolations(page);
  expect(writes).toEqual([]);
});

test("baseline differences include gates, zero denominators and source mismatch", async ({
  page,
}) => {
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("选择评分报告").setInputFiles(file("current.json", scoreExample()));
  const baseline = scoreExample();
  baseline.metrics.correct_block = { num: 0, den: 1, value: 0, ci95: [0, 0.8] };
  baseline.gates.reverse();
  baseline.gates.push({ name: "原有检查", value: 1, limit: "= 1", ok: true });
  const load = () =>
    dialog.getByLabel(/选择基线报告/).setInputFiles(file("baseline.json", baseline));
  await load();
  await expect(dialog.getByRole("table", { name: "授权评分" })).toContainText("+100.000 个百分点");
  await expect(dialog.getByRole("row", { name: /入口策略拒绝符合率/ })).not.toContainText("百分点");
  await expect(dialog.getByRole("row", { name: /原有检查/ })).toContainText("通过 → 移除");
  baseline.source = "real";
  await load();
  await expect(dialog).toContainText("仅并列展示");
  await expect(dialog.getByRole("table", { name: "授权评分" })).not.toContainText("百分点");
  await dialog.getByRole("button", { name: "移除基线" }).click();
  await expect(dialog.getByRole("columnheader", { name: "差值" })).toHaveCount(0);
});
