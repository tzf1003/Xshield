// A site that takes over encrypted traffic (docs/03 3.2). The section has no form of its own: a save of anything else
// carries it along, and the YAML view is where its recipes are changed.

import { expect, type Page, test } from "@playwright/test";
import type { SiteDetail, TakeoverSpec } from "../src/api/types.ts";
import { specToYaml } from "../src/lib/yaml.ts";
import { siteEmr } from "./helpers/fixtures.ts";
import { mockApi } from "./helpers/mock-api.ts";
import { callsTo, freezeClock, impactWith } from "./helpers/sites-flow.ts";

const takeover: TakeoverSpec = {
  recipes: [
    {
      name: "api",
      when: { path: ["/api/*"] },
      request: { data: "json:data | base64 | aes-ecb secret:k" },
    },
  ],
  secrets: { k: "0123456789abcdef0123456789abcdef" },
};

const withTakeover: SiteDetail = { ...siteEmr, spec: { ...siteEmr.spec, takeover } };

async function open(page: Page, query: string): Promise<void> {
  await freezeClock(page);
  await mockApi(page, {
    overrides: {
      "GET /api/sites/emr": withTakeover,
      "POST /api/sites/emr/preview": impactWith([]),
    },
  });
  await page.goto(`/sites/emr?tab=config&${query}`);
}

async function openSaveDialog(page: Page) {
  await page
    .getByRole("region", { name: "未保存的改动" })
    .getByRole("button", { name: "预估影响并保存 ⌘S" })
    .click();
  return page.getByRole("dialog", { name: "保存 emr 的配置" });
}

test("saving a new entry keeps the takeover section as it was", async ({ page }) => {
  await open(page, "group=entries");
  await page.getByRole("textbox", { name: "添加入口规则" }).fill("/api/admin");
  await page.getByRole("button", { name: "添加", exact: true }).click();
  const dialog = await openSaveDialog(page);
  await expect(dialog.getByRole("list", { name: "改动摘要" })).not.toContainText("加密接管");
  await dialog.getByRole("button", { name: "保存为 v14" }).click();
  await expect(dialog).toBeHidden();

  const [saved] = callsTo(page, "PUT", "/api/sites/emr");
  expect(saved?.body).toMatchObject({ spec: { takeover } });
});

test("a recipe changed in the YAML view is named in the changes and saved", async ({ page }) => {
  await open(page, "edit=yaml");
  const editor = page.getByRole("textbox", { name: "站点配置，YAML 或 JSON" });
  await expect(editor).toContainText("takeover:");
  await editor.fill(
    specToYaml(withTakeover.spec).replace("aes-ecb secret:k", "aes-cbc secret:k iv=prefix"),
  );
  const dialog = await openSaveDialog(page);
  await expect(dialog.getByRole("list", { name: "改动摘要" })).toContainText(
    "加密接管 配方改动 api",
  );
  await dialog.getByRole("button", { name: "保存为 v14" }).click();

  const [saved] = callsTo(page, "PUT", "/api/sites/emr");
  expect(saved?.body).toMatchObject({
    spec: {
      takeover: {
        recipes: [{ request: { data: "json:data | base64 | aes-cbc secret:k iv=prefix" } }],
      },
    },
  });
});
