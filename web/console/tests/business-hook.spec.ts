import { createRequire } from "node:module";
import { expect, test, type Browser } from "@playwright/test";

const { standalone } = createRequire(import.meta.url)(
  "../../../tests/security-lab/test_business_hook.cjs",
) as {
  standalone: (browser: Browser) => Promise<{ maxHeaderBytes: number; reports: number }>;
};

test("页面观察将可用控件绑定到对应行，保持 SPA、XHR 和预取交互", async ({ browser }) => {
  const result = await standalone(browser);
  expect(result.reports).toBeGreaterThan(0);
  expect(result.maxHeaderBytes).toBeLessThanOrEqual(6144);
});
