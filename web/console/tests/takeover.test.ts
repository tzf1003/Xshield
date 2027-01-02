// The encrypted-traffic takeover section (docs/03 3.2). The console does not edit it in a form: what matters is that
// no save drops it, that two editors' drafts merge, and that a change to it reads in words without showing a key.

import assert from "node:assert/strict";
import { test } from "node:test";
import type { RequestRow, SiteSpec, TakeoverSpec, Trace } from "../src/api/types.ts";
import { deliveryText } from "../src/features/request-detail/business-ai.ts";
import { pipelineSteps } from "../src/features/request-detail/detail-model.ts";
import { normalizeSpec, rebaseSpec, valueText } from "../src/features/sites/spec-model.ts";
import { canonical, semanticChanges } from "../src/lib/diff.ts";
import { shapeIssues } from "../src/lib/site-validate.ts";
import { sealedFailure, takeoverOutcome } from "../src/lib/takeover.ts";
import { parseSiteText, specToYaml } from "../src/lib/yaml.ts";
import { requestDetails } from "./helpers/fixtures.ts";

const ID = "0123456789abcdef0123456789abcdef";
const NEXT = "fedcba9876543210fedcba9876543210";

const takeover: TakeoverSpec = {
  recipes: [
    {
      name: "api",
      when: { path: ["/api/*"] },
      request: { data: "json:data | base64 | aes-ecb secret:k" },
    },
  ],
  secrets: { k: ID },
};

const plain: SiteSpec = {
  name: "emr",
  hosts: ["emr.example.com"],
  origin: "http://10.0.0.5:8080",
  session: { header: "Authorization" },
  entries: ["/login"],
  bypass: ["/static/*"],
  mode: "observe",
  on_jev_unavailable: "deny",
};
const site: SiteSpec = { ...plain, takeover };

test("a takeover section survives the YAML round trip and the shape check", () => {
  const parsed = parseSiteText(specToYaml(site));
  assert.equal(parsed.ok, true);
  if (!parsed.ok) return;
  assert.deepEqual(parsed.value.takeover, takeover);
  const shaped = normalizeSpec(parsed.value);
  assert.equal(shaped.ok && canonical(shaped.value) === canonical(site), true);
  assert.doesNotMatch(specToYaml(plain), /takeover/);
});

test("the same recipes in another key order are no change", () => {
  const reordered: SiteSpec = {
    ...plain,
    takeover: {
      secrets: { k: ID },
      recipes: [
        {
          request: { data: "json:data | base64 | aes-ecb secret:k" },
          when: { path: ["/api/*"] },
          name: "api",
        },
      ],
    },
  };
  assert.equal(canonical(reordered), canonical(site));
  assert.deepEqual(semanticChanges(site, reordered), []);
});

test("a section that is not one is reported, never dropped", () => {
  for (const takeover of [null, [], {}, { recipes: [{}] }, { recipes: [], secrets: { k: 1 } }]) {
    const spec = { ...plain, takeover } as unknown as SiteSpec;
    assert.equal(normalizeSpec(spec).ok, false, JSON.stringify(takeover));
    assert.ok(shapeIssues(spec).some((issue) => issue.field === "takeover"));
  }
});

test("a change names the recipes and secrets, and no id or key", () => {
  const changed: SiteSpec = {
    ...plain,
    takeover: {
      recipes: [
        { ...takeover.recipes[0], name: "api", when: { path: ["/v2/*"] } },
        { name: "login", when: { path: ["/login"] }, request: { data: "body | base64" } },
      ],
      secrets: { k: NEXT, other: ID },
    },
  };
  assert.deepEqual(semanticChanges(site, changed), [
    "加密接管 配方新增 login；配方改动 api；钥匙新增 other；钥匙更换 k",
  ]);
  assert.deepEqual(semanticChanges(plain, site), ["加密接管 开启：配方 api"]);
  assert.deepEqual(semanticChanges(site, plain), ["加密接管 关闭"]);
  // A secret may be named like a member every object has.
  const odd = { ...takeover, secrets: { ...takeover.secrets, constructor: ID } };
  assert.deepEqual(semanticChanges(site, { ...site, takeover: odd }), [
    "加密接管 钥匙新增 constructor",
  ]);
  assert.deepEqual(semanticChanges({ ...site, takeover: odd }, site), [
    "加密接管 钥匙删除 constructor",
  ]);
  const paused = { ...site, takeover: { ...takeover, paused: true } };
  assert.deepEqual(semanticChanges(site, paused), ["加密接管 暂停"]);
  assert.deepEqual(semanticChanges(paused, site), ["加密接管 恢复"]);
  assert.equal(valueText("takeover", paused.takeover), "已暂停；配方 api；钥匙 k（012345…）");
  assert.equal(valueText("takeover", takeover), "配方 api；钥匙 k（012345…）");
  assert.equal(valueText("takeover", undefined), "未开启");
});

test("a draft that does not touch the section keeps the newer one", () => {
  const rekeyed: SiteSpec = { ...site, takeover: { ...takeover, secrets: { k: NEXT } } };
  const mine = { ...site, entries: ["/login", "/share/*"] };
  const merged = rebaseSpec(site, mine, rekeyed);
  assert.deepEqual(merged.conflicts, []);
  assert.deepEqual(merged.spec.takeover?.secrets, { k: NEXT });
  assert.deepEqual(merged.spec.entries, ["/login", "/share/*"]);
  // And an edit of it survives a newer version that changed something else.
  const kept = rebaseSpec(site, rekeyed, { ...site, origin: "http://10.0.0.6:8080" });
  assert.deepEqual(kept.spec.takeover?.secrets, { k: NEXT });
});

test("two edits of the section are one conflict to choose", () => {
  const theirs: SiteSpec = { ...site, takeover: { ...takeover, secrets: { k: NEXT } } };
  const merged = rebaseSpec(site, plain, theirs);
  assert.deepEqual(
    merged.conflicts.map((item) => item.label),
    ["加密接管"],
  );
  assert.equal(merged.spec.takeover?.secrets?.k, NEXT);
  assert.equal(rebaseSpec(site, plain, theirs, { takeover: "mine" }).spec.takeover, undefined);
});

test("a request's detail says which recipe opened it, and why one did not", () => {
  const sample = requestDetails[0];
  assert.ok(sample);
  const summary: RequestRow = {
    ...sample.summary,
    decision_path: "body_not_inspectable",
    outcome: "blocked",
    status: 403,
  };
  const sealed: Trace = {
    v: 1,
    refused: "body_not_inspectable",
    takeover: { recipe: "login", request: "signature" },
  };
  const body = pipelineSteps(summary, sealed, null).find((step) => step.id === "body");
  assert.equal(body?.reason, "加密内容没解开（配方 login）：签名对不上");
  assert.equal(body?.warn, true);
  assert.equal(
    deliveryText({ summary, trace: sealed }),
    "加密内容没解开，网关返回 403，未转发请求",
  );

  // A bypassed request whose key was wrapped back says so; one left alone does not.
  const bypassed: RequestRow = { ...summary, decision_path: "bypass", outcome: "allowed" };
  const swapped = { recipe: "login", request: "not_judged", rewrapped: true };
  const steps = pipelineSteps(bypassed, { v: 1, takeover: swapped }, null);
  assert.deepEqual(steps.map((step) => step.id).slice(0, 4), ["site", "api", "bypass", "takeover"]);
  assert.match(steps[3]?.reason ?? "", /只换了钥匙/);
  const alone = pipelineSteps(bypassed, { v: 1 }, null);
  assert.ok(alone.every((step) => step.id !== "takeover"));

  // A body over the limit has no recipe, and keeps its own words.
  const large: Trace = { v: 1, refused: "body_not_inspectable" };
  assert.match(deliveryText({ summary, trace: large }), /413/);

  const opened = pipelineSteps(
    { ...summary, decision_path: "jev_allow", outcome: "allowed", status: 200 },
    { v: 1, takeover: { recipe: "login", request: "opened" } },
    null,
  ).find((step) => step.id === "takeover");
  assert.equal(opened?.reason, "已用配方 login 解开");
});

test("a change of the swapped keys is named, and a re-wrapped key is said on the request", () => {
  const key = "M".repeat(128);
  const swapping: TakeoverSpec = {
    ...takeover,
    swap: [{ in: "script:/assets/app", key }],
    page: [{ in: "html", key: "k" }],
  };
  const parsed = parseSiteText(specToYaml({ ...site, takeover: swapping }));
  assert.ok(parsed.ok);
  assert.deepEqual(parsed.value.takeover, swapping);
  assert.deepEqual(semanticChanges(site, { ...site, takeover: swapping }), [
    "加密接管 换钥匙位置改动；页面私钥改动",
  ]);
  assert.match(valueText("takeover", swapping), /换 1 把公钥/);
  assert.equal(
    takeoverOutcome({ recipe: "api", request: "opened", rewrapped: true }),
    "已用配方 api 解开；转发时把钥匙换回用源站的公钥包",
  );
  const unjudged = { recipe: "api", request: "not_judged", rewrapped: true };
  assert.equal(sealedFailure(unjudged), false);
  assert.match(takeoverOutcome(unjudged), /只换了钥匙/);
  const unlisted = { rewrapped: true, unlisted: ["json:password", "header:x-key"] };
  assert.equal(sealedFailure(unlisted), false);
  assert.equal(
    takeoverOutcome(unlisted),
    "password、请求头 x-key 用换过的公钥加密，已解开，转发时已换回用源站的公钥包。这个接口没有配方",
  );
  assert.match(takeoverOutcome({ ...unjudged, unlisted: ["query:p"] }), /配方之外还解开了 p$/);
  assert.equal(
    takeoverOutcome({ unlisted: ["body/0", "header:x-key/1", "json:a.b/2"] }),
    "正文的第 1 段、请求头 x-key 的第 2 段、a.b 的第 3 段 用换过的公钥加密，已解开。这个接口没有配方",
  );
  const broken = { ...plain, takeover: { ...takeover, swap: [{ in: 1 }] } } as unknown as SiteSpec;
  assert.equal(normalizeSpec(broken).ok, false);
});
