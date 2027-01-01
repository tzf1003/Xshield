// The encrypted-traffic takeover section (docs/03 3.2). The console does not edit it in a form: what matters is that
// no save drops it, that two editors' drafts merge, and that a change to it reads in words without showing a key.

import assert from "node:assert/strict";
import { test } from "node:test";
import type { SiteSpec, TakeoverSpec } from "../src/api/types.ts";
import { normalizeSpec, rebaseSpec, valueText } from "../src/features/sites/spec-model.ts";
import { canonical, semanticChanges } from "../src/lib/diff.ts";
import { shapeIssues } from "../src/lib/site-validate.ts";
import { parseSiteText, specToYaml } from "../src/lib/yaml.ts";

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
