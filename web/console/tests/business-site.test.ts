import assert from "node:assert/strict";
import { test } from "node:test";
import type { SiteSpec } from "../src/api/types.ts";
import {
  generatedSiteName,
  normalizeSpec,
  parseSpecText,
  rebaseSpec,
  valueText,
} from "../src/features/sites/spec-model.ts";
import { businessDefaults } from "../src/lib/business-ai.ts";
import { canonical, semanticChanges } from "../src/lib/diff.ts";
import { validateSpec } from "../src/lib/site-validate.ts";
import { specToJson, specToYaml } from "../src/lib/yaml.ts";
import fixture from "./fixtures/business-site.json" with { type: "json" };

const site = fixture as SiteSpec;
const ordinary = { ...site };
delete ordinary.business_ai;
const errors = (change: unknown) => validateSpec(change).errors;

test("one new-site document round-trips through JSON, YAML and the draft normalizer", () => {
  assert.deepEqual(businessDefaults(), site.business_ai);
  const withRules: SiteSpec = {
    ...site,
    session: { header: "Authorization" },
    authorization: { rules: [{ key: "GET /mine", action: "read", role: "editor" }] },
    business_ai: { on_unknown: "allow", evidence_ttl_minutes: 1440 },
    advanced: { session_calls_per_minute: 600, address_calls_per_minute: 600 },
  };
  for (const spec of [ordinary, site, withRules]) {
    assert.deepEqual(errors(spec), []);
    for (const document of [specToJson(spec), specToYaml(spec)]) {
      const parsed = parseSpecText(document);
      assert.ok(parsed.ok);
      assert.equal(canonical(parsed.spec), canonical(spec));
    }
  }
  assert.equal(canonical({ ...site, business_ai: {} }), canonical(site));
  assert.doesNotMatch(specToYaml(ordinary), /business_ai/);
  assert.ok(errors({ ...site, advanced: { session_calls_per_minute: 601 } }).length);
  assert.ok(errors({ ...site, advanced: { address_calls_per_minute: 601 } }).length);
});

test("invalid policies, duplicates and unknown keys are rejected on import and save", () => {
  for (const policy of [
    null,
    [],
    [480, "allow"],
    false,
    { on_unknown: null },
    { on_unknown: "ignore" },
    { ignored: true },
    { on_jev_unavailable: "allow" },
    ...[0, -1, 1.5, 1441, "480", null].map((evidence_ttl_minutes) => ({ evidence_ttl_minutes })),
  ]) {
    const invalid = { ...site, business_ai: policy };
    assert.ok(errors(invalid).length);
    assert.equal(normalizeSpec(invalid).ok, false);
    assert.equal(parseSpecText(JSON.stringify(invalid)).ok, false);
  }
  assert.ok(errors({ ...site, on_jev_unavailable: "unknown" }).length);
  assert.equal(parseSpecText(specToYaml(site) + "business_ai: {}\n").ok, false);
});

test("method entries and hook resources are checked only when a site opts in", () => {
  for (const change of [
    { entries: ["/login"] },
    { entries: ["GET /{id}"] },
    { entries: ["HEAD /{id}/"] },
    { session: { header: "X-Xshield-Page" } },
    { session: { header: "x-XSHIELD-Action" } },
    { session: { header: "Cookie" } },
    { session: { cookie: "xshield-visitor" } },
    { session: { cookie: "__Host-xshield-visitor" } },
    { entries: ["GET /_xshield/{id}"] },
    { entries: ["HEAD /{id}/visitor-v1.js"] },
    { bypass: ["/_xshield/visitor-v1.js"] },
    { routes: [{ path: "/_xshield", name_from: [["query.action"]] }] },
    { routes: [{ path: "/api", name_from: [["body.op", "header.X-Xshield-Page"]] }] },
    { routes: [{ path: "/api", name_from: [["header.x-xshield-action"]] }] },
    { authorization: { rules: [{ key: "GET /_xshield/{id}", action: "read", role: "admin" }] } },
  ]) {
    assert.ok(errors({ ...site, ...change }).length, JSON.stringify(change));
    assert.deepEqual(errors({ ...ordinary, ...change }), []);
  }
  assert.ok(errors({ ...site, session: { cookie: "SID", header: "Authorization" } }).length);
  assert.ok(errors({ ...site, entries: ["GET /*"] }).length);
  assert.deepEqual(errors({ ...site, entries: ["GET /share/{id}"] }), []);
  assert.ok(errors({ ...site, bypass: ["/assets/*"] }).length);
  assert.deepEqual(errors({ ...site, bypass: ["/assets/app.js"] }), []);
  assert.deepEqual(errors({ ...ordinary, entries: ["/login"], bypass: ["/assets/*"] }), []);
});

test("activation, exceptions and rollback stay visible in history and conflict resolution", () => {
  const mine: SiteSpec = { ...site, business_ai: { on_unknown: "allow" } };
  const service: SiteSpec = { ...site, on_jev_unavailable: "allow" };
  assert.match(semanticChanges(ordinary, site).join(" "), /逐次判定/);
  assert.match(semanticChanges(site, ordinary).join(" "), /常规判定/);
  assert.match(semanticChanges(site, mine).join(" "), /无法判断时放行/);
  assert.match(semanticChanges(site, service).join(" "), /服务故障时/);
  assert.equal(valueText("business_ai", undefined), "常规判定");
  const conflict = rebaseSpec(site, mine, ordinary);
  assert.deepEqual(
    conflict.conflicts.map((item) => item.field),
    ["business_ai"],
  );
  assert.equal(conflict.spec.business_ai, undefined);
  const chosen = rebaseSpec(site, mine, ordinary, { business_ai: "mine" });
  assert.deepEqual(chosen.spec.business_ai, { evidence_ttl_minutes: 480, on_unknown: "allow" });
  const merged = rebaseSpec(site, mine, service);
  assert.deepEqual(merged.conflicts, []);
  assert.equal(merged.spec.on_jev_unavailable, "allow");
  assert.equal(merged.spec.business_ai?.on_unknown, "allow");
});

test("generated names handle case, reserved routes, truncation and occupied suffixes", () => {
  assert.equal(generatedSiteName("Orders.Example.Test", []), site.name);
  assert.equal(generatedSiteName("new", []), "new-2");
  assert.equal(generatedSiteName("validate", ["validate-2"]), "validate-3");
  const prefix = "s".repeat(64);
  assert.equal(generatedSiteName(`${prefix}.test`, [prefix]), `${prefix.slice(0, 62)}-2`);
});
