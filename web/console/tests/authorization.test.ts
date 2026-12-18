import assert from "node:assert/strict";
import { test } from "node:test";
import type { AuthorizationRule, RequestRow, SiteSpec, Trace } from "../src/api/types.ts";
import { parseAuthorizationReport } from "../src/features/overview/authorization-report.ts";
import { pipelineSteps } from "../src/features/request-detail/detail-model.ts";
import { planCounts, planList } from "../src/features/requests/query.ts";
import {
  ruleCandidates,
  sourceCandidates,
} from "../src/features/sites/authorization-candidates.ts";
import { authorizationEffects } from "../src/features/sites/authorization-effects.ts";
import { parseSpecText, rebaseSpec } from "../src/features/sites/spec-model.ts";
import { canonical, semanticChanges } from "../src/lib/diff.ts";
import { explainRecord } from "../src/lib/explain.ts";
import { parseFilter, serializeFilter } from "../src/lib/filter-dsl.ts";
import { judgePath, parseMethodKey, suggestEntry } from "../src/lib/patterns.ts";
import { validateSpec } from "../src/lib/site-validate.ts";
import { newVisitorActions } from "../src/lib/visitor-actions.ts";
import { AUTHORIZATION_REASONS, authorizationReason } from "../src/lib/vocab.ts";
import { specToJson, specToYaml } from "../src/lib/yaml.ts";
import { scoreExample } from "./helpers/authorization-report.ts";
import { requestDetails } from "./helpers/fixtures.ts";

const base: SiteSpec = {
  name: "shop",
  hosts: ["shop.example.com"],
  origin: "http://localhost",
  session: { cookie: "SID" },
  entries: ["GET /", "POST /login", "GET /share/{id}"],
  bypass: ["/logo.svg"],
};
const rule: AuthorizationRule = {
  key: "PATCH /orders/{id}",
  action: "update",
  role: "editor",
  tenant: "query.org",
  object: "path[1]",
  sources: ["GET /mine data[].id"],
  write_fields: ["lines[].name", "price"],
  deny_response_fields: ["data.email"],
};
const policy = (...rules: AuthorizationRule[]): SiteSpec => ({ ...base, authorization: { rules } });
const errors = (spec: unknown) =>
  validateSpec(spec)
    .errors.map((issue) => issue.message)
    .join(" ");

test("entry mode preserves legacy prefixes and matches one nonempty segment for the given verb", () => {
  const legacy = ["/login", "/share/*"];
  assert.deepEqual(legacy.map(suggestEntry), ["POST /login", "GET /share/{id}"]);
  assert.equal(judgePath("/share/a/b", legacy, [], "DELETE").kind, "entry");
  const verdict = (path: string, method: string) =>
    judgePath(path, base.entries, base.bypass ?? [], method).kind;
  assert.equal(verdict("/share/A.b~1", "GET"), "entry");
  assert.equal(verdict("/share/A", "HEAD"), "needs_session");
  for (const path of [
    "/share/",
    "/share/a/",
    "/Share/a",
    "/share/a/b",
    "/share/%41",
    "/share/{id}",
  ])
    assert.equal(verdict(path, "GET"), "needs_session", path);
  assert.equal(verdict("/logo.svg", "HEAD"), "bypass");
  assert.equal(verdict("/logo.svg", "POST"), "needs_session");
  assert.match(errors({ ...base, bypass: ["/static/*"] }), /静态文件/);
  assert.match(errors({ ...base, entries: ["/login", "GET /"] }), /全部/);
  assert.match(errors({ ...base, entries: ["GET /", "GET /"] }), /重复/);
  for (const key of [
    "get /",
    "TRACE /",
    "GET  /",
    "GET /share/*",
    "POST /{}",
    "GET /{id}/{id}",
    "HEAD /{name}",
    "GET /a{id}",
    "GET /a//b",
    "GET /a%20b",
    "GET /..",
    "GET /a;",
    "GET /" + "a".repeat(256),
  ])
    assert.equal(parseMethodKey(key).ok, false, key);
  assert.equal(parseMethodKey("OPTIONS /" + "a".repeat(255)).ok, true);
});

test("the policy cannot shadow public entries, static bypasses, visitor operations or another rule", () => {
  assert.equal(errors(policy(rule)), "");
  assert.match(errors({ ...policy(rule), entries: ["/login"] }), /方法/);
  assert.match(errors(policy()), /256/);
  assert.match(errors(policy({ key: "GET /share/open", action: "read" })), /公开入口/);
  assert.match(errors(policy({ key: "GET /{id}", action: "read" })), /绕过/);
  assert.match(errors(policy(rule, { ...rule, key: "PATCH /{id}/one" })), /重叠/);
  assert.equal(errors(policy(rule, { ...rule, key: "POST /orders/one" })), "");
  assert.match(
    errors({
      ...policy({ key: "POST /rest/{id}", action: "create" }),
      visitor_actions: newVisitorActions(),
    }),
    /访客功能或后继/,
  );
});

test("locations, paired sources and JSON leaves share core's length, depth and uniqueness rules", () => {
  for (const object of ["body[].id", "body.items[].id", "query.order", "path[0]"])
    assert.equal(errors(policy({ ...rule, object })), "");
  assert.equal(
    errors(policy({ ...rule, write_fields: ["[][].id", "a".repeat(128), "x" + "[]".repeat(15)] })),
    "",
  );
  for (const patch of [
    { role: "Editor" },
    { role: "a".repeat(33) },
    { tenant: "query.ids[]" },
    { tenant: "body[].org" },
    { tenant: "header.org" },
    { object: "path[2]" },
    { object: "path[01]" },
    { object: "body.[]" },
    { object: undefined },
    { sources: [] },
    { sources: ["/mine data.id"] },
    { sources: ["GET /mine data[1].id"] },
    { sources: ["GET /mine id", "GET /mine id"] },
    { sources: ["GET /" + "a".repeat(250) + " id"] },
    { sources: Array.from({ length: 33 }, (_, i) => `GET /mine id${i}`) },
    { write_fields: ["data..id"] },
    { write_fields: ["a".repeat(129)] },
    { write_fields: ["x" + "[]".repeat(16)] },
    { deny_response_fields: ["name", "name"] },
  ])
    assert.ok(errors(policy({ ...rule, ...patch })), JSON.stringify(patch));
});

const start: AuthorizationRule = {
  key: "POST /orders",
  action: "create",
  flow: { name: "order", to: "draft", capture: "data.id", ttl_seconds: 1 },
};
const finish: AuthorizationRule = {
  ...rule,
  flow: { name: "order", from: ["draft"], bind: "path[1]", ttl_seconds: 3600 },
};

test("YAML and JSON keep omitted endpoints and reject malformed constraints before an edit", () => {
  const spec = policy(start, finish);
  assert.equal(errors(spec), "");
  for (const text of [JSON.stringify(spec), specToJson(spec), specToYaml(spec)]) {
    const parsed = parseSpecText(text);
    assert.ok(parsed.ok);
    assert.equal(canonical(parsed.spec), canonical(spec));
    assert.deepEqual(parsed.spec.authorization?.rules[0]?.flow?.from, []);
    assert.equal(parsed.spec.authorization?.rules[1]?.flow?.to, "");
  }
  assert.doesNotMatch(specToYaml(base), /authorization/);
  assert.equal(
    parseSpecText(specToJson(spec).replace('"action":', '"action":"read","action":')).ok,
    false,
  );
  for (const authorization of [
    null,
    { rules: [], extra: 1 },
    { rules: [{ ...rule, role: null }] },
    { rules: [{ ...start, action: "destroy" }] },
    { rules: [{ ...rule, hidden: true }] },
    { rules: [{ ...rule, sources: [3] }] },
    { rules: [{ ...start, flow: null }] },
    { rules: [{ ...start, flow: { ...start.flow, from: null } }] },
    { rules: [{ ...start, flow: { ...start.flow, unknown: true } }] },
  ]) {
    const value = { ...base, authorization };
    assert.equal(parseSpecText(JSON.stringify(value)).ok, false);
    assert.match(errors(value), /authorization/);
  }
});

test("flows reject dangling states, cycles even with exits, invalid bindings, capture at the end and invalid TTLs", () => {
  assert.match(errors(policy(start)), /缺少后续/);
  assert.match(errors(policy(finish)), /缺少产生/);
  const middle: AuthorizationRule = {
    key: "POST /approve",
    action: "approve",
    flow: { name: "order", from: ["draft"], to: "draft", ttl_seconds: 10 },
  };
  assert.match(errors(policy(start, middle, finish)), /循环/);
  for (const patch of [
    { from: ["draft", "draft"] },
    { capture: "data.id" },
    { bind: "body.items[].id" },
    { ttl_seconds: 0 },
    { ttl_seconds: 3601 },
    { ttl_seconds: 1.5 },
  ]) {
    assert.ok(
      errors(
        policy(start, {
          ...finish,
          flow: { name: "order", ttl_seconds: 2, ...finish.flow, ...patch },
        }),
      ),
    );
  }
});

test("semantic changes and version conflicts preserve whole workflows and the chosen entry grammar", () => {
  const initial = policy(start, finish);
  const mine = policy(start, { ...finish, role: "manager", action: "approve" });
  const latest = policy(start, { ...finish, tenant: "body.org" });
  assert.match(semanticChanges(initial, mine).join(), /修改授权规则.*修改 → 审批.*角色/);
  assert.match(semanticChanges(initial, base).join(), /移除授权规则/);
  assert.deepEqual(
    rebaseSpec(initial, mine, latest).conflicts.map((c) => c.field),
    ["authorization"],
  );
  assert.equal(
    canonical(rebaseSpec(initial, mine, latest, { authorization: "mine" }).spec),
    canonical(mine),
  );
  const legacy = { ...base, entries: ["/login"] };
  const merged = rebaseSpec(legacy, base, { ...legacy, entries: ["/login", "/home"] });
  assert.equal(merged.conflicts[0]?.field, "entries");
  assert.deepEqual(merged.spec.entries, ["/login", "/home"]);
});

test("candidate choices use compatible active slots only and never turn public responses into evidence", () => {
  const slot = { class: "order", source: "rule" as const };
  const target = "PATCH /orders/{id} path[1]";
  const spec: SiteSpec = {
    ...base,
    objects: {
      functions: [
        { key: "POST /export", tier: "admin", source: "admin" },
        { key: "GET /share/{id}", source: "rule" },
        { key: "GET /{name}", source: "admin" },
      ],
      slots: [
        { ...slot, key: target },
        { ...slot, key: "GET /mine data[].id" },
        { ...slot, key: "GET /all data.id", tier: "public" },
        { ...slot, key: "POST /login user.id", identity: "user" },
        { ...slot, key: "GET /other data.id", class: "item" },
        { ...slot, key: "GET /paused id", paused: true },
        { ...slot, key: "GET /bad query.ids[]" },
        { ...slot, key: "GET /old body.id", paused: true },
      ],
    },
  };
  assert.deepEqual(
    ruleCandidates(spec).map((item) => [item.key, item.admin]),
    [
      ["POST /export", true],
      [rule.key, false],
    ],
  );
  assert.deepEqual(
    sourceCandidates(spec.objects, target).map((slot) => slot.key),
    ["GET /mine data[].id"],
  );
  assert.equal(spec.authorization, undefined);
});

test("authorization reasons round trip across list, counts and the export query", () => {
  const scope = { site: "shop", range: "24h" as const, since: 1, until: 2 };
  for (const reason of [...Object.keys(AUTHORIZATION_REASONS), "future_reason"]) {
    const params = { decision_path: "authorization_denied", authorization_reason: reason };
    const q = serializeFilter(params);
    assert.deepEqual(parseFilter(q), { params, errors: [] });
    for (const query of [
      planList({ q, scope, chip: "blocked", all: false }).query,
      planCounts(q, scope),
    ])
      assert.equal(new URLSearchParams(query).get("authorization_reason"), reason);
  }
  assert.equal(authorizationReason("future_reason"), "future_reason");
  assert.equal(parseFilter("auth:INVALID").errors.length, 1);
});

test("trace distinguishes pre-model checks, post-model refusal, observation and independent response inspection", () => {
  const sample = requestDetails.find((detail) => detail.jev !== null);
  assert.ok(sample);
  const summary: RequestRow = {
    ...sample.summary,
    decision_path: "authorization_denied",
    outcome: "blocked",
    status: 403,
  };
  const auth = {
    rule: rule.key,
    action: rule.action,
    reason: "object_denied",
    high_risk: true,
    source: rule.sources?.[0],
    flow: "order",
  };
  const trace: Trace = {
    v: 1,
    authorization: auth,
    timing: { total_ms: 115, origin_ms: 12, judge_ms: 103 },
  };
  const steps = pipelineSteps(summary, trace, null);
  assert.equal(
    steps.some((step) => step.id === "jev"),
    false,
  );
  assert.match(
    steps.find((step) => step.decisive)?.notes.join() ?? "",
    /object_denied.*GET \/mine.*order/,
  );
  assert.match(
    explainRecord({ ...summary, trace, jev: null, outcome: "would_block" }),
    /对象缺少可信来源依据.*观察模式/,
  );
  const response = {
    ...trace,
    authorization: { ...auth, reason: "response_denied", response: "denied" },
  };
  const after = pipelineSteps(summary, response, sample.jev);
  assert.ok(
    after.findIndex((step) => step.id === "jev") <
      after.findIndex((step) => step.id === "authorization"),
  );
  assert.equal(after.at(-1)?.ms, 12);
  assert.match(explainRecord({ ...summary, trace: response, jev: sample.jev }), /请求已到达源站/);
  assert.doesNotMatch(
    explainRecord({
      ...summary,
      trace: { ...trace, authorization: { ...auth, response: "allowed" } },
      jev: null,
    }),
    /已到达源站/,
  );
  const noSession = pipelineSteps(
    { ...summary, decision_path: "no_session" },
    { ...trace, authorization: { ...auth, reason: "user_missing" } },
    null,
  );
  assert.match(noSession.find((step) => step.id === "authorization")?.reason ?? "", /用户身份/);
});

test("sample latency uses nearest ranks, omits missing timers, and filters on reason independently of outcome", () => {
  const rows = Array.from({ length: 100 }, (_, i) => ({
    decision_path: "authorization_denied" as const,
    authorization_reason: "tenant_denied",
    outcome: "would_block" as const,
    total_ms: i,
    jev: null,
  }));
  const first = rows[0];
  assert.ok(first);
  const stats = authorizationEffects(
    [
      ...rows,
      { ...first, total_ms: null, outcome: "blocked" },
      { ...first, authorization_reason: "matched", outcome: "blocked", total_ms: 1000 },
    ],
    "tenant_denied",
  );
  assert.equal(stats.count, 101);
  assert.equal(stats.total, 102);
  assert.equal(stats.blocked, 1);
  assert.equal(stats.wouldBlock, 100);
  assert.deepEqual(stats.request, { count: 100, p50: 49, p95: 94, p99: 98 });
  assert.equal(stats.jev.p95, null);
});

test("local report validates metric values, interval, groups, coverage and gate consistency", () => {
  const valid = scoreExample();
  const read = (input: unknown) => parseAuthorizationReport(JSON.stringify(input));
  assert.deepEqual(read(valid), valid);
  assert.equal(parseAuthorizationReport("invalid"), null);
  for (const patch of [
    { mode: "other" },
    { coverage: {} },
    { groups: { risk: [] } },
    { passed: true },
    { counts: { cases: -1 } },
    { gates: [] },
    {
      metrics: { ...valid.metrics, correct_block: { ...valid.metrics.correct_block, value: 0.4 } },
    },
    {
      metrics: { ...valid.metrics, false_block: { ...valid.metrics.false_block, ci95: [0.1, 0] } },
    },
  ])
    assert.equal(read({ ...valid, ...patch }), null);
});
