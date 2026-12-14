import assert from "node:assert/strict";
import { test } from "node:test";
import type {
  ObjectFunctionEntry,
  RequestRow,
  SiteSpec,
  Trace,
  TraceAction,
  VisitorActions,
} from "../src/api/types.ts";
import { pipelineSteps } from "../src/features/request-detail/detail-model.ts";
import { parseSpecText, rebaseSpec } from "../src/features/sites/spec-model.ts";
import { canonical, semanticChanges } from "../src/lib/diff.ts";
import { explainRecord } from "../src/lib/explain.ts";
import { parseFilter } from "../src/lib/filter-dsl.ts";
import { validateSpec } from "../src/lib/site-validate.ts";
import { newVisitorActions } from "../src/lib/visitor-actions.ts";
import { sessionText } from "../src/lib/visitor-trace.ts";
import { errorText } from "../src/lib/vocab.ts";
import { specToJson, specToYaml } from "../src/lib/yaml.ts";
import { requestDetails } from "./helpers/fixtures.ts";

const base: SiteSpec = {
  name: "juice",
  hosts: ["juice.example.com"],
  origin: "http://localhost",
  session: { cookie: "SID" },
  entries: ["/"],
  bypass: ["/main.js"],
};
const actions = newVisitorActions();
const rule = actions.rules[0];
rule.from.html_sha256 = "a".repeat(64);
rule.from.scripts = [
  { path: "/main.js", sha256: "b".repeat(64) },
  { path: "/chunk.mjs", sha256: "c".repeat(64) },
];
const spec = { ...base, visitor_actions: actions };

test("visitor releases survive YAML, JSON, unrelated edits and version conflicts as a unit", () => {
  assert.doesNotMatch(specToYaml(base), /visitor_actions/);
  assert.doesNotMatch(specToYaml(spec), /diagnostics/);
  assert.deepEqual(validateSpec(spec), { errors: [], warnings: [] });
  for (const diagnostics of [undefined, false, true]) {
    const changed = { ...spec, visitor_actions: { ...actions, diagnostics } };
    for (const text of [specToYaml(changed), specToJson(changed)]) {
      const parsed = parseSpecText(text);
      assert.ok(parsed.ok);
      assert.equal(canonical(parsed.spec), canonical(changed));
    }
  }
  const active: SiteSpec = { ...spec, visitor_actions: { ...actions, mode: "active" } };
  const latest = { ...spec, visitor_actions: { ...actions, diagnostics: true } };
  assert.match(semanticChanges(spec, active).join(), /预览 → 生效/);
  assert.match(semanticChanges(spec, latest).join(), /诊断开启/);
  assert.match(semanticChanges(active, base).join(), /生效 → 关闭/);
  assert.deepEqual(
    rebaseSpec(spec, { ...spec, origin: "https://localhost" }, latest).spec.visitor_actions,
    latest.visitor_actions,
  );
  assert.equal(rebaseSpec(spec, active, latest).conflicts[0]?.field, "visitor_actions");
  assert.deepEqual(
    rebaseSpec(spec, active, latest, { visitor_actions: "mine" }).spec.visitor_actions,
    active.visitor_actions,
  );
});

test("closed rule structure rejects unknown and duplicate keys and invalid roles", () => {
  const yaml = specToYaml(spec);
  for (const text of [
    yaml.replace("mode: preview", "mode: preview\n  mode: active"),
    specToJson(spec).replace('"mode":', '"mode":"preview","mode":'),
  ])
    assert.equal(parseSpecText(text).ok, false);
  for (const invalid of [
    null,
    { ...actions, mode: "observe" },
    { ...actions, diagnostics: "false" },
    { ...actions, rules: [] },
    { ...actions, rules: [rule, rule] },
    ...[
      { ...rule, key: "POST /other" },
      { ...rule, from: { ...rule.from, extra: true } },
      { ...rule, json: { messages: [{ role: ["user", "user"], content: "string" }] } },
      { ...rule, json: { messages: [{ role: ["system"], content: "string" }] } },
      { ...rule, json: { messages: [{ role: ["user"], content: "string", extra: 1 }] } },
    ].map((item) => ({ ...actions, rules: [item] })),
  ]) {
    assert.equal(parseSpecText(JSON.stringify({ ...spec, visitor_actions: invalid })).ok, false);
  }
});

test("release paths, hashes, policy conflicts and diagnostics are checked before saving", () => {
  const invalidFrom = (change: Partial<typeof rule.from>) => ({
    ...spec,
    visitor_actions: { ...actions, rules: [{ ...rule, from: { ...rule.from, ...change } }] },
  });
  const page = { ...invalidFrom({ entry: "/app/home" }), entries: ["/app/*", "/app/home"] };
  assert.deepEqual(validateSpec(page).errors, []);
  for (const invalid of [
    { ...page, entries: ["/app/*"] },
    invalidFrom({ entry: "/missing" }),
    invalidFrom({ html_sha256: "A".repeat(64) }),
    invalidFrom({ scripts: [] }),
    invalidFrom({ scripts: [...rule.from.scripts, ...rule.from.scripts] }),
    invalidFrom({ scripts: [{ path: "//cdn.example.com/main.js", sha256: "a".repeat(64) }] }),
    { ...spec, entries: ["/", "/rest/*"] },
    { ...spec, bypass: ["/rest/chat"] },
    { ...spec, session: { header: "X-Xshield-Action" } },
    { ...spec, routes: [{ path: "/rest", name_from: [["header.Name"]] }] },
    { ...spec, objects: { functions: [{ key: rule.key, tier: "admin" }] } },
    { ...spec, objects: { slots: [{ key: "POST /rest/{name} body.id" }] } },
    { ...spec, advanced: { field_kinds: [{ field: "role", kind: "role" }] } },
  ])
    assert.ok(validateSpec(invalid).errors.some((e) => e.group === "visitor_actions"));
  const warnings = validateSpec({
    ...spec,
    on_jev_unavailable: "allow",
    visitor_actions: { ...actions, diagnostics: true },
  }).warnings;
  assert.match(warnings.map((w) => w.message).join(), /未经判定.*不参与授权/);
  assert.match(errorText("SITE_CONFIG_VISITOR_ACTIONS_INVALID"), /访客功能/);
});

test("only the governing function can put visitor chat in the admin tier", () => {
  const conflict = (...functions: ObjectFunctionEntry[]) =>
    validateSpec({ ...spec, objects: { functions } }).errors.find(
      (e) => e.group === "visitor_actions",
    )?.message;
  const admin: ObjectFunctionEntry = {
    key: "POST /rest/{name}",
    source: "admin",
    tier: "admin",
    reliability: "high",
  };
  const open: ObjectFunctionEntry = { key: "POST /{name}/chat", source: "admin" };
  for (const key of [admin.key, "POST /{name}/CHAT", "POST /{name}/{name}", "POST /REST/chat"]) {
    assert.ok(conflict({ ...admin, key })?.includes(`命中管理档功能 ${key}`));
  }
  assert.ok(conflict(open, admin));
  assert.equal(conflict(admin, { ...open, key: rule.key }), undefined);
  const medium = { ...admin, reliability: "medium" as const };
  assert.equal(conflict(open, medium), undefined);
  assert.ok(conflict(medium, open));
  for (const key of [
    "GET /rest/{name}",
    "POST /rest/{id}",
    "POST /{id}/chat",
    "POST /rest/{name}/detail",
    "POST /other/{name}",
  ]) {
    assert.equal(conflict({ ...admin, key }), undefined);
  }
});

const sample = requestDetails[0];
if (!sample) throw new Error("missing request fixture");
const row: RequestRow = {
  ...sample.summary,
  method: "POST",
  path: "/rest/chat",
  logical_path: "/rest/chat",
  decision_path: "no_session",
  outcome: "blocked",
  status: 401,
  session: "",
  context: null,
  jev: null,
};
const visitor = { v: 1, visitor: "0123456789abcdef" };
function action(
  reason: TraceAction["reason"],
  mode: VisitorActions["mode"] = "active",
): TraceAction {
  return { key: rule.key, mode, reason };
}
function explain(trace: Trace, summary = row) {
  return explainRecord({ ...summary, jev: null, trace });
}

test("visitor 401, unrecognized credential, missing and business identities remain distinct", () => {
  assert.match(explain(visitor), /已识别访客.*未调用 Jev.*401/);
  assert.match(explain({ ...visitor, unrecognized_credential: true }), /^业务凭证未获认可/);
  assert.equal(sessionText(row, { v: 1 }), "无会话");
  assert.match(sessionText({ ...row, context: "address" }, visitor), /^访客 /);
  assert.match(
    sessionText({ ...row, context: "session", session: "a".repeat(16) }, { v: 1 }),
    /^业务会话 /,
  );
  assert.match(explain({ v: 0 }), /旧格式/);
  assert.match(explain({ v: 1 }), /请求没有会话凭证/);
});

test("preview keeps the old decision, reports never decide, active requests reflect the actual outcome", () => {
  const preview = { ...visitor, action: action("action_matched", "preview") };
  assert.match(explain(preview), /可进入聊天判定.*原策略.*401/);
  const active = { ...visitor, action: action("action_matched") };
  assert.match(
    explain(active, { ...row, decision_path: "jev_allow", outcome: "allowed", status: 200 }),
    /Jev 已通过.*已转发/,
  );
  assert.match(
    explain(active, { ...row, decision_path: "jev_unavailable", outcome: "unjudged", status: 200 }),
    /没有经过判定/,
  );
  assert.match(explain({ ...visitor, action: action("release_changed") }), /已失效/);
  const rejected: RequestRow = {
    ...row,
    decision_path: "visitor_rejected",
    outcome: "would_block",
    status: 200,
  };
  const reports = [
    "matched",
    "missing",
    "invalid",
    "duplicate",
    "late",
    "mismatch",
    "ambiguous",
  ] as const;
  for (const report of reports) {
    const trace = { ...visitor, action: { ...action("shape_mismatch"), report } };
    const steps = pipelineSteps(rejected, trace, null);
    assert.deepEqual(
      steps.filter((s) => s.decisive).map((s) => s.id),
      ["action"],
    );
    assert.match(steps.find((s) => s.id === "action")?.notes.join() ?? "", /仅用于诊断/);
    assert.match(explain(trace, rejected), /请求结构.*观察模式.*照常转发/);
    assert.doesNotMatch(explain(trace, rejected), /Jev 判定为|返回 403/);
  }
  assert.deepEqual(parseFilter("decision:visitor_rejected").params, {
    decision_path: "visitor_rejected",
  });
});

test("the gateway can refuse an expired page after Jev returned ALLOW", () => {
  const record = requestDetails.find((detail) => detail.jev?.failure === null)?.jev;
  assert.ok(record);
  const jev = {
    ...record,
    conclusion: "allow" as const,
    access: { ALLOW: 1 },
    attack: { BENIGN: 1 },
  };
  const trace = { ...visitor, action: action("page_expired") };
  const explanation = explainRecord({ ...row, jev, trace });
  assert.match(explanation, /Jev 返回后.*复核.*过期.*401/);
  assert.doesNotMatch(explanation, /调用 Jev 前|未调用|已转发/);
  const steps = pipelineSteps(row, trace, jev);
  assert.deepEqual(
    steps.slice(-3).map((step) => step.id),
    ["jev", "recheck", "execute"],
  );
  assert.deepEqual(
    steps.filter((step) => step.decisive).map((step) => step.id),
    ["recheck"],
  );
  assert.match(steps.find((step) => step.id === "jev")?.reason ?? "", /ALLOW/);
  assert.match(
    explainRecord({ ...row, jev: { ...jev, failure: "JEV_CALL_LIMIT" }, trace }),
    /未发出 Jev 调用/,
  );
});
