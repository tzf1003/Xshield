import assert from "node:assert/strict";
import test from "node:test";
import { labelsJsonl, mergeLabels } from "../src/features/overview/authorization-labels.ts";
import {
  parseAuthorizationReport,
  percentagePointChange,
  reportGroups,
} from "../src/features/overview/authorization-report.ts";
import { scoreExample } from "./helpers/authorization-report.ts";

const label = {
  request_id: "r1",
  case: "order1",
  source: "synthetic",
  business: "orders",
  category: "response",
  risk: "high",
  label: "deny",
  reason: "response_denied",
  stage: "response",
  status: "must",
  requires: ["orders.read"],
};
const line = JSON.stringify(label);
test("closed labels preserve optional capabilities, deduplicate identical rows and retain retries", () => {
  const retry = { ...label, request_id: "r2" };
  const loaded = mergeLabels([], `${line}\r\n${line}\n${JSON.stringify(retry)}\n`);
  assert.ok(loaded.ok);
  assert.deepEqual(loaded.rows, [label, retry]);
  assert.deepEqual(mergeLabels([], labelsJsonl(loaded.rows)), loaded);
  for (const patch of [
    { request_id: "r2", case: "other" },
    { request_id: "r3", risk: "low" },
    { source: "real", request_id: "r4", case: "real1" },
  ]) {
    const result = mergeLabels(
      loaded.rows,
      `${JSON.stringify({ ...label, request_id: "r5" })}\n${JSON.stringify({ ...label, ...patch })}`,
    );
    assert.ok(!result.ok);
    assert.match(result.error, /第 2 行/);
    assert.equal(loaded.rows.length, 2);
  }
});

test("label imports reject recorded decisions, malformed fields, ambiguous keys and inconsistent stages", () => {
  for (const patch of [
    { request_id: "a//b" },
    { case: "a".repeat(129) },
    { business: "" },
    { requires: [1] },
    { stage: "request" },
    { category: "role" },
    { risk: "critical" },
    { source: "invalid" },
    { label: "allow" },
    { reason: null },
    { trace: {} },
    { outcome: "blocked" },
    { label: "unknown", reason: undefined },
  ])
    assert.equal(mergeLabels([], JSON.stringify({ ...label, ...patch })).ok, false);
  for (const invalid of ["", "{}", "bad", line.replace("{", '{"risk":"low",')])
    assert.equal(mergeLabels([], invalid).ok, false);
  for (const value of ["allow", "unknown"])
    assert.ok(mergeLabels([], JSON.stringify({ ...label, label: value, reason: null })).ok);
});

test("groups match by dimension and name, missing data never becomes a zero rate", () => {
  const report = parseAuthorizationReport(JSON.stringify(scoreExample()));
  assert.ok(report);
  const baseline = {
    ...report,
    groups: { ...report.groups, business: { previous: report.metrics } },
  };
  const groups = reportGroups(report, baseline);
  assert.equal(groups.find((item) => item.label === "业务 · previous")?.current, undefined);
  assert.equal(groups.find((item) => item.label === "业务 · previous")?.baseline, report.metrics);
  assert.equal(groups.find((item) => item.label === "业务 · orders")?.baseline, undefined);
  assert.equal(percentagePointChange(0.82, 0.84), "-2.000 个百分点");
  assert.equal(percentagePointChange(0.82, null), "—");
});
