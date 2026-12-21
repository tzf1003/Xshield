import assert from "node:assert/strict";
import { test } from "node:test";
import type { RequestDetail, TraceBusinessAi } from "../src/api/types.ts";
import { coverageRate } from "../src/features/overview/business-coverage.ts";
import {
  analysisPending,
  answerText,
  batchText,
  businessExplanation,
  deliveryText,
  evidenceText,
  targetRows,
} from "../src/features/request-detail/business-ai.ts";
import { pipelineSteps } from "../src/features/request-detail/detail-model.ts";
import { requestDetails } from "./helpers/fixtures.ts";

const base: TraceBusinessAi = {
  version: 1,
  mode: "sync",
  action: "edit",
  targets: [],
  targets_omitted: 0,
  hook: "missing",
  partial: false,
  status: "completed",
  attempts: 1,
  batches: 1,
  reason_source: "gateway",
  references_supported: false,
  references_complete: false,
  policy: "unknown_allow",
  model: "unknown",
};

function sample(ai: TraceBusinessAi): RequestDetail {
  const detail = requestDetails[0];
  if (!detail) throw new Error("missing request fixture");
  return {
    ...detail,
    jev: null,
    trace: { v: 1, business_ai: ai },
    summary: { ...detail.summary, decision_path: "jev_unavailable", outcome: "unjudged" },
  };
}

test("business coverage retains small gaps and excludes empty denominators", () => {
  assert.equal(coverageRate(0, 0), "—");
  assert.equal(coverageRate(2, 3), "66.67%");
  assert.equal(coverageRate(99999, 100000), ">99.99%");
  assert.equal(coverageRate(100000, 100000), "100%");
});

test("batch accounting separates retries from unsent batches even for a partial reply", () => {
  const counted = {
    ...base,
    partial: true,
    attempts: 5,
    batches: 4,
    started_batches: 3,
    finished_batches: 2,
  };
  assert.deepEqual(batchText(counted), {
    calls: "5 次尝试 · 重试 2 次",
    batches: "计划 4 批 · 已发起 3 批 · 已解析回答 2 批 · 未发送 1 批",
  });
  assert.deepEqual(batchText({ ...base, started_batches: 1 }), {
    calls: "1 次尝试 · 重试 0 次",
    batches: "计划 1 批 · 已发起 1 批 · 已解析回答 0 批 · 未发送 0 批",
  });
  const inconsistent = batchText({ ...counted, attempts: 1, batches: 1 });
  assert.match(inconsistent.calls, /重试 0 次/);
  assert.match(inconsistent.batches, /未发送 0 批/);
});

test("legacy calls and a queued plan carry no inferred batch success or retry counts", () => {
  assert.deepEqual(batchText({ ...base, attempts: 4, batches: 2 }), {
    calls: "4 次尝试",
    batches: "计划 2 批 · 分批进度未记录",
  });
  assert.deepEqual(batchText({ ...base, attempts: 0, status: "queued", model: undefined }), {
    calls: "0 次尝试",
    batches: "计划 1 批",
  });
});

test("the applied UNKNOWN policy and service faults have distinct explanations", () => {
  const unknown = sample(base);
  assert.match(businessExplanation(unknown) ?? "", /无法判断时例外放行/);
  const failed = sample({
    ...base,
    model: undefined,
    status: "failed",
    failure: "JEV_TIMEOUT",
    policy: "unavailable_allow",
  });
  assert.match(businessExplanation(failed) ?? "", /超时.*服务故障时例外放行/);
  const steps = pipelineSteps(unknown.summary, unknown.trace, null);
  assert.deepEqual(
    steps.filter((s) => s.decisive).map((s) => s.id),
    ["jev"],
  );
  assert.equal(
    steps.some((s) => ["fast", "cache"].includes(s.id)),
    false,
  );
  assert.equal(
    answerText({ ...base, status: "dropped", attempts: 0, failure: "JEV_QUEUE_FULL" }),
    "队列已满",
  );
  assert.equal(businessExplanation({ ...unknown, trace: { v: 0 } }), null);
});

test("a post-decision allow leaves the original refusal as the only decisive step", () => {
  const ai: TraceBusinessAi = { ...base, mode: "async", policy: "expired_session", model: "allow" };
  const detail = sample(ai);
  detail.summary.outcome = "blocked";
  detail.summary.decision_path = "no_session";
  const steps = pipelineSteps(detail.summary, detail.trace, null);
  assert.equal(steps.filter((s) => s.decisive).length, 1);
  assert.equal(steps.at(-1)?.id, "analysis");
  assert.equal(steps.at(-1)?.decisive, false);
  assert.match(businessExplanation(detail) ?? "", /转发前拦截请求.*事后分析.*允许/);
  assert.equal(analysisPending(ai), false);
  assert.equal(analysisPending({ ...ai, status: "started" }), true);
  assert.equal(analysisPending({ ...ai, status: "queued" }), true);
  detail.trace.authorization = { reason: "response_denied", high_risk: true };
  assert.match(deliveryText(detail), /收到源站响应.*响应正文/);
  detail.summary.outcome = "would_block";
  assert.match(deliveryText(detail), /观察模式.*照常转发/);
});

test("missing references, conflicting reports and old protocol reasons stay distinct", () => {
  const ai: TraceBusinessAi = {
    ...base,
    hook: "conflict",
    reason: "synthetic_unrecognized_text",
    targets: [
      {
        object: "0123456789abcdef",
        source: null,
        origin: "allow",
        page: "disabled",
        conflict: true,
      },
      {
        object: "0123456789abcdef",
        source: null,
        origin: "unknown",
        page: "missing",
        conflict: false,
      },
    ],
  };
  const rows = targetRows(ai);
  assert.notEqual(rows[0]?.key, rows[1]?.key);
  assert.equal(rows[0]?.pageText, "不可用");
  assert.equal(rows[1]?.pageText, "未报告");
  assert.equal(evidenceText(ai).reason, "未提供原因码");
  assert.equal(evidenceText(ai).references, "未提供引用");
  assert.equal(evidenceText({ ...ai, references_supported: true }).references, "引用不完整");
});
