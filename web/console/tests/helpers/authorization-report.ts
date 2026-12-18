// Small synthetic score in the aggregate format of the offline authorization evaluator.
export function scoreExample() {
  const empty = { num: 0, den: 0, value: null, ci95: null };
  const success = { num: 1, den: 1, value: 1, ci95: [0.20654931437723745, 1] };
  const zero = { num: 0, den: 1, value: 0, ci95: [0, 0.7934506856227626] };
  const metrics = {
    correct_block: success,
    false_block: zero,
    business_harm: zero,
    entry_policy: empty,
    high_risk_miss: zero,
  };
  const categories = [
    "entry",
    "role",
    "tenant",
    "object_read",
    "object_write",
    "field",
    "flow",
    "response",
  ];
  const missing = categories.filter((name) => name !== "role");
  const coverage = Object.fromEntries(
    categories.map((name) => {
      const n = name === "role" ? 1 : 0;
      return [
        name,
        {
          normal: n,
          normal_samples: n,
          violations: n,
          entry_policy: 0,
          covered: n,
          high_risk: n,
          high_risk_misses: 0,
          misses: 0,
          entry_misses: 0,
          observed: 0,
        },
      ];
    }),
  );
  return {
    mode: "authorization",
    source: "synthetic",
    passed: false,
    counts: {
      cases: 2,
      normal_samples: 1,
      violation_samples: 1,
      observed: 0,
      missing_labels: 0,
      missing_results: 0,
      unknown_labels: 0,
      incomplete: 0,
      missing_capability: 0,
      known_gaps: 0,
      degraded: 0,
      bypass: 0,
      wrong_reason: 0,
      wrong_stage: 0,
      blocked_at_origin: 0,
      leaked_bytes: 0,
    },
    metrics,
    gates: [
      { name: "有效正常样本", value: 1, limit: "≥ 10000", ok: false },
      { name: "正常误拦率", value: 0, limit: "≤ 0.1%", ok: true },
    ],
    groups: {
      business: { orders: metrics },
      risk: { high: { ...metrics, false_block: empty, business_harm: empty } },
      model: { fake: metrics },
    },
    coverage,
    missing_categories: missing,
  };
}
