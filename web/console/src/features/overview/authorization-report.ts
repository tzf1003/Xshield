// Aggregate output of tests/security-lab/effectiveness/authorization.py. The scorer owns the gates.
import { isRecord } from "../../lib/storage.ts";

export const METRICS = {
  correct_block: "正确授权原因实际拦截率",
  false_block: "正常误拦率",
  business_harm: "正常业务误伤率",
  entry_policy: "入口策略拒绝符合率",
  high_risk_miss: "高风险必测漏拦率",
};
export const DIMENSIONS = { business: "业务", risk: "风险", model: "模型" };
export const CATEGORIES = {
  entry: "入口",
  role: "角色",
  tenant: "租户",
  object_read: "对象读取",
  object_write: "对象写入",
  field: "字段",
  flow: "流程",
  response: "响应",
};
export const SAMPLE_COUNTS = {
  cases: "独立样本",
  normal_samples: "有效正常样本",
  violation_samples: "有效违规样本",
  observed: "观察样本",
  missing_labels: "结果缺标签",
  missing_results: "标签缺结果",
  unknown_labels: "权限未知",
  incomplete: "证据不全",
  missing_capability: "缺能力",
  known_gaps: "已知缺口",
  degraded: "降级",
  bypass: "绕过",
  wrong_reason: "原因或路径不符",
  wrong_stage: "阶段不符",
  blocked_at_origin: "被拦请求到达源站",
  leaked_bytes: "拦截模式泄露字节",
};
const COVERAGE = [
  "normal",
  "normal_samples",
  "violations",
  "entry_policy",
  "covered",
  "high_risk",
  "high_risk_misses",
  "misses",
  "entry_misses",
  "observed",
] as const;

type Rate = { num: number; den: number; value: number | null; ci95: [number, number] | null };
type Metrics = Record<keyof typeof METRICS, Rate>;
type Gate = { name: string; value: number | null; limit: string; ok: boolean };
export type AuthorizationReport = {
  mode: "authorization";
  source: "real" | "synthetic" | null;
  passed: boolean;
  counts: Record<keyof typeof SAMPLE_COUNTS, number>;
  metrics: Metrics;
  gates: Gate[];
  groups: Record<keyof typeof DIMENSIONS, Record<string, Metrics>>;
  coverage: Record<string, Record<(typeof COVERAGE)[number], number>>;
  missing_categories: string[];
};

function count(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

function share(value: unknown): value is number {
  return typeof value === "number" && value >= 0 && value <= 1;
}

function rate(value: unknown): boolean {
  if (!isRecord(value) || !count(value.num) || !count(value.den) || value.num > value.den)
    return false;
  const ci = value.ci95;
  if (!value.den) return value.value === null && ci === null;
  return (
    share(value.value) &&
    Math.abs(value.value - value.num / value.den) < 1e-9 &&
    Array.isArray(ci) &&
    ci.length === 2 &&
    share(ci[0]) &&
    share(ci[1]) &&
    ci[0] <= value.value &&
    value.value <= ci[1]
  );
}

function metrics(value: unknown): boolean {
  return isRecord(value) && Object.keys(METRICS).every((key) => rate(value[key]));
}

function gate(value: unknown): value is Gate {
  return (
    isRecord(value) &&
    typeof value.name === "string" &&
    value.name.length > 0 &&
    typeof value.limit === "string" &&
    typeof value.ok === "boolean" &&
    (value.value === null || (value.limit.includes("%") ? share(value.value) : count(value.value)))
  );
}

function isReport(value: unknown): value is AuthorizationReport {
  if (
    !isRecord(value) ||
    value.mode !== "authorization" ||
    !(value.source === null || value.source === "real" || value.source === "synthetic")
  )
    return false;
  const { counts, gates, coverage, groups, missing_categories: missing } = value;
  return (
    isRecord(counts) &&
    Object.keys(SAMPLE_COUNTS).every((name) => count(counts[name])) &&
    metrics(value.metrics) &&
    Array.isArray(gates) &&
    gates.length > 0 &&
    gates.every(gate) &&
    new Set(gates.map((item) => item.name)).size === gates.length &&
    value.passed === gates.every((item) => item.ok) &&
    isRecord(coverage) &&
    Object.keys(CATEGORIES).every((name) => Object.hasOwn(coverage, name)) &&
    Object.values(coverage).every(
      (row) => isRecord(row) && COVERAGE.every((key) => count(row[key])),
    ) &&
    Array.isArray(missing) &&
    missing.every((key) => typeof key === "string" && Object.hasOwn(coverage, key)) &&
    isRecord(groups) &&
    Object.keys(DIMENSIONS).every((key) => {
      const rows = groups[key];
      return isRecord(rows) && Object.values(rows).every(metrics);
    })
  );
}

export function parseAuthorizationReport(text: string): AuthorizationReport | null {
  try {
    const report: unknown = JSON.parse(text);
    return isReport(report) ? report : null;
  } catch {
    return null;
  }
}

export function reportGroups(current: AuthorizationReport, baseline: AuthorizationReport | null) {
  return (Object.keys(DIMENSIONS) as (keyof typeof DIMENSIONS)[]).flatMap((dimension) => {
    const now = current.groups[dimension];
    const before = baseline?.groups[dimension];
    const names = new Set([...Object.keys(now), ...Object.keys(before ?? {})]);
    return Array.from(names, (name) => ({
      label: `${DIMENSIONS[dimension]} · ${name}`,
      current: Object.hasOwn(now, name) ? now[name] : undefined,
      baseline: before && Object.hasOwn(before, name) ? before[name] : undefined,
    }));
  });
}

export function percentagePointChange(current: number | null, baseline: number | null) {
  if (current === null || baseline === null) return "—";
  const delta = Number(((current - baseline) * 100).toFixed(3));
  return `${delta > 0 ? "+" : ""}${delta.toFixed(3)} 个百分点`;
}
