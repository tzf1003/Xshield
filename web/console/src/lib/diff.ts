// Differences between two site configurations: a line diff for the YAML text, and a list of
// human-readable changes for the version history and the save dialog (docs/06 6.4.9).

import type { RouteRule, SiteSpec } from "../api/types.ts";
import { authorizationChanges } from "./authorization.ts";
import { businessSummary } from "./business-ai.ts";
import { declarationChanges, objectChanges } from "./objects-validate.ts";
import { takeoverChanges } from "./takeover.ts";
import { ACTION_MODE, orderedActions } from "./visitor-actions.ts";
import { orderSpec, specToYaml } from "./yaml.ts";

export type LineOp = { op: "eq" | "add" | "del"; text: string };

/** Longest-common-subsequence line diff. Configurations are small, so O(n·m) is fine. */
export function lineDiff(before: string, after: string): LineOp[] {
  const a = before.length === 0 ? [] : before.split("\n");
  const b = after.length === 0 ? [] : after.split("\n");
  const n = a.length;
  const m = b.length;
  const table: number[][] = Array.from({ length: n + 1 }, () => new Array<number>(m + 1).fill(0));
  for (let i = n - 1; i >= 0; i -= 1) {
    for (let j = m - 1; j >= 0; j -= 1) {
      const row = table[i];
      const below = table[i + 1];
      if (!row || !below) continue;
      row[j] = a[i] === b[j] ? (below[j + 1] ?? 0) + 1 : Math.max(below[j] ?? 0, row[j + 1] ?? 0);
    }
  }
  const ops: LineOp[] = [];
  let i = 0;
  let j = 0;
  while (i < n && j < m) {
    if (a[i] === b[j]) {
      ops.push({ op: "eq", text: a[i] ?? "" });
      i += 1;
      j += 1;
    } else if ((table[i + 1]?.[j] ?? 0) >= (table[i]?.[j + 1] ?? 0)) {
      ops.push({ op: "del", text: a[i] ?? "" });
      i += 1;
    } else {
      ops.push({ op: "add", text: b[j] ?? "" });
      j += 1;
    }
  }
  while (i < n) {
    ops.push({ op: "del", text: a[i] ?? "" });
    i += 1;
  }
  while (j < m) {
    ops.push({ op: "add", text: b[j] ?? "" });
    j += 1;
  }
  return ops;
}

export function yamlDiff(before: SiteSpec | null, after: SiteSpec | null): LineOp[] {
  const left = before ? specToYaml(before) : "";
  const right = after ? specToYaml(after) : "";
  return lineDiff(left, right);
}

const MODE_TEXT: Record<string, string> = { observe: "观察", enforce: "拦截" };
const UNAVAILABLE_TEXT: Record<string, string> = { deny: "拒绝", allow: "放行" };
const OVER_LIMIT_TEXT: Record<string, string> = {
  allow: "判定前 1 MiB 并放行",
  reject: "拒绝（413）",
};
const ADVANCED_TEXT: Record<string, { label: string; unit: string }> = {
  jev_timeout_ms: { label: "Jev 超时", unit: " ms" },
  session_calls_per_minute: { label: "会话调用上限", unit: " 次/分钟" },
  address_calls_per_minute: { label: "地址调用上限", unit: " 次/分钟" },
  allow_cache_minutes: { label: "放行缓存时长", unit: " 分钟" },
};
const DEFAULTS: Record<string, string> = {
  jev_timeout_ms: "默认",
  session_calls_per_minute: "默认",
  address_calls_per_minute: "默认",
  allow_cache_minutes: "默认",
};

function setDiff(before: string[], after: string[]): { added: string[]; removed: string[] } {
  const left = new Set(before);
  const right = new Set(after);
  return {
    added: after.filter((item) => !left.has(item)),
    removed: before.filter((item) => !right.has(item)),
  };
}

/** Route rules by path: a rule added or removed, or one whose interface-name sources changed. */
function routeChanges(before: RouteRule[], after: RouteRule[]): string[] {
  const left = new Map(before.map((rule): [string, RouteRule] => [rule.path, rule]));
  const right = new Map(after.map((rule): [string, RouteRule] => [rule.path, rule]));
  const changes: string[] = [];
  for (const rule of after) {
    if (!left.has(rule.path)) changes.push(`接口名规则 ＋1：${rule.path}`);
  }
  for (const rule of before) {
    if (!right.has(rule.path)) changes.push(`接口名规则 －1：${rule.path}`);
  }
  for (const rule of after) {
    const old = left.get(rule.path);
    if (old && JSON.stringify(old.name_from) !== JSON.stringify(rule.name_from)) {
      changes.push(`接口名规则 改动：${rule.path}`);
    }
  }
  return changes;
}

/** Human-readable changes, e.g. `入口 ＋1：/rest/admin/application-configuration`. */
export function semanticChanges(before: SiteSpec | null, after: SiteSpec | null): string[] {
  if (!before && after) return ["创建站点"];
  if (before && !after) return ["删除站点"];
  if (!before || !after) return [];
  const changes: string[] = [];
  const entries = setDiff(before.entries, after.entries);
  for (const rule of entries.added) changes.push(`入口 ＋1：${rule}`);
  for (const rule of entries.removed) changes.push(`入口 －1：${rule}`);
  changes.push(...authorizationChanges(before.authorization, after.authorization));
  const bypass = setDiff(before.bypass ?? [], after.bypass ?? []);
  for (const rule of bypass.added) changes.push(`绕过 ＋1：${rule}`);
  for (const rule of bypass.removed) changes.push(`绕过 －1：${rule}`);
  const oldActions = before.visitor_actions;
  const actions = after.visitor_actions;
  for (const rule of actions?.rules ?? []) {
    const previous = oldActions?.rules.find((item) => item.key === rule.key)?.continuation;
    const next = rule.continuation;
    if (JSON.stringify(previous) !== JSON.stringify(next)) {
      changes.push(
        `${rule.key} 的后继请求 ${next?.key ?? previous?.key} · ${next ? ACTION_MODE[next.mode] : "移除"}`,
      );
    }
  }
  const keys = (actions ?? oldActions)?.rules.map((rule) => rule.key).join("、");
  if (oldActions?.mode !== actions?.mode) {
    changes.push(
      `访客功能 ${keys} ${oldActions ? ACTION_MODE[oldActions.mode] : "关闭"} → ${actions ? ACTION_MODE[actions.mode] : "关闭"}`,
    );
  }
  if (
    oldActions &&
    actions &&
    JSON.stringify(orderedActions(oldActions)?.rules) !==
      JSON.stringify(orderedActions(actions)?.rules)
  )
    changes.push(`访客功能 ${keys} 访问依据已更新`);
  if (Boolean(oldActions?.diagnostics) !== Boolean(actions?.diagnostics))
    changes.push(`访客功能浏览器诊断${actions?.diagnostics ? "开启" : "关闭"}`);
  changes.push(...routeChanges(before.routes ?? [], after.routes ?? []));
  if (before.hosts.join(",") !== after.hosts.join(",")) {
    changes.push(`Host ${before.hosts.join("、")} → ${after.hosts.join("、")}`);
  }
  if (before.origin !== after.origin) changes.push(`源站 ${before.origin} → ${after.origin}`);
  const oldCred = before.session.cookie
    ? `Cookie ${before.session.cookie}`
    : `请求头 ${before.session.header ?? ""}`;
  const newCred = after.session.cookie
    ? `Cookie ${after.session.cookie}`
    : `请求头 ${after.session.header ?? ""}`;
  if (oldCred !== newCred) changes.push(`会话凭证 ${oldCred} → ${newCred}`);
  const oldMode = before.mode ?? "observe";
  const newMode = after.mode ?? "observe";
  if (oldMode !== newMode) {
    changes.push(`模式 ${MODE_TEXT[oldMode] ?? oldMode} → ${MODE_TEXT[newMode] ?? newMode}`);
  }
  const oldUnavail = before.on_jev_unavailable ?? "deny";
  const newUnavail = after.on_jev_unavailable ?? "deny";
  const oldBusiness = before.business_ai ? businessSummary(before.business_ai) : "常规判定";
  const newBusiness = after.business_ai ? businessSummary(after.business_ai) : "常规判定";
  if (oldBusiness !== newBusiness) changes.push(`业务判定 ${oldBusiness} → ${newBusiness}`);
  if (oldUnavail !== newUnavail) {
    const label = after.business_ai ? "Jev 服务故障时" : "Jev 不可用时";
    changes.push(
      `${label} ${UNAVAILABLE_TEXT[oldUnavail] ?? oldUnavail} → ${UNAVAILABLE_TEXT[newUnavail] ?? newUnavail}`,
    );
  }
  const oldOver = before.on_body_over_limit ?? "allow";
  const newOver = after.on_body_over_limit ?? "allow";
  if (oldOver !== newOver) {
    changes.push(`请求体超过 1 MiB ${OVER_LIMIT_TEXT[oldOver]} → ${OVER_LIMIT_TEXT[newOver]}`);
  }
  const oldAdv = before.advanced ?? {};
  const newAdv = after.advanced ?? {};
  for (const key of Object.keys(ADVANCED_TEXT)) {
    const info = ADVANCED_TEXT[key];
    const a = (oldAdv as Record<string, unknown>)[key];
    const b = (newAdv as Record<string, unknown>)[key];
    if (a === b || !info) continue;
    const show = (value: unknown) =>
      value === undefined ? (DEFAULTS[key] ?? "默认") : `${String(value)}${info.unit}`;
    changes.push(`${info.label} ${show(a)} → ${show(b)}`);
  }
  const secretsOld = oldAdv.secret_fields ?? [];
  const secretsNew = newAdv.secret_fields ?? [];
  const secretDiff = setDiff(secretsOld, secretsNew);
  for (const word of secretDiff.added) changes.push(`追加脱敏词 ＋${word}`);
  for (const word of secretDiff.removed) changes.push(`追加脱敏词 －${word}`);
  const pairKey = (pair: readonly [string, string]) => `${pair[0]} ↔ ${pair[1]}`;
  const synDiff = setDiff(
    (oldAdv.synonyms ?? []).map(pairKey),
    (newAdv.synonyms ?? []).map(pairKey),
  );
  for (const pair of synDiff.added) changes.push(`同义词 ＋${pair}`);
  for (const pair of synDiff.removed) changes.push(`同义词 －${pair}`);
  changes.push(...declarationChanges(before.advanced?.field_kinds, after.advanced?.field_kinds));
  changes.push(...objectChanges(before.objects, after.objects));
  changes.push(...takeoverChanges(before.takeover, after.takeover));
  return changes;
}

/** Stable serialisation used to decide whether a draft differs from the saved version. */
export function canonical(spec: SiteSpec | null): string {
  return spec ? JSON.stringify(orderSpec(spec)) : "";
}
