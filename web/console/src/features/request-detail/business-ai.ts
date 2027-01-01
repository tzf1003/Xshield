import type { RequestDetail, TraceBusinessAi } from "../../api/types.ts";
import { responseRefused } from "../../lib/explain.ts";
import { fmtInt } from "../../lib/format.ts";
import { sealedFailure } from "../../lib/takeover.ts";
import { FAILURE_INFO } from "../../lib/vocab.ts";

const MODES = { sync: "同步判定", async: "事后分析", static: "公开静态资源" };
const STATES = {
  queued: "排队中",
  started: "已发起",
  completed: "已完成",
  failed: "失败",
  dropped: "已丢弃",
  skipped: "跳过调用",
};
const ACTIONS: Record<string, string> = {
  view: "查看",
  edit: "编辑",
  delete: "删除",
  approve: "审批",
  export: "导出",
  create: "创建",
  list: "列表",
  entry: "入口",
  grant: "授权",
  declared: "源站声明的操作",
  unknown: "操作待确认",
};
const POLICIES: Record<string, string> = {
  none: "未记录策略",
  static: "公开静态资源豁免",
  model: "按 Jev 结论处理",
  expired_session: "会话失效",
  gateway_deny: "网关检查拒绝",
  limited: "达到调用上限",
  missing_evidence: "缺少操作依据",
  stale_evidence: "操作依据已失效",
  release_changed: "站点配置已变更",
  partial_deny: "输入不完整时拒绝",
  high_risk_deny: "高风险操作拒绝",
  body_not_inspectable: "请求体无法检查",
  response_denied: "响应检查拒绝",
  unknown_allow: "无法判断时例外放行",
  unknown_deny: "无法判断时拒绝",
  unavailable_allow: "服务故障时例外放行",
  unavailable_deny: "服务故障时拒绝",
};
const HOOKS: Record<string, string> = {
  missing: "未收到报告",
  valid: "已关联",
  invalid: "格式无效",
  duplicate: "重复报告",
  late: "报告迟到",
  mismatch: "关联不匹配",
  conflict: "证据冲突",
  ambiguous: "关联不明确",
  prefetch: "后台预取",
};
const REASONS: Record<string, string> = {
  entry: "已登记入口",
  list: "列表请求",
  create: "创建操作",
  origin_allow: "源站允许",
  page_enabled: "页面操作可用",
  origin_deny: "源站禁止",
  revoked: "已撤销",
  expired: "依据已过期",
  absent: "缺少目标依据",
  prefetch: "预取待展示",
  missing_action: "缺少操作依据",
  conflict: "证据冲突",
  incomplete: "输入不完整",
  unknown_action: "操作不明确",
  privilege: "权限约束",
  mixed_allow: "多项依据允许",
};
const FAILURES: Record<string, string> = {
  JEV_QUEUE_FULL: "队列已满",
  JEV_QUEUE_TIMEOUT: "排队超时",
  JEV_QUEUE_CLOSED: "队列已关闭",
  JEV_CHANGED: "模型配置已变更",
  JEV_NOT_SENT: "未发出调用",
  JEV_NOT_CONFIGURED: "未配置模型",
  JEV_EXTERNAL_REFUSED: "站点开了加密接管，内容不发给外部模型",
};
const ORIGIN = {
  allow: "允许",
  deny: "禁止",
  unknown: "操作未知",
  absent: "缺少依据",
  prefetch: "预取待展示",
  expired: "已过期",
  revoked: "已撤销",
};
const PAGE = {
  enabled: "可用",
  disabled: "不可用",
  hidden: "隐藏",
  unknown: "状态未知",
  missing: "未报告",
};
const SOURCES = { gateway: "网关检查", reported: "模型报告", inferred: "网关根据回答推断" };
const MODEL = { allow: "允许", deny: "拒绝", unknown: "无法判断（UNKNOWN）" };

function nameOf(dict: Record<string, string>, code: string, fallback: string): string {
  return Object.hasOwn(dict, code) ? (dict[code] ?? fallback) : fallback;
}

export function analysisLabel(mode: TraceBusinessAi["mode"], status: TraceBusinessAi["status"]) {
  return mode === "static" ? MODES.static : `${MODES[mode]} · ${STATES[status]}`;
}

export function analysisPending(ai?: TraceBusinessAi) {
  return ai?.mode === "async" && (ai.status === "queued" || ai.status === "started");
}

/** Legacy traces cannot distinguish retries from first calls. Once a start
 * count is present, an omitted parsed-reply count represents zero. */
export function batchText(ai: TraceBusinessAi) {
  const started = ai.started_batches;
  const calls = [`${fmtInt(ai.attempts)} 次尝试`];
  const batches = [`计划 ${fmtInt(ai.batches)} 批`];
  if (started != null) {
    batches.push(`已发起 ${fmtInt(started)} 批`);
    if (ai.attempts != null) {
      calls.push(`重试 ${fmtInt(Math.max(ai.attempts - started, 0))} 次`);
    }
    batches.push(`已解析回答 ${fmtInt(ai.finished_batches ?? 0)} 批`);
    if (ai.batches != null) {
      batches.push(`未发送 ${fmtInt(Math.max(ai.batches - started, 0))} 批`);
    }
  } else if (ai.attempts > 0) {
    batches.push("分批进度未记录");
  }
  return { calls: calls.join(" · "), batches: batches.join(" · ") };
}

export function policyText(ai: TraceBusinessAi) {
  if (ai.policy === "limited" && ai.failure?.startsWith("JEV_QUEUE_")) {
    return "判定队列不可用时拒绝";
  }
  return nameOf(POLICIES, ai.policy, "策略待确认");
}

export function failureText(code: string) {
  const info = Object.hasOwn(FAILURE_INFO, code)
    ? FAILURE_INFO[code as keyof typeof FAILURE_INFO]
    : undefined;
  return info ?? { short: nameOf(FAILURES, code, "未收到有效回答"), desc: "详见业务判定记录" };
}

export function answerText(ai: TraceBusinessAi) {
  if (ai.status === "completed" && ai.attempts > 0 && ai.model) return MODEL[ai.model];
  if (ai.failure) return failureText(ai.failure).short;
  return ai.status === "completed" ? "缺少模型回答" : STATES[ai.status];
}

export function evidenceText(ai: TraceBusinessAi) {
  return {
    action: nameOf(ACTIONS, ai.action, "操作待确认"),
    hook: nameOf(HOOKS, ai.hook, "状态未知"),
    source: SOURCES[ai.reason_source],
    reason: ai.reason ? nameOf(REASONS, ai.reason, "未提供原因码") : "未提供原因码",
    references: !ai.references_supported
      ? "未提供引用"
      : ai.references_complete
        ? "引用核对完整"
        : "引用不完整",
  };
}

export function targetRows(ai: TraceBusinessAi) {
  const occurrences = new Map<string, number>();
  return ai.targets.map((target) => {
    const count = (occurrences.get(target.object) ?? 0) + 1;
    occurrences.set(target.object, count);
    return {
      ...target,
      key: `${target.object}-${count}`,
      originText: ORIGIN[target.origin],
      pageText: PAGE[target.page],
    };
  });
}

export function judgingUnavailableText(ai?: TraceBusinessAi) {
  if (ai?.failure === "JEV_QUEUE_TIMEOUT") return "判定排队超时";
  if (ai?.failure === "JEV_QUEUE_CLOSED") return "判定服务不可用（队列已关闭）";
  return "判定服务不可用";
}

/** Stick to the gateway's own observations. A forwarded request alone does
 * not establish either origin execution or receipt by the client. */
export function deliveryText({ summary, trace }: Pick<RequestDetail, "summary" | "trace">) {
  if (trace.refused === "judging_unavailable") {
    return `${judgingUnavailableText(trace.business_ai)}，网关返回 503，未转发请求`;
  }
  if (trace.refused === "body_not_inspectable") {
    return sealedFailure(trace.takeover)
      ? "加密内容没解开，网关返回 403，未转发请求"
      : "请求体超限，网关返回 413，未转发请求";
  }
  if (responseRefused(trace.authorization)) {
    return summary.outcome === "blocked"
      ? "已收到源站响应，网关拦截了响应正文"
      : "观察模式下记录响应拦截，照常转发";
  }
  if (summary.outcome === "blocked") return "网关在转发前拦截请求";
  if (trace.upstream_error) return "源站交换失败";
  if (summary.outcome === "would_block") return "观察模式下本应拦截，照常转发";
  if (summary.outcome === "unjudged") return "按站点例外策略转发";
  return trace.authorization?.response === "allowed" ? "响应检查通过，允许交付" : "网关允许转发";
}

export function businessExplanation(detail: RequestDetail) {
  const ai = detail.trace.business_ai;
  if (detail.trace.refused === "judging_unavailable") return `${deliveryText(detail)}。`;
  if (ai?.version !== 1) return null;
  const model = ai.mode === "sync" ? `Jev ${answerText(ai)}，` : "";
  if (ai.mode === "async") {
    const answer = ai.status === "completed" ? `模型回答${answerText(ai)}` : answerText(ai);
    return `${deliveryText(detail)}。事后分析 · ${answer}（仅供审计）。`;
  }
  return `${model}${policyText(ai)}。${deliveryText(detail)}。`;
}
