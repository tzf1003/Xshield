// One-sentence explanation of a decision (docs/06 6.4.4). A pure function over the record, with no
// model call: the reason comes from the decision path and the outcome adds what happens next.

import type {
  ApiInfo,
  DecisionPath,
  JevAccess,
  JevAttack,
  JevRecord,
  Outcome,
  Trace,
  TraceAuthorization,
  TraceSource,
  TraceValue,
} from "../api/types.ts";
import {
  apiValueLocations,
  byMapNote,
  classMismatch,
  isNameValue,
  unknownTitle,
} from "./api-name.ts";
import { clip, FUNCTION_KEY_MAX } from "./format.ts";
import { AUTH_ACTIONS, isAction } from "./authorization.ts";
import { shortRequestId } from "./ids.ts";
import { sealedFailure, takeoverOutcome } from "./takeover.ts";
import { actionText, noSessionReason } from "./visitor-trace.ts";
import { authorizationReason, authorizationResponse, FUNCTION_VIEW } from "./vocab.ts";

export type ExplainInput = {
  decision_path: DecisionPath;
  outcome: Outcome;
  status: number | null;
  host: string;
  context?: "session" | "address" | null;
  trace: Trace;
  jev: JevRecord | null;
  /** The request's interface name (or the reason it has none); names are not checked values. */
  api?: ApiInfo | null;
};

const FAILURE_REASON: Record<string, string> = {
  JEV_TIMEOUT: "Jev 调用超时",
  JEV_RATE_LIMITED: "模型服务限流（429）",
  JEV_TRANSPORT: "连接模型服务失败",
  JEV_HTTP_ERROR: "模型服务返回错误",
  JEV_RESPONSE_TOO_LARGE: "Jev 响应超过 64 KiB",
  JEV_RESPONSE_INVALID: "Jev 响应格式不符合约定",
  JEV_UNKNOWN: "Jev 答不上来",
  JEV_STATE_TOO_LARGE: "分批（最多 16 批）后仍装不下，没有调用 Jev（正常不出现）",
  JEV_CALL_LIMIT: "调用次数已达上限，没有调用 Jev",
};

const SOURCE_REASON: Record<string, string> = {
  connect_refused: "连接被拒绝",
  connect_timeout: "连接超时",
  read_timeout: "读取超时",
  tls: "TLS 握手失败",
  other: "出错",
};

export function topOf<T extends string>(
  probabilities: Partial<Record<T, number>> | null,
): T | null {
  if (!probabilities) return null;
  let best: T | null = null;
  let bestValue = -1;
  for (const [key, value] of Object.entries(probabilities) as Array<[T, number]>) {
    if (value > bestValue) {
      best = key;
      bestValue = value;
    }
  }
  return best;
}

function percentOf(probabilities: Record<string, number> | null | undefined, key: string): string {
  const value = probabilities?.[key];
  return value === undefined ? "—" : `${Math.round(value * 100)}%`;
}

function locationWord(at: string): string {
  if (at.startsWith("path")) return "路径里的";
  if (at.startsWith("query")) return "查询串里的";
  if (at.startsWith("body")) return "请求体里的";
  return "";
}

/** The first value that the origin showed as something else (the case behind a DENY). */
function offendingValue(values: TraceValue[]): TraceValue | undefined {
  return values.find((value) => !value.inert && value.seen && !value.verified);
}

/** The values Jev checks: not inert, and not the interface name itself (design 4.2). */
function checkedValues(input: ExplainInput): TraceValue[] {
  const names = apiValueLocations(input.api);
  return (input.trace.values ?? []).filter((value) => !value.inert && !isNameValue(value, names));
}

/** What the session showed of a value that Jev found out of place: another class, or a response field. */
function historyOf(value: TraceValue | undefined, source: TraceSource | undefined): string {
  if (value && source && classMismatch(value.object, source)) {
    return `只以 ${source.object} 出现过，现在用作 ${value.object}`;
  }
  return source
    ? `没有以同类对象出现过，只以 ${source.field} 出现在 ${source.request} 的响应里`
    : "从未出现过";
}

/**
 * The function table's sentences (docs/06 6.4.4): an attempt on an administrator's function, and a function the table does
 * not list. An administrator's session on an entry says nothing here, because it is not a finding.
 */
function functionLineOf(trace: Trace): string {
  const fn = trace.function;
  if (fn === undefined) return "";
  const attempt =
    fn.attempt === "over_privilege"
      ? FUNCTION_VIEW.detail.explainAttempt(clip(fn.entry ?? fn.key, FUNCTION_KEY_MAX))
      : "";
  const unknown =
    fn.known === false ? FUNCTION_VIEW.detail.explainUnknown(clip(fn.key, FUNCTION_KEY_MAX)) : "";
  return `${attempt}${unknown}`;
}

export function authorizationText(auth: TraceAuthorization): string {
  const action = isAction(auth.action) ? AUTH_ACTIONS[auth.action] : auth.action;
  const target = [auth.rule, action, auth.high_risk ? "高风险" : null].filter(Boolean).join(" · ");
  const response =
    auth.response &&
    !(auth.response === "uninspectable" && auth.reason === "response_uninspectable")
      ? authorizationResponse(auth.response)
      : null;
  return [target, authorizationReason(auth.reason), response].filter(Boolean).join(" · ");
}

export function responseRefused(auth: TraceAuthorization | undefined): boolean {
  return (
    auth?.reason === "response_denied" ||
    auth?.reason === "response_uninspectable" ||
    auth?.response === "denied" ||
    auth?.response === "uninspectable"
  );
}

function reasonOf(input: ExplainInput): string {
  const { trace, jev } = input;
  switch (input.decision_path) {
    case "bypass":
      return `命中绕过规则 ${trace.bypass ?? ""}，没有判定，直接转发。`;
    case "unknown_site":
      return `Host ${input.host} 不属于任何站点。`;
    case "body_not_inspectable":
      if (trace.takeover && sealedFailure(trace.takeover)) {
        return `${takeoverOutcome(trace.takeover)}。拦截模式返回 403，观察模式照常转发；都不调用 Jev。`;
      }
      return "请求体超过 1 MiB，且站点的 on_body_over_limit 设为 reject，返回 413，不调用 Jev。默认的 allow 站点只判定前 1 MiB。旧版本的记录：当时超过 48 KiB 或没有 Content-Length 就返回 413。";
    case "no_session":
      return noSessionReason(trace, jev);
    case "visitor_rejected":
      return "网关在调用 Jev 前拒绝了访客操作。";
    case "authorization_denied":
      if (responseRefused(trace.authorization)) {
        return input.outcome === "blocked"
          ? "请求已到达源站，网关拦截了源站响应。"
          : "网关在收到源站响应后判定应拦截。";
      }
      return "站点授权检查未通过。";
    case "fast_allow": {
      if (trace.asset_source && !trace.entry) return "命中访客页面的静态依赖，未调用 Jev。";
      const checked = checkedValues(input);
      if (checked.length === 0) return "请求里没有需要核验的值，没有调用 Jev。";
      return `${checked.length} 个需核验的值都已核验${byMapNote(checked)}，没有调用 Jev。`;
    }
    case "cached_allow":
      return trace.cache_source
        ? `同一会话此前的相同请求已由 Jev 放行（${shortRequestId(trace.cache_source)}），在缓存时长内直接复用。`
        : "同一会话此前的相同请求已由 Jev 放行，在缓存时长内直接复用。";
    case "jev_allow":
      if (
        trace.action?.mode === "active" &&
        trace.action.reason === "action_matched" &&
        input.outcome === "allowed" &&
        !trace.upstream_error
      )
        return "Jev 已通过请求判定。已转发源站。";
      return `Jev 判定访问有依据（ALLOW ${percentOf(jev?.access, "ALLOW")}）、内容无攻击（BENIGN ${percentOf(jev?.attack, "BENIGN")}）。`;
    case "jev_deny": {
      const checked = checkedValues(input);
      const attackTop = topOf<JevAttack>(jev?.attack ?? null);
      if (attackTop === "ATTACK") {
        const target = checked[0];
        const where = target ? `${locationWord(target.at)} ${target.at} 的值` : "请求值";
        return `Jev 判定为攻击（ATTACK ${percentOf(jev?.attack, "ATTACK")}）：${where}含 \`${clip(target?.value ?? "", 24)}\`。`;
      }
      const value = offendingValue(checked);
      // Without a value that was seen and not verified, the function line is the cause; the value sentence would
      // say that a value was never seen, which is not the finding (docs/06 6.4.4).
      if (
        value === undefined &&
        functionLineOf(trace) !== "" &&
        topOf<JevAccess>(jev?.access ?? null) === "DENY"
      ) {
        return `Jev 判定越权（DENY ${percentOf(jev?.access, "DENY")}）。`;
      }
      const source = value?.sources[0];
      const place = value ? `${locationWord(value.at)}${clip(value.value, 24)}` : "请求的值";
      return `Jev 判定越权（DENY ${percentOf(jev?.access, "DENY")}）：${place} 在这个会话里${historyOf(value, source)}。`;
    }
    case "jev_unavailable": {
      if (!jev) return "Jev 不可用，没有调用 Jev。";
      if (jev.failure === "JEV_CALL_LIMIT") {
        const scope = trace.visitor || input.context === "address" ? "地址" : "会话";
        return `本${scope}每分钟 Jev 调用已达上限，没有调用 Jev。`;
      }
      if (jev.failure === "JEV_TIMEOUT") {
        return `Jev 调用超时（${jev.timeout_ms} ms）。`;
      }
      if (jev.failure === "JEV_UNKNOWN") {
        return `Jev 答不上来（UNKNOWN ${percentOf(jev.access, "UNKNOWN")}）。`;
      }
      if (jev.failure === "JEV_HTTP_ERROR" && jev.http_status !== null) {
        return `模型服务返回 ${jev.http_status}。`;
      }
      return `${jev.failure ? (FAILURE_REASON[jev.failure] ?? "Jev 不可用") : "Jev 不可用"}。`;
    }
    default:
      return "";
  }
}

function actionOf(input: ExplainInput): string {
  switch (input.outcome) {
    case "blocked":
      return input.status === null ? "" : `返回 ${input.status}。`;
    case "would_block":
      return "站点处于观察模式，请求照常转发。";
    case "unjudged":
      return "站点设置为 Jev 不可用时放行，这个请求没有经过判定。";
    default:
      return "";
  }
}

/** The reason and the action as one sentence, plus the upstream note when the origin failed. */
export function explainRecord(input: ExplainInput): string {
  if (input.trace.v === 0) {
    return `旧格式记录：没有判定依据。${actionOf(input)}`.trim();
  }
  const reason = reasonOf(input);
  const action = actionOf(input);
  const upstream = input.trace.upstream_error
    ? `源站${SOURCE_REASON[input.trace.upstream_error] ?? "出错"}，网关返回 ${input.status ?? "—"}。`
    : "";
  // An unknown interface is never an entry and never bypassed, which the reason below depends on.
  const named = input.api ?? null;
  const unknownLine = named !== null && "unknown" in named ? `${unknownTitle(named)}。` : "";
  const functionLine = functionLineOf(input.trace);
  const visitorLine =
    input.trace.action && input.decision_path !== "no_session"
      ? actionText(input.trace.action)
      : "";
  const authLine = input.trace.authorization
    ? `站点授权 · ${authorizationText(input.trace.authorization)}。`
    : "";
  return [unknownLine, visitorLine, functionLine, authLine, reason, action, upstream]
    .filter((part) => part.length > 0)
    .join("");
}
