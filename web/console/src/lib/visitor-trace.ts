import type { JevRecord, RequestRow, Trace, TraceAction } from "../api/types.ts";
import { isSessionLabel, shortSession } from "./ids.ts";

export const ACTION_REASON: Record<TraceAction["reason"], string> = {
  visitor_missing: "缺少有效访客，请重新访问入口",
  unrecognized_credential: "业务凭证未获认可，不能回退到访客权限",
  page_missing: "缺少当前访客的入口页面记录",
  script_missing: "当前访客尚未取得全部必需脚本",
  page_expired: "页面依据已过期，请重新加载入口页面",
  release_changed: "当前页面或脚本与已确认版本不符，原有访问依据已失效",
  policy_conflict: "访客功能与站点的访问限制冲突",
  shape_mismatch: "请求结构超出已确认的聊天范围",
  flow_missing: "后继请求缺少可用的创建依据",
  action_matched: "访客已取得入口页面和匹配的脚本，请求符合聊天结构",
  incomplete: "请求未读全或无法完整送判",
};

const REPORT: Record<NonNullable<TraceAction["report"]>, string> = {
  matched: "已匹配",
  missing: "缺失",
  invalid: "无效",
  duplicate: "重复",
  late: "迟到",
  mismatch: "不匹配",
  ambiguous: "无法唯一关联",
};

export function reportText(report: NonNullable<TraceAction["report"]>): string {
  return `浏览器报告${REPORT[report]}，仅用于诊断，不参与判定`;
}

export function unrecognized(trace: Trace): boolean {
  return (
    trace.unrecognized_credential === true || trace.action?.reason === "unrecognized_credential"
  );
}

/** Only an origin session has a timeline. The address context can also carry a visitor. */
export function sessionText(
  summary: Pick<RequestRow, "session" | "context">,
  trace: Trace,
): string {
  if (unrecognized(trace)) return "业务凭证未获认可";
  if (isSessionLabel(summary.session)) return `业务会话 ${shortSession(summary.session)}`;
  if (trace.action?.reason === "visitor_missing") return "缺少有效访客";
  if (trace.visitor) return `访客 ${trace.visitor}`;
  return summary.context === "address" ? "按客户端地址" : "无会话";
}

const FLOW_REASON: Record<string, string> = {
  missing: "没有可关联的创建记录",
  pending: "等待创建结果",
  created: "已记录源站分配的编号",
  matched: "服务端已关联字段来源",
  list_missing: "缺少有效列表",
  choice_missing: "选择不在列表中",
  invalid_id: "编号格式无效",
  different_object: "编号与创建结果或选择不一致",
  expired: "关联已过期",
  ambiguous: "对应多条创建记录",
  used: "关联已使用",
  busy: "已有请求占用关联",
  unavailable: "未取得完整的创建结果",
  unknown: "源站写入结果未知",
  closed: "关联已关闭",
};

export function actionText(action: TraceAction): string {
  const label = action.key === "POST /rest/chat" ? "聊天" : "功能";
  const flow = action.flow;
  const detail = flow
    ? `。${flow.mode === "preview" ? "预览" : "生效"}链路 · ${FLOW_REASON[flow.reason] ?? flow.reason}（${flow.fields.join("、")}）`
    : "";
  const reason = ACTION_REASON[action.reason].replace("聊天", label) + detail;
  if (action.mode === "preview") {
    const result = action.reason === "action_matched" ? `可进入${label}判定` : "未满足送判条件";
    return `预览 · ${reason}。按拟议规则${result}，当前仍执行原策略。`;
  }
  return `生效 · ${reason}。`;
}

export function noSessionReason(trace: Trace, jev: JevRecord | null): string {
  if (trace.action) {
    const result = actionText(trace.action);
    if (!jev) return `${result}未调用 Jev。`;
    if (jev.failure === "JEV_CALL_LIMIT" || jev.failure === "JEV_STATE_TOO_LARGE")
      return `${result}未发出 Jev 调用。`;
    const stage = jev.failure ? "调用 Jev 后" : "Jev 返回后";
    return `${stage}，网关复核访客访问依据未通过。${result}`;
  }
  if (unrecognized(trace))
    return "业务凭证未获认可，不能回退到访客权限。请求未命中入口，未调用 Jev。";
  if (trace.visitor)
    return `已识别访客。该请求没有业务会话，${trace.asset_source ? "静态依赖未满足放行条件" : "也未命中入口或静态依赖"}，未调用 Jev。`;
  return "请求没有会话凭证，路径也不是入口。";
}
