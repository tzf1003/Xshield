import type { AuthorizationRule, SiteSpec } from "../api/types.ts";
import { methodEntries, parseMethodKey, pathsOverlap } from "./patterns.ts";
import type { FieldIssue } from "./site-validate.ts";
import { isRecord } from "./storage.ts";

export const AUTH_ACTIONS = {
  read: "读取",
  create: "创建",
  update: "修改",
  delete: "删除",
  export: "导出",
  approve: "审批",
  grant: "授权",
} satisfies Record<AuthorizationRule["action"], string>;

type Authorization = SiteSpec["authorization"];
type Flow = NonNullable<AuthorizationRule["flow"]>;
const RULE_FIELDS = {
  key: "接口",
  action: "操作",
  role: "角色",
  tenant: "租户位置",
  object: "对象位置",
  sources: "可信来源",
  write_fields: "允许写入字段",
  deny_response_fields: "禁止响应字段",
  flow: "流程",
} satisfies Record<keyof AuthorizationRule, string>;
const FLOW_KEYS = ["name", "from", "to", "bind", "capture", "ttl_seconds"] as const;

function strings(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((item) => typeof item === "string");
}

function optionalText(value: unknown): value is string | undefined {
  return value === undefined || typeof value === "string";
}

function isFlow(value: unknown): value is Flow {
  return (
    isRecord(value) &&
    Object.keys(value).every((key) => FLOW_KEYS.some((item) => item === key)) &&
    typeof value.name === "string" &&
    (value.from === undefined || strings(value.from)) &&
    optionalText(value.to) &&
    optionalText(value.bind) &&
    optionalText(value.capture) &&
    typeof value.ttl_seconds === "number"
  );
}

export function isAction(value: unknown): value is AuthorizationRule["action"] {
  return typeof value === "string" && Object.hasOwn(AUTH_ACTIONS, value);
}

/** Check the whole shape before copying a policy into a draft, including nested fields. */
export function parseAuthorization(
  value: unknown,
): { ok: true; value: Authorization } | { ok: false; message: string } {
  const fail = (message: string) => ({ ok: false as const, message: `authorization ${message}` });
  if (value === undefined) return { ok: true, value: undefined };
  if (
    !isRecord(value) ||
    Object.keys(value).some((key) => key !== "rules") ||
    !Array.isArray(value.rules)
  )
    return fail("只接受 rules 规则列表");
  const rules: AuthorizationRule[] = [];
  for (const item of value.rules) {
    const at = `第 ${rules.length + 1} 条规则`;
    if (!isRecord(item) || Object.keys(item).some((key) => !Object.hasOwn(RULE_FIELDS, key)))
      return fail(`${at}格式有误或含未知字段`);
    const { key, action, role, tenant, object, sources, write_fields, deny_response_fields, flow } =
      item;
    if (typeof key !== "string" || !isAction(action))
      return fail(`${at}需要文本 key，action 可选 ${Object.keys(AUTH_ACTIONS).join("、")}`);
    if (!optionalText(role) || !optionalText(tenant) || !optionalText(object))
      return fail(`${at}的 role、tenant、object 需为文本`);
    if (
      (sources !== undefined && !strings(sources)) ||
      (write_fields !== undefined && !strings(write_fields)) ||
      (deny_response_fields !== undefined && !strings(deny_response_fields))
    )
      return fail(`${at}的 sources、write_fields、deny_response_fields 需为文本列表`);
    if (flow !== undefined && !isFlow(flow))
      return fail(`${at}的 flow 需要 name 和数字 ttl_seconds，可选 from 列表、to、bind 和 capture`);
    rules.push({
      key,
      action,
      role,
      tenant,
      object,
      sources,
      write_fields,
      deny_response_fields,
      flow,
    });
  }
  return { ok: true, value: orderedAuthorization({ rules }) };
}

/** A consistent key order keeps YAML, history and conflict checks in agreement. */
export function orderedAuthorization(value: Authorization): Authorization {
  if (!value) return undefined;
  return {
    rules: value.rules.map((rule) => {
      const out: AuthorizationRule = { key: rule.key, action: rule.action };
      for (const name of ["role", "tenant", "object"] as const)
        if (rule[name] !== undefined) out[name] = rule[name];
      for (const name of ["sources", "write_fields", "deny_response_fields"] as const)
        if (rule[name]?.length) out[name] = rule[name];
      if (rule.flow) {
        const { name, from = [], to = "", bind, capture, ttl_seconds } = rule.flow;
        out.flow = {
          name,
          from,
          to,
          ...(bind === undefined ? {} : { bind }),
          ...(capture === undefined ? {} : { capture }),
          ttl_seconds,
        };
      }
      return out;
    }),
  };
}

function leaf(value: string): boolean {
  if (!value || value.length > 128) return false;
  let depth = 0;
  for (const [index, part] of value.split(".").entries()) {
    const name = part.replace(/(?:\[\])+$/, "");
    depth += (part.length - name.length) / 2;
    if (/^[\w-]+$/.test(name)) depth++;
    else if (index !== 0 || name !== "" || !depth) return false;
  }
  return depth <= 16;
}

export function requestPosition(path: string, value: string, array = false): boolean {
  const index = /^path\[(0|[1-9]\d*)\]$/.exec(value)?.[1];
  if (index !== undefined) return Number(index) < path.split("/").filter(Boolean).length;
  if (value.startsWith("query.")) return !value.includes("[") && leaf(value.slice(6));
  if (value.startsWith("body[]")) return array && leaf(value.slice(4));
  return (
    value.startsWith("body.") &&
    !value.startsWith("body.[") &&
    leaf(value.slice(5)) &&
    (array || !value.includes("["))
  );
}

export function sourcePosition(value: string): boolean {
  const space = value.lastIndexOf(" ");
  return (
    value.length <= 256 &&
    space > 0 &&
    parseMethodKey(value.slice(0, space)).ok &&
    leaf(value.slice(space + 1))
  );
}

const STATE = /^[\w-]{1,64}$/;

export function routeProblem(
  spec: SiteSpec,
  key: string,
  index = spec.authorization?.rules.length ?? 0,
): string | null {
  const parsed = parseMethodKey(key);
  if (!parsed.ok) return parsed.reason;
  const overlap =
    spec.authorization?.rules.findIndex((other, i) => i < index && pathsOverlap(other.key, key)) ??
    -1;
  if (overlap >= 0) return `与授权规则 ${overlap + 1} 的方法和路径重叠`;
  if (spec.entries.some((entry) => pathsOverlap(entry, key)))
    return "与同方法的公开入口重叠，请核对入口范围";
  if (
    spec.visitor_actions?.rules.some(
      (item) =>
        pathsOverlap(item.key, key) ||
        (item.continuation && pathsOverlap(item.continuation.key, key)),
    )
  )
    return "与访客功能或后继请求重叠，请分开配置";
  if (
    (parsed.value.method === "GET" || parsed.value.method === "HEAD") &&
    spec.bypass?.some((path) => pathsOverlap(path, parsed.value.literal))
  )
    return "与静态文件绕过规则重叠";
  return null;
}

/** Every state must have an incoming and outgoing transition. Peel off states whose prerequisites are met. */
function flowProblem(steps: Flow[]): string | null {
  if (steps.length > 32) return "同一流程最多 32 步";
  const inputs = new Set(steps.flatMap((step) => step.from ?? []));
  const pending = new Set(steps.map((step) => step.to ?? "").filter(Boolean));
  for (const state of inputs) if (!pending.has(state)) return `前置状态 ${state} 缺少产生它的步骤`;
  for (const state of pending) if (!inputs.has(state)) return `目标状态 ${state} 缺少后续步骤`;
  while (pending.size) {
    const ready = [...pending].find((state) =>
      steps.every(
        (step) => step.to !== state || !(step.from ?? []).some((prior) => pending.has(prior)),
      ),
    );
    if (!ready) return "流程状态形成循环，请核对前置和目标状态";
    pending.delete(ready);
  }
  return null;
}

export function validateAuthorization(spec: SiteSpec): FieldIssue[] {
  if (!spec.authorization) return [];
  const issues: FieldIssue[] = [];
  const add = (field: string, message: string) =>
    issues.push({ group: "authorization", field, message });
  if (!methodEntries(spec.entries))
    add("authorization", "使用授权规则前，请为全部入口指定 HTTP 方法");
  const { rules } = spec.authorization;
  if (!rules.length || rules.length > 256) {
    add("authorization", "请配置 1 至 256 条授权规则，或移除 authorization");
    return issues;
  }
  const flows = new Map<string, Flow[]>();
  rules.forEach((rule, index) => {
    const error = (field: string, message: string) =>
      add(`rules[${index}].${field}`, `授权规则 ${index + 1} · ${message}`);
    const problem = routeProblem(spec, rule.key, index);
    if (problem) error("key", problem);
    const path = rule.key.split(" ")[1] ?? "";
    if (rule.role !== undefined && !/^[a-z0-9_.:-]{1,32}$/.test(rule.role))
      error("role", "角色限 1 至 32 个小写英文字母、数字、_ - . :");
    for (const field of ["tenant", "object"] as const) {
      const value = rule[field];
      if (value !== undefined && !requestPosition(path, value, field === "object"))
        error(
          field,
          `${RULE_FIELDS[field]}需指向已有路径段、查询参数或正文字段，如 path[1] 或 body.tenantId`,
        );
    }
    if ((rule.object !== undefined) !== !!rule.sources?.length)
      error(rule.object === undefined ? "object" : "sources", "对象位置和可信响应来源需要一起填写");
    for (const field of ["sources", "write_fields", "deny_response_fields"] as const) {
      const list = rule[field];
      if (!list) continue;
      const max = field === "sources" ? 32 : 64;
      if (list.length > max) error(field, `${RULE_FIELDS[field]}最多 ${max} 项`);
      if (new Set(list).size !== list.length) error(field, `${RULE_FIELDS[field]}有重复项`);
      if (field === "sources") {
        if (!list.every(sourcePosition))
          error(field, "可信来源写成方法、路径和响应字段，如 GET /mine data[].id");
      } else if (!list.every(leaf))
        error(field, `${RULE_FIELDS[field]}需为 JSON 叶子路径，如 data.name`);
    }
    const flow = rule.flow;
    if (!flow) return;
    const from = flow.from ?? [];
    if (!STATE.test(flow.name)) error("flow.name", "流程名称限 1 至 64 个英文字母、数字、_ 或 -");
    if (
      from.length > 32 ||
      from.some((state) => !STATE.test(state)) ||
      new Set(from).size !== from.length
    )
      error("flow.from", "前置状态最多 32 项，名称须有效且互不重复");
    if (flow.to ? !STATE.test(flow.to) : !from.length || flow.capture !== undefined)
      error("flow.to", "请填写有效目标状态。仅终点可留空，终点需有前置状态并清空捕获位置");
    if (flow.bind !== undefined && !requestPosition(path, flow.bind))
      error("flow.bind", "请绑定单个请求位置，如 path[1]");
    if (flow.capture !== undefined && (!leaf(flow.capture) || flow.capture.includes("[")))
      error("flow.capture", "请捕获单个响应 JSON 字段，如 data.id");
    if (!Number.isInteger(flow.ttl_seconds) || flow.ttl_seconds < 1 || flow.ttl_seconds > 3600)
      error("flow.ttl_seconds", "有效期需为 1 至 3600 的整数秒");
    if (
      !STATE.test(flow.name) ||
      from.length > 32 ||
      from.some((state) => !STATE.test(state)) ||
      (flow.to && !STATE.test(flow.to))
    )
      return;
    const steps = flows.get(flow.name) ?? [];
    steps.push(flow);
    flows.set(flow.name, steps);
  });
  for (const [name, steps] of flows) {
    const problem = flowProblem(steps);
    if (problem) add("authorization", `流程 ${name} · ${problem}`);
  }
  return issues;
}

export function authorizationChanges(before: Authorization, after: Authorization): string[] {
  const left = new Map(orderedAuthorization(before)?.rules.map((rule) => [rule.key, rule]));
  const right = new Map(orderedAuthorization(after)?.rules.map((rule) => [rule.key, rule]));
  const changes: string[] = [];
  for (const [key, rule] of left) {
    if (!right.has(key)) changes.push(`移除授权规则 ${key} · ${AUTH_ACTIONS[rule.action]}`);
  }
  for (const [key, rule] of right) {
    const old = left.get(key);
    if (!old) changes.push(`新增授权规则 ${key} · ${AUTH_ACTIONS[rule.action]}`);
    else {
      const fields = (Object.keys(RULE_FIELDS) as (keyof AuthorizationRule)[])
        .filter((name) => JSON.stringify(old[name]) !== JSON.stringify(rule[name]))
        .map((name) =>
          name === "action"
            ? `${AUTH_ACTIONS[old.action]} → ${AUTH_ACTIONS[rule.action]}`
            : RULE_FIELDS[name],
        );
      if (fields.length) changes.push(`修改授权规则 ${key} · ${fields.join("、")}`);
    }
  }
  if (!changes.length && JSON.stringify([...left.keys()]) !== JSON.stringify([...right.keys()]))
    changes.push("调整授权规则顺序");
  return changes;
}
