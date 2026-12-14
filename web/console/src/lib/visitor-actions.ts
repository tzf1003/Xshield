import type { ObjectFunctionEntry, SiteSpec, VisitorActions } from "../api/types.ts";
import { logicalPath } from "./logical-path.ts";
import { isPlainPath, judgePath, parsePattern } from "./patterns.ts";
import type { FieldIssue } from "./site-validate.ts";
import { isRecord } from "./storage.ts";

const CHAT_PATH = "/rest/chat";
export const CHAT_KEY = `POST ${CHAT_PATH}`;
export const ACTION_MODE = { preview: "预览", active: "生效" };
export const SCRIPT_LIMIT = 8;

export function newVisitorActions(): VisitorActions {
  return {
    mode: "preview",
    rules: [
      {
        key: CHAT_KEY,
        from: { entry: "/", html_sha256: "", scripts: [{ path: "/main.js", sha256: "" }] },
        json: { messages: [{ role: ["user", "assistant"], content: "string" }] },
      },
    ],
  };
}

function only(value: unknown, ...keys: string[]): value is Record<string, unknown> {
  return isRecord(value) && Object.keys(value).every((key) => keys.includes(key));
}

/** Keep the wire format closed so that editing another field never drops a constraint. */
export function parseVisitorActions(
  value: unknown,
): { ok: true; value: VisitorActions | undefined } | { ok: false; message: string } {
  const fail = (message: string) => ({ ok: false as const, message: `visitor_actions ${message}` });
  if (value === undefined) return { ok: true, value: undefined };
  if (!only(value, "mode", "diagnostics", "rules"))
    return fail("只支持 mode、diagnostics 和 rules");
  const { mode, diagnostics, rules } = value;
  if (mode !== "preview" && mode !== "active") return fail("的 mode 必须是 preview 或 active");
  if (diagnostics !== undefined && typeof diagnostics !== "boolean")
    return fail("的 diagnostics 只能是 true 或 false");
  if (!Array.isArray(rules) || rules.length !== 1 || !only(rules[0], "key", "from", "json"))
    return fail("的 rules 需要一条包含 key、from、json 的规则");
  const { key, from, json } = rules[0];
  if (key !== CHAT_KEY) return fail(`的 key 固定为 ${CHAT_KEY}`);
  if (
    !only(from, "entry", "html_sha256", "scripts") ||
    typeof from.entry !== "string" ||
    typeof from.html_sha256 !== "string" ||
    !Array.isArray(from.scripts)
  )
    return fail("的 from 需要入口 entry、页面摘要 html_sha256 和脚本列表 scripts");
  const scripts: VisitorActions["rules"][0]["from"]["scripts"] = [];
  for (const script of from.scripts) {
    if (
      !only(script, "path", "sha256") ||
      typeof script.path !== "string" ||
      typeof script.sha256 !== "string"
    )
      return fail(`的第 ${scripts.length + 1} 个脚本需要 path 和 sha256 文本`);
    scripts.push({ path: script.path, sha256: script.sha256 });
  }
  if (
    !only(json, "messages") ||
    !Array.isArray(json.messages) ||
    json.messages.length !== 1 ||
    !only(json.messages[0], "role", "content")
  )
    return fail("的 json.messages 需要一条只含 role 和 content 的结构定义");
  const { role, content } = json.messages[0];
  if (
    content !== "string" ||
    !Array.isArray(role) ||
    role.length < 1 ||
    role.length > 2 ||
    new Set(role).size !== role.length ||
    !role.every((name) => name === "user" || name === "assistant")
  )
    return fail("的 role 需列出 user、assistant 中至少一个且不重复，content 固定为 string");
  const actions: VisitorActions = {
    mode,
    ...(diagnostics === undefined ? {} : { diagnostics }),
    rules: [
      {
        key,
        from: { entry: from.entry, html_sha256: from.html_sha256, scripts },
        json: { messages: [{ role, content }] },
      },
    ],
  };
  return { ok: true, value: actions };
}

/** Normalize key order before comparing server JSON and form or YAML drafts. */
export function orderedActions(actions: VisitorActions | undefined) {
  const parsed = parseVisitorActions(actions);
  return parsed.ok ? parsed.value : actions;
}

function exactPath(path: string): boolean {
  const parsed = parsePattern(path);
  return (
    parsed.ok &&
    !parsed.value.prefix &&
    isPlainPath(path) &&
    path !== REPORT_PATH &&
    /^[a-zA-Z0-9/_.-]+$/.test(path)
  );
}

const REPORT_PATH = "/_xshield/visitor-v1.js";
const SHA256 = /^[0-9a-f]{64}$/;

/** Mirror function_of for POST /rest/chat. Both path words match {name}, never {id}. */
function chatFunction(functions: ObjectFunctionEntry[]) {
  const target = CHAT_PATH.split("/");
  let best: ObjectFunctionEntry | undefined;
  let bestRank = -1;
  for (const fn of functions) {
    if (!fn.key.startsWith("POST /")) continue;
    const parts = fn.key.slice("POST ".length).split("/");
    if (
      parts.length !== target.length ||
      !parts.every((part, i) => part === "{name}" || part.toLowerCase() === target[i])
    )
      continue;
    // Prefer literal segments, then high-confidence admin, then declaration order.
    const literals = parts.filter((part) => part !== "{name}").length;
    const rank = 2 * literals + Number(fn.tier === "admin" && fn.reliability === "high");
    if (rank > bestRank) {
      best = fn;
      bestRank = rank;
    }
  }
  return best;
}

export function validateVisitorActions(
  spec: SiteSpec,
  errors: FieldIssue[],
  warnings: FieldIssue[],
) {
  const actions = spec.visitor_actions;
  if (!actions) return;
  const issue = (field: string, message: string): FieldIssue => ({
    group: "visitor_actions",
    field,
    message,
  });
  const error = (field: string, message: string) => errors.push(issue(field, message));
  const { entry, html_sha256, scripts } = actions.rules[0].from;
  const routes = spec.routes ?? [];
  const named = (path: string) =>
    logicalPath(routes, { path, query: null, headers: [], content_type: null, body: null }).api !==
    null;
  const match = (path: string) => judgePath(path, spec.entries, spec.bypass ?? []);
  const page = match(entry);
  if (!exactPath(entry) || page.kind !== "entry" || !spec.entries.includes(entry) || named(entry)) {
    error("entry", "页面须登记为精确入口，且不能命中绕过或接口名规则");
  }
  const target = CHAT_PATH;
  if (match(target).kind !== "needs_session" || named(target))
    error("key", "聊天接口与入口、绕过或接口名规则冲突");
  if (
    spec.session.header?.toLowerCase() === "x-xshield-action" ||
    ["xshield-visitor", "__Host-xshield-visitor"].includes(spec.session.cookie ?? "") ||
    routes.some((r) =>
      r.name_from.flat().some((source) => source.toLowerCase() === "header.x-xshield-action"),
    )
  )
    error("key", "会话凭证或接口名规则占用了访客专用 Cookie 或诊断请求头");
  if (
    match(REPORT_PATH).kind !== "needs_session" ||
    named(REPORT_PATH) ||
    [...(spec.objects?.functions ?? []), ...(spec.objects?.slots ?? [])].some(
      (item) => item.key.split(" ")[1]?.toLowerCase() === REPORT_PATH.toLowerCase(),
    )
  )
    error("key", "诊断脚本路径与入口、绕过、接口名规则或对象表冲突");
  const governing = chatFunction(spec.objects?.functions ?? []);
  if (governing?.tier === "admin")
    error("key", `聊天接口 ${CHAT_KEY} 命中管理档功能 ${governing.key}，无法提供给访客`);
  if (
    spec.objects?.slots?.some(
      (slot) =>
        /^POST \/(?:rest|\{id\}|\{name\})\/(?:chat|\{id\}|\{name\}) /i.test(slot.key) &&
        !slot.paused,
    )
  )
    error("key", "聊天接口存在对象约束，请核对对象表");
  if (
    spec.advanced?.field_kinds?.some(
      (item) =>
        /^(role|content)$/i.test(item.field.replace(/[_-]/g, "")) &&
        (!item.in?.length || judgePath(target, item.in, []).kind === "entry"),
    )
  )
    error("key", "聊天字段与高级判定参数中的字段归类冲突");
  if (!SHA256.test(html_sha256)) error("html_sha256", "页面 SHA-256 需要 64 位小写十六进制字符");
  if (!scripts.length || scripts.length > SCRIPT_LIMIT)
    error("scripts", `请登记 1 至 ${SCRIPT_LIMIT} 个必需脚本`);
  const paths = new Set<string>();
  scripts.forEach(({ path, sha256 }, i) => {
    const label = `脚本 ${i + 1}`;
    if (
      !exactPath(path) ||
      named(path) ||
      !/\.m?js$/.test(path) ||
      path === entry ||
      paths.has(path)
    )
      error(`scripts[${i}].path`, `${label} 需要独立且不重复的同源 .js 或 .mjs 精确路径`);
    paths.add(path);
    if (!SHA256.test(sha256))
      error(`scripts[${i}].sha256`, `${label} 的 SHA-256 需要 64 位小写十六进制字符`);
  });
  if (spec.on_jev_unavailable === "allow")
    warnings.push(
      issue(
        "mode",
        "站点在 Jev 不可用时放行。规则生效后，访客聊天可能未经判定就转发，建议改为拒绝。",
      ),
    );
  if (actions.mode === "active")
    warnings.push(
      issue(
        "mode",
        "生效后每轮符合条件的访客聊天都要送 Jev，可能外发消息内容，并消耗来源地址的调用额度。",
      ),
    );
  if (actions.diagnostics)
    warnings.push(
      issue(
        "diagnostics",
        "浏览器诊断可能改写入口页面，请先确认 CSP 和页面签名兼容性。报告仅用于追溯，不参与授权。",
      ),
    );
}
