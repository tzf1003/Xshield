import type { ObjectFunctionEntry, SiteSpec, VisitorActions, VisitorRule } from "../api/types.ts";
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
  if (!Array.isArray(rules) || !rules.length || rules.length > 32)
    return fail("需要 1 至 32 条规则");
  const result: VisitorRule[] = [];
  for (const item of rules) {
    if (!only(item, "key", "from", "json", "route", "continuation")) return fail("请核对规则字段");
    const { key, from, json, route } = item;
    if (
      typeof key !== "string" ||
      !key.startsWith("POST ") ||
      !exactPath(key.slice(5)) ||
      result.some((rule) => rule.key === key)
    )
      return fail("需要唯一的 POST 精确路径");
    if (route !== undefined && (typeof route !== "string" || !exactPath(route.replace(/^#/, ""))))
      return fail("页面路由须为精确路径或 Hash 路由");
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
    const source = {
      key,
      ...(route ? { route } : {}),
      from: { entry: from.entry, html_sha256: from.html_sha256, scripts },
    };
    if (only(json, "fields") && Array.isArray(json.fields) && key !== CHAT_KEY) {
      if (!json.fields.length || json.fields.length > 32) return fail("需要 1 至 32 个必填字段");
      const fields: { path: string; kind: "string" | "number" | "boolean" }[] = [];
      for (const field of json.fields) {
        if (!only(field, "path", "kind")) return fail("字段仅支持 path 和 kind");
        const { path, kind } = field;
        if (
          typeof path !== "string" ||
          path.length > 128 ||
          !/^[\w-]+(?:\.[\w-]+){0,4}$/.test(path) ||
          path
            .split(".")
            .some((part) => ["__proto__", "prototype", "constructor"].includes(part)) ||
          fields.some(
            (other) =>
              other.path === path ||
              other.path.startsWith(`${path}.`) ||
              path.startsWith(`${other.path}.`),
          ) ||
          (kind !== "string" && kind !== "boolean" && kind !== "number")
        )
          return fail("请核对字段路径、类型及重复项");
        fields.push({ path, kind });
      }
      const rule: VisitorRule = { ...source, json: { fields } };
      const next = item.continuation;
      if (next !== undefined) {
        if (
          !only(next, "key", "mode", "fields", "created", "into", "selection") ||
          next.key === CHAT_KEY ||
          (next.mode !== "preview" && next.mode !== "active") ||
          typeof next.created !== "string" ||
          typeof next.into !== "string" ||
          next.created.length > 128 ||
          !/^[\w-]+(?:\.[\w-]+){0,4}$/.test(next.created)
        )
          return fail("请核对后继请求和创建字段");
        const child = parseVisitorActions({
          mode: next.mode,
          rules: [{ key: next.key, from, json: { fields: next.fields } }],
        });
        if (!child.ok || !child.value) return fail("请核对后继路径和字段结构");
        const target = child.value.rules[0];
        if (!("fields" in target.json)) return fail("后继请求须为封闭对象");
        const required = target.json.fields;
        const numeric = (path: unknown) =>
          required.some((field) => field.path === path && field.kind === "number");
        if (!numeric(next.into)) return fail("后继请求须包含数字类型的创建编号");
        rule.continuation = {
          key: target.key,
          mode: next.mode,
          created: next.created,
          into: next.into,
          fields: required,
        };
        const selection = next.selection;
        if (selection !== undefined) {
          if (
            !only(selection, "list", "items", "chosen", "into") ||
            typeof selection.list !== "string" ||
            !exactPath(selection.list) ||
            typeof selection.items !== "string" ||
            !/^[\w-]+(?:\.[\w-]+){0,4}\[\]\.[\w-]+(?:\.[\w-]+){0,4}$/.test(selection.items) ||
            typeof selection.chosen !== "string" ||
            !fields.some((field) => field.path === selection.chosen && field.kind === "number") ||
            typeof selection.into !== "string" ||
            selection.into === next.into ||
            !numeric(selection.into)
          )
            return fail("请核对列表来源、选择和后继数字字段");
          rule.continuation.selection = {
            list: selection.list,
            items: selection.items,
            chosen: selection.chosen,
            into: selection.into,
          };
        }
      }
      result.push(rule);
      continue;
    }
    if (item.continuation !== undefined) return fail("创建请求须使用 fields");
    if (key !== CHAT_KEY) return fail(`的消息模板 key 固定为 ${CHAT_KEY}，其他功能请使用 fields`);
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
    result.push({ ...source, json: { messages: [{ role, content }] } });
  }
  const targets = result.flatMap((rule) =>
    rule.continuation ? [rule.key, rule.continuation.key] : [rule.key],
  );
  if (new Set(targets).size !== targets.length) return fail("后继路径和创建路径须各自唯一");
  const [first, ...rest] = result;
  if (!first) return fail("缺少规则");
  const actions: VisitorActions = {
    mode,
    ...(diagnostics === undefined ? {} : { diagnostics }),
    rules: [first, ...rest],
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

function governingFunction(functions: ObjectFunctionEntry[], path: string) {
  const target = path.toLowerCase().split("/");
  let best: ObjectFunctionEntry | undefined;
  let bestRank = -1;
  for (const fn of functions) {
    if (!fn.key.startsWith("POST /")) continue;
    const parts = fn.key.slice("POST ".length).split("/");
    if (
      parts.length !== target.length ||
      !parts.every(
        (part, i) =>
          part === "{name}" ||
          (part === "{id}" && /^\d+$/.test(target[i] ?? "")) ||
          part.toLowerCase() === target[i],
      )
    )
      continue;
    // Prefer literal segments, then high-confidence admin, then declaration order.
    const literals = parts.filter((part) => part !== "{name}" && part !== "{id}").length;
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
  const releases = new Map<string, string>();
  const assets = new Map<string, string>();
  if (!parseVisitorActions(actions).ok) {
    error("key", "请检查接口路径、路由和字段结构");
    return;
  }
  for (const rule of actions.rules) {
    const { entry, html_sha256, scripts } = rule.from;
    const release = JSON.stringify([html_sha256, scripts.map((item) => [item.path, item.sha256])]);
    if (releases.has(entry) && releases.get(entry) !== release)
      error("key", `${entry} 必须使用同一份页面和脚本版本`);
    releases.set(entry, release);
    if (releases.size > 4) error("key", "最多支持 4 个入口页面");
    const routes = spec.routes ?? [];
    const named = (path: string) =>
      logicalPath(routes, { path, query: null, headers: [], content_type: null, body: null })
        .api !== null;
    const match = (path: string, method = "GET") =>
      judgePath(path, spec.entries, spec.bypass ?? [], method);
    const page = match(entry);
    if (
      !exactPath(entry) ||
      page.kind !== "entry" ||
      !(spec.entries.includes(entry) || spec.entries.includes(`GET ${entry}`)) ||
      named(entry)
    ) {
      error("entry", "页面须登记为精确入口，且不能命中绕过或接口名规则");
    }
    const target = rule.key.slice(5);
    const next = rule.continuation;
    if (next) {
      if (
        next.fields.some((field) => field.path.toLowerCase().split(".").includes("answer")) &&
        !spec.advanced?.secret_fields?.some((word) => "answer".includes(word.toLowerCase()))
      )
        error("key", "请在高级判定参数的敏感字段中加入 answer");
      const path = next.key.slice(5);
      const list = next.selection?.list;
      if (
        match(path, "POST").kind === "bypass" ||
        named(path) ||
        governingFunction(spec.objects?.functions ?? [], path)?.tier === "admin"
      )
        error("key", `${next.key} 与绕过、接口名或管理档冲突`);
      if (list && (match(list).kind !== "entry" || named(list)))
        error("key", `${list} 须登记为列表入口`);
      if (
        next.mode === "active" &&
        actions.mode === "active" &&
        match(path, "POST").kind === "entry"
      )
        warnings.push(issue("mode", `${next.key} 将收紧现有匿名入口，缺少创建依据时拒绝。`));
    }
    const label = rule.key === CHAT_KEY ? "聊天接口" : "访客接口";
    if (match(target, "POST").kind !== "needs_session" || named(target))
      error("key", `${rule.key} 与入口、绕过或接口名规则冲突`);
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
    const governing = governingFunction(spec.objects?.functions ?? [], target);
    if (governing?.tier === "admin")
      error("key", `${label} ${rule.key} 命中管理档功能 ${governing.key}，无法提供给访客`);
    const parts = target.toLowerCase().split("/");
    if (
      spec.objects?.slots?.some(
        (slot) =>
          slot.key.startsWith("POST ") &&
          slot.key
            .split(" ")[1]
            ?.toLowerCase()
            .split("/")
            .every(
              (part, index, all) =>
                all.length === parts.length &&
                (part === "{name}" || part === "{id}" || part === parts[index]),
            ) &&
          !slot.paused,
      )
    )
      error("key", `${rule.key} 存在对象约束，请核对对象表`);
    const names =
      "fields" in rule.json
        ? rule.json.fields.flatMap((item) => item.path.split("."))
        : ["role", "content"];
    if (
      spec.advanced?.field_kinds?.some(
        (item) =>
          names.some(
            (name) =>
              name.toLowerCase().replace(/[_-]/g, "") ===
              item.field.toLowerCase().replace(/[_-]/g, ""),
          ) &&
          (!item.in?.length || judgePath(target, item.in, []).kind === "entry"),
      )
    )
      error("key", `${rule.key} 与高级判定参数中的字段归类冲突`);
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
      if (assets.has(path) && assets.get(path) !== sha256) error("key", `${path} 存在不同版本`);
      assets.set(path, sha256);
      if (!SHA256.test(sha256))
        error(`scripts[${i}].sha256`, `${label} 的 SHA-256 需要 64 位小写十六进制字符`);
    });
  }
  const purpose =
    actions.rules.length === 1 && actions.rules[0].key === CHAT_KEY ? "访客聊天" : "访客请求";
  if (spec.on_jev_unavailable === "allow")
    warnings.push(
      issue(
        "mode",
        `站点在 Jev 不可用时放行。规则生效后，${purpose}可能未经判定就转发，建议改为拒绝。`,
      ),
    );
  if (actions.mode === "active")
    warnings.push(
      issue(
        "mode",
        `生效后每轮符合条件的${purpose}都要送 Jev，可能外发消息内容，并消耗来源地址的调用额度。`,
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
