import type { BusinessAi, SiteSpec } from "../api/types.ts";
import { logicalPath } from "./logical-path.ts";
import { methodEntries, pathsOverlap } from "./patterns.ts";
import type { FieldIssue } from "./site-validate.ts";
import { isRecord } from "./storage.ts";

export const EVIDENCE_MINUTES_MAX = 24 * 60;
const SCRIPT_PATH = "/_xshield/visitor-v1.js";
const HOOK_HEADERS = new Set(["x-xshield-page", "x-xshield-action"]);

/** Call only when a policy is present or the administrator opts in. */
export function businessDefaults(policy: BusinessAi = {}): Required<BusinessAi> {
  return {
    evidence_ttl_minutes: policy.evidence_ttl_minutes ?? 480,
    on_unknown: policy.on_unknown ?? "deny",
  };
}

export function parseBusinessAi(
  raw: unknown,
): { ok: true; value: Required<BusinessAi> | undefined } | { ok: false; message: string } {
  if (raw === undefined) return { ok: true, value: undefined };
  if (
    !isRecord(raw) ||
    Object.keys(raw).some((key) => key !== "evidence_ttl_minutes" && key !== "on_unknown")
  ) {
    return {
      ok: false,
      message: "business_ai 只接受包含 evidence_ttl_minutes 和 on_unknown 的对象，两项均可省略",
    };
  }
  const ttl = raw.evidence_ttl_minutes;
  if (
    ttl !== undefined &&
    (typeof ttl !== "number" || !Number.isInteger(ttl) || ttl < 1 || ttl > EVIDENCE_MINUTES_MAX)
  )
    return { ok: false, message: `操作依据有效期应为 1–${EVIDENCE_MINUTES_MAX} 分钟的整数` };
  const unknown = raw.on_unknown;
  if (unknown !== undefined && unknown !== "deny" && unknown !== "allow")
    return { ok: false, message: "business_ai.on_unknown 只能是 deny 或 allow" };
  return { ok: true, value: businessDefaults({ evidence_ttl_minutes: ttl, on_unknown: unknown }) };
}

export function businessSummary(policy: BusinessAi): string {
  const { evidence_ttl_minutes, on_unknown } = businessDefaults(policy);
  return `逐次判定 · 依据有效期 ${evidence_ttl_minutes} 分钟 · 无法判断时${on_unknown === "allow" ? "放行" : "拒绝"}`;
}

/** Keep the site policy separate from the browser's reporting transport. */
export function validateBusinessSite(spec: SiteSpec, errors: FieldIssue[]): void {
  if (!spec.business_ai) return;
  const { session, entries, routes = [], authorization, objects } = spec;
  const header = session.header?.toLowerCase() ?? "";
  if (
    HOOK_HEADERS.has(header) ||
    header === "cookie" ||
    ["xshield-visitor", "__Host-xshield-visitor"].includes(session.cookie ?? "")
  ) {
    errors.push({
      group: "session",
      field: "session",
      message: "请指定独立的业务 Cookie 或请求头，避开访客 Cookie 和页面报告请求头",
    });
  }
  if (entries.length && !methodEntries(entries)) {
    errors.push({
      group: "entries",
      field: "entries",
      message: "逐次判定需要为每条基础入口写明 HTTP 方法，如 POST /login",
    });
  }
  const reserved = (key: string) => pathsOverlap(key.split(" ")[1] ?? "", SCRIPT_PATH);
  const message = `${SCRIPT_PATH} 是页面脚本的保留路径`;
  entries.forEach((key, index) => {
    const field = `entries[${index}]`;
    if (reserved(key)) errors.push({ group: "entries", field, message });
    if (/^(?:GET|HEAD) \/\{id\}\/?$/.test(key)) {
      errors.push({
        group: "entries",
        field,
        message: "请为 GET 或 HEAD 入口指定具体路径，如 GET / 或 GET /share/{id}",
      });
    }
  });
  spec.bypass?.forEach((path, index) => {
    if (path === SCRIPT_PATH) errors.push({ group: "bypass", field: `bypass[${index}]`, message });
  });
  routes.forEach((rule, index) => {
    const field = `routes[${index}]`;
    if (
      rule.name_from
        .flat()
        .some(
          (source) =>
            source.startsWith("header.") && HOOK_HEADERS.has(source.slice(7).toLowerCase()),
        )
    ) {
      errors.push({ group: "routes", field, message: "接口名规则不能使用页面报告请求头" });
    }
    if (
      logicalPath([rule], {
        path: SCRIPT_PATH,
        query: null,
        headers: [],
        content_type: null,
        body: null,
      }).api !== null
    )
      errors.push({ group: "routes", field, message });
  });
  if (authorization?.rules.some((rule) => reserved(rule.key) || rule.sources?.some(reserved))) {
    errors.push({ group: "authorization", field: "authorization", message });
  }
  for (const list of [objects?.functions, objects?.slots]) {
    if (
      Array.isArray(list) &&
      list.some(
        (item) =>
          typeof item?.key === "string" &&
          reserved(item.key.toLowerCase().replaceAll("{name}", "{id}")),
      )
    ) {
      errors.push({ group: "mode", field: "business_ai", message: `对象表冲突。${message}` });
      break;
    }
  }
}
