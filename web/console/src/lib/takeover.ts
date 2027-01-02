// The encrypted-traffic takeover section of a site (docs/03 3.2). The console only keeps and shows it:
// the gateway and the control plane are what judge a recipe, and a secret appears as its id alone.

import type { TakeoverRecipe, TakeoverSpec, TraceTakeover } from "../api/types.ts";
import { isRecord } from "./storage.ts";

type Check = { ok: true; value: TakeoverSpec | undefined } | { ok: false; message: string };

/** The shape the console relies on; what a recipe says is for the control plane to judge. */
export function parseTakeover(value: unknown): Check {
  if (value === undefined) return { ok: true, value: undefined };
  const fail = (message: string): Check => ({ ok: false, message });
  if (!isRecord(value) || !Array.isArray(value.recipes)) {
    return fail("takeover 要写成 recipes（配方列表）和 secrets（钥匙编号）");
  }
  const recipes: unknown[] = value.recipes;
  if (!recipes.every((recipe) => isRecord(recipe) && typeof recipe.name === "string")) {
    return fail("takeover.recipes 的每一条都要有 name");
  }
  const secrets = value.secrets;
  if (
    secrets !== undefined &&
    !(isRecord(secrets) && Object.values(secrets).every((id) => typeof id === "string"))
  ) {
    return fail("takeover.secrets 要写成 名字: 钥匙编号");
  }
  for (const part of ["swap", "page"] as const) {
    const list = value[part];
    if (
      list !== undefined &&
      !(
        Array.isArray(list) &&
        list.every(
          (item) => isRecord(item) && typeof item.in === "string" && typeof item.key === "string",
        )
      )
    ) {
      return fail(`takeover.${part} 的每一项要有 in 和 key`);
    }
  }
  if (value.paused !== undefined && typeof value.paused !== "boolean") {
    return fail("takeover.paused 要写成 true 或 false");
  }
  return { ok: true, value: value as unknown as TakeoverSpec };
}

// The order a recipe reads in. Other keys, such as the names of `let` values, follow alphabetically.
const KEY_ORDER = [
  "recipes",
  "secrets",
  "paused",
  "swap",
  "page",
  "name",
  "when",
  "request",
  "response",
  "path",
  "has",
  "equals",
  "let",
  "data",
  "fields",
  "beside",
  "sign",
  "in",
  "at",
  "is",
  "key",
];

function ordered(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(ordered);
  if (!isRecord(value)) return value;
  const rank = (key: string) => {
    const index = KEY_ORDER.indexOf(key);
    return index < 0 ? KEY_ORDER.length : index;
  };
  return Object.fromEntries(
    Object.keys(value)
      .sort((a, b) => rank(a) - rank(b) || (a < b ? -1 : a > b ? 1 : 0))
      .map((key) => [key, ordered(value[key])]),
  );
}

/** The section with its keys in one order, so the same recipes always compare equal. */
export function orderTakeover(section: TakeoverSpec): TakeoverSpec {
  return ordered(section) as TakeoverSpec;
}

const same = (a: TakeoverRecipe, b: TakeoverRecipe) =>
  JSON.stringify(ordered(a)) === JSON.stringify(ordered(b));

/** One line naming the recipes and secrets that changed, never what they hold; none when equal. */
export function takeoverChanges(
  before: TakeoverSpec | undefined,
  after: TakeoverSpec | undefined,
): string[] {
  if (!before && !after) return [];
  if (!before) {
    return [`加密接管 开启：配方 ${(after?.recipes ?? []).map((item) => item.name).join("、")}`];
  }
  if (!after) return ["加密接管 关闭"];
  const parts: string[] = [];
  const say = (label: string, names: string[]) => {
    if (names.length > 0) parts.push(`${label} ${names.join("、")}`);
  };
  const old = new Map(before.recipes.map((item) => [item.name, item]));
  const kept = new Set(after.recipes.map((item) => item.name));
  say(
    "配方新增",
    after.recipes.filter((item) => !old.has(item.name)).map((item) => item.name),
  );
  say(
    "配方删除",
    before.recipes.filter((item) => !kept.has(item.name)).map((item) => item.name),
  );
  say(
    "配方改动",
    after.recipes
      .filter((item) => {
        const previous = old.get(item.name);
        return previous !== undefined && !same(previous, item);
      })
      .map((item) => item.name),
  );
  // Recipes are tried in the order written.
  const order = (list: TakeoverRecipe[], other: Set<string> | Map<string, unknown>) =>
    list
      .map((item) => item.name)
      .filter((name) => other.has(name))
      .join("\n");
  if (order(before.recipes, kept) !== order(after.recipes, old)) parts.push("配方顺序调整");
  for (const [part, label] of [
    ["swap", "换钥匙位置"],
    ["page", "页面私钥"],
  ] as const) {
    if (
      JSON.stringify(ordered(before[part] ?? [])) !== JSON.stringify(ordered(after[part] ?? []))
    ) {
      parts.push(`${label}改动`);
    }
  }
  if ((before.paused ?? false) !== (after.paused ?? false)) {
    parts.push(after.paused ? "暂停" : "恢复");
  }
  const was = before.secrets ?? {};
  const now = after.secrets ?? {};
  say(
    "钥匙新增",
    Object.keys(now).filter((name) => !Object.hasOwn(was, name)),
  );
  say(
    "钥匙删除",
    Object.keys(was).filter((name) => !Object.hasOwn(now, name)),
  );
  say(
    "钥匙更换",
    Object.keys(now).filter((name) => Object.hasOwn(was, name) && was[name] !== now[name]),
  );
  return parts.length > 0 ? [`加密接管 ${parts.join("；")}`] : [];
}

/** The section in words, for choosing between two versions of it. */
export function takeoverText(value: unknown): string {
  const parsed = parseTakeover(value ?? undefined);
  if (!parsed.ok) return parsed.message;
  if (!parsed.value) return "未开启";
  const names = parsed.value.recipes.map((item) => item.name).join("、");
  const swaps = parsed.value.swap?.length ?? 0;
  const recipes = `${parsed.value.paused ? "已暂停；" : ""}配方 ${names}${swaps > 0 ? `；换 ${swaps} 把公钥` : ""}`;
  const secrets = Object.entries(parsed.value.secrets ?? {}).map(
    ([name, id]) => `${name}（${id.slice(0, 6)}…）`,
  );
  return secrets.length > 0 ? `${recipes}；钥匙 ${secrets.join("、")}` : recipes;
}

/** Why a recipe did not open a request, by the gateway's code (docs/03 3.2). */
const OPEN_FAILURES: Record<string, string> = {
  missing: "缺少配方要读的字段或请求头",
  duplicate: "同一个名字写了两次",
  encoding: "编码、分段数或内容格式和配方不一致",
  key: "钥匙缺失、长度不对或解不开",
  not_gateway_key: "请求的钥匙不是用网关的公钥包的",
  cipher: "密文解不开",
  signature: "签名对不上",
  not_json: "解出的内容不是一份没有歧义的 JSON",
  not_text: "需要文字的地方不是文字",
  unknown_field: "密文旁边有配方没有列出的字段",
  conflict: "同一个名字有两个值，或解出的内容和外层报文对不上",
  too_large: "内容太大（超过 1 MiB，或要解的密文太多）",
  ambiguous: "地址的写法不规范，对得上的配方不止一条",
};

/** Whether a recipe matched the request and could not open it. */
export function sealedFailure(takeover: TraceTakeover | undefined): boolean {
  return (
    takeover?.request !== undefined && !["opened", "none", "not_judged"].includes(takeover.request)
  );
}

/** The name of an opened position, as a person would say it. */
function position(name: string): string {
  // One piece of a value that a protocol joins with a separator, counted from 0.
  const piece = /^(.*)\/(\d+)$/.exec(name);
  if (piece) {
    const [, whole = "", index = ""] = piece;
    const of = whole === "body" ? "正文" : `${position(whole)} `;
    return `${of}的第 ${Number(index) + 1} 段`;
  }
  if (name === "body") return "整个正文";
  if (name.startsWith("header:")) return `请求头 ${name.slice("header:".length)}`;
  return name.replace(/^(json|form|query):/, "");
}

/** Which recipe was used and what came of it, in one line. */
export function takeoverOutcome({ recipe, request, rewrapped, unlisted }: TraceTakeover): string {
  const names = (unlisted ?? []).map(position).join("、");
  if (recipe === undefined || request === undefined) {
    const back = rewrapped ? "，转发时已换回用源站的公钥包" : "";
    return `${names} 用换过的公钥加密，已解开${back}。这个接口没有配方`;
  }
  const swapped = rewrapped ? "；转发时把钥匙换回用源站的公钥包" : "";
  const beside = names ? `；配方之外还解开了 ${names}` : "";
  const end = `${swapped}${beside}`;
  if (request === "opened") return `已用配方 ${recipe} 解开${end}`;
  if (request === "none") return `配方 ${recipe}：请求里没有要解的内容${end}`;
  if (request === "not_judged") return `配方 ${recipe}：没有按配方判定，只换了钥匙${end}`;
  const why = OPEN_FAILURES[request] ?? `原因代码 ${request}`;
  return `加密内容没解开（配方 ${recipe}）：${why}${end}`;
}
