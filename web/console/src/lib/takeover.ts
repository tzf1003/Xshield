// The encrypted-traffic takeover section of a site (docs/03 3.2). The console only keeps and shows it:
// the gateway and the control plane are what judge a recipe, and a secret appears as its id alone.

import type { TakeoverRecipe, TakeoverSpec } from "../api/types.ts";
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
  return { ok: true, value: value as unknown as TakeoverSpec };
}

// The order a recipe reads in. Other keys, such as the names of `let` values, follow alphabetically.
const KEY_ORDER = [
  "recipes",
  "secrets",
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
  "at",
  "is",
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
  const recipes = `配方 ${parsed.value.recipes.map((item) => item.name).join("、")}`;
  const secrets = Object.entries(parsed.value.secrets ?? {}).map(
    ([name, id]) => `${name}（${id.slice(0, 6)}…）`,
  );
  return secrets.length > 0 ? `${recipes}；钥匙 ${secrets.join("、")}` : recipes;
}
