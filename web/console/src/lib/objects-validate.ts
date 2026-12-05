// Hand-declared field kinds and the learning settings of a site's object map (field-kinds design 3, console
// design 3.3 to 3.5): what a field name, a kind and a scope may be, when two declarations contradict each other,
// how a change reads in the save dialog, and what a configuration's `objects` section may hold. Pure functions:
// the declare dialog, the synonym migration, the cold start, the spec helpers and diff.ts all use them.

import type {
  FieldKindDeclaration,
  LearningSettings,
  ObjectClassEntry,
  ObjectFunctionEntry,
  ObjectReliability,
  ObjectSlotEntry,
  ObjectSource,
  ObjectsSpec,
} from "../api/types.ts";
import { judgementKey, judgementWords } from "./judgement.ts";
import { parsePattern } from "./patterns.ts";
import {
  DECLARE_TEXT,
  FUNCTION_TEXT,
  LEARNING_TEXT,
  OBJECT_JUDGEMENT,
  OBJECT_KIND_LABEL,
  OBJECT_SOURCE_LABEL,
} from "./vocab.ts";

export const FIELD_MAX = 32;
export const KIND_MIN = 3;
export const KIND_MAX = 24;
export const DECLARATIONS_MAX = 32;
export const SCOPE_MAX = 8;
/** The gateway's limits of the object map (console design 6 A1). */
export const CLASSES_MAX = 64;
export const SLOTS_MAX = 2048;
/** The function table holds as many entries as the positions do. */
export const FUNCTIONS_MAX = 2048;
export const CLASS_NAME_MAX = 32;
export const KEY_MAX = 256;

/** The defaults of the learning settings (console design 3.5). Absent settings mean these values. */
export const DEFAULT_LEARNING: LearningSettings = {
  auto_learn: true,
  auto_tighten: false,
  agent: { enabled: false, daily_limit: 200 },
  thresholds: { uses: 20, sessions: 5 },
  auto_pause: true,
  over_budget_bodies: "observe",
};

/** The name a field is compared by: case, `_` and `-` are ignored, so `doc_id`, `docId` and `DocID` are one. */
export function fieldKey(field: string): string {
  return field.toLowerCase().replace(/[_-]/g, "");
}

/** The word a kind is compared by: a trailing `s` does not count, so `doctors` is `doctor`. */
export function kindKey(kind: string): string {
  const lower = kind.toLowerCase();
  return lower.length > KIND_MIN && lower.endsWith("s") ? lower.slice(0, -1) : lower;
}

/** A field name as the declaration stores it: 1 to 32 letters, digits, `_` or `-`. Returns the refusal. */
export function checkField(field: string): string | null {
  if (field.length === 0) return DECLARE_TEXT.fieldEmpty;
  if (field.length > FIELD_MAX) return DECLARE_TEXT.fieldLong;
  if (!/^[A-Za-z0-9_-]+$/.test(field)) return DECLARE_TEXT.fieldChars;
  return null;
}

/** A class id: 3 to 24 lowercase letters (KIND_MIN and KIND_MAX). */
export function checkKind(kind: string): string | null {
  return /^[a-z]{3,24}$/.test(kind) ? null : DECLARE_TEXT.kindFormat;
}

/** A scope: at most 8 path patterns, each written like an entry, none repeated. An empty scope is the whole site. */
export function checkScope(patterns: readonly string[]): string | null {
  if (patterns.length > SCOPE_MAX) return DECLARE_TEXT.scopeMany;
  for (const raw of patterns) {
    const parsed = parsePattern(raw);
    if (!parsed.ok) return parsed.reason;
  }
  if (new Set(patterns).size !== patterns.length) return DECLARE_TEXT.scopeDup;
  return null;
}

/** Two path patterns overlap when some path can match both (`/api/a*` and `/api/a/7` do; `/api/a*` and `/api/b*` do not). */
export function patternsOverlap(a: string, b: string): boolean {
  const left = parsePattern(a);
  const right = parsePattern(b);
  if (!left.ok || !right.ok) return false;
  const x = left.value;
  const y = right.value;
  if (!x.prefix && !y.prefix) return x.raw === y.raw;
  if (x.prefix && y.prefix)
    return x.literal.startsWith(y.literal) || y.literal.startsWith(x.literal);
  return x.prefix ? y.literal.startsWith(x.literal) : x.literal.startsWith(y.literal);
}

/** A missing or empty scope covers the whole site, so it overlaps everything. */
export function scopesOverlap(
  a: readonly string[] | undefined,
  b: readonly string[] | undefined,
): boolean {
  if (a === undefined || a.length === 0 || b === undefined || b.length === 0) return true;
  return a.some((left) => b.some((right) => patternsOverlap(left, right)));
}

/** True when a request path (without query) is inside a scope. A `{id}` in the scope's path is matched as the prefix before it. */
export function inScope(scope: readonly string[] | undefined, path: string): boolean {
  if (scope === undefined || scope.length === 0) return true;
  return scope.some((raw) => {
    const parsed = parsePattern(raw);
    if (!parsed.ok) return false;
    return parsed.value.prefix ? path.startsWith(parsed.value.literal) : path === parsed.value.raw;
  });
}

export type DeclarationProblem =
  | { kind: "duplicate"; with: FieldKindDeclaration }
  | { kind: "conflict"; with: FieldKindDeclaration };

/** A new declaration against the list: the same name in an overlapping scope is a duplicate or a conflict. */
export function declarationProblem(
  list: readonly FieldKindDeclaration[],
  next: FieldKindDeclaration,
): DeclarationProblem | null {
  for (const item of list) {
    if (fieldKey(item.field) !== fieldKey(next.field)) continue;
    if (!scopesOverlap(item.in, next.in)) continue;
    return kindKey(item.kind) === kindKey(next.kind)
      ? { kind: "duplicate", with: item }
      : { kind: "conflict", with: item };
  }
  return null;
}

/** The messages for a whole list of declarations: each entry's own checks, then the clashes between them. */
export function checkDeclarations(list: readonly FieldKindDeclaration[]): string[] {
  const messages: string[] = [];
  if (list.length > DECLARATIONS_MAX) messages.push(DECLARE_TEXT.countMax);
  list.forEach((item, index) => {
    const field = checkField(item.field);
    const kind = checkKind(item.kind);
    const scope = checkScope(item.in ?? []);
    if (field !== null || kind !== null || scope !== null) {
      messages.push(DECLARE_TEXT.shape(`第 ${index + 1} 条`));
    }
  });
  list.forEach((item, index) => {
    const earlier = list.slice(0, index);
    const problem = declarationProblem(earlier, item);
    if (problem === null) return;
    messages.push(
      problem.kind === "duplicate"
        ? DECLARE_TEXT.duplicate(item.field)
        : DECLARE_TEXT.conflict(item.field, problem.with.kind),
    );
  });
  return messages;
}

/** A class in words: its name when the vocabulary has one (医生), otherwise the id as it was written. */
export function classWord(kind: string): string {
  return OBJECT_KIND_LABEL[kind] ?? kind;
}

/** A declaration in words: `字段 doc_id 归为医生（仅 /api/appointments*）`. */
export function declarationLabel(item: FieldKindDeclaration): string {
  const scope = item.in !== undefined && item.in.length > 0 ? item.in.join("、") : null;
  return DECLARE_TEXT.label(item.field, classWord(item.kind), scope);
}

/** Where a declaration applies in words: a field under the scope it names, or a field in every response. */
function placeOf(item: FieldKindDeclaration): string {
  return item.in !== undefined && item.in.length > 0
    ? `响应 ${item.in.join("、")} ${item.field}`
    : `字段 ${item.field}`;
}

/** The learning settings with the defaults filled in. */
export function effectiveLearning(learning: LearningSettings | undefined): LearningSettings {
  if (learning === undefined) return DEFAULT_LEARNING;
  return {
    ...DEFAULT_LEARNING,
    ...learning,
    agent: { ...DEFAULT_LEARNING.agent, ...learning.agent },
    thresholds: { ...DEFAULT_LEARNING.thresholds, ...learning.thresholds },
  };
}

/**
 * The learning settings as a configuration stores them. `observe` is the default and is left out, so a site that does
 * not refuse writes nothing new: a gateway that predates the setting loads the site (docs/02 2.4).
 */
export function storedLearning(learning: LearningSettings): LearningSettings {
  const { over_budget_bodies: budget, ...rest } = learning;
  return budget === "refuse" ? { ...rest, over_budget_bodies: budget } : rest;
}

/** The learning settings in one line, for the version conflict choice. */
export function learningText(learning: LearningSettings | undefined): string {
  const value = effectiveLearning(learning);
  const on = (flag: boolean) => (flag ? LEARNING_TEXT.on : LEARNING_TEXT.off);
  return [
    `${LEARNING_TEXT.autoLearn} ${on(value.auto_learn)}`,
    `${LEARNING_TEXT.autoTighten} ${on(value.auto_tighten)}`,
    `${LEARNING_TEXT.agent} ${on(value.agent.enabled)}`,
    `${LEARNING_TEXT.uses} ${value.thresholds.uses}`,
    `${LEARNING_TEXT.sessions} ${value.thresholds.sessions}`,
    `${LEARNING_TEXT.autoPause} ${on(value.auto_pause)}`,
    `${LEARNING_TEXT.overBudget} ${value.over_budget_bodies === "refuse" ? LEARNING_TEXT.budgetRefuse : LEARNING_TEXT.budgetObserve}`,
  ].join("、");
}

/** Two declarations with the same key say the same thing: the name, the class word and the scope match. */
export function declarationKey(item: FieldKindDeclaration): string {
  return `${fieldKey(item.field)}|${kindKey(item.kind)}|${(item.in ?? []).join(",")}`;
}

/**
 * The lines the save dialog lists for the field kinds a person declared (`advanced.field_kinds`): a declaration added
 * or removed, and a declaration whose class changed (console design 6: a change reads as what it does to which positions).
 */
export function declarationChanges(
  before: readonly FieldKindDeclaration[] | undefined,
  after: readonly FieldKindDeclaration[] | undefined,
): string[] {
  const changes: string[] = [];
  const old = before ?? [];
  const next = after ?? [];
  // A declaration is matched by its field and its scope: the same place with another class is a change of class.
  const placeKey = (item: FieldKindDeclaration) =>
    `${fieldKey(item.field)}|${(item.in ?? []).join(",")}`;
  const oldByPlace = new Map(
    old.map((item): [string, FieldKindDeclaration] => [placeKey(item), item]),
  );
  const nextByPlace = new Map(
    next.map((item): [string, FieldKindDeclaration] => [placeKey(item), item]),
  );
  for (const item of next) {
    const previous = oldByPlace.get(placeKey(item));
    if (previous === undefined) {
      changes.push(`对象表 ＋ ${declarationLabel(item)}`);
    } else if (kindKey(previous.kind) !== kindKey(item.kind)) {
      changes.push(`${placeOf(item)} 从${classWord(previous.kind)}改为${classWord(item.kind)}`);
    }
  }
  for (const item of old) {
    if (!nextByPlace.has(placeKey(item))) changes.push(`对象表 －1：${declarationLabel(item)}`);
  }
  return changes;
}

/** The lines the save dialog lists for the learning settings that differ (console design 6). */
export function objectChanges(
  before: ObjectsSpec | undefined,
  after: ObjectsSpec | undefined,
): string[] {
  const changes: string[] = [];
  const was = effectiveLearning(before?.learning);
  const now = effectiveLearning(after?.learning);
  const on = (flag: boolean) => (flag ? LEARNING_TEXT.on : LEARNING_TEXT.off);
  const flag = (label: string, a: boolean, b: boolean) => {
    if (a !== b) changes.push(`学习设置 ${label} ${on(a)} → ${on(b)}`);
  };
  flag(LEARNING_TEXT.autoLearn, was.auto_learn, now.auto_learn);
  flag(LEARNING_TEXT.autoTighten, was.auto_tighten, now.auto_tighten);
  flag(LEARNING_TEXT.agent, was.agent.enabled, now.agent.enabled);
  if (was.auto_pause !== now.auto_pause) {
    changes.push(
      now.auto_pause
        ? `${LEARNING_TEXT.autoPause} 关 → 开：之后出现异常的位置会自动暂停`
        : `${LEARNING_TEXT.autoPause} 开 → 关：已暂停的位置保持暂停，之后的异常只提示`,
    );
  }
  if (was.over_budget_bodies !== now.over_budget_bodies) {
    changes.push(
      now.over_budget_bodies === "refuse"
        ? `${LEARNING_TEXT.overBudget} ${LEARNING_TEXT.budgetObserve} → ${LEARNING_TEXT.budgetRefuse}：平时较小的路由上，超预算的请求会被拦截（拦截模式下返回 403）`
        : `${LEARNING_TEXT.overBudget} ${LEARNING_TEXT.budgetRefuse} → ${LEARNING_TEXT.budgetObserve}：超预算的请求照常放行，只记日志`,
    );
  }
  if (was.agent.daily_limit !== now.agent.daily_limit) {
    changes.push(
      `学习设置 ${LEARNING_TEXT.agentDaily} ${was.agent.daily_limit} 次 → ${now.agent.daily_limit} 次`,
    );
  }
  if (
    was.thresholds.uses !== now.thresholds.uses ||
    was.thresholds.sessions !== now.thresholds.sessions
  ) {
    changes.push(
      `学习设置 学习门槛 ${was.thresholds.uses} 次、${was.thresholds.sessions} 个会话 → ${now.thresholds.uses} 次、${now.thresholds.sessions} 个会话`,
    );
  }
  changes.push(...classChanges(before?.classes, after?.classes));
  changes.push(...slotChanges(before?.slots, after?.slots));
  changes.push(...functionChanges(before?.functions, after?.functions));
  if ((before?.ask_unknown_functions === true) !== (after?.ask_unknown_functions === true)) {
    changes.push(FUNCTION_TEXT.ask(after?.ask_unknown_functions === true));
  }
  return changes;
}

/** The classes of the object map that were added or removed. */
function classChanges(
  before: readonly ObjectClassEntry[] | undefined,
  after: readonly ObjectClassEntry[] | undefined,
): string[] {
  const old = new Set((before ?? []).map((item) => item.id));
  const next = new Set((after ?? []).map((item) => item.id));
  const changes: string[] = [];
  for (const item of after ?? []) {
    if (!old.has(item.id)) changes.push(`对象表 ＋ 类别 ${item.name}（${item.id}）`);
  }
  for (const item of before ?? []) {
    if (!next.has(item.id)) changes.push(`对象表 －1 类别 ${item.name}（${item.id}）`);
  }
  return changes;
}

/** The positions of the object map that were added, removed, moved to another class, or paused (console design 4.1). */
function slotChanges(
  before: readonly ObjectSlotEntry[] | undefined,
  after: readonly ObjectSlotEntry[] | undefined,
): string[] {
  const old = new Map((before ?? []).map((item): [string, ObjectSlotEntry] => [item.key, item]));
  const next = new Map((after ?? []).map((item): [string, ObjectSlotEntry] => [item.key, item]));
  const changes: string[] = [];
  for (const item of after ?? []) {
    const previous = old.get(item.key);
    if (previous === undefined) {
      changes.push(`对象表 ＋ ${positionWords(item.key)} = ${classWord(item.class)}`);
      continue;
    }
    if (kindKey(previous.class) !== kindKey(item.class)) {
      changes.push(
        `${positionWords(item.key)} 从${classWord(previous.class)}改为${classWord(item.class)}`,
      );
    }
    if ((previous.paused ?? false) !== (item.paused ?? false)) {
      changes.push(`${positionWords(item.key)} ${item.paused ? "暂停" : "恢复使用"}`);
    }
    if (judgementKey(previous) !== judgementKey(item)) {
      const was = judgementWords(previous) ?? "无";
      const now = judgementWords(item) ?? "无";
      changes.push(`${positionWords(item.key)} 判断 ${was} → ${now}`);
    }
  }
  for (const item of before ?? []) {
    if (!next.has(item.key)) changes.push(`对象表 －1：${positionWords(item.key)}`);
  }
  return changes;
}

/** The function table's entries that were added or removed, and whose tier, reliability or source changed. */
function functionChanges(
  before: readonly ObjectFunctionEntry[] | undefined,
  after: readonly ObjectFunctionEntry[] | undefined,
): string[] {
  const old = new Map(
    (before ?? []).map((item): [string, ObjectFunctionEntry] => [item.key, item]),
  );
  const next = new Map(
    (after ?? []).map((item): [string, ObjectFunctionEntry] => [item.key, item]),
  );
  const changes: string[] = [];
  for (const item of after ?? []) {
    const previous = old.get(item.key);
    if (previous === undefined) {
      changes.push(FUNCTION_TEXT.added(item.key));
      continue;
    }
    if (previous.tier !== item.tier) {
      changes.push(FUNCTION_TEXT.tier(item.key, tierWords(previous.tier), tierWords(item.tier)));
    }
    if (previous.reliability !== item.reliability) {
      changes.push(
        FUNCTION_TEXT.reliability(
          item.key,
          reliabilityWords(previous.reliability),
          reliabilityWords(item.reliability),
        ),
      );
    }
    if (previous.source !== item.source) {
      changes.push(
        FUNCTION_TEXT.source(
          item.key,
          OBJECT_SOURCE_LABEL[previous.source],
          OBJECT_SOURCE_LABEL[item.source],
        ),
      );
    }
  }
  for (const item of before ?? []) {
    if (!next.has(item.key)) changes.push(FUNCTION_TEXT.removed(item.key));
  }
  return changes;
}

/** A function's tier in words: a function with no tier is open to every session. */
function tierWords(tier: "admin" | undefined): string {
  return tier === undefined ? FUNCTION_TEXT.open : FUNCTION_TEXT.admin;
}

/** A function's reliability in words; none when the entry carries none. */
function reliabilityWords(reliability: ObjectReliability | undefined): string {
  return reliability === undefined
    ? FUNCTION_TEXT.noReliability
    : OBJECT_JUDGEMENT.reliability[reliability].name;
}

/** A position in words for the change lists: a path parameter reads as its route and number (console design 4.1). */
export function positionWords(key: string): string {
  const slot = pathSlotOf(key);
  if (slot === null || slot.ordinal === null) return key;
  return `请求 ${slot.method} ${slot.route} 第 ${slot.ordinal} 个路径参数`;
}

const isRecord = (value: unknown): value is Record<string, unknown> =>
  value !== null && typeof value === "object" && !Array.isArray(value);

const isCount = (value: unknown): value is number =>
  typeof value === "number" && Number.isInteger(value) && value >= 0;

/** The `learning` block: every key is a boolean or a count, and no other key is accepted. */
export function parseLearning(
  value: unknown,
): { ok: true; value: LearningSettings } | { ok: false; message: string } {
  if (!isRecord(value)) return { ok: false, message: DECLARE_TEXT.learningShape };
  for (const key of Object.keys(value)) {
    if (
      ![
        "auto_learn",
        "auto_tighten",
        "agent",
        "thresholds",
        "auto_pause",
        "over_budget_bodies",
      ].includes(key)
    ) {
      return { ok: false, message: DECLARE_TEXT.unknownKey(key) };
    }
  }
  const { auto_learn, auto_tighten, agent, thresholds, auto_pause, over_budget_bodies } = value;
  if (
    typeof auto_learn !== "boolean" ||
    typeof auto_tighten !== "boolean" ||
    typeof auto_pause !== "boolean" ||
    (over_budget_bodies !== undefined &&
      over_budget_bodies !== "observe" &&
      over_budget_bodies !== "refuse") ||
    !isRecord(agent) ||
    typeof agent.enabled !== "boolean" ||
    !isCount(agent.daily_limit) ||
    !isRecord(thresholds) ||
    !isCount(thresholds.uses) ||
    !isCount(thresholds.sessions)
  ) {
    return { ok: false, message: DECLARE_TEXT.learningShape };
  }
  return {
    ok: true,
    value: {
      auto_learn,
      auto_tighten,
      agent: { enabled: agent.enabled, daily_limit: agent.daily_limit },
      thresholds: { uses: thresholds.uses, sessions: thresholds.sessions },
      auto_pause,
      // Absent stays absent: effectiveLearning supplies observe, and a normalised spec keeps what was written.
      ...(over_budget_bodies === undefined
        ? {}
        : { over_budget_bodies: over_budget_bodies === "refuse" ? "refuse" : "observe" }),
    },
  };
}

/** One declaration as written in the configuration: a field, a kind, and an optional scope of strings. */
function declarationOf(
  value: unknown,
  index: number,
): { ok: true; value: FieldKindDeclaration } | { ok: false; message: string } {
  const where = DECLARE_TEXT.shape(`第 ${index + 1} 条`);
  if (!isRecord(value)) return { ok: false, message: where };
  for (const key of Object.keys(value)) {
    if (!["field", "kind", "in"].includes(key))
      return { ok: false, message: DECLARE_TEXT.unknownKey(key) };
  }
  const { field, kind, in: scope } = value;
  if (typeof field !== "string" || typeof kind !== "string") return { ok: false, message: where };
  if (scope === undefined) return { ok: true, value: { field, kind } };
  if (!Array.isArray(scope)) return { ok: false, message: where };
  const words = scope.filter((item): item is string => typeof item === "string");
  if (words.length !== scope.length) return { ok: false, message: where };
  return { ok: true, value: { field, kind, in: words } };
}

/**
 * Reads the `advanced.field_kinds` list of a configuration: each declaration is checked the way the form checks one,
 * and a wrong item is refused with the message to show.
 */
export function declarationsOf(
  value: unknown,
): { ok: true; value: FieldKindDeclaration[] } | { ok: false; message: string } {
  if (!Array.isArray(value)) return { ok: false, message: DECLARE_TEXT.shape("field_kinds") };
  const list: FieldKindDeclaration[] = [];
  for (const [index, item] of value.entries()) {
    const parsed = declarationOf(item, index);
    if (!parsed.ok) return parsed;
    list.push(parsed.value);
  }
  return { ok: true, value: list };
}

const SOURCES: readonly ObjectSource[] = ["admin", "rule", "agent"];

const isSource = (value: unknown): value is ObjectSource =>
  typeof value === "string" && (SOURCES as readonly string[]).includes(value);

/** One class of `objects.classes`, read strictly: an id, a name and an optional description. */
function classOf(
  value: unknown,
  index: number,
): { ok: true; value: ObjectClassEntry } | { ok: false; message: string } {
  const where = DECLARE_TEXT.classShape(index + 1);
  if (!isRecord(value)) return { ok: false, message: where };
  for (const key of Object.keys(value)) {
    if (!["id", "name", "description"].includes(key))
      return { ok: false, message: DECLARE_TEXT.unknownKey(key) };
  }
  const { id, name, description } = value;
  if (typeof id !== "string" || typeof name !== "string") return { ok: false, message: where };
  if (description !== undefined && typeof description !== "string")
    return { ok: false, message: where };
  return {
    ok: true,
    value: description === undefined ? { id, name } : { id, name, description },
  };
}

/** The keys one position of `objects.slots` may hold (docs/07 7.9.15, 7.9.16). */
const SLOT_KEYS: readonly string[] = [
  "key",
  "class",
  "source",
  "paused",
  "identity",
  "tier",
  "accepts_public",
  "reliability",
];
const IDENTITIES: readonly string[] = ["user", "org", "role"];
const TIERS: readonly string[] = ["self", "org", "admin", "public"];
const RELIABILITIES: readonly string[] = ["high", "medium", "low"];

/**
 * One position of `objects.slots`, read strictly: the key, the class, the source, the paused flag and the judgement
 * fields (identity, tier, accepts_public, reliability). The gateway refuses a position with both a tier and an
 * acceptance, and a reliability with neither; the same two checks run here, so a form never shows what it would refuse.
 */
function slotOf(
  value: unknown,
  index: number,
): { ok: true; value: ObjectSlotEntry } | { ok: false; message: string } {
  const where = DECLARE_TEXT.slotShape(index + 1);
  if (!isRecord(value)) return { ok: false, message: where };
  for (const key of Object.keys(value)) {
    if (!SLOT_KEYS.includes(key)) return { ok: false, message: DECLARE_TEXT.unknownKey(key) };
  }
  const { key, class: cls, source, paused, identity, tier, accepts_public, reliability } = value;
  if (typeof key !== "string" || typeof cls !== "string" || !isSource(source)) {
    return { ok: false, message: where };
  }
  if (paused !== undefined && typeof paused !== "boolean") return { ok: false, message: where };
  if (identity !== undefined && !isOneOf(IDENTITIES, identity))
    return { ok: false, message: where };
  if (tier !== undefined && !isOneOf(TIERS, tier)) return { ok: false, message: where };
  if (accepts_public !== undefined && typeof accepts_public !== "boolean") {
    return { ok: false, message: where };
  }
  if (reliability !== undefined && !isOneOf(RELIABILITIES, reliability)) {
    return { ok: false, message: where };
  }
  const entry: ObjectSlotEntry = { key, class: cls, source };
  if (paused !== undefined) entry.paused = paused;
  if (identity !== undefined) entry.identity = identity as ObjectSlotEntry["identity"];
  if (tier !== undefined) entry.tier = tier as ObjectSlotEntry["tier"];
  if (accepts_public !== undefined) entry.accepts_public = accepts_public;
  if (reliability !== undefined) entry.reliability = reliability as ObjectSlotEntry["reliability"];
  const judgementProblem = judgementProblemOf(entry);
  if (judgementProblem !== null) return { ok: false, message: judgementProblem(index + 1) };
  return { ok: true, value: entry };
}

function isOneOf(list: readonly string[], value: unknown): boolean {
  return typeof value === "string" && list.includes(value);
}

/** The gateway's two judgement rules for one entry (docs/07 7.9.16), as the message for its place, or null. */
function judgementProblemOf(entry: ObjectSlotEntry): ((index: number) => string) | null {
  if (entry.tier !== undefined && entry.accepts_public !== undefined) {
    return DECLARE_TEXT.judgementConflict;
  }
  if (
    entry.reliability !== undefined &&
    entry.tier === undefined &&
    entry.accepts_public === undefined
  ) {
    return DECLARE_TEXT.reliabilityAlone;
  }
  return null;
}

/**
 * Reads the `objects` section of a configuration (YAML or JSON) into the typed value. Missing means no section. The
 * learning settings, the classes and the confirmed positions are read strictly; a wrong shape is refused with the
 * message to show, and the form is never given a value it cannot use.
 */
export function parseObjects(
  value: unknown,
): { ok: true; value: ObjectsSpec | undefined } | { ok: false; message: string } {
  if (value === undefined || value === null) return { ok: true, value: undefined };
  if (!isRecord(value)) return { ok: false, message: DECLARE_TEXT.shape("objects") };
  for (const key of Object.keys(value)) {
    if (
      ![
        "learning",
        "classes",
        "slots",
        "functions",
        "ask_unknown_functions",
        "small_bodies",
      ].includes(key)
    )
      return { ok: false, message: DECLARE_TEXT.unknownKey(key) };
  }
  const out: ObjectsSpec = {};
  if (value.learning !== undefined && value.learning !== null) {
    const learning = parseLearning(value.learning);
    if (!learning.ok) return learning;
    out.learning = learning.value;
  }
  if (value.classes !== undefined && value.classes !== null) {
    if (!Array.isArray(value.classes)) return { ok: false, message: DECLARE_TEXT.classesShape };
    const classes: ObjectClassEntry[] = [];
    for (const [index, item] of value.classes.entries()) {
      const parsed = classOf(item, index);
      if (!parsed.ok) return parsed;
      classes.push(parsed.value);
    }
    out.classes = classes;
  }
  if (value.slots !== undefined && value.slots !== null) {
    if (!Array.isArray(value.slots)) return { ok: false, message: DECLARE_TEXT.slotsShape };
    const slots: ObjectSlotEntry[] = [];
    for (const [index, item] of value.slots.entries()) {
      const parsed = slotOf(item, index);
      if (!parsed.ok) return parsed;
      slots.push(parsed.value);
    }
    out.slots = slots;
  }
  if (value.functions !== undefined && value.functions !== null) {
    if (!Array.isArray(value.functions)) return { ok: false, message: DECLARE_TEXT.functionsShape };
    const functions: ObjectFunctionEntry[] = [];
    for (const [index, item] of value.functions.entries()) {
      const parsed = functionOf(item, index);
      if (!parsed.ok) return parsed;
      functions.push(parsed.value);
    }
    out.functions = functions;
  }
  if (value.ask_unknown_functions !== undefined && value.ask_unknown_functions !== null) {
    if (typeof value.ask_unknown_functions !== "boolean") {
      return { ok: false, message: DECLARE_TEXT.askShape };
    }
    out.ask_unknown_functions = value.ask_unknown_functions;
  }
  if (value.small_bodies !== undefined && value.small_bodies !== null) {
    if (
      !Array.isArray(value.small_bodies) ||
      !value.small_bodies.every((route) => typeof route === "string")
    ) {
      return { ok: false, message: DECLARE_TEXT.smallBodiesShape };
    }
    out.small_bodies = value.small_bodies;
  }
  return { ok: true, value: out };
}

const FUNCTION_KEYS: readonly string[] = ["key", "source", "tier", "reliability"];

/**
 * One function of `objects.functions`, read strictly: the key, the source, and the admin tier and the reliability when
 * they are set. A tier other than `admin`, and a reliability with no tier, are refused with their own sentence.
 */
function functionOf(
  value: unknown,
  index: number,
): { ok: true; value: ObjectFunctionEntry } | { ok: false; message: string } {
  const where = DECLARE_TEXT.functionShape(index + 1);
  if (!isRecord(value)) return { ok: false, message: where };
  for (const key of Object.keys(value)) {
    if (!FUNCTION_KEYS.includes(key)) return { ok: false, message: DECLARE_TEXT.unknownKey(key) };
  }
  const { key, source, tier, reliability } = value;
  if (typeof key !== "string" || !isSource(source)) return { ok: false, message: where };
  if (tier !== undefined && tier !== "admin") {
    return { ok: false, message: DECLARE_TEXT.functionTier(index + 1) };
  }
  if (reliability !== undefined && !isOneOf(RELIABILITIES, reliability)) {
    return { ok: false, message: where };
  }
  if (reliability !== undefined && tier === undefined) {
    return { ok: false, message: DECLARE_TEXT.functionReliabilityAlone(index + 1) };
  }
  const entry: ObjectFunctionEntry = { key, source };
  if (tier !== undefined) entry.tier = "admin";
  if (reliability !== undefined) {
    entry.reliability = reliability as ObjectFunctionEntry["reliability"];
  }
  return { ok: true, value: entry };
}

/** The gateway's limits of one position key: `METHOD /template location`, 256 bytes at most (console design 6 A1). */
export function keyProblem(key: string): string | null {
  const parts = key.split(" ");
  if (parts.length !== 3) return DECLARE_TEXT.slotKeyFormat;
  const [method = "", template = "", location = ""] = parts;
  const shaped =
    /^[A-Z]{3,7}$/.test(method) &&
    template.startsWith("/") &&
    !/[?#]/.test(template) &&
    location.length > 0 &&
    ![...key].some((ch) => ch.charCodeAt(0) < 0x20 || ch.charCodeAt(0) === 0x7f);
  if (!shaped) return DECLARE_TEXT.slotKeyFormat;
  if (new TextEncoder().encode(key).length > KEY_MAX) return DECLARE_TEXT.slotKeyLong;
  return null;
}

/** A class of `objects.classes`: a lower-case id, and a name of 1 to 32 characters. */
export function classProblem(item: ObjectClassEntry): string | null {
  const id = checkKind(item.id);
  if (id !== null) return id;
  if (item.name.length === 0) return DECLARE_TEXT.classNameEmpty;
  if ([...item.name].length > CLASS_NAME_MAX) return DECLARE_TEXT.classNameLong;
  return null;
}

/**
 * The messages for the object map's classes and positions as the gateway checks them: the counts, each class and
 * position's own shape, no repeated id or key, and every position's class declared in the map.
 */
export function checkObjects(objects: ObjectsSpec | undefined): string[] {
  const messages: string[] = [];
  const classes = objects?.classes ?? [];
  const slots = objects?.slots ?? [];
  if (classes.length > CLASSES_MAX) messages.push(DECLARE_TEXT.classCountMax);
  if (slots.length > SLOTS_MAX) messages.push(DECLARE_TEXT.slotCountMax);
  const ids = new Set<string>();
  classes.forEach((item, index) => {
    const problem = classProblem(item);
    if (problem !== null) messages.push(DECLARE_TEXT.classShape(index + 1));
    if (ids.has(item.id)) messages.push(DECLARE_TEXT.classDuplicate(item.id));
    ids.add(item.id);
  });
  const keys = new Set<string>();
  slots.forEach((item, index) => {
    if (keyProblem(item.key) !== null) messages.push(DECLARE_TEXT.slotShape(index + 1));
    const judgementProblem = judgementProblemOf(item);
    if (judgementProblem !== null) messages.push(judgementProblem(index + 1));
    if (keys.has(item.key)) messages.push(DECLARE_TEXT.slotDuplicate(item.key));
    keys.add(item.key);
    if (!ids.has(item.class)) messages.push(DECLARE_TEXT.slotClassUnknown(item.key, item.class));
  });
  const functions = objects?.functions ?? [];
  if (functions.length > FUNCTIONS_MAX) messages.push(DECLARE_TEXT.functionCountMax);
  const functionIds = new Set<string>();
  functions.forEach((item, index) => {
    if (!functionKeyOk(item.key)) messages.push(DECLARE_TEXT.functionShape(index + 1));
    const id = functionKeyId(item.key);
    if (functionIds.has(id)) messages.push(DECLARE_TEXT.functionDuplicate(item.key));
    functionIds.add(id);
    // The type allows `admin` only; a value read from elsewhere can hold any text, so the check reads it as text.
    const tier: string | undefined = item.tier;
    if (tier !== undefined && tier !== "admin") messages.push(DECLARE_TEXT.functionTier(index + 1));
    if (item.reliability !== undefined && tier === undefined) {
      messages.push(DECLARE_TEXT.functionReliabilityAlone(index + 1));
    }
  });
  if (objects?.ask_unknown_functions === true && functions.length === 0) {
    messages.push(DECLARE_TEXT.askWithoutFunctions);
  }
  return messages;
}

/**
 * The shape of a function key as the gateway reads it: `METHOD /template`, one space between the two, the method three to
 * seven capitals, the template from a slash, and 256 bytes at most. The spelling of the template is the gateway's to check.
 */
function functionKeyOk(key: string): boolean {
  const parts = key.split(" ");
  if (parts.length !== 2) return false;
  const [method = "", template = ""] = parts;
  return (
    /^[A-Z]{3,7}$/.test(method) &&
    template.startsWith("/") &&
    new TextEncoder().encode(key).length <= KEY_MAX
  );
}

/** The text a function key is compared by: the letters of its template do not count their case. */
function functionKeyId(key: string): string {
  const [method = "", template = ""] = key.split(" ");
  return `${method} ${template.toLowerCase()}`;
}

/**
 * The words of a gateway refusal about one function (`objects.functions[n]`, or `objects.functions` for the table as a
 * whole, with the gateway's `reason`): the sentence the local check gives for that entry, so a refusal reads as the check
 * would. Null for a refusal about another place, or for a reason the console has no sentence for.
 */
export function functionRefusalWords(
  field: string,
  reason: string | undefined,
  objects: ObjectsSpec | undefined,
): string | null {
  if (field === "objects.ask_unknown_functions") {
    return reason === "ask_without_functions" ? DECLARE_TEXT.askWithoutFunctions : null;
  }
  const place = /^objects\.functions(?:\[(\d+)\])?$/.exec(field);
  if (place === null || reason === undefined) return null;
  const index = place[1] === undefined ? null : Number(place[1]) + 1;
  switch (reason) {
    case "too_many":
      return index === null ? DECLARE_TEXT.functionCountMax : null;
    case "key_invalid":
      return index === null ? null : DECLARE_TEXT.functionShape(index);
    case "duplicate_key": {
      const key = index === null ? undefined : objects?.functions?.[index - 1]?.key;
      return key === undefined ? null : DECLARE_TEXT.functionDuplicate(key);
    }
    case "function_tier_unsupported":
      return index === null ? null : DECLARE_TEXT.functionTier(index);
    case "reliability_without_judgement":
      return index === null ? null : DECLARE_TEXT.functionReliabilityAlone(index);
    default:
      return null;
  }
}

/** A path position read apart (console design 4.1): the route template, the segment the judge reads (`path[n]`,
 *  counted from 0 over the template's segments) and, when that segment is a `{…}` parameter, its number among the
 *  parameters of the template (`第 2 个路径参数`). Null for a key that is not a path position. */
export type PathSlot = {
  method: string;
  route: string;
  segment: number;
  ordinal: number | null;
};

const isParamSegment = (text: string | undefined): boolean =>
  text !== undefined && /^\{[^{}]*\}$/.test(text);

export function pathSlotOf(key: string): PathSlot | null {
  const parts = key.split(" ");
  if (parts.length !== 3) return null;
  const [method = "", route = "", location = ""] = parts;
  const match = /^path\[(\d+)\]$/.exec(location);
  if (match === null) return null;
  const segment = Number(match[1]);
  const segments = route.replace(/^\//, "").split("/");
  const ordinal = isParamSegment(segments[segment])
    ? segments.slice(0, segment + 1).filter(isParamSegment).length
    : null;
  return { method, route, segment, ordinal };
}
