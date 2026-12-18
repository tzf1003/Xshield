import type { ObjectSlotEntry, ObjectsSpec, SiteSpec } from "../../api/types.ts";
import { requestPosition, routeProblem, sourcePosition } from "../../lib/authorization.ts";
import { keyParts } from "./objects/objects-model.ts";

export type RuleCandidate = { key: string; position?: ObjectSlotEntry; admin: boolean };

/** Keep the learned spelling. A broader template would silently change the scope of the advice. */
export function ruleCandidates(spec: SiteSpec): RuleCandidate[] {
  const entries = new Map<string, RuleCandidate>();
  const functions = new Map(spec.objects?.functions?.map((item) => [item.key, item]));
  for (const { key, tier } of functions.values()) {
    if (!routeProblem(spec, key)) entries.set(key, { key, admin: tier === "admin" });
  }
  for (const position of spec.objects?.slots ?? []) {
    if (position.paused || position.identity || position.tier) continue;
    const { method, path, where } = keyParts(position.key);
    const key = `${method} ${path}`;
    if (!requestPosition(path, where, true) || routeProblem(spec, key)) continue;
    entries.set(position.key, { key, position, admin: functions.get(key)?.tier === "admin" });
  }
  return [...entries.values()];
}

/** A shared class is a hint only. Public, paused, identity and request positions stay out of the picker. */
export function sourceCandidates(
  objects: ObjectsSpec | undefined,
  requestKey: string,
): ObjectSlotEntry[] {
  const slots = objects?.slots ?? [];
  const target = slots.find(
    (slot) => slot.key === requestKey && !slot.paused && !slot.identity && !slot.tier,
  );
  if (!target) return [];
  return slots.filter((slot) => {
    if (
      slot.class !== target.class ||
      slot.paused ||
      slot.identity ||
      slot.tier === "public" ||
      slot.accepts_public !== undefined
    )
      return false;
    const { where } = keyParts(slot.key);
    return !/^(?:path\[|query\.|body[.[])/.test(where) && sourcePosition(slot.key);
  });
}
