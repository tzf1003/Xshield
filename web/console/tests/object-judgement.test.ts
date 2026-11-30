import assert from "node:assert/strict";
import { test } from "node:test";
import type {
  ObjectAcceptanceJudgement,
  ObjectPublicShare,
  ObjectSlotEntry,
  ObjectTierJudgement,
  ObjectsSpec,
} from "../src/api/types.ts";
import {
  hasJudgement,
  isAcceptance,
  judgementChoiceOf,
  judgementKey,
  judgementWords,
  proposalFigures,
  proposalWords,
  publicShareFigures,
  publicShareWords,
  shareOfMille,
  unidentifiedNoteOfEntry,
  unidentifiedNoteOfProposal,
  withJudgement,
} from "../src/lib/judgement.ts";
import { checkObjects, objectChanges, parseObjects } from "../src/lib/objects-validate.ts";
import { DECLARE_TEXT } from "../src/lib/vocab.ts";

// The judgements a declared position carries (docs/07 7.9.15, 7.9.16): the words the object table and the request
// detail show, the figures of a proposal, the entry the drawer's choices make, and the checks the form runs before
// it saves. The gateway refuses the same shapes, so a form that shows one of them is a form that would not save.

const doctor: ObjectSlotEntry = { key: "GET /api/doctors [].id", class: "doctor", source: "admin" };

const acceptance: ObjectAcceptanceJudgement = {
  id: "p-1",
  key: "GET /doctor/{id} path[1]",
  reliability: "high",
  last_seen: null,
  accepts_public: false,
  votes: 1234,
  sessions: 56,
  public_per_mille: 4,
};

const tier: ObjectTierJudgement = {
  id: "p-2",
  key: "GET /api/doctors [].id",
  reliability: "medium",
  last_seen: null,
  tier: "public",
  units: 12,
  seen_values: 3,
  agreement_per_mille: 950,
};

const orgTier: ObjectTierJudgement = {
  ...tier,
  key: "GET /api/org/patients [].id",
  tier: "org",
  reliability: "high",
  units: 12,
  seen_values: 40,
  agreement_per_mille: 1000,
  orgs: 2,
  intra_org_per_mille: 1000,
  cross_org_per_mille: 0,
};

test("a judgement reads in words: identity, tier, acceptance, then reliability", () => {
  assert.equal(judgementWords({ identity: "user" }), "身份 用户");
  assert.equal(judgementWords({ identity: "role" }), "身份 角色");
  assert.equal(judgementWords({ tier: "public", reliability: "high" }), "归属 公共 · 可靠性 高");
  assert.equal(judgementWords({ tier: "admin", reliability: "low" }), "归属 管理 · 可靠性 低");
  assert.equal(
    judgementWords({ accepts_public: false, reliability: "medium" }),
    "不接受公共来源 · 可靠性 中",
  );
  assert.equal(
    judgementWords({ accepts_public: true, reliability: "high" }),
    "接受公共来源 · 可靠性 高",
  );
  assert.equal(judgementWords({}), null);
});

test("a judgement's key tells whether it changed, and an absent field reads as none", () => {
  assert.equal(judgementKey({ tier: "self" }), judgementKey({ tier: "self" }));
  assert.notEqual(judgementKey({ tier: "self" }), judgementKey({ tier: "org" }));
  assert.notEqual(
    judgementKey({ tier: "self" }),
    judgementKey({ tier: "self", reliability: "high" }),
  );
  assert.equal(judgementKey({}), judgementKey({ identity: undefined }));
});

test("a judgement set as one choice keeps a reliability only when a tier or an acceptance qualifies it", () => {
  const judged: ObjectSlotEntry = { ...doctor, tier: "org", reliability: "high" };
  // An absent field is kept, a value replaces the old one.
  assert.deepEqual(withJudgement(judged, { reliability: "medium" }), {
    ...doctor,
    tier: "org",
    reliability: "medium",
  });
  // A null takes the field away; the reliability goes with the tier it qualified.
  assert.deepEqual(withJudgement(judged, { tier: null }), doctor);
  // A reliability with nothing to qualify is dropped, as the gateway would refuse it.
  assert.deepEqual(withJudgement(doctor, { reliability: "high" }), doctor);
  // An acceptance keeps its reliability, and an identity clears with null.
  assert.deepEqual(withJudgement(doctor, { accepts_public: true, reliability: "low" }), {
    ...doctor,
    accepts_public: true,
    reliability: "low",
  });
  assert.deepEqual(withJudgement({ ...doctor, identity: "role" }, { identity: null }), doctor);
});

test("a judgement choice never changes the entry it is given", () => {
  const judged: ObjectSlotEntry = { ...doctor, tier: "org", reliability: "high", paused: true };
  const before = structuredClone(judged);
  withJudgement(judged, { tier: null, reliability: null });
  assert.deepEqual(judged, before);
});

test("the choice of an entry's judgement copies it onto another entry and keeps that entry's own fields", () => {
  const source: ObjectSlotEntry = { ...doctor, tier: "org", reliability: "high" };
  const target: ObjectSlotEntry = {
    key: "GET /api/doctors [].id",
    class: "patient",
    source: "rule",
    paused: true,
  };
  assert.deepEqual(withJudgement(target, judgementChoiceOf(source)), {
    key: doctor.key,
    class: "patient",
    source: "rule",
    paused: true,
    tier: "org",
    reliability: "high",
  });
});

test("a proposal reads in words and in the figures it rests on", () => {
  assert.equal(proposalWords(acceptance), "不接受公共来源 · 可靠性 高");
  assert.deepEqual(proposalFigures(acceptance), ["票 1234", "会话 56", "公共票 0.4%"]);
  assert.equal(proposalWords(tier), "归属 公共 · 可靠性 中");
  assert.deepEqual(proposalFigures(tier), ["单位 12", "不同值 3", "一致 95%"]);
  assert.equal(isAcceptance(acceptance), true);
  assert.equal(isAcceptance(tier), false);
});

test("an organisation proposal names the organisations and the shares inside and across them", () => {
  assert.equal(proposalWords(orgTier), "归属 机构 · 可靠性 高");
  assert.deepEqual(proposalFigures(orgTier), [
    "在 2 个机构内共享（机构内 100% · 跨机构 0.0%）",
    "12 个单位",
    "40 个不同值",
  ]);
  // A public proposal of a site that declares an organisation tells how far the values cross organisations.
  assert.deepEqual(
    proposalFigures({
      ...orgTier,
      tier: "public",
      intra_org_per_mille: 0,
      cross_org_per_mille: 950,
    }),
    ["跨 2 个机构共享（跨机构 95%）", "12 个单位", "40 个不同值"],
  );
});

test("a share in thousandths reads as a percentage, to a tenth below one percent", () => {
  assert.equal(shareOfMille(0), "0.0%");
  assert.equal(shareOfMille(4), "0.4%");
  assert.equal(shareOfMille(9), "0.9%");
  assert.equal(shareOfMille(10), "1%");
  assert.equal(shareOfMille(950), "95%");
  assert.equal(shareOfMille(999), "100%");
});

test("an entry carries a judgement when one of its four fields is set", () => {
  assert.equal(hasJudgement({}), false);
  assert.equal(hasJudgement({ tier: "self" }), true);
  assert.equal(hasJudgement({ accepts_public: false }), true);
});

test("a position's judgement is read as the form reads it, and the same values come back", () => {
  const objects: ObjectsSpec = {
    classes: [{ id: "doctor", name: "医生" }],
    slots: [
      { ...doctor, identity: "user" },
      {
        key: "GET /doctor/{id} path[1]",
        class: "doctor",
        source: "rule",
        accepts_public: false,
        reliability: "high",
      },
    ],
  };
  const parsed = parseObjects(JSON.parse(JSON.stringify(objects)));
  if (!parsed.ok) assert.fail(parsed.message);
  assert.deepEqual(parsed.value, objects);
  assert.deepEqual(checkObjects(parsed.value), []);
});

test("the form refuses the two judgement shapes the gateway refuses", () => {
  const conflict = parseObjects({
    slots: [{ ...doctor, tier: "self", accepts_public: true }],
  });
  if (conflict.ok) assert.fail("a tier with an acceptance is refused");
  assert.equal(conflict.message, DECLARE_TEXT.judgementConflict(1));

  const alone = parseObjects({ slots: [{ ...doctor, reliability: "high" }] });
  if (alone.ok) assert.fail("a reliability with nothing to qualify is refused");
  assert.equal(alone.message, DECLARE_TEXT.reliabilityAlone(1));
});

test("a judgement outside the four values of its field is refused as a shape mistake", () => {
  const bad = parseObjects({ slots: [{ ...doctor, tier: "private" }] });
  if (bad.ok) assert.fail("a tier outside the four is refused");
  assert.equal(bad.message, DECLARE_TEXT.slotShape(1));

  const badIdentity = parseObjects({ slots: [{ ...doctor, identity: "guest" }] });
  if (badIdentity.ok) assert.fail("an identity outside the three is refused");
  assert.equal(badIdentity.message, DECLARE_TEXT.slotShape(1));
});

test("the object map's check reports a position that breaks a judgement rule", () => {
  const objects: ObjectsSpec = {
    classes: [{ id: "doctor", name: "医生" }],
    slots: [{ ...doctor, tier: "self", accepts_public: true }],
  };
  assert.deepEqual(checkObjects(objects), [DECLARE_TEXT.judgementConflict(1)]);
});

test("a change of a position's judgement is listed as the change it makes, both ways", () => {
  const classes = [{ id: "doctor", name: "医生" }];
  const before: ObjectsSpec = { classes, slots: [doctor] };
  const after: ObjectsSpec = { classes, slots: [{ ...doctor, identity: "user" }] };
  assert.deepEqual(objectChanges(before, after), ["GET /api/doctors [].id 判断 无 → 身份 用户"]);
  assert.deepEqual(objectChanges(after, before), ["GET /api/doctors [].id 判断 身份 用户 → 无"]);
});

test("an administrator's tier proposal says who got the data, in place of the counts of the ordinary units", () => {
  const admin: ObjectTierJudgement = { ...tier, tier: "admin", reliability: "high" };
  assert.deepEqual(proposalFigures(admin), ["只有管理员拿到了数据，其他用户被拒绝"]);
  // A tier of ordinary users keeps its counts.
  assert.deepEqual(proposalFigures(tier), ["单位 12", "不同值 3", "一致 95%"]);
});

test("a site that declares no user identity says that an acceptance of no public source at medium is not tightened", () => {
  const note =
    "本站点没有声明用户身份，这一条不会自动收紧，需要收紧时请声明用户身份的位置，或手动把这个请求位置设为不接受公共来源。";
  const medium: ObjectAcceptanceJudgement = { ...acceptance, reliability: "medium" };
  // Only an acceptance of no public source at medium carries the note: an acceptance of public sources is no
  // tightening, and the judge tightens a high one, so the note would read wrongly on either.
  assert.equal(unidentifiedNoteOfProposal(medium, false), note);
  assert.equal(unidentifiedNoteOfProposal({ ...medium, accepts_public: true }, false), null);
  assert.equal(unidentifiedNoteOfProposal(acceptance, false), null);
  assert.equal(unidentifiedNoteOfProposal(medium, true), null);
  assert.equal(unidentifiedNoteOfProposal(tier, false), null);
  // DELETE and PUT tighten at medium on unidentified sites, so they carry no such note.
  assert.equal(
    unidentifiedNoteOfProposal({ ...medium, key: "DELETE /api/patients/{id} path[2]" }, false),
    null,
  );
  assert.equal(
    unidentifiedNoteOfProposal({ ...medium, key: "PUT /api/patients/{id} path[2]" }, false),
    null,
  );
  // A declared position's judgement follows the same condition, on the fields it carries.
  assert.equal(
    unidentifiedNoteOfEntry({ accepts_public: false, reliability: "medium" }, false),
    note,
  );
  assert.equal(
    unidentifiedNoteOfEntry(
      { key: "DELETE /api/patients/{id} path[2]", accepts_public: false, reliability: "medium" },
      false,
    ),
    null,
  );
  assert.equal(
    unidentifiedNoteOfEntry(
      { key: "PUT /api/patients/{id} path[2]", accepts_public: false, reliability: "medium" },
      false,
    ),
    null,
  );
  assert.equal(
    unidentifiedNoteOfEntry({ accepts_public: true, reliability: "medium" }, false),
    null,
  );
  assert.equal(
    unidentifiedNoteOfEntry({ accepts_public: false, reliability: "high" }, false),
    null,
  );
  assert.equal(unidentifiedNoteOfEntry({ reliability: "medium" }, false), null);
  assert.equal(
    unidentifiedNoteOfEntry({ accepts_public: false, reliability: "medium" }, true),
    null,
  );
});

test("a share the rules leave open is worded with the share that waits on its kind, and counts its votes", () => {
  const share: ObjectPublicShare = {
    id: "a1",
    key: "DELETE /api/patients/{id} path[2]",
    public_per_mille: 0,
    pending_per_mille: 106,
    votes: 198,
    sessions: 48,
    last_seen: null,
  };
  assert.equal(publicShareWords(share), "使用里 11% 取自待确认类别的来源");
  assert.deepEqual(publicShareFigures(share), ["票 198", "会话 48"]);
  assert.equal(
    publicShareWords({ ...share, public_per_mille: 100, pending_per_mille: 0 }),
    "使用里 10% 来自公共来源",
  );
  assert.equal(
    publicShareWords({ ...share, public_per_mille: 50, pending_per_mille: 56 }),
    "使用里 5% 来自公共来源，6% 取自待确认类别的来源",
  );
});
