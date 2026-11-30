-- Organisation tier learning (docs/07 section 7.9.16, docs/design-records/designs/org-tier-learning.md).
--
-- The response evidence keeps, for each unit, position and day, the organisation the session showed
-- (`org_label`, a keyed hash as `unit` is, never the organisation id) and how far its record proves what the
-- unit did not see (`proven_below`). A record that kept only the smallest fingerprints of a long list proves
-- that the unit did not see a value below its largest kept fingerprint and absent from the row, so the rules can
-- tell that an organisation alone saw a value even when lists are longer than a record keeps. NULL
-- `org_label` or '' is an organisation not known; NULL `proven_below` proves every value (the row kept all
-- of them); '' proves nothing.
--
-- Rows written before this migration carry no organisation. A row that was cut keeps proving nothing.
-- The tier proposals keep the evidence of an organisation proposal for the console, and a dismissal keeps
-- the number of values it was made at: the rules propose the same tier again when the values have doubled,
-- as the dismissal of a response position class does (`object_learning_store`).

ALTER TABLE object_response_evidence ADD COLUMN org_label text;
ALTER TABLE object_response_evidence ADD COLUMN proven_below text;
UPDATE object_response_evidence SET proven_below = '' WHERE kind = 'seen' AND NOT complete;

COMMENT ON COLUMN object_response_evidence.org_label IS 'Seen rows: the organisation label the session showed, a keyed hash as in unit; NULL when the site declares no organisation identity or the session showed none, and the empty string when the records of the row showed two organisations. Other kinds: NULL.';
COMMENT ON COLUMN object_response_evidence.proven_below IS 'Seen rows: the smallest largest-kept fingerprint of the records of the row, when any was cut to the smallest values or the row holds 64 values or more; a value below it that the row does not hold was not seen by the unit. NULL when no record was cut; the empty string proves nothing. Other kinds: NULL.';

ALTER TABLE object_tier_judgements ADD COLUMN orgs integer;
ALTER TABLE object_tier_judgements ADD COLUMN intra_org_per_mille integer;
ALTER TABLE object_tier_judgements ADD COLUMN cross_org_per_mille integer;
ALTER TABLE object_tier_judgements ADD COLUMN dismissed_values integer NOT NULL DEFAULT 0;
ALTER TABLE object_tier_judgements ADD CONSTRAINT object_tier_judgements_org_check CHECK (
    (orgs IS NULL OR orgs >= 0)
    AND (intra_org_per_mille IS NULL OR intra_org_per_mille BETWEEN 0 AND 1000)
    AND (cross_org_per_mille IS NULL OR cross_org_per_mille BETWEEN 0 AND 1000)
    AND dismissed_values >= 0) NOT VALID;
ALTER TABLE object_tier_judgements VALIDATE CONSTRAINT object_tier_judgements_org_check;
UPDATE object_tier_judgements SET dismissed_values = GREATEST(seen_values, 1) WHERE dismissed;

COMMENT ON COLUMN object_tier_judgements.orgs IS 'Organisation proposals: the organisations the judgement counts; NULL for the other tiers and for functions.';
COMMENT ON COLUMN object_tier_judgements.intra_org_per_mille IS 'Organisation proposals: the share, of the organisation that shares least, of the pairs of its units whose lists overlap by at least 900 per mille of the shorter; NULL otherwise.';
COMMENT ON COLUMN object_tier_judgements.cross_org_per_mille IS 'Organisation proposals: the share of values that units of two organisations or more saw; NULL otherwise.';
COMMENT ON COLUMN object_tier_judgements.dismissed_values IS 'The distinct values the judgement counted when the administrator dismissed it; the rules propose the same tier again when the values reach twice that. 0 while not dismissed.';
