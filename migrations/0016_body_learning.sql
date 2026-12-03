-- Request-body sizes per route (issue #265, WAF batch 10; docs/02 section 2.4). The learning
-- pass counts, for each route template and UTC day, how many allowed request bodies reached
-- the origin and how many of them were over the judge's per-call state cap. Only counts are
-- kept, never the bodies. A route whose usual bodies fit one call is learned as small, and
-- its oversized bodies are then refused instead of passing unjudged past the batch budget.
--
--   object_body_evidence   one row per site, route template and UTC day; only the seven-day
--                          window is kept
--
-- The counts move with the learning cursor in one transaction (object_learning_store::
-- advance_cursor), so each decision row is counted once. A site's rows are removed with its
-- other learning state (object_learning_store::forget_site).

CREATE TABLE object_body_evidence (
    site    text NOT NULL,
    route   text NOT NULL,                      -- route template, without the method
    day     bigint NOT NULL,                    -- UTC day, counted from the epoch
    bodies    bigint NOT NULL DEFAULT 0,        -- bodies that reached the origin
    oversized bigint NOT NULL DEFAULT 0,        -- of those, bodies over the per-call state cap
    CONSTRAINT object_body_evidence_pkey PRIMARY KEY (site, route, day),
    CONSTRAINT object_body_evidence_counts_check CHECK (bodies >= 0 AND oversized >= 0 AND oversized <= bodies)
);
CREATE INDEX object_body_evidence_day_idx ON object_body_evidence (site, day);

-- The learning task's change to a site's body routes is a configuration version of its own,
-- like its other automatic changes (migration 0007).
ALTER TABLE site_config_history DROP CONSTRAINT site_config_history_change_check;
ALTER TABLE site_config_history ADD CONSTRAINT site_config_history_change_check
    CHECK (change IN ('create', 'update', 'rollback', 'delete', 'import',
                      'auto_tighten', 'auto_pause', 'auto_body'));
