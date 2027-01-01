-- The secrets of a site's takeover recipes (docs/07 section 7.8.1): keys, passwords and salts.
--
-- The site configuration names a secret by its id only, so that the text never travels with the
-- configuration into its history or the API. The text is stored sealed (AES-256-GCM,
-- xshield-postgres key_seal.rs) and bound to its site and id.
--
-- A row is written once and never changed or deleted: an earlier configuration version may be
-- restored, also after the site was deleted and created again under the same name.

CREATE TABLE site_secrets (
    id         text PRIMARY KEY CHECK (id ~ '^[0-9a-f]{32}$'),
    site       text NOT NULL,
    sealed     bytea NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX site_secrets_site_idx ON site_secrets (site);
