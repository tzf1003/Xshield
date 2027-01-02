-- The gateway's key pairs (docs/07 section 7.8.1): one stands in for each public key of the
-- origin that a site's pages wrap with (takeover `swap`).
--
-- A pair is found by the origin's key, so the configuration names no id. It is made when the
-- site is saved and kept while the site lives: a page that is already open holds the gateway's
-- public key, also after the entry was removed. The rows go with the site.

CREATE TABLE site_swap_keys (
    site    text NOT NULL,
    id      text NOT NULL CHECK (id ~ '^[0-9a-f]{16}$'),      -- the gateway's public key
    origin  text NOT NULL CHECK (origin ~ '^[0-9a-f]{16}$'),  -- the origin's public key
    sealed  bytea NOT NULL,  -- the origin's public key, the gateway's private key, where it was
    made_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (site, id)
);
