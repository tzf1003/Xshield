# pingora-core 0.9.0, patched for Xshield

This directory is `pingora-core` 0.9.0 with two constants changed. The root `Cargo.toml` points
`[patch.crates-io]` at it, and lists it under `[workspace] exclude`, so it is not a workspace member and
`cargo fmt --all` / `cargo clippy --workspace` do not touch it.

- Upstream: the crates.io release `pingora-core-0.9.0.crate`, SHA-256
  `7fd4d1ddc6d6dbc1a97164ce13c301980c25c35422aab87b512c4c8b5123729b` (the value `Cargo.lock` recorded
  before the patch). Licence: Apache-2.0 (`LICENSE`).
- Only `src/`, `Cargo.toml` and `LICENSE` are kept. `benches/` and `examples/` are left out on purpose: the
  upstream `examples/keys/` holds private keys that `scripts/check_secrets.py` would report. Cargo accepts the
  missing `[[example]]`/`[[bench]]` targets of a path dependency.
- Why: the retry (replay) buffer that hands a request body the edge has already read on to the origin is fixed
  at 64 KiB and has no setting. The edge reads up to 1 MiB of a body to judge it (docs/01 section 1.4;
  the batch 9 design is at `044506db:docs/design-records/plans/waf-batch9-design.md` section 1), so the
  buffer must hold 1 MiB plus one 64 KiB read.

## The change

```diff
--- a/src/protocols/http/v1/common.rs
+++ b/src/protocols/http/v1/common.rs
@@ -32 +32 @@
-pub(crate) const BODY_BUF_LIMIT: usize = 1024 * 64;
+pub(crate) const BODY_BUF_LIMIT: usize = 1024 * 1024 + 1024 * 64;
--- a/src/protocols/http/v2/server.rs
+++ b/src/protocols/http/v2/server.rs
@@ -49 +49 @@
-const BODY_BUF_LIMIT: usize = 1024 * 64;
+const BODY_BUF_LIMIT: usize = 1024 * 1024 + 1024 * 64;
```

`scripts/check_vendor.py` (run by `scripts/validate_library.py`) fetches the upstream package, checks its
SHA-256 and fails unless every other file here is byte-for-byte the upstream file. Do not edit anything else in
this directory: an upgrade is a new vendor copy plus a re-applied patch.
