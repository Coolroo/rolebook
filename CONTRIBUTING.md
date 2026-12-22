# Contributing

- `cargo test --all-features`. The SeaORM tests run on SQLite; set
  `ROLEBOOK_TEST_POSTGRES_URL` to an empty Postgres database to run them on
  Postgres too (CI does).
- `cargo clippy --all-features --all-targets -- -D warnings` and
  `cargo fmt --check`.
- Nothing about any one application belongs here: a host's permissions,
  roles and words come in through `Permission`, `BuiltinRole` and
  `GivePolicy`.
- **Migrations are append-only.** Never edit a released one; add the next.

## Releases

1. Update `version` in Cargo.toml and CHANGELOG.md, and merge to `main`.
2. Tag `vX.Y.Z` on `main`. The `release` workflow builds, tests and runs
   `cargo publish`.

Publishing uses crates.io trusted publishing (OIDC): the workflow has
`id-token: write` and no stored token. **The first publish is a one-time
manual step:** crates.io can set up trusted publishing only for a crate
that exists, so a maintainer publishes 0.1.0 once by hand (`cargo publish`
with their own token), then adds this repository's `release` workflow as
the crate's trusted publisher on crates.io. Every later version goes
through a tag.
