# Changelog

All notable changes, by version. The project follows semantic versioning.
A released migration is never edited; a new one is a new version.

## 0.1.0 (unreleased)

The first version.

- `Permission` (a host's list with stable ids), `BuiltinRole`, custom roles.
- Scoped assignments with optional end dates; `Rolebook` with break-glass
  identities, second-factor and fresh-factor rules, and a `GivePolicy`
  (default `AtOrBelow`).
- `Access::may`, `batch` and `explain`; `Gate` for routes and actions.
- The last holder of a protected role is never taken away.
- An audit event for every change, in the change's transaction.
- `Store` trait; `MemoryStore`.
- Feature `sea-orm`: migration `<prefix>m0001_tables` (roles, assignments,
  events), `migrations()`, `migrations_with_prefix()`, `migrate()`,
  `SeaStore` with transaction hooks. SQLite and Postgres.
- Feature `axum`: `gated` and `check`.
- `moving`: plan, check and apply a data move with no loss of access.
