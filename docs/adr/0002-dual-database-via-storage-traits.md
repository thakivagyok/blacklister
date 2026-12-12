# 0002. Support SQLite and Postgres through storage traits and per-backend crates

- Status: Accepted
- Date: 2026-12-12

## Context

Small deployments want a single binary with an embedded database; multi-replica deployments need Postgres. sqlx offers compile-time checked queries, but the macros validate against exactly one database per crate, and a single dialect-agnostic layer (sqlx `Any`) gives up those checks and falls to the lowest common denominator of types.

## Decision

Define repository traits in `blacklister-core::storage` (a package with no sqlx dependency) and implement them in two packages, `storage-sqlite` and `storage-postgres`, each with its own `sqlx.toml`, `migrations/` and `.sqlx/` offline metadata. The binary picks the backend from the URL scheme at startup. Both backends run one shared contract test suite (`testkit` feature of core) in CI, and `cargo sqlx prepare` runs inside each storage crate, never with `--workspace`.

Port methods are coarse, atomic use-case operations (for example `ScanRepo::apply_batch` writes state, events and outbox rows in one transaction); no generic transaction handle crosses the boundary, so backend-specific mechanics such as `FOR UPDATE SKIP LOCKED` stay hidden.

Rejected: sqlx `Any` (runtime-only checks), SeaORM 2 (ORM and codegen overhead for about eleven tables), Diesel `MultiConnection` (synchronous core), and a single package with runtime-checked queries (kept as the fallback if offline metadata for two dialects proves painful).

## Consequences

- Compile-time checked SQL for both dialects, and domain/engine tests that build and run without a database.
- Two sets of migrations, query modules and `.sqlx/` directories to keep in sync; mitigated by the contract suite and a CI freshness check per crate.
- SQLite deployments are single-instance; Postgres is required for replicas.
- Features `sqlite` and `postgres` (both default) allow single-backend builds.
