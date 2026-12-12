# Architecture

This is the condensed view. The reasoning behind each decision is in the
[decision log](docs/decisions.md); what the system must do is in
[requirements](docs/requirements.md); how to run it is in [operations](docs/operations/README.md).

## Workspace layout

Four packages. The only hard crate boundary is sqlx: its compile-time checked macros
validate against one database per crate, so each backend is its own package, and the
storage traits live in a package that both backends and the binary can depend on.
Everything else is a module.

```
Cargo.toml                 virtual manifest, [workspace.dependencies], [workspace.lints]
rust-toolchain.toml        pinned toolchain (1.100.1 = MSRV), musl targets
crates/
  core/                    blacklister-core (no sqlx, hickory, axum, lettre, reqwest)
    src/domain/            pure: types, classification, state machine, damping, CIDR, catalog
    src/storage/           repository traits (repos.rs), Store aggregate, StoreError, Page/Cursor
    src/ports.rs           Resolver, Notifier, Clock traits and the Deps bundle
    src/engine/            scan/ (scheduler, runner, writer, prober, guards, on-demand checks),
                           background/ (leader lease, outbox dispatcher, janitor), schedule
    src/testkit/           in-memory store, fakes (TestDeps), contract suite (feature `testkit`)
  storage/
    sqlite/                storage-sqlite (SqliteStore): migrations/, .sqlx/, sqlx.toml
    postgres/              storage-postgres (PgStore): migrations/, .sqlx/, sqlx.toml
  blacklister/             the binary: api/, cli/, config/, crypto/ (keyrings), dns/ (hickory),
                           notify/, wiring/ (AnyStore, commands)
deploy/                    Dockerfile, compose.yaml, unbound.conf, config.example.toml, alerts
scripts/                   no-coauthor.sh (commit-msg rule), sqlx-prepare.sh (offline metadata)
docs/                      decisions, requirements, clarifications, go-live, operations/
```

`blacklister-core` never compiles sqlx, so domain and engine tests build fast and run
without a database. `domain` is kept free of `async` and tokio by convention and review.

## Runtime topology

One root `CancellationToken`; every task is spawned on a `TaskTracker`.

```mermaid
flowchart TD
    main[main: config, migrate, lease loop] --> api[axum API<br/>every replica]
    main --> lease{leader lease<br/>acquired?}
    lease -- yes --> sched[Scheduler]
    lease -- yes --> disp[Outbox dispatcher]
    lease -- yes --> jan[Janitor]
    api -- cmd mpsc --> sched
    sched --> runner[Scan runner]
    health[Health prober] --> runner
    runner -- jobs mpsc --> pool[Worker pool<br/>global semaphore, per-RBL QPS]
    pool -- observations mpsc --> writer[State writer<br/>sole writer of scan results]
    writer -- batched tx --> db[(Database)]
    writer -- broadcast --> sse[SSE progress]
    disp --> db
```

- Backpressure comes from bounded channels. Targets are coalesced into sorted, disjoint
  intervals (overlapping CIDRs are checked once) and expanded lazily.
- A per-RBL circuit breaker skips a zone that mostly errors; skipped checks count as
  errors and never change state.
- A mass-clear guard holds clears when one RBL would clear an implausible share of its
  listed IPs, re-probes its test points and commits only if the zone is healthy.
- A run ends in one finalization transaction that sets its status and creates digest
  outbox rows from that scan's committed events. Interrupted runs are finalized too.
- Shutdown on SIGTERM has a budget per phase (readiness off, HTTP drain, scan cancel,
  writer drain, dispatcher abort, lease release) inside the 30 s container grace period.

## Domain rules

**Query names.** IPv4 reversed octets, IPv6 RFC 5782 nibbles, always with a trailing dot.

**Classification** of one (IP, RBL) lookup, first match wins:

| # | DNS result | Observation |
|---|---|---|
| 1 | A record outside 127/8 | error: hijacked |
| 2 | A record in the RBL's error codes (default 127.255.255.0/24) | error: refused |
| 3 | A record in listed codes | listed (unknown extra 127/8 codes kept and counted) |
| 4 | only ignored codes | not listed |
| 5 | only unrecognised 127/8 codes | error: unknown code |
| 6 | NXDOMAIN | not listed, valid only while the zone's health is `up` |
| 7 | NODATA | not listed, anomaly logged |
| 8 | SERVFAIL, REFUSED, timeout, transport | error |

A failed TXT lookup never invalidates a positive A answer.

**State machine** per (IP, RBL): `unknown | listed | not_listed`. Errors never change
state. Damping is asymmetric by default (`confirm_listed = 1`, `confirm_cleared = 2`),
configurable per RBL; a pending change is re-checked after about 60 s and expires after
two scan intervals. The first observation of a new pair alerts if it is listed, except in
`notify = false` runs (baseline, imports). The overall IP status is derived, not stored.

**RBL health** (RFC 5782 section 5) before each scan and every 10 minutes: 127.0.0.2 must
be listed, 127.0.0.1 must be NXDOMAIN, a random TEST-NET address must not be listed, with
per-zone overrides for known quirks. Failing zones go `down`, their results count as
errors, and a health event is emitted.

## Storage abstraction

Repository traits live in `blacklister_core::storage` as coarse, atomic use-case
operations (`ScanRepo::apply_batch` writes state, events and outbox rows in one
backend-internal transaction; `OutboxRepo::claim_notifications(limit)`). No generic
`begin()` and no sqlx types cross the boundary. `Store` is the aggregate of all repository
traits.

Backend mechanics stay behind the traits: Postgres claims outbox rows with
`FOR UPDATE SKIP LOCKED`, SQLite uses its single leader dispatcher with a lease
`UPDATE ... RETURNING`. Both backends run the same contract test suite from
`blacklister-core` (feature `testkit`) in CI; the Postgres tests use `postgres:19-alpine`.
Each backend's queries are checked at compile time against its own database URL variable
(`SQLITE_DATABASE_URL`, `POSTGRES_DATABASE_URL`, named in its `sqlx.toml`) or, offline,
against its committed `.sqlx/` metadata. Migrations follow expand-and-contract so an old
replica keeps working during a rolling deploy.

## Dispatch strategy

- Port traits use native `async fn` in traits with the `Send` bound written in the
  signature (`-> impl Future<Output = ...> + Send`). No `async_trait`, no boxing.
- Inside `core`, components are generic over a single `Deps` bundle trait (`Store`,
  `Resolver`, `Notifier`, `Clock` as associated types); tests use `TestDeps` with fakes.
- At the binary boundary the backend is chosen once at boot from the database URL scheme:
  `wiring::store::AnyStore { Sqlite(SqliteStore), Postgres(PgStore) }` implements `Store` by
  `match`, so axum state, handlers and utoipa routes are concrete, non-generic types and the
  application compiles once, not once per backend. Cargo features `sqlite` and `postgres`
  (both default) allow single-backend builds.
- Closed sets chosen at runtime (notification channel kinds) are enums with exhaustive
  `match`, not trait objects.

## Notifications

State and events are written first; the outbox is part of the same transaction. The
dispatcher delivers at least once: `pending -> sending (lease) -> delivered`, retryable
failures back to `pending` with full-jitter exponential backoff capped at 6 h (honouring
`Retry-After`), permanent failures or 12 attempts to `dead`. Delivery results are checked
(SMTP codes, HTTP status). Webhooks follow Standard Webhooks with a fresh timestamp and
signature on every attempt. Outbound requests are https-only, no redirects, and resolve
through a guard that rejects non-global addresses at connect time and pins the address.

## Leader election

A `leases(name, holder_id, epoch, expires_at)` row, renewed every 10 s with a 30 s expiry
by every replica. Only the leader runs the scheduler, state writer, dispatcher and
janitor; its writes carry the lease epoch and are rejected if stale (fencing), and a lost
lease cancels those tasks at once. The API runs everywhere. After acquiring the lease the
new leader finalizes orphaned `running` scans as `interrupted`.

## Security model

See [SECURITY.md](SECURITY.md). In short: HMAC-hashed API keys with scopes, a fixed
middleware order that charges failed authentication to a strict per-IP bucket, trusted
proxies off by default, secrets encrypted at rest with a rotatable keyring, and outbound
SSRF protection.
