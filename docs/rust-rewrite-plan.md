# Blacklister Rust Rewrite Plan

Status: draft, 2026-12-12. Replaces the NestJS implementation in this repository.

## 1. Why

A deep review (7 parallel reviews plus live runtime reproduction) of the NestJS app found design-level defects, not just code-quality issues:

- **False negatives.** Any DNS answer that does not match `^127\.0\.0\.` is treated as `not_listed`. With the default resolvers (1.1.1.1 / 8.8.8.8), every Spamhaus zone is silently clean, even for the 127.0.0.2 test point. 8.8.8.8 returns NXDOMAIN for Spamhaus, so only a test-point health check can detect it.
- **Lost alerts.** State is committed before the notification is sent; notifme returns `{status:'error'}` instead of throwing and the code logs it as "sent". A failed alert is never retried and never re-detected.
- **Sticky listings.** An error on any unrelated RBL keeps a listed IP listed, delaying `cleared` indefinitely.
- **Broken scheduling.** `@Cron(process.env.SCAN_CRON_PATTERN)` is evaluated before `.env` is loaded, so the pattern is ignored outside Docker; no scan at startup; no catch-up; invalid patterns crash-loop.
- **Dead RBLs.** SORBS, WPBL, NiX Spam, sci.kun.nl, tornevall, redhawk are dead or broken and still configured.
- **Security.** Auth runs before the throttler (unlimited key guessing); `trust proxy` is on without a proxy (spoofable `X-Forwarded-For` bypasses rate limits and whitelist); the global cache serves stale status and check results.
- **No safety net.** `tsc` fails, 6 of 7 test suites fail, 11% coverage, CI runs no checks, `pnpm audit` reports 7 critical / 88 high (mostly via the abandoned notifme-sdk).

A straight port would keep these bugs. The rewrite changes the design; Rust is the vehicle, not the fix.

## 2. Decisions

| Topic | Decision |
|---|---|
| Language / framework | Rust (edition 2024), plain axum 0.8. Rejected: Laravel Rust (0.x beta, released 2026-12-01, full-stack Inertia focus), Loco (unneeded scaffolding/ORM), Actix (no benefit; DNS latency dominates). |
| Database | Both SQLite (single-binary default) and Postgres (multi-replica) via sqlx 0.9. Separate migrations and query modules per backend. |
| Channels at launch | Email (SMTP), Slack (incoming webhook, Block Kit), generic webhook following the Standard Webhooks spec. |
| DNS | Bundled unbound recursive resolver in compose. Spamhaus DQS key optional via config. Public resolvers rejected by config validation unless explicitly overridden. |
| Repository | Same repo. Rust developed on a branch; TypeScript removed at cutover; image name `ghcr.io/<owner>/blacklister` kept. |
| Commits | Conventional Commits enforced locally and in CI. `Co-authored-by` trailers are forbidden. |
| Versioning | First Rust release is `v1.0.0`. |

## 3. Architecture

### 3.1 Workspace layout

Four packages. The only hard crate boundary in this design is sqlx: compile-time checked macros validate against one database per crate (sqlx 0.9 `sqlx.toml`, feature `sqlx-toml`, renames `DATABASE_URL` per crate), so each backend needs its own package, and the storage traits must live in a package both backends and the binary can depend on. Everything else is a module.

```
Cargo.toml                 virtual manifest, [workspace.dependencies], [workspace.lints]
rust-toolchain.toml
crates/
  core/                    package `blacklister-core` (no sqlx, hickory, axum, lettre, reqwest)
    src/domain/            pure: types, classification, state machine, damping, CIDR, reverse names. No async, no IO.
    src/storage/           THE storage abstraction: repository traits, `Store` aggregate, StoreError, Page/Cursor
    src/ports.rs           Resolver, Notifier, Clock traits
    src/engine/            scheduler, scan runner, state writer, health prober, outbox dispatcher, janitor
    src/testkit/           fakes + `storage_contract_tests!(make_store)`, behind feature `testkit`
  storage/
    sqlite/                package `storage-sqlite`: impl + migrations/ + .sqlx/ + sqlx.toml
    postgres/              package `storage-postgres`: impl + migrations/ + .sqlx/ + sqlx.toml
  blacklister/             package `blacklister` (bin): api/, config/, dns/ (hickory), notify/ (lettre, reqwest,
                           minijinja), wiring incl. `open_store(url)`, cli
deploy/                    Dockerfile, compose.yaml, unbound.conf
docs/
```

Folded into modules compared with the earlier 8-package draft: `domain`, `engine`, the storage trait crate and `storage-testkit` into `core`; `adapters` and `server` into `blacklister`. Lost: compiler-enforced purity of `domain` (kept by convention: no `async`, no tokio imports; reviewed in PRs) and some incremental-build isolation, which is irrelevant at this size. Kept: sqlx never compiles into `core`, so domain and engine tests build fast and run without a database.

Minimal alternative considered: a single package using runtime-checked `sqlx::query_as` for both backends, relying on the contract suite (run against SQLite and Postgres in CI) instead of compile-time checks. It removes `sqlx.toml`, both `.sqlx/` directories and the prepare step, at the cost of SQL and nullability errors surfacing in tests rather than at compile time. Rejected for now; revisit if the M2 spike shows dual offline metadata is painful.

Storage port rules:

- Port methods are coarse, atomic use-case operations (`ScanRepo::apply_batch` writes state + events + outbox in one backend-internal transaction; `OutboxRepo::claim(n)`); no generic `begin()` and no sqlx `Transaction` types cross the boundary.
- Backend-specific mechanics stay behind the trait (Postgres `FOR UPDATE SKIP LOCKED` vs SQLite single-dispatcher lease via `UPDATE ... RETURNING`).
- `pub trait Store: TargetRepo + RblRepo + StateRepo + ScanRepo + OutboxRepo + KeyRepo`. `main` matches the URL scheme once and builds `AnyStore::Sqlite(..)` or `AnyStore::Postgres(..)`. Cargo features `sqlite` / `postgres` (both default) on `blacklister` allow single-backend builds.
- Both backend crates dev-depend on `blacklister-core` with feature `testkit` and invoke the same contract suite.

Rejected storage alternatives: sqlx `Any` driver (runtime-only checks, lowest-common-denominator types), SeaORM 2 (single layer but ORM/codegen overhead for ~11 tables), Diesel `MultiConnection` (sync core; SQLite needs a wrapper for async).

Port traits use native async fn in traits (stable since 1.75) with the `Send` bound written into the signature, so futures can be spawned on tokio. No `async_trait`, no boxing, no `dyn`:

```rust
pub trait StateRepo: Send + Sync + 'static {
    fn get(&self, ip: IpAddr, rbl: RblId)
        -> impl Future<Output = Result<Option<ListingState>, StoreError>> + Send;
}

impl StateRepo for PgStore {
    async fn get(&self, ip: IpAddr, rbl: RblId) -> Result<Option<ListingState>, StoreError> { /* sqlx */ }
}
```

Why: async fn through `dyn Trait` and Return Type Notation are not stable in Rust 1.100 (both are 2026 project goals, nightly only), so `-> impl Future + Send` in the trait is the current idiomatic form; it is exactly what `trait_variant::make(Send)` expands to, so that crate is not needed either.

Dispatch strategy:

- **Inside `core` (engine, use cases):** generics. A single bundle trait carries the dependencies as associated types: `trait Deps: Send + Sync + 'static { type Store: Store; type Resolver: Resolver; type Clock: Clock; }`, so components are `Engine<D: Deps>`. Tests use `TestDeps` with fakes.
- **At the binary boundary (storage backend chosen at boot):** enum dispatch. `enum AnyStore { Sqlite(SqliteStore), Postgres(PgStore) }` implements `Store` by `match`, and the binary has exactly one `ProdDeps` with `type Store = AnyStore`. axum `AppState`, handlers and utoipa routes are therefore concrete, non-generic types (generic handlers do not fit `utoipa_axum::routes!`), and the application is compiled once instead of once per backend.
- **Closed set chosen per row at runtime (notification channel kinds):** enum dispatch, `enum Sender { Email(..), Slack(..), Webhook(..) }` with an exhaustive `match`.
- **Rejected:** `async_trait` + `Arc<dyn>` (per-call boxing, dated idiom) and `dynosaur` (pre-1.0, only needed for open-ended plugins).

### 3.2 Task topology

One root `CancellationToken`; every task spawned on a `tokio_util::task::TaskTracker`.

```
main: load + validate config -> migrate (expand-only) -> start API -> leader loop: acquire lease -> recover orphaned runs -> start scheduler + dispatcher (cancel both if the lease is lost):

 axum API --cmd mpsc(8)--> Scheduler (cron via croner+jiff, startup scan, catch-up, manual trigger, no overlap)
                               |
                               v
                          ScanRunner --jobs mpsc(1024)--> worker pool
                               ^                          (global Semaphore + per-RBL concurrency/QPS limit)
            HealthProber ------+  (before each scan + every 10 min)     | observations mpsc(1024)
                                                                         v
                                                       StateWriter (sole DB writer for scan results; batched
                                                       transactions: listing_state + events [+ per-event outbox])
                                                                         | broadcast(progress) -> SSE
 OutboxDispatcher <-- Notify wake / 5 s poll ----------------------------+
 Janitor (retention, hourly)
```

- **Backpressure** through bounded channels. Enabled targets are coalesced into sorted, disjoint intervals (overlapping CIDRs such as `10.0.0.0/24` and `10.0.0.5/32` are checked once per scan), then streamed and expanded lazily; no full expansion in memory.
- **Circuit breaker per RBL**: >50% errors over the last 50 queries skips the RBL for the rest of the scan; skipped checks count as errors (no state change).
- **Mass-clear guard**: if one RBL would clear more than a configurable share (default 20%) of its currently listed IPs in one scan, the StateWriter holds those clears, re-probes the RBL's test points, and commits them only if the zone is healthy. This catches resolver failures that answer NXDOMAIN for everything (the 8.8.8.8/Spamhaus pattern), which produce no errors and would never trip the circuit breaker.
- **Scan finalization**: when a run ends (completed, failed, cancelled or interrupted), one transaction sets the final `scan_runs` status and creates the digest outbox rows from `events WHERE scan_id = ?`. Digest rows are never written mid-scan, so a partial digest cannot be sent and a crash cannot lose transitions that were already committed. Per-event (non-digest) channels get their outbox rows in the same batch transaction as the event.
- **Leader lease (both backends)**: a `leases(name, holder_id, epoch, expires_at)` row, renewed every 10 s with a 30 s expiry, by every replica in a loop (followers keep trying, so failover is automatic). Only after acquiring the lease does a replica recover orphaned `running` runs (finalizing them as `interrupted`, which also emits their digest). Scheduler, StateWriter and dispatcher run only on the leader and are cancelled immediately if renewal fails; their writes carry the lease `epoch` and are rejected if it is stale (fencing). The API runs on every replica. A table lease is used instead of `pg_try_advisory_lock`, which is session-scoped and silently lost with pooled connections. SQLite deployments are single-instance, but use the same code path.
- **Graceful shutdown on SIGTERM**, with a separate budget per phase (total under the 30 s container grace period): `/readyz` returns 503 -> HTTP drain (5 s, SSE streams closed) -> scan token cancelled, in-flight DNS bounded by its timeout (3 s) -> StateWriter drains, commits and finalizes the run as `interrupted` (10 s) -> dispatcher aborts in-flight sends and releases outbox leases (5 s; outbound connect/read timeouts are far below this) -> lease released. Next boot runs a catch-up scan.

### 3.3 Domain rules (the part that must be right)

**Query names.** IPv4: reversed octets. IPv6: RFC 5782 nibble format built from the 16 raw bytes. Names end with a trailing dot so search domains are never applied.

**Classification** of one (IP, RBL) lookup into an `Observation`:

Rules are applied in this order; the first match wins:

| # | DNS result | Observation |
|---|---|---|
| 1 | Any A record outside 127/8 | `Error::Hijacked` (resolver rewriting) |
| 2 | Any A record in `error_codes` (default `127.255.255.0/24`) | `Error::Refused` (Spamhaus .250/.251/.252/.254/.255 mapped to specific reasons) |
| 3 | Any A record in `listed_codes` that is not ignored | `Listed { codes, txt }`; additional unrecognized 127/8 codes are kept in `codes` and logged/counted as a metric, not treated as an error; ignored codes are dropped |
| 4 | Only A records in `ignored_codes` (per RBL, e.g. reputation "neutral/good" answers) | `NotListed` |

`ignored_codes` beat `listed_codes` for the codes they match: a code is ignored when the most specific ignored pattern matching it is at least as specific as every listed pattern matching it, so `127.0.0.20` can be carved out of a `127.0.0.0/8` catch-all while a listed `127.0.0.10` still wins over an ignored `127.0.0.0/24`. Rules 1 and 2 (hijack, error codes) keep precedence over both.
| 5 | Only unrecognized 127/8 A records | `Error::UnknownCode` (never clean) |
| 6 | NXDOMAIN | `NotListed`, valid only while the RBL's health is `up` |
| 7 | NODATA (NOERROR, no A) | `NotListed` with a logged anomaly |
| 8 | SERVFAIL / REFUSED / timeout / transport error | `Error::*` |

A failed TXT lookup never invalidates a positive A answer: the result is `Listed { txt: None }`.

hickory 0.26: `NetError::Dns(DnsError::NoRecordsFound(NoRecords { response_code }))` distinguishes NXDOMAIN from NODATA; SERVFAIL is retried on the next nameserver, REFUSED returned immediately. Cache TTLs are capped both in hickory and in unbound (`cache-max-ttl`, `cache-max-negative-ttl`, `serve-expired: no`) so rechecks are real queries. TXT is fetched only after a positive A answer.

**State machine** per (IP, RBL): states `unknown | listed | not_listed`.

- An error **never** changes state. It increments `consecutive_errors` and is surfaced in metrics and health.
- **Flap damping, asymmetric by default**: `confirm_listed = 1` (a missed listing is worse than a noisy one) and `confirm_cleared = 2`, both configurable per RBL. A pending change triggers a targeted re-check of that (IP, RBL) pair after about 60 s instead of waiting for the next scheduled scan. Errors neither advance nor reset the pending count, but a pending change expires after twice the scan interval, so old evidence cannot combine with a new transient answer.
- First observation of a new (IP, RBL) pair in a normal scan transitions from `unknown` and **does** alert if it is `listed` (a newly added target that is already listed must be reported). Only runs with `notify = false` (baseline, imports) stay silent.
- **Listing changes while listed**: a pair that stays `listed` but whose set of return codes changes (in either direction, e.g. PBL only becomes PBL + SBL + XBL, or the SBL entry expires), or whose severity rises, emits `listing.changed` with the new and previous codes and severities. It goes through the outbox like every event; channel `min_severity` filters compare the new severity. TXT-only changes and a severity drop without a code change (a catalog edit) emit nothing. Not damped, like `confirm_listed = 1`. If the previous codes are unknown (the last answer was a clean answer that did not clear the listing yet), only a severity rise counts.
- Overall IP status is derived (`listed` if any RBL is listed), never stored as the source of truth.

**RBL health** (RFC 5782 section 5), per zone, before each scan and every 10 minutes:

- IPv4: 127.0.0.2 must return a listed code; 127.0.0.1 must return NXDOMAIN.
- IPv6 (zones that support it, and only while IPv6 targets are in scope): `::ffff:7f00:2` listed, `::ffff:7f00:1` NXDOMAIN.
- A random TEST-NET address must not be listed (wildcard detection).
- Per-zone overrides for known quirks (DroneBL answers 127.0.0.1 for the test point; Suomispam answers .99).
- Failing zones go `down`: their results count as errors, a `rbl.health_changed` event is emitted, and the outbox notifies (also during baseline runs: `notify = false` silences listing events only).
- **Damping**: a probe whose lookup fails without an answer (timeout, SERVFAIL, REFUSED, transport error) is retried up to three times within the round; a planned probe without a result counts as such a failure, never as a pass. A round whose failures are all of this kind is *inconclusive*: the zone goes `down` only after two inconclusive rounds in a row (the stored `health_reason` of a zone that is not down marks the first, so the rule survives restarts). A *definitive* failure (positive test point not listed, a listed negative or wildcard address, a refusal code such as `127.255.255.254`, a hijacked or unrecognized answer) takes the zone `down` at once: it is a wrong answer that does not change on asking again, and scanning on would turn a filtering resolver's NXDOMAIN into false clears. `down -> up` needs one fully clean round; no extra hysteresis, since the remaining flaps are zones that answer wrongly every other round.
- **Per family**: lookups are gated by the health of their address family. A `down` zone stays usable for a family whose own test points (and the zone-wide wildcard probe) passed in the round, so a broken IPv6 test point does not stop IPv4 lookups. The stored zone health remains one value (`down` if any probed family is), which is what the API and on-demand checks use; the mass-clear guard releases held clears only for families its re-probe round verified.

### 3.4 RBL catalog (seeded on first boot, editable via API)

Keep (Dec 2026, probed live):

| Zone | Severity | IPv6 | Notes |
|---|---|---|---|
| `zen.spamhaus.org` or `<key>.zen.dq.spamhaus.net` | per code: SBL .2 / CSS .3 / DROP .9 / XBL .4 critical, BCL .30 high, PBL .10/.11 info | yes | Replaces sbl/xbl/pbl/cbl.abuseat (all subsets). Requires own resolver or DQS key. |
| `b.barracudacentral.org` | high | no | Resolver registration officially required. |
| `bl.spamcop.net` | high | no | |
| `dnsbl.dronebl.org` | high | yes | Test point answers 127.0.0.1. |
| `bl.mailspike.net` | .2 (active spam wave) and .10/.11 high, .12–.14 low | no | Reputation zones such as `rep.mailspike.net` are not used; if added, their neutral/good codes go into `ignored_codes`. |
| `psbl.surriel.com` | medium | no | |
| `dnsbl-1.uceprotect.net` | medium | no | L2/L3 offered as opt-in, severity info. |
| `bl.blocklist.de` | medium | yes | |
| `all.spamrats.com` | medium | no | Fails via 1.1.1.1/8.8.8.8; fine via own resolver. |
| `ips.backscatterer.org`, `all.s5h.net`, `bl.spameatingmonkey.net` (+ `bl.ipv6.`), `bl.0spam.org`, `bl.nordspam.com`, `dnsbl.justspam.org` | low | mixed | Breadth; disabled-by-default candidates. |
| `<key>.combined.mail.abusix.zone` | high | yes | Optional, needs key. |

Drop: `dnsbl.sorbs.net`, `blacklist.sci.kun.nl`, `dnsbl.tornevall.org`, `bl.drmx.org`, `db.wpbl.info`, `ix.dnsbl.manitu.net`, `access.redhawk.org`, `free.v4bl.org`, `cbl.abuseat.org` / `sbl` / `xbl` / `pbl` (covered by zen), `bogons.cymru.com`, `hostkarma.junkemailfilter.com`.

Spamhaus also refuses queries from many cloud and hosting egress ranges even through a self-hosted unbound (answers `.254`/`.255`); cloud deployments should configure a DQS key, and the health check will mark zen `down` if they do not.

Open question: Spamhaus free DQS is for non-commercial/low-volume use. Confirm licensing if this monitors third-party IPs commercially.

### 3.5 Rust standards

This repository is meant to demonstrate current Rust practice (stable 1.100, edition 2024, December 2026). Rules:

- **Stable only.** No nightly features. Not stable as of 1.100 and therefore not used: async fn in `dyn` traits, Return Type Notation, TAIT/ATPIT, `gen` blocks, try blocks.
- **Language features used where they fit naturally, not for show:**
  - let chains (1.88, edition 2024) and `if let` guards in `match` (1.95) in classification and request handling;
  - `#[expect(lint, reason = "...")]` (1.81) instead of `#[allow]`; enforced with clippy `allow_attributes` and `allow_attributes_without_reason` set to deny;
  - `LazyLock` (1.80) for compiled statics, no `once_cell` / `lazy_static`;
  - precise capturing `use<..>` (1.82/1.87) on returned `impl Trait` where lifetimes would otherwise be over-captured;
  - async closures (1.85) for retry and backoff helpers;
  - the never type `!` (1.100) for functions that cannot return normally;
  - `assert_matches!` (1.96) in tests; `Duration::from_mins` / `from_hours` (1.91); `fmt::from_fn` (1.93) for `Display` helpers; `Ipv6Addr` / `Ipv4Addr` constructors from 1.91 in reverse-name building.
- **Types over strings:** newtypes for `RblZone`, `TargetId`, `ScanRunId`, `ApiKeyId`, validated `Cidr`; parse, don't validate, at the edges (config, HTTP extractors, DB rows).
- **Errors:** `thiserror` 2 enums in `core` and storage crates, one `ApiError` mapped to problem+json in the binary, `anyhow` only in `main` and CLI glue. No `unwrap`/`expect` outside tests.
- **Docs:** `#![warn(missing_docs)]` on `blacklister-core`, rustdoc lints (`broken_intra_doc_links` deny), doc tests on domain APIs.
- **Lints:** `unsafe_code = "forbid"`, clippy pedantic plus selected nursery lints, `dead_code_pub_in_binary` (1.97) on the binary, `[lints.cargo]` unused dependency detection.
- **Supply chain:** `[registry] global-min-publish-age` dependency cooldown (1.100) in `.cargo/config.toml`, cargo-deny, `cargo auditable build` for release binaries (dependency list embedded for scanners), signed images with SBOM and provenance attestations.
- **Tests beyond unit/integration (milestone M7, right after v1.0):** `cargo-mutants` on `core::domain`; one `cargo-fuzz` target covering IP/CIDR parsing, reverse-name building and answer classification; criterion benchmarks for classification and CIDR expansion.
- **Concurrency:** structured: `TaskTracker` + `CancellationToken` for long-running tasks, `JoinSet` where results are collected; no detached `tokio::spawn` without a tracker.
- **Repository documents:** README (quick start, architecture diagram, API overview), `ARCHITECTURE.md`, `docs/adr/` (one ADR per decision in section 2 and section 3.1), `CONTRIBUTING.md` (hooks, commit rules, `just` recipes), `SECURITY.md`, `CHANGELOG.md` generated by release-plz.
- **Upgrade watch:** Rust 1.101 (2026-12-24) adds `SyncView`; axum 0.9 is unreleased; revisit `dyn` async once the async-fn-in-dyn-trait goal ships.

## 4. Data model

Same logical schema for both backends; types differ (Postgres: `uuid`, `timestamptz`, `inet`/`cidr`, `jsonb`; SQLite: `STRICT` tables, UUIDv7 text, RFC 3339 UTC text, JSON text, IPs as `family` + 16-byte big-endian `net_start`/`net_end` BLOBs so range lookups such as `contains_ip` use an index). SQLite connections are opened with WAL, `busy_timeout`, `foreign_keys = ON` and `synchronous = NORMAL`.

| Table | Purpose | Key points |
|---|---|---|
| `targets` | IP/CIDR to monitor | canonical `cidr` unique, `family`, `labels`, `description`, `enabled`. Size cap: IPv4 /20, IPv6 /120 (configurable). |
| `rbls` | Zone catalog | `zone` unique, `families`, `listed_codes` (code -> meaning, severity), `error_codes`, `fetch_txt`, `enabled`, `max_qps`, `max_concurrency`, `confirm_listed`, `confirm_cleared`, `health`, `health_checked_at`, `source` (builtin/custom), `health_overrides`. |
| `listing_state` | Current truth per (ip, rbl) | PK `(ip, rbl_id)`; `state`, `since`, `pending_state`, `pending_count`, `last_checked_at`, `last_success_at`, `last_answer` (rcode, A, TXT), `last_error`, `consecutive_errors`, `last_scan_id`. Partial index on listed rows. |
| `events` | Transitions and listing changes | `type`, `ip`, `rbl_id`, `from_state`, `to_state`, `scan_id`, `answer`, `source` (scan/baseline/legacy). Retention 400 days. |
| `rbl_probes` | Health-check history | 7-day retention. |
| `scan_runs` | Scan bookkeeping | `trigger` (startup/schedule/catchup/manual/baseline), `status`, counters, `notify`, `lease_epoch`. Partial unique index on `status='running'` enforces no overlap at the DB level. Retention 90 days. |
| `leases` | Leader election | `name` PK, `holder_id`, `epoch`, `expires_at`. |
| `channels` | Notification targets | `kind`, non-secret `config`, encrypted `secret` as a versioned envelope `v1:<key_id>:<nonce>:<ciphertext+tag>` (AES-256-GCM, `channel_id` as associated data, keyring from config), `filter` (min severity, labels, event types), `digest`, `enabled`. |
| `notifications` | Outbox | `channel_id`, `dedupe_key` (unique per channel), `payload`, `status` (pending/sending/delivered/dead/suppressed), `attempts`, `next_attempt_at`, `locked_until`, `last_error`, `last_http_status`. Delivered/suppressed rows kept 90 days; dead rows until resolved. |
| `delivery_attempts` | Per-attempt log | duration, status, error. Retention 30 days. |
| `api_keys` | Auth | `key_id` unique, `hash`, `pepper_id`, `scopes`, `name`, `expires_at`, `revoked_at`, `last_used_at` (coalesced writes). |
| `audit_log` | Admin trail | `actor_key_id`, `action`, `resource`, `resource_id`, `diff`, `at` for mutations of keys, RBLs, channels and targets. Retention 400 days. |

Outbox claiming: Postgres uses `FOR UPDATE SKIP LOCKED`; SQLite uses the single leader dispatcher with a lease `UPDATE ... RETURNING`. Both claim rows that are `pending` and due **or** `sending` with an expired `locked_until` (crash recovery), incrementing `attempts` and the row's never-decreasing `claim_seq`, which is handed to the dispatcher as its claim token. Recording a result or releasing a claim requires the row to still be `sending` under that token, so the late result of a send that outlived its claim is discarded instead of overwriting the newer attempt's outcome. Rows of a disabled channel are not claimed (an expired claim is not taken over either); they keep their attempts and resume when the channel is re-enabled, and a channel disabled between claim and send gets its row back without consuming an attempt. Deleting a channel deletes its rows (`ON DELETE CASCADE`); a delete that races a claim marks the claimed row dead.

The Janitor enforces every retention period above and runs `PRAGMA optimize` on SQLite. Orphaned `listing_state` rows (IP no longer covered by any enabled target) are excluded from listings, stats and metrics immediately and deleted after 30 days.

Migrations follow expand-and-contract: a release only adds columns/tables or makes compatible changes; destructive changes ship one release later, so an old replica keeps working during a rolling deploy. SQLite deployments take an automatic `VACUUM INTO` backup before applying migrations.

## 5. HTTP API

Conventions: `/api/v1`, snake_case JSON, plural kebab-case paths, actions as sub-resources (`POST /scans/{id}/cancel`), cursor pagination (`limit`, opaque `cursor`, `{items, next_cursor}` + `Link` header), `Cache-Control: no-store` on live data, errors as `application/problem+json` (RFC 9457) with an `errors[{pointer, detail}]` extension, `RateLimit`/`RateLimit-Policy` headers. Items marked *(v1.1)* are deferred (section 15).

| Resource | Endpoints |
|---|---|
| Targets | `GET /targets` (filters: label, enabled, contains_ip, q) · `POST /targets` · `GET/PATCH/DELETE /targets/{id}` · `POST /targets/import` (JSON list, merge only) · *(v1.1)* `GET /targets/{id}/ips`, CSV import, `dry_run` / `replace` modes |
| Checks (on-demand, never mutates state) | `GET /checks/{ip}?rbls=&include_txt=` (IPv4/IPv6; 503 + `Retry-After` when saturated) · `POST /checks` (batch, max 20). On-demand checks use their own per-RBL query budget so they cannot starve or rate-limit scheduled scans. |
| Listings | `GET /listings` (state, rbl, severity, target_id, label, ip, changed_since, sort) · `GET /ips/{ip}` · `GET /ips/{ip}/events` |
| Events | `GET /events` (type, ip, rbl, since, until) |
| Scans | `GET /scans` · `POST /scans` (202 + `Location`; 409 problem when running) · `GET /scans/{id}` · `POST /scans/{id}/cancel` · `GET /scans/{id}/results` · `GET /scans/{id}/stream` (SSE: progress, transition, rbl_skipped, completed) · *(v1.1)* `Last-Event-ID` replay |
| RBLs | `GET /rbls` · `POST /rbls` · `GET/PATCH/DELETE /rbls/{id}` · `GET /rbls/{id}/health` · `POST /rbls/{id}/test` |
| Notifications | `GET/POST /channels` · `GET/PATCH/DELETE /channels/{id}` (secrets masked) · `POST /channels/{id}/test` · `GET /notifications` · `GET /notifications/{id}` · `POST /notifications/{id}/retry` · *(v1.1)* per-channel template overrides |
| API keys | `GET/POST /api-keys` (secret shown once) · `GET/PATCH/DELETE /api-keys/{id}` · `GET /me` · *(v1.1)* `POST /api-keys/{id}/rotate` |
| Stats | `GET /stats` |
| Ops (unversioned, unauthenticated) | `/livez`, `/readyz` (DB reachable and the shared leader lease is fresh; not tied to whether this replica is the leader), `/metrics` (bound to a configurable address, default loopback), `/api/v1/openapi.json`, `/docs` (Scalar, an exact version from jsDelivr with an SRI hash and a CSP allowing only that script; no hosted proxy) |
| Audit | `GET /audit-log` (admin scope) |
| Legacy | `GET /api/v1/check?ip=` and `GET /` (old status shape) kept one release with `Deprecation` and `Sunset` headers |

OpenAPI 3.1 generated by utoipa 6; snapshot-tested so contract changes are visible in review.

## 6. Notifications

- StateWriter writes `listing_state` and `events` (with `scan_id`) in batched transactions; per-event channels get their outbox rows in the same transaction.
- **Digest per scan per channel** (`dedupe_key = scan:{id}`) is created only in the scan finalization transaction (section 3.2), from that scan's committed events, filtered by channel severity/labels/event types. Interrupted scans are finalized too, so committed transitions are always reported.
- Dispatcher state machine: `pending -> sending (lease) -> delivered`; retryable failures (5xx, 429, timeout, network) back to `pending` with full-jitter exponential backoff capped at 6 h, honouring `Retry-After`; non-retryable 4xx or attempts >= 12 -> `dead`; `POST /notifications/{id}/retry` revives. At-least-once delivery.
- Delivery results are checked explicitly: SMTP response codes, HTTP status. No "logged as sent" on failure.
- **Email**: lettre (tokio + rustls, pooled), HTML + text bodies, `from` required at boot (no `example.com` default).
- **Slack**: Block Kit via incoming webhook, every RBL listed (not just the first).
- **Generic webhook**: Standard Webhooks. Headers `webhook-id` (notification id, stable across retries), `webhook-timestamp` (fresh on every attempt, so retries are not rejected by the receiver's replay window), `webhook-signature: v1,<base64 HMAC-SHA256(key, "{id}.{ts}.{body}")>` recomputed per attempt, where `key` is the base64-decoded secret after stripping `whsec_`; multiple signatures during secret rotation. Signing implemented in-house with `hmac` + `sha2`; the `standardwebhooks` crate is used only in tests to verify interoperability. Body envelope `{type, timestamp, data}`; types `scan.digest`, `listing.listed`, `listing.cleared`, `listing.changed`, `rbl.health_changed`, `scan.failed`, `test`. `listing.changed` carries the listing `data` of `listing.listed` (`from` and `to` both `listed`, new `codes` and `severity`) plus `previous_codes` (absent when unknown) and `previous_severity`; digests list such changes under `changed`.
- Templates: minijinja, built-in per channel kind (per-channel overrides in v1.1, compile-checked on save and run with fuel and recursion limits); all values HTML-escaped (TXT records are untrusted input).
- **Outbound SSRF protection**: https only; redirects disabled (`reqwest::redirect::Policy::none()`); a custom `reqwest::dns::Resolve` resolves through hickory, unmaps IPv4-mapped IPv6, rejects every non-global range (loopback, RFC 1918, link-local `169.254/16` and `fe80::/10`, CGNAT `100.64/10`, ULA `fc00::/7`, `0.0.0.0/8`, `::`, multicast, documentation ranges) at connect time and pins the checked address, which defeats DNS rebinding. Explicit allowlist for internal receivers.

## 7. Security

- **API keys**: `blk_<key_id>_<base62 secret>_<crc32>`. Store HMAC-SHA256(pepper, secret); look up by `key_id`; compare with `subtle::ConstantTimeEq`; dummy computation for unknown ids. `Authorization: Bearer` (plus `X-API-Key` for legacy clients). The pepper is versioned (`pepper_id`) so it can be rotated. First admin key created via `blacklister keys create --scope admin`. The imported legacy `API_KEY` (arbitrary string, no `blk_` prefix) is matched by a dedicated constant-time path keyed `legacy`, limited to `checks:run`, and removed when the legacy endpoints are.
- **Scopes**: v1.0 ships `read`, `write`, `admin` (plus `checks:run` for the legacy key); fine-grained per-resource scopes are v1.1.
- **Middleware order** (outermost first): request id + tracing -> timeout (30 s, SSE exempt) -> body limit (1 MiB, 10 MiB for import) -> client IP resolution -> per-IP rate limit (IPv6 per `/64` by default, bucket maps size-bounded) -> auth (a failed attempt is charged to a stricter penalty bucket: per IP and key id for well-formed `blk_` tokens, which are verified before any per-IP penalty applies; per IP for legacy/malformed credentials, plus a global budget for the legacy key) -> per-key rate limit -> handler. Implemented as a small in-house tower layer on `governor` (not `tower_governor`, which cannot charge after a 401, emits `x-ratelimit-*` instead of IETF headers, and needs manual pruning); keys are pruned periodically. Limits are per replica, which is documented.
- **Proxy trust**: off by default. `trusted_proxies = [CIDR...]` enables parsing of exactly one forwarding header, chosen by `client_ip_header` (`x-forwarded-for` default, `forwarded`, `x-real-ip`; never "whichever is present", since proxies pass a client-supplied `Forwarded` through), right-to-left, skipping trusted hops. IPv4-mapped IPv6 addresses normalized.
- **Secrets**: every secret setting also accepts a `*_FILE` variant (Docker/Kubernetes secrets). Encryption keys form a keyring; `blacklister secrets rotate` re-encrypts channel secrets under the newest key.
- **Target guard**: private, loopback, link-local and reserved targets are rejected by default (they would leak internal addresses to public RBLs and produce fake listings); `allow_private_targets = true` exists for tests.
- **Audit**: admin mutations are written to `audit_log` with the acting key.
- No CORS by default; helmet-equivalent headers via tower-http; container runs as nonroot on a read-only root filesystem.

## 8. Configuration

TOML file plus `BLACKLISTER_*` environment overrides (figment), deserialized with `deny_unknown_fields` and validated with garde. Validation collects **all** errors and exits non-zero before anything starts; `blacklister config check` runs it standalone. Validated items include cron expression and timezone (croner + jiff), resolver list (public resolvers rejected unless `allow_public_resolvers = true`), positive integers, SMTP sender, master key presence, and database URL. Runtime-editable resources (targets, RBLs, channels, keys) live in the DB, not in env.

## 9. Observability

- `tracing` with JSON output; OpenTelemetry OTLP export optional (`opentelemetry-otlp` with `default-features = false`, tonic or reqwest client, never the blocking client).
- Prometheus via `metrics` + `metrics-exporter-prometheus`, no IP labels: `blacklister_rbl_queries_total{rbl,result}`, `blacklister_rbl_query_duration_seconds`, `blacklister_rbl_up{rbl}`, `blacklister_listings{rbl,severity}`, `blacklister_scan_duration_seconds`, `blacklister_scan_last_success_timestamp_seconds`, `blacklister_scans_total{trigger,status}`, `blacklister_outbox_pending`, `blacklister_outbox_dead`, `blacklister_outbox_paused` (pending or sending rows of a disabled channel; also counted in pending/sending), `blacklister_notifications_total{kind,status}`, `blacklister_outbox_stale_results_total{kind}` (results of sends that outlived their claim, discarded), `blacklister_rbl_circuit_open{rbl}`, `blacklister_leader{replica}`, `blacklister_scan_faults_total{kind}` (finalization retried or given up, scan task failed, orphaned run recovered, automatic start failed).
- Suggested alerts shipped in `deploy/`: no successful scan in 2x interval, RBL down > 1 h, `blacklister_outbox_dead > 0`, no leader for 2 min.
- OpenTelemetry OTLP export is v1.1; v1.0 ships JSON logs and Prometheus.

## 10. Crate stack (versions verified 2026-12-12)

| Area | Crates |
|---|---|
| Runtime / HTTP | tokio 1.54, axum 0.8.9, axum-extra 0.12, tower 0.5, tower-http 0.7 (trace, timeout via `with_status_code`, compression, request-id, limit, catch-panic), governor 0.10 (via an in-house tower layer) |
| OpenAPI | utoipa 6 + utoipa-axum 0.3 + utoipa-scalar 0.4 (jiff fields annotated `value_type = String, format = DateTime`) |
| Errors | thiserror 2 (library crates), anyhow 1 (binary edge only), hand-rolled problem+json |
| DNS | hickory-resolver 0.26 (`default-features = false`, `tokio`) |
| DB | sqlx 0.9.1 (`default-features = false`; runtime-tokio, tls-rustls, macros, migrate, json, uuid, `sqlx-toml`; `sqlite` only in `storage-sqlite`, `postgres` + `ipnet` only in `storage-postgres`) |
| Time / cron | jiff 1.1 (chrono avoided: RUSTSEC-2026-0543 unmaintained), croner 5 (jiff feature), jiff-sqlx |
| Config / validation | figment 0.10 (toml, env; no yaml), garde 0.23 |
| Notifications | lettre 0.11 (tokio1-rustls, pool), reqwest 0.13 (rustls default), minijinja 3, hmac + sha2 |
| Observability | tracing 0.1, tracing-subscriber 0.3 (json, env-filter), opentelemetry 0.33 family, tracing-opentelemetry 0.34, metrics 0.25, metrics-exporter-prometheus 0.19 |
| Auth / IP / CLI | sha2, subtle, aes-gcm, ipnet 2.12, clap 4.6, mimalloc |
| Testing | cargo-nextest, insta, proptest, wiremock, testcontainers 0.27 (pinned for -modules compatibility), hickory-server 0.26 (fake DNS zones), standardwebhooks (verification only) |

Watch list: figment (no release since May 2024; `figment2` fork as fallback), axum 0.9 (keep `serve` wiring in one module).

## 11. Tooling and quality gates

**Toolchain**: `rust-toolchain.toml` pins stable 1.100.1 with rustfmt, clippy, llvm-tools and the two musl targets; `rust-version = "1.100"` (stable never type, `[lints.cargo]`). Dependabot bumps the toolchain.

**Lints** (`[workspace.lints]`, every crate `[lints] workspace = true`): `unsafe_code = "forbid"`; clippy `pedantic` warn; `unwrap_used`, `expect_used`, `panic`, `dbg_macro`, `todo` deny (allowed in tests via `clippy.toml`); selected nursery lints. CI runs `clippy --all-targets -D warnings`.

**Other checks**: rustfmt (`style_edition = "2024"`), cargo-deny (advisories, licenses allowlist, bans incl. openssl-sys, sources), `[lints.cargo] unused_dependencies` (stable 1.100; cargo-shear only as fallback), typos, tombi (TOML format; taplo is unmaintained), `cargo sqlx prepare --check` run separately inside each storage crate (never `--workspace`, so the two dialects' `.sqlx/` data cannot mix). CI sets `build.warnings = "deny"` (stable 1.97) instead of `RUSTFLAGS=-Dwarnings`, which would invalidate the build cache.

**Hooks**: prek (`prek.toml`): pre-commit fmt/typos/tombi, pre-push clippy + nextest, commit-msg `cog verify` + `scripts/no-coauthor.sh`.

**Commits**:
- Conventional Commits via cocogitto (`cog verify` locally, `cog check base..head` in CI); PR titles checked with `amannn/action-semantic-pull-request`.
- `scripts/no-coauthor.sh` rejects any `Co-authored-by:` line, case-insensitive, in the commit-msg hook, in every PR commit, and in the PR body. No existing linter (commitlint's `trailer-exists`, committed, cocogitto, commitlint-rs) can enforce this case-insensitively on its own.
- Repository setting: squash merge with the commit message set to **PR title only** (not title + description), so GitHub cannot inject `Co-authored-by` lines from multi-author PRs.

**CI** (GitHub Actions, all actions pinned to full SHAs; current majors: checkout v7, build-push v7, setup-buildx v4, login v4, metadata v6):
- `check`: fmt, clippy, typos, tombi, deny (unused dependencies come from `[lints.cargo]` inside clippy/build).
- `test`: nextest on SQLite and on a Postgres service container; llvm-cov coverage report.
- `sqlx`: offline metadata freshness for both backends.
- `commits`: cocogitto range check, no-coauthor check, semantic PR title.
- `image`: cross-compile with cargo-zigbuild to x86_64/aarch64 musl on the native runner (no QEMU), BuildKit cache mounts + GHA cache, multi-arch manifest, SBOM + max provenance, cosign keyless signing by digest, `actions/attest`, Grype scan (`anchore/scan-action`; Trivy avoided after the March 2026 trivy-action compromise).

**Releases**: release-plz with `git_only = true`: release PR, version bump, changelog from conventional commits (git-cliff), `vX.Y.Z` tag, GitHub release, then the image workflow publishes `vX.Y.Z`, `vX.Y`, `vX`, `latest`. Uses a GitHub App token so the tag triggers downstream workflows.

**Developer ergonomics**: `justfile` (`fmt`, `lint`, `test`, `cov`, `deny`, `sqlx-prepare`, `ci`), bacon for watch mode, `.editorconfig`.

## 12. Testing strategy

- **Domain**: table-driven golden tests for classification (every Spamhaus code, DroneBL quirk, hijacked answers, NODATA), proptest for reverse-name building and CIDR iteration, exhaustive transition tests for the state machine and damping.
- **DNS adapter**: hickory-server on 127.0.0.1 with scripted zones returning listed, NXDOMAIN, NODATA, SERVFAIL, REFUSED and timeouts.
- **Storage**: identical repository contract test suite run against SQLite (temp file) and Postgres (testcontainers).
- **Engine**: fake clock + fake resolver scenarios reproducing every bug from section 1 (error does not clear, failed delivery retries, startup scan, catch-up, no overlap, shutdown mid-scan) and every failure mode from the second review: crash after a committed batch still produces a digest, NXDOMAIN storm is held by the mass-clear guard, overlapping CIDRs are checked once, pending changes expire, lease loss stops the scheduler and a follower takes over, expired outbox leases are reclaimed.
- **API**: `tower::ServiceExt::oneshot` handler tests, insta snapshots of responses and problem+json, OpenAPI snapshot, auth/rate-limit ordering tests, spoofed `X-Forwarded-For` test.
- **Notifications**: wiremock for Slack/webhook, a local SMTP sink for email, Standard Webhooks signature verified with the reference crate (including a retry with a new timestamp), SSRF tests for redirects, rebinding and IPv4-mapped addresses.
- **End-to-end smoke**: compose stack with unbound, 127.0.0.2 detected on zen and alert delivered.

## 13. Deployment

- Image: static musl binary with mimalloc on `gcr.io/distroless/static-debian13:nonroot`. Entrypoint is the binary itself (PID 1 gets SIGTERM); `blacklister serve` runs migrations on start unless `--no-migrate`.
- The image has no shell or curl, so `blacklister healthcheck` (calls `/readyz` locally) is the container healthcheck command.
- `deploy/compose.yaml`: `blacklister` + `unbound` (full recursion, no forwarders, `cache-max-ttl` / `cache-max-negative-ttl` capped, `serve-expired: no`) + optional `postgres` profile. Data volume mounted at `/data` only; no source mounts.
- Backups: `blacklister db backup <path>` (SQLite `VACUUM INTO`, safe while running in WAL mode); Postgres uses standard `pg_dump`. Documented restore procedure.
- Egress IP should have meaningful reverse DNS for RBL operators. Cloud deployments need a Spamhaus DQS key (section 3.4).

## 14. Migration and cutover

1. `blacklister import-legacy --sqlite old.db --monitored-ips "$MONITORED_IPS" --rbls "$RBL_DOMAINS_TO_USE" --dry-run` imports targets (from the old env var), listed/not_listed history as `source=legacy` events, and the old `API_KEY` as a `checks:run` key named `legacy` (matched by the dedicated legacy path in section 7).
2. Legacy state is **not** imported (Spamhaus "clean" results are untrustworthy).
3. A mandatory **baseline scan** (`trigger=baseline`, no notifications) establishes state.
4. Run old and new side by side for one week; compare listings.
5. Remove TypeScript, Prisma, pnpm files; release `v1.0.0`.

## 15. Milestones

| # | Scope | Done when |
|---|---|---|
| M0 | Workspace, toolchain, lints, prek hooks, cocogitto + no-coauthor, justfile, CI skeleton, cargo-deny, Dockerfile skeleton, release-plz | CI green on an empty skeleton; a commit with `Co-Authored-By:` is rejected locally and in CI |
| M1 | Domain crate + DNS adapter + RBL catalog + `blacklister check <ip>` CLI | Golden tests pass; via unbound, 127.0.0.2 is listed on zen and 127.0.0.1 is clean; via 8.8.8.8 zen health is `down` |
| M2 | Storage: dual-backend spike first, then schema, migrations, repos, contract tests | Same contract suite green on SQLite and Postgres; `.sqlx` checks in CI |
| M3 | Engine: scheduler, scan runner, state writer, scan finalization, mass-clear guard, health prober, outbox, shutdown budgets, leader lease | Section 1 and second-review scenarios (section 12) pass with fake clock/resolver |
| M4 | Notifications: email, Slack, Standard Webhooks, templates, digest, retries, dead letters | Delivery failures retry and surface; webhook verifies with reference crate |
| M5 | API: v1.0 endpoints, auth, read/write/admin scopes, rate limits, problem+json, OpenAPI/Scalar, live SSE, metrics, health, audit log | OpenAPI snapshot reviewed; security tests pass |
| M6 | Compose with unbound, healthcheck and backup commands, import-legacy, baseline scan, docs, side-by-side run, TS removal, `v1.0.0` | One week of parity; release published and signed |
| M7 (v1.1) | Deferred items: `ETag`/`If-Match`, `Idempotency-Key`, SSE `Last-Event-ID` replay, CSV import with `dry_run`/`replace`, `GET /targets/{id}/ips`, per-channel templates, key rotation endpoint, fine-grained scopes, OpenTelemetry OTLP, `cargo-mutants`, `cargo-fuzz` target, criterion benchmarks | Each item lands as its own conventional-commit PR |

## 16. Risks and open questions

- **Dual database support** doubles migrations, query metadata and test runs, and SQLite cannot use `SKIP LOCKED`. Mitigated by one storage trait layer in `core` with two backend packages and a shared contract test suite; revisit after the M2 spike.
- **Spamhaus licensing** for commercial monitoring via DQS needs confirmation.
- **Barracuda** may require resolver registration under load.
- **GitHub squash merges** append `Co-authored-by` lines for multi-author PRs unless the squash message is set to PR title only; set that repository option in M0 and keep the CI check on the PR body.
- **Unverified tool syntax**: exact prek stage config, cocogitto-action range args and tombi CLI flags must be confirmed in M0.
- **utoipa 6 + jiff 1** have no native integration yet; schema annotations required.
- **`AnyStore` enum + utoipa**: confirm in an M0 spike that concrete handlers over `AppState<ProdDeps>` work with `utoipa_axum::routes!`, and that the claim that generic handlers do not work there is true (from the second review, not yet verified).
- **Versions not independently verified by the second review**: tokio 1.54, axum 0.8.9, croner 5, minijinja 3, garde 0.23, opentelemetry 0.33, metrics 0.25, and jiff 1.1 with jiff-sqlx under sqlx 0.9. Pin and verify in M0/M2.
- **Spamhaus and cloud egress**: blocking of cloud ranges is reported by the second review and consistent with Spamhaus guidance, but not tested from our deployment target.

## 17. Review log

- 2026-12-12: seven parallel reviews plus live reproduction of the NestJS app (section 1); research on crates, tooling, DNSBL status, API design and Rust standards.
- 2026-12-12: independent second review of this plan by Gemini 4 Neon. Accepted: leader lease with fencing and post-lease recovery, scan finalization creating digests, `AnyStore` enum at the binary boundary, classification precedence and TXT-failure rule, asymmetric damping with fast re-check and pending expiry, alerting on first-seen listings, mass-clear guard, SSRF hardening, secret envelopes with key rotation and `*_FILE` support, in-house `governor` layer, legacy key path, overlapping-CIDR coalescing, orphan pruning, separate on-demand query budget, SQLite IP layout and pragmas, per-crate sqlx features and prepare, outbox lease reclamation, Standard Webhooks key decoding and per-attempt signing, unbound cache caps, retention for all tables, backup and healthcheck commands, shutdown budgets, expand-and-contract migrations, private-target guard, audit log, metric and catalog corrections, and the v1.1 deferral list. Not adopted: none.
