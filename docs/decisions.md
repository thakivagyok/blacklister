# Decision log

Choices that shaped blacklister: what was decided, why, who decided it, and what was
rejected. The code shows only the design that won; this log keeps the ones that lost, so they
are not proposed again as new ideas. What the system must do today is in
[requirements](requirements.md); open questions are in [clarifications](clarifications.md).

## Conventions

- **Append-only.** New decisions are added at the end with the next number. A number, once
  used, belongs to that decision. If two branches claim the same number, the second to merge
  renumbers before merging.
- **Never edited to match reality.** A reversed decision gets a new entry, and the old one's
  status becomes `Superseded by NNNN`. A correction of fact is appended under the entry as a
  dated `Note`. The heading of an entry never changes, so links to it stay valid.
- **Status is one of** `Accepted` · `Accepted, built` · `Accepted, not built` ·
  `Superseded by NNNN` · `Rejected`. A decision is not an implementation.
- **Every entry names who decided**, by GitHub login.
- **Rejected options are recorded**, each under its own `Rejected:` heading.
- **Headings state the decision**, as a sentence that can be checked against the code.

## Index

| | Decision | Status |
|---|---|---|
| [0001](#0001-write-the-service-in-rust-on-plain-axum) | Write the service in Rust on plain axum | Accepted, built |
| [0002](#0002-support-sqlite-and-postgres-through-storage-traits-and-one-crate-per-backend) | Support SQLite and Postgres through storage traits and one crate per backend | Accepted, built |
| [0003](#0003-ports-use-native-async-fn-in-traits-with-enum-dispatch-at-the-binary-boundary) | Ports use native async fn in traits, with enum dispatch at the binary boundary | Accepted, built; amended by 0011 |
| [0004](#0004-classify-dns-answers-strictly-and-verify-zones-with-rfc-5782-test-points) | Classify DNS answers strictly and verify zones with RFC 5782 test points | Accepted, built |
| [0005](#0005-track-state-per-ip-and-rbl-with-asymmetric-flap-damping) | Track state per IP and RBL with asymmetric flap damping | Accepted, built |
| [0006](#0006-deliver-notifications-through-a-transactional-outbox-with-scan-finalization-digests) | Deliver notifications through a transactional outbox with scan-finalization digests | Accepted, built |
| [0007](#0007-elect-a-leader-with-a-database-lease-and-fence-its-writes) | Elect a leader with a database lease and fence its writes | Accepted, built |
| [0008](#0008-sign-generic-webhooks-according-to-standard-webhooks) | Sign generic webhooks according to Standard Webhooks | Accepted, built |
| [0009](#0009-ship-a-private-recursive-resolver-unbound) | Ship a private recursive resolver (unbound) | Accepted, built |
| [0010](#0010-enforce-conventional-commits-and-forbid-co-authored-by-trailers) | Enforce Conventional Commits and forbid Co-authored-by trailers | Accepted, built |
| [0011](#0011-the-http-api-is-generic-over-deps) | The HTTP API is generic over Deps | Accepted, built |
| [0012](#0012-project-knowledge-lives-in-a-decision-log-requirements-clarifications-and-a-work-list) | Project knowledge lives in a decision log, requirements, clarifications and a work list | Accepted, built |
| [0013](#0013-dronebls-testing-class-reads-as-not-listed-on-every-lookup) | DroneBL's testing class reads as not listed on every lookup | Accepted, built |
| [0014](#0014-allowlisted-internal-webhook-receivers-may-use-plain-http) | Allowlisted internal webhook receivers may use plain http | Accepted, built |
| [0015](#0015-the-compose-stack-publishes-metrics-on-the-host-loopback-interface) | The compose stack publishes metrics on the host loopback interface | Accepted, built |
| [0016](#0016-spamhaus-zen-stays-enabled-by-default-with-its-terms-documented) | Spamhaus ZEN stays enabled by default, with its terms documented | Accepted, built |
| [0017](#0017-release-automation-authenticates-as-a-github-app) | Release automation authenticates as a GitHub App | Superseded by 0018 |
| [0018](#0018-releases-use-calendar-versions-and-are-cut-by-hand-with-the-built-in-token) | Releases use calendar versions and are cut by hand with the built-in token | Accepted, built |

---

## 0001. Write the service in Rust on plain axum

**Status:** Accepted, built · **Date:** 2026-12-12 · **Decided by:** thakivagyok

### Context

An RBL monitor fails quietly when its design is loose: a DNS answer that does not match
`127.0.0.x` is easy to treat as clean, state committed before notifications are sent loses
alerts, and a failing RBL can keep an IP listed forever. A type system and explicit state
machines can rule these defects out, so the language choice is part of the design.

The service is IO-bound on DNS, long-running, deployed as a container, and should be small,
safe to run unattended and easy to verify. It is also a showcase of current Rust practice.

### Decision

Write the service in Rust (edition 2024, toolchain pinned in `rust-toolchain.toml`) on plain
axum 0.8 and tokio.

### Rejected: Laravel Rust

A 0.x framework released on 2026-12-01 with a full-stack, Inertia-first focus. Too young, and
most of it is a web front end the service does not have.

### Rejected: Loco

Scaffolding and an ORM the project does not need; the storage layer is hand-written on sqlx
(see [0002](#0002-support-sqlite-and-postgres-through-storage-traits-and-one-crate-per-backend)).

### Rejected: Actix Web

No benefit over axum here: DNS latency dominates request handling, and axum shares tokio,
tower and hyper with the rest of the stack.

### Rejected: a TypeScript service

Does not reach the goal of making invalid states unrepresentable.

### Consequences

- Newtypes, validated CIDRs and exhaustive state matches remove whole classes of bugs.
- One static binary on a distroless image, low memory use, `unsafe_code = "forbid"`.
- Longer compile times and a steeper learning curve for contributors.
- axum 0.9 is unreleased; the `serve` wiring is kept in one module to ease the upgrade.

### When to revisit

When axum 0.9 ships, re-check the `serve` wiring; the language choice itself is not expected
to change.

---

## 0002. Support SQLite and Postgres through storage traits and one crate per backend

**Status:** Accepted, built · **Date:** 2026-12-12 · **Decided by:** thakivagyok

### Context

Small deployments want one binary with an embedded database; multi-replica deployments need
Postgres. sqlx offers compile-time checked queries, but its macros check against exactly one
database per crate.

### Decision

Define repository traits in `blacklister-core::storage` (a package with no sqlx dependency)
and implement them in two packages, `storage-sqlite` and `storage-postgres`, each with its own
`sqlx.toml`, `migrations/` and `.sqlx/` offline metadata. The binary picks the backend from
the URL scheme at startup. Both backends run one shared contract test suite (the `testkit`
feature of core), and `cargo sqlx prepare` runs inside each storage crate, never with
`--workspace`.

Port methods are coarse, atomic use-case operations (for example `ScanRepo::apply_batch`
writes state, events and outbox rows in one transaction). No generic transaction handle
crosses the boundary, so backend mechanics such as `FOR UPDATE SKIP LOCKED` stay hidden.

### Rejected: sqlx `Any`

Runtime-only checks and the lowest common denominator of types.

### Rejected: SeaORM 2

ORM and code generation overhead for about a dozen tables.

### Rejected: Diesel `MultiConnection`

A synchronous core in an async service.

### Rejected: one package with runtime-checked queries

Gives up compile-time checking for both dialects. Kept as the fallback if maintaining offline
metadata for two dialects proves painful.

### Consequences

- Compile-time checked SQL for both dialects, and domain and engine tests that build and run
  without a database.
- Two sets of migrations, query modules and `.sqlx/` directories to keep in step, mitigated
  by the contract suite and a CI freshness check per crate.
- SQLite deployments are single-instance; replicas need Postgres.
- The `sqlite` and `postgres` features (both default) allow single-backend builds.

### When to revisit

If a third backend is wanted, or if keeping two dialects' offline metadata fresh costs more
than the checks are worth.

---

## 0003. Ports use native async fn in traits, with enum dispatch at the binary boundary

**Status:** Accepted, built; amended by [0011](#0011-the-http-api-is-generic-over-deps) ·
**Date:** 2026-12-12 · **Decided by:** thakivagyok

### Context

The ports (storage, resolver, notifier, clock) are async. In Rust 1.100, async fn through
`dyn Trait` and return type notation are not stable, and `async_trait` boxes every call. The
storage backend is only known at runtime.

### Decision

Write port traits with native `async fn` in traits and the `Send` bound spelled in the
signature (`-> impl Future<Output = ...> + Send`), which is what `trait_variant::make(Send)`
would expand to, so that crate is not needed.

- Inside `core`, components are generic over one `Deps` bundle trait with associated types,
  so tests substitute fakes without dynamic dispatch.
- At the binary boundary, `enum AnyStore { Sqlite(..), Postgres(..) }` implements `Store` by
  `match`, so the application is compiled once with concrete types.
- Closed sets chosen per row at runtime, such as notification channel kinds, are enums with
  exhaustive matches.

### Rejected: `async_trait` with `Arc<dyn ...>`

A heap allocation per call and a dated idiom.

### Rejected: `dynosaur`

Pre-1.0, and only warranted for open-ended plugin sets, which this project does not have.

### Consequences

- No boxing or vtables on hot paths; compile errors are more verbose than with trait objects.
- Adding a backend or channel kind means touching an enum and its `match` arms, which the
  compiler enforces.

### When to revisit

When async fn in `dyn` traits stabilises.

### Note, 2026-12-12

This entry assumed handlers registered with `utoipa_axum::routes!` must be concrete. A spike
showed they need not be; see [0011](#0011-the-http-api-is-generic-over-deps).

---

## 0004. Classify DNS answers strictly and verify zones with RFC 5782 test points

**Status:** Accepted, built · **Date:** 2026-12-12 · **Decided by:** thakivagyok

### Context

A naive monitor treats every answer that is not `127.0.0.x` as "not listed". Behind 8.8.8.8
every Spamhaus query returns NXDOMAIN or an error code, so such a monitor reports every
address clean, including the `127.0.0.2` test point. Resolver rewriting, refused queries and
unknown return codes must never be mistaken for a clean result.

### Decision

Classify each lookup with an ordered rule table (see [ARCHITECTURE.md](../ARCHITECTURE.md)):
answers outside 127/8 are `Hijacked`, codes in the RBL's error range are `Refused`, listed
codes are `Listed`, answers with only unrecognised codes are an `UnknownCode` error, NXDOMAIN
is "not listed" only while the zone is healthy, and SERVFAIL, REFUSED, timeouts and transport
failures are errors. A failed TXT lookup never invalidates a positive A answer.

Probe every zone per RFC 5782 section 5 before each scan and every 10 minutes: `127.0.0.2`
must be listed, `127.0.0.1` must be NXDOMAIN, and a random TEST-NET address must not be listed
(wildcard detection), with per-zone overrides for known quirks. A failing zone is marked
`down`, its results count as errors, and a health event is emitted. A mass-clear guard holds
clears when one RBL would clear an implausible share of its listed addresses.

### Rejected: trust NXDOMAIN unconditionally

The cheapest design, and exactly the one that reports a blinded resolver as "everything
clean".

### Rejected: health checks without negative and wildcard probes

Checking only that `127.0.0.2` is listed misses zones and resolvers that answer "listed" for
everything.

### Consequences

- A broken resolver or retired zone becomes a visible alert instead of silent false
  negatives.
- Extra DNS traffic for probes, and per-zone quirk tables to maintain.
- Classification is pure and table-driven, so every Spamhaus code and quirk has a golden test.
- The built-in catalog leaves out dead zones and uses `zen` instead of the overlapping
  Spamhaus lists.

### When to revisit

When an operator publishes return codes that the rule table cannot express.

---

## 0005. Track state per IP and RBL with asymmetric flap damping

**Status:** Accepted, built · **Date:** 2026-12-12 · **Decided by:** thakivagyok

### Context

A single status flag per address lets one failing RBL hold an address listed indefinitely.
Transient answers (a flapping zone, a one-off NXDOMAIN) produce noisy alerts if every
observation is trusted at once, but a missed listing is worse than a noisy one.

### Decision

Store `listing_state` per (ip, rbl): `unknown | listed | not_listed`, with a pending state and
counter. An error never changes state; it only increments `consecutive_errors`. Damping is
asymmetric and configurable per RBL: `confirm_listed = 1`, `confirm_cleared = 2`. A pending
change triggers a targeted re-check after about 60 s and expires after two scan intervals, so
stale evidence cannot combine with a new transient answer. The first observation of a new pair
alerts if it is listed; only baseline runs (`notify = false`) stay silent. The overall status
of an address is derived from its rows, never stored.

### Rejected: one status per address

One failing RBL can hold or clear everything for that address.

### Rejected: symmetric damping

Delaying a new listing by a second confirmation trades a real alert for quieter flapping; a
missed listing costs more than a duplicate clear.

### Consequences

- Unrelated RBL failures cannot hold or clear anything; clears need confirmation.
- More rows (addresses times RBLs) and a state machine that needs exhaustive transition tests.
- Orphaned state (an address no longer in any enabled target) is excluded from reads at once
  and deleted after 30 days.

### When to revisit

If operators report that single-observation listings from a specific zone are too noisy;
the per-RBL `confirm_listed` setting is the first lever.

---

## 0006. Deliver notifications through a transactional outbox with scan-finalization digests

**Status:** Accepted, built · **Date:** 2026-12-12 · **Decided by:** thakivagyok

### Context

If state is committed before a notification is sent, a crash between the two loses the alert.
If a delivery failure is not checked explicitly, a failed alert is logged as sent and never
retried. A partially written digest can lose or duplicate transitions.

### Decision

Write notifications as outbox rows in the same transaction as the events that cause them
(per-event channels). Digest rows are created only in the scan finalization transaction, from
that scan's committed events, filtered per channel; they are never written mid-scan, and
interrupted or failed runs are finalized too. A dispatcher delivers at least once:
`pending -> sending (lease) -> delivered`, retries with full-jitter exponential backoff capped
at 6 h that honours `Retry-After`, and marks a row `dead` after a non-retryable error or
12 attempts; dead rows can be revived through the API. Delivery results are checked
explicitly (SMTP codes, HTTP status). Crashed `sending` rows are reclaimed after their lease
expires. `dedupe_key` is unique per channel.

### Rejected: send after commit, in process

Simple, and loses every alert that is in flight when the process dies.

### Rejected: an external queue (Redis, NATS, SQS)

One more stateful service to run, and still not atomic with the state change without an
outbox in front of it.

### Consequences

- No lost alerts and no "logged as sent" on failure; receivers must tolerate duplicates.
- An outbox table, a janitor and dead-letter handling to operate;
  `blacklister_outbox_dead` has an alert rule.
- Digests arrive when the scan ends, not while it runs.

### When to revisit

If delivery volume outgrows polling the outbox table.

---

## 0007. Elect a leader with a database lease and fence its writes

**Status:** Accepted, built · **Date:** 2026-12-12 · **Decided by:** thakivagyok

### Context

Several replicas on Postgres must not run the scheduler or dispatcher twice. Orphaned scans
must be recovered, but only by the replica that actually leads.

### Decision

Use a table lease, `leases(name, holder_id, epoch, expires_at)`, renewed every 10 s with a
30 s expiry by every replica in a loop, so failover is automatic. Only the holder runs the
scheduler, state writer, outbox dispatcher and janitor; they are cancelled at once if renewal
fails. Their writes carry the lease `epoch` and are rejected when stale (fencing). Orphaned
`running` scans are finalized as `interrupted` (which also emits their digest) only after the
lease is acquired. The API runs on every replica; `/readyz` depends on a fresh shared lease,
not on being the leader. SQLite uses the same code path as a single instance.

### Rejected: `pg_try_advisory_lock`

Session-scoped, so it is silently lost or leaked with pooled connections, and SQLite has no
equivalent.

### Rejected: an external coordinator (etcd, Consul, Kubernetes leases)

Another dependency for a service that already has a database it trusts.

### Consequences

- Correct behaviour under network partitions and pooled connections, at the price of a
  heartbeat write every 10 s.
- Up to about 30 s without a leader after a crash; `BlacklisterNoLeader` alerts at 2 minutes.
- Rate limits are per replica.

### When to revisit

If failover faster than about 30 s is required.

---

## 0008. Sign generic webhooks according to Standard Webhooks

**Status:** Accepted, built · **Date:** 2026-12-12 · **Decided by:** thakivagyok

### Context

The generic webhook channel needs a signature scheme that receivers can verify with
off-the-shelf libraries, that protects against replay, and that survives retries without
rejecting legitimate redeliveries.

### Decision

Follow the [Standard Webhooks](https://www.standardwebhooks.com) specification: headers
`webhook-id` (the notification id, stable across retries), `webhook-timestamp` (fresh on every
attempt, so retries pass the receiver's replay window) and
`webhook-signature: v1,<base64 HMAC-SHA256(key, "{id}.{ts}.{body}")>`, recomputed per attempt,
where the key is the base64-decoded secret after stripping `whsec_`; several signatures are
sent during secret rotation. The body is an envelope `{type, timestamp, data}` with types
`scan.digest`, `listing.listed`, `listing.cleared`, `listing.changed`, `rbl.health_changed`,
`scan.failed` and `test`. Signing is implemented in-house with `hmac` and `sha2`; the
`standardwebhooks` crate is a test-only dependency that proves interoperability.

### Rejected: a home-grown signature header

Every receiver would need custom verification code.

### Rejected: the `standardwebhooks` crate at runtime

A few lines of HMAC do not justify a runtime dependency; the crate is still used in tests.

### Consequences

- Receivers can use any Standard Webhooks library; secrets rotate without downtime.
- A small amount of signing code to own, covered by reference-library tests.
- Outbound calls also pass the SSRF guard (https only, no redirects, non-global addresses
  rejected at connect time).

### When to revisit

When the Standard Webhooks specification adds an asymmetric signature version worth
supporting.

---

## 0009. Ship a private recursive resolver (unbound)

**Status:** Accepted, built · **Date:** 2026-12-12 · **Decided by:** thakivagyok

### Context

DNSBL operators rate-limit, blind or refuse queries from shared public resolvers; Spamhaus
answers NXDOMAIN or error codes through 1.1.1.1 and 8.8.8.8, and several free zones fail
through them. Re-checks must be real queries, not answers cached for hours.

### Decision

The compose stack runs unbound (the maintained `klutchell/unbound` image, tag and digest
pinned) with full recursion and no forwarders, `cache-max-ttl: 60`,
`cache-max-negative-ttl: 30`, `serve-expired: no`, `prefetch: no`, QNAME minimisation, and
access limited to the compose network, with no published port. Configuration validation
rejects public resolvers unless `allow_public_resolvers = true`. An optional Spamhaus DQS key
switches the zen zone to the DQS hostname, which is required from cloud egress ranges that
Spamhaus refuses even through a private recursor.

### Rejected: public resolvers

They are exactly the resolvers DNSBL operators refuse.

### Rejected: the host's resolver

Unknown caching and forwarding behaviour, usually a public resolver further up.

### Consequences

- Reliable, attributable queries and capped caches; one more container to run.
- Cloud deployments still need a DQS key, and the egress address should have meaningful
  reverse DNS.

### When to revisit

If unbound's image stops being maintained, or a deployment needs a resolver outside compose.

---

## 0010. Enforce Conventional Commits and forbid Co-authored-by trailers

**Status:** Accepted, built · **Date:** 2026-12-12 · **Decided by:** thakivagyok

### Context

Release notes and version bumps are generated from commit messages, so the format must be
reliable. Every commit is attributed to its human author only; `Co-authored-by` trailers added
by tools or by GitHub's squash merge of multi-author pull requests are not wanted. No commit
linter can reject that trailer case-insensitively on its own.

### Decision

Use cocogitto for Conventional Commits (`cog verify` in the commit-msg hook,
`cog check base..head` in CI) and `amannn/action-semantic-pull-request` for pull request
titles. `scripts/no-coauthor.sh`, a POSIX shell script, rejects any line matching
`^\s*co-authored-by\s*:` case-insensitively; it runs in the commit-msg hook (through prek),
over every pull request commit and over the pull request title and body in CI. The repository
squash-merges with the commit message set to the pull request title only, so GitHub cannot
add trailers. Versions, tags and the changelog belong to release-plz; cocogitto only lints.

### Rejected: commitlint

A Node.js toolchain in a Rust repository, and it still cannot express the trailer rule.

### Rejected: committed

Lints the format but not the trailer rule either.

### Consequences

- Consistent history, automatic changelog and version bumps, and a clear contribution rule.
- Contributors install the hooks (`just hooks`); CI is the backstop.
- Pull request descriptions are not copied into the squash commit.

### When to revisit

If the repository stops squash-merging.

**Note (2026-12-12):** release-plz is gone; cocogitto also writes the release notes. Versions
and tags come from the Release workflow, see
[0018](#0018-releases-use-calendar-versions-and-are-cut-by-hand-with-the-built-in-token).

---

## 0011. The HTTP API is generic over Deps

**Status:** Accepted, built · **Date:** 2026-12-12 · **Decided by:** thakivagyok ·
**Amends:** [0003](#0003-ports-use-native-async-fn-in-traits-with-enum-dispatch-at-the-binary-boundary)

### Context

[0003](#0003-ports-use-native-async-fn-in-traits-with-enum-dispatch-at-the-binary-boundary)
assumed that axum handlers registered with `utoipa_axum::routes!` must be concrete, so the API
would be written against the binary's one `ProdDeps`. A concrete-only API cannot run against
`TestDeps` (in-memory store, fake clock), so every API test would need a real database.

A spike against utoipa 6.0, utoipa-gen 6.0.1 and utoipa-axum 0.3.0 showed:

- `#[utoipa::path]` works on generic functions: the macro generates a separate, non-generic
  `__path_<name>` type and leaves the function untouched.
- `routes!(handler::<D>)` does not compile: the macro splits the path into identifiers, so a
  turbofish fails.
- `routes!(handler)` without a turbofish does compile inside `OpenApiRouter<AppState<D>>`:
  the handler's `D` is inferred from the router state through the `State<AppState<D>>`
  extractor.

### Decision

- `AppState<D: Deps>` holds `Arc<D>` (store, clock), the engine handle, the API
  configuration, the pepper ring, the channel secret sealer, the rate limiters and the key
  usage buffer. Handlers and middleware are generic over `D`.
- Routes are registered with `OpenApiRouter` and `routes!(handler)`; every handler takes
  `State<AppState<D>>`. The OpenAPI document comes from `split_for_parts()` over the same
  registrations, so no route exists undocumented.
- Production instantiates the API once, with `ProdDeps`; tests instantiate it with `TestDeps`
  and drive the real router, middleware included.
- The channel secret sealer is the one trait object (`Arc<dyn SecretSealer>`): it is
  synchronous, so `dyn` costs nothing here and avoids a second type parameter.

### Rejected: a concrete API over `ProdDeps` only

Every API test would need a database, and middleware could not be tested with a fake clock.

### Rejected: manual `.route(path, get(handler::<D>))` plus `#[openapi(paths(..))]`

Works, but routes and the document are registered twice and can drift. Kept as the fallback.

### Consequences

- API tests run in milliseconds without a database and exercise authentication, rate limits,
  problem documents and the OpenAPI document as deployed.
- The application is compiled once per `Deps` (production and tests), not once per backend.
- A handler must take `State<AppState<D>>` for `D` to be inferred.

### When to revisit

If a utoipa-axum release changes how `routes!` infers handler types.

---

## 0012. Project knowledge lives in a decision log, requirements, clarifications and a work list

**Status:** Accepted, built · **Date:** 2026-12-12 · **Decided by:** thakivagyok

### Context

Design reasoning, obligations, open questions and remaining work were mixed: decision records
held "must" statements, and open questions sat in their consequences. Operators had no
runbooks. The project follows the Project Knowledge Records guide of
[project-noemi/agents](https://github.com/project-noemi/agents/blob/develop/docs/governance/project-knowledge.md).

### Decision

Route writing by what it is:

- a choice with rejected options goes in this append-only log;
- something that must be true of the system goes in [requirements](requirements.md), numbered
  `§N` with a build state and the code and test that hold it;
- a question only a person can answer goes in [clarifications](clarifications.md), answer
  blank;
- work nobody has done yet goes in the [go-live tracker](go-live.md);
- how to run the service goes in [operations](operations/README.md), with one runbook section
  per alert.

`AGENTS.md` states the routing for agents. `just docs-check` (part of `just ci`) checks links
and anchors, that every `§N` cited exists, and that every alert has a runbook.

### Rejected: one file per decision (ADRs)

A folder of numbered files with an index is more ceremony than a single-maintainer project
needs, and the records drifted into holding requirements and open questions.

### Rejected: no decision records

The code shows only the design that won; without the rejected options, they come back as new
ideas.

### Consequences

- One place per kind of fact, and links between them that CI checks.
- A citation that is missing, rather than broken, is still only caught in review.

### When to revisit

If the project gains enough contributors that per-decision files and review threads are
worth it.

---

## 0013. DroneBL's testing class reads as not listed on every lookup

**Status:** Accepted, built · **Date:** 2026-12-12 · **Decided by:** thakivagyok

### Context

DroneBL answers `127.0.0.1` (class 1, "testing") for the RFC 5782 test address `127.0.0.2`.
The health probe accepted that answer through an `extra_positive_codes` override, but every
other lookup classified it as an unrecognised code, so `blacklister check 127.0.0.2`, the
usual smoke test after an install, reported DroneBL as an error although it was answering as
designed. Raised as *clarification [2026-12-12] (DroneBL's answer for the 127.0.0.2 test
point)*.

### Decision

Class 1 is one of DroneBL's ignored codes in the built-in catalog. Any lookup that gets only
`127.0.0.1` from DroneBL reports "not listed"; the health probe keeps accepting it as the
positive test point's answer.

### Rejected: leave class 1 as an error outside the probe

It kept the testing class visible, but only on a test address, where the error reads as a
broken resolver and is noise.

### Consequences

- `blacklister check 127.0.0.2` comes out clean for DroneBL.
- A `127.0.0.1` answer on a probe that must be clean (the negative or wildcard test point)
  now reads as not listed and leaves the zone up, as any ignored code does. A listing code
  there still takes it down.

### When to revisit

If DroneBL starts using class 1 for real listings.

---

## 0014. Allowlisted internal webhook receivers may use plain http

**Status:** Accepted, built · **Date:** 2026-12-12 · **Decided by:** thakivagyok

### Context

Delivery let plain `http://` through to hosts on `notify.allowed_internal_hosts`, but the
channels API accepted only `https://` URLs, so the plain-http path could never be used. Raised
as *clarification [2026-12-12] (Plain-http webhooks to internal hosts)*; the owner asked for a
recommendation and took it.

### Decision

The channels API accepts an `http://` URL for a webhook channel only when `allow_internal` is
set. Delivery is unchanged: plain `http` reaches only a host named in
`notify.allowed_internal_hosts`, or an IP literal inside a listed network. Slack channels and
every other webhook stay `https` only.

### Rejected: https only, removing the plain-http branch from delivery

The safer rule in general (OWASP's webhook guidance asks for https), but the receivers it would
shut out are the ones this branch exists for: services on the operator's own network, such as
automation tools and chat bots, which often have no TLS certificate. Both gates stay with the
operator, who alone edits the allowlist; an `admin` API user cannot point a channel at plain
http on a host the operator did not list.

### Consequences

- A payload to such a receiver, and its Standard Webhooks signature, travel unencrypted on
  that network. The signature still proves origin and freshness, and the payload holds
  listing events, not secrets.
- An `http` URL with `allow_internal` on a host the operator has not listed is accepted by the
  API and fails at delivery, as an internal `https` host that is not listed already does.

### When to revisit

If channels can be created by people who should not reach internal hosts, or a receiver needs
the payload kept confidential on its network.

---

## 0015. The compose stack publishes metrics on the host loopback interface

**Status:** Accepted, built · **Date:** 2026-12-12 · **Decided by:** thakivagyok

### Context

The metrics listener defaulted to `127.0.0.1:9090` inside the container and the compose file
published nothing, so no Prometheus could scrape the shipped stack and the shipped alert rules
had no data. Raised as *clarification [2026-12-12] (Publishing the metrics port in compose)*;
the owner asked for a recommendation and took it.

### Decision

`deploy/compose.yaml` sets `BLACKLISTER_OBSERVABILITY__METRICS_LISTEN=0.0.0.0:9090`, so the
listener is reachable on the compose network as `blacklister:9090`, and publishes it on the host
loopback interface as `127.0.0.1:9464` (`BLACKLISTER_METRICS_PORT`). The binary's default stays
`127.0.0.1:9090`.

### Rejected: keep metrics private and document the change

Every operator who wants the alerts would make the same two edits; the default should work.

### Rejected: a compose profile with a Prometheus service

Most operators already run Prometheus; shipping one adds a service to maintain for few of them.

### Consequences

- The endpoint has no authentication, so anything on the host and on the compose network can
  read it. It carries no IP addresses, only zone health, outbox sizes and zone names.
- The host port is 9464, not 9090, so it does not collide with a Prometheus on the same host.

### When to revisit

If the metrics ever carry addresses or other data that the host's users should not see.

---

## 0016. Spamhaus ZEN stays enabled by default, with its terms documented

**Status:** Accepted, built · **Date:** 2026-12-12 · **Decided by:** thakivagyok

### Context

Spamhaus's free public mirrors are for non-commercial use by small and medium organisations,
and its free Data Query Service for non-commercial small organisations and individuals, up to
100,000 queries a day; commercial use needs a paid subscription (fair use policies of the
public mirrors and the free DQS, read on 2026-12-12). The catalog enabled ZEN by default
without saying so. Raised as *clarification [2026-12-12] (Spamhaus licensing for commercial
monitoring)*; the owner asked for a recommendation and took it.

### Decision

ZEN stays enabled by default, on the public mirror or on the DQS zone when a key is set. The
README, the example configuration and [deploy](operations/deploy.md#spamhaus-terms) state the
terms, how to estimate the query volume, and how to disable the zone.

### Rejected: ship ZEN disabled unless a DQS key is set

ZEN is the list whose listings matter most for mail delivery. A monitor that skips it by
default looks clean while an address is blocked, and most operators of a self-hosted monitor
for their own servers qualify for free use.

### Consequences

- Operators who use blacklister commercially must act: buy a subscription or disable the zone.
- When Spamhaus refuses queries, ZEN is marked down and its lookups are errors, never clean
  results (§13), so a refusal is visible.

### When to revisit

If Spamhaus changes its terms, or blacklister is offered as a hosted service.

---

## 0017. Release automation authenticates as a GitHub App

**Status:** Superseded by [0018](#0018-releases-use-calendar-versions-and-are-cut-by-hand-with-the-built-in-token) · **Date:** 2026-12-12 · **Decided by:** thakivagyok

### Context

release-plz needs a token other than `GITHUB_TOKEN`: events created with `GITHUB_TOKEN` start no
other workflows, so the release pull request would get no CI and the tag would build no image.
The release workflow already expects a GitHub App (`RELEASE_APP_ID`,
`RELEASE_APP_PRIVATE_KEY`). Raised as *clarification [2026-12-12] (Release automation
credentials)*; the owner asked for a recommendation and took it.

### Decision

Release automation uses a GitHub App installed on this repository only, with Contents and Pull
requests read and write. The repository allows squash merges only, with the pull request title
as the commit title and an empty body, as decision
[0010](#0010-enforce-conventional-commits-and-forbid-co-authored-by-trailers) requires.

### Rejected: a fine-grained personal access token

It is tied to the owner's account, lives for months instead of an hour, and release pull
requests would be authored by a person.

### Consequences

- Creating the App, installing it and setting the variable and secret are manual steps in
  GitHub (go-live item 3).
- On 2026-12-12 the repository still allowed merge commits and rebase merges and built squash
  commits from the commit messages, which can carry `Co-authored-by` trailers.

### When to revisit

If release-plz or GitHub offers a token that starts workflows without an App.

**Note (2026-12-12):** `actions/create-github-app-token` v3 deprecates `app-id` in favour of
`client-id`, so the variable is `RELEASE_APP_CLIENT_ID`, holding the App's client ID, not
`RELEASE_APP_ID`. The release jobs are skipped while it is unset.

---

## 0018. Releases use calendar versions and are cut by hand with the built-in token

**Status:** Accepted, built · **Date:** 2026-12-12 · **Decided by:** thakivagyok ·
**Supersedes:** [0017](#0017-release-automation-authenticates-as-a-github-app)

### Context

Releases were to be cut by release-plz: a release pull request with a semver bump and a
changelog, merged to tag, with the tag building the image. That needed a GitHub App
([0017](#0017-release-automation-authenticates-as-a-github-app)), because events made with the
built-in `GITHUB_TOKEN` start no other workflows. The App did not exist, so nothing was ever
released and `latest` on ghcr.io still pointed at an image of the earlier application. The
owner asked for a release by calendar version.

### Decision

- Versions are `YYYY.M.N` in UTC, tagged `vYYYY.M.N`: `N` counts releases within the month
  from 0. The form is valid semver, so Cargo, the image tags and the release badge accept it.
- A maintainer runs the Release workflow by hand on `main`. It picks the next free version
  from the tags, writes the notes from the Conventional Commits since the previous release
  with cocogitto, creates the tag and the GitHub release with `GITHUB_TOKEN`, and calls the
  image workflow directly for that version, so no App is needed.
- The version is compiled into the binary from the image build (`BLACKLISTER_BUILD_VERSION`).
  The crate versions in `Cargo.toml` are not the release version and are not bumped; local
  builds report them with `-dev`.
- Image tags: `vYYYY.M.N`, `vYYYY.M`, `latest` and `sha-<short commit>`.

### Rejected: release-plz with a GitHub App

It needs credentials outside the repository and supports only semver.

### Rejected: semver

The project has no library consumers and is deployed as one image, so a version that says
when it was built is more useful to an operator than one that claims compatibility. Breaking
changes are still marked by Conventional Commits and show in the release notes.

### Rejected: bumping `Cargo.toml` in a release commit

It would push to `main` from CI and change the OpenAPI snapshot on every release, for a
number that only the binary needs.

### Consequences

- Releases happen when someone runs the workflow, not on every merge.
- No changelog file is kept in the repository; the release notes on GitHub are the record.
- A version number does not say whether an upgrade is breaking; the notes do.

### When to revisit

If blacklister is published as a crate, or releases should follow every merge.
