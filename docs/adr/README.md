# Architecture decision records

Decisions are recorded in the [MADR](https://adr.github.io/madr/)-style template below:
Status, Context, Decision, Consequences. A superseded record stays in place with its
status updated and a link to its replacement.

| ADR | Decision |
|---|---|
| [0001](0001-use-rust-and-axum.md) | Use Rust and axum |
| [0002](0002-dual-database-via-storage-traits.md) | Support SQLite and Postgres through storage traits and per-backend crates |
| [0003](0003-async-fn-in-traits-and-enum-dispatch.md) | Native async fn in traits, generics in the core, enum dispatch at the binary boundary |
| [0004](0004-strict-dns-classification-and-rfc5782-health.md) | Classify DNS answers strictly and verify zones with RFC 5782 test points |
| [0005](0005-per-ip-rbl-state-and-flap-damping.md) | Track state per (IP, RBL) with asymmetric flap damping |
| [0006](0006-transactional-outbox-and-finalization-digests.md) | Use a transactional outbox with scan-finalization digests |
| [0007](0007-leader-lease-with-fencing.md) | Elect a leader with a database lease and fence its writes |
| [0008](0008-standard-webhooks-for-generic-webhooks.md) | Sign generic webhooks according to Standard Webhooks |
| [0009](0009-bundled-unbound-resolver.md) | Ship a private recursive resolver (unbound) |
| [0010](0010-conventional-commits-and-no-coauthor-trailers.md) | Enforce Conventional Commits and forbid Co-authored-by trailers |
| [0011](0011-api-generic-over-deps.md) | The HTTP API is generic over `Deps` |
