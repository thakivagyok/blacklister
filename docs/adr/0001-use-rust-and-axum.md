# 0001. Use Rust and axum

- Status: Accepted
- Date: 2026-12-12

## Context

A review of the NestJS implementation (see [the rewrite plan](../rust-rewrite-plan.md), section 1) found design defects rather than code-quality problems: DNS answers not matching `127.0.0.x` were treated as clean, state was committed before notifications were sent, and a failing RBL could keep an IP listed. The test suite and type check were broken and the dependency tree carried many advisories, mostly through an abandoned notification library. A straight port would keep the bugs, so the rewrite has to change the design; the language is the vehicle.

The service is IO-bound on DNS, long-running, deployed as a container, and should be small, safe to run unattended and easy to verify. It is also a showcase of current practice.

## Decision

Write the service in Rust (edition 2024, stable toolchain pinned in `rust-toolchain.toml`) on plain axum 0.8 and tokio.

Alternatives rejected: Laravel Rust (0.x, released 2026-12-01, full-stack/Inertia focus), Loco (scaffolding and ORM that the project does not need), Actix (no benefit; DNS latency dominates request handling), and keeping TypeScript with fixes (does not address the type-system-level goal of making invalid states unrepresentable).

## Consequences

- Strong types for domain concepts (newtypes, validated CIDRs, exhaustive state matches) remove whole classes of the earlier bugs.
- One static binary on a distroless image; low memory use; `unsafe_code = "forbid"`.
- Compile times and a steeper contributor learning curve than a TypeScript service.
- axum 0.9 is unreleased; the `serve` wiring is kept in one module to ease the upgrade.
- The TypeScript code is removed at cutover and the image name stays `ghcr.io/<owner>/blacklister`.
