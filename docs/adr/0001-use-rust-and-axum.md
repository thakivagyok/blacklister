# 0001. Use Rust and axum

- Status: Accepted
- Date: 2026-12-12

## Context

An RBL monitor fails quietly when its design is loose: a DNS answer that does not match `127.0.0.x` is easy to treat as clean, state committed before notifications are sent loses alerts, and a failing RBL can keep an IP listed forever. These are design defects that a type system and explicit state machines can rule out, so the language choice is part of the design.

The service is IO-bound on DNS, long-running, deployed as a container, and should be small, safe to run unattended and easy to verify. It is also a showcase of current practice.

## Decision

Write the service in Rust (edition 2024, stable toolchain pinned in `rust-toolchain.toml`) on plain axum 0.8 and tokio.

Alternatives rejected: Laravel Rust (0.x, released 2026-12-01, full-stack/Inertia focus), Loco (scaffolding and ORM that the project does not need), Actix (no benefit; DNS latency dominates request handling), and a TypeScript service (does not address the type-system-level goal of making invalid states unrepresentable).

## Consequences

- Strong types for domain concepts (newtypes, validated CIDRs, exhaustive state matches) remove whole classes of these bugs.
- One static binary on a distroless image; low memory use; `unsafe_code = "forbid"`.
- Compile times and a steeper contributor learning curve than a TypeScript service.
- axum 0.9 is unreleased; the `serve` wiring is kept in one module to ease the upgrade.
