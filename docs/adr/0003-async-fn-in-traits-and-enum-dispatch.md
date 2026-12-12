# 0003. Native async fn in traits, generics in the core, enum dispatch at the binary boundary

- Status: Accepted
- Date: 2026-12-12

## Context

Ports (storage, resolver, notifier, clock) are async. As of Rust 1.100 async fn through `dyn Trait` and Return Type Notation are not stable, and `async_trait` boxes every call. Handlers registered with `utoipa_axum::routes!` must be concrete, non-generic functions, yet the storage backend is only known at runtime.

## Decision

Write port traits with native `async fn` in traits and the `Send` bound spelled in the signature (`-> impl Future<Output = ...> + Send`), which is what `trait_variant::make(Send)` would expand to, so that crate is not needed.

- Inside `core`, components are generic over one `Deps` bundle trait with associated types, so tests substitute fakes without dynamic dispatch.
- At the binary boundary, `enum AnyStore { Sqlite(..), Postgres(..) }` implements `Store` by `match`, giving `AppState`, handlers and OpenAPI routes concrete types and compiling the application once.
- Closed sets chosen per row at runtime (notification channel kinds) are enums with exhaustive matches.

Rejected: `async_trait` with `Arc<dyn ...>` (per-call allocation, dated idiom) and `dynosaur` (pre-1.0; only warranted for open-ended plugins).

## Consequences

- No boxing or vtables on hot paths; compile errors are more verbose than with trait objects.
- Adding a backend or channel kind means touching an enum and its `match` arms, which the compiler enforces.
- The `AnyStore` plus utoipa claim (generic handlers do not work with `routes!`) is verified in an early spike.
- Revisit when async fn in `dyn` traits stabilises.
