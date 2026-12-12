# 0011. The HTTP API is generic over `Deps`

- Status: Accepted
- Date: 2026-12-12
- Amends: [0003](0003-async-fn-in-traits-and-enum-dispatch.md) (dispatch at the binary boundary)

## Context

ADR 0003 and plan section 3.1 assumed that axum handlers registered with
`utoipa_axum::routes!` must be concrete, non-generic functions, so `AppState`, handlers and
OpenAPI routes would be written against the binary's one `ProdDeps` (with `AnyStore`). Plan
section 16 listed that claim as unverified. A concrete-only API cannot run against
`TestDeps` (in-memory store, fake clock), so every API test would need a real database or a
second, test-only bundle wired into the production types.

A spike against utoipa 6.0, utoipa-gen 6.0.1 and utoipa-axum 0.3.0 showed:

- `#[utoipa::path]` works on generic functions: the macro generates a separate, non-generic
  `__path_<name>` type from the attribute and the function name and leaves the function
  untouched.
- `routes!(handler::<D>)` does **not** compile: the macro matches `$handler:path` and splits
  it into `ident`s to derive `__path_handler`, so a turbofish fails with "no rules expected
  `path` metavariable".
- `routes!(handler)` without a turbofish **does** compile inside
  `OpenApiRouter<AppState<D>>`: the handler's `D` is inferred from the router state through
  the `State<AppState<D>>` extractor (the `FromRef` identity impl is the only candidate).
  This holds for every handler that takes `State<AppState<D>>`.

## Decision

- `AppState<D: Deps>` holds `Arc<D>` (store, clock), the engine handle, the API configuration,
  the secrets (pepper ring, legacy key), the channel secret sealer, the rate limiters and the
  key usage buffer. Handlers and middleware are generic over `D`.
- Routes are registered with `utoipa_axum::router::OpenApiRouter` and `routes!(handler)`
  (no turbofish); every handler takes `State<AppState<D>>`. The OpenAPI document is produced
  by `split_for_parts()` from the same registrations, so a route cannot exist undocumented.
- Production instantiates the API once, with `ProdDeps` (`AnyStore` enum dispatch stays as in
  ADR 0003); tests instantiate it with `TestDeps` and drive the real router, middleware
  included, with `tower::ServiceExt::oneshot`.
- The channel secret sealer is the one trait object (`Arc<dyn SecretSealer>`): it is
  synchronous, so `dyn` costs nothing ADR 0003 cares about and avoids a second type parameter.

## Consequences

- API tests run in milliseconds without a database, and exercise auth, rate limits, problem
  documents and the OpenAPI document exactly as deployed.
- The application code is monomorphised once per `Deps` (production and tests), not once per
  storage backend.
- A handler must take `State<AppState<D>>` for `D` to be inferable in `routes!`; handlers that
  do not need state take no generic parameter at all.
- If a future utoipa-axum release changes `routes!` inference, the fallback is manual
  `.route(path, get(handler::<D>))` plus `#[derive(OpenApi)] #[openapi(paths(..))]`, which the
  spike also verified.
