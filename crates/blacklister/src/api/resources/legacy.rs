//! Stub: implemented in a later commit.

use blacklister_core::ports::Deps;
use utoipa_axum::router::OpenApiRouter;

use crate::api::state::AppState;

/// Legacy routes that require authentication.
pub(super) fn protected_routes<D: Deps>() -> OpenApiRouter<AppState<D>> {
    OpenApiRouter::new()
}

/// Legacy routes without authentication.
pub(super) fn public_routes<D: Deps>() -> OpenApiRouter<AppState<D>> {
    OpenApiRouter::new()
}
