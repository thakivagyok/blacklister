//! Stub: implemented in a later commit.

use blacklister_core::ports::Deps;
use utoipa_axum::router::OpenApiRouter;

use crate::api::state::AppState;

/// The routes of this resource.
pub(super) fn routes<D: Deps>() -> OpenApiRouter<AppState<D>> {
    OpenApiRouter::new()
}
