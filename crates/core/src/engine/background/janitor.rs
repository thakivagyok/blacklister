//! Janitor: retention.
//!
//! Runs on the leader every `EngineConfig::janitor_interval` and calls
//! `MaintenanceRepo::apply_retention` with `EngineConfig::retention`, logging the report.
//!
//! Planned entry point:
//! `pub(crate) async fn run<D: Deps>(ctx: Arc<EngineContext<D>>, session: LeaderSession)`.

use std::sync::Arc;

use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

use crate::{
    engine::context::{EngineContext, LeaderSession},
    ports::Deps,
};

/// Placeholder with the agreed signature until the engine-background work lands.
#[expect(
    clippy::todo,
    reason = "stub with the agreed signature; implemented by the background side"
)]
pub(crate) async fn run<D: Deps>(
    ctx: Arc<EngineContext<D>>,
    leader_rx: watch::Receiver<Option<LeaderSession>>,
    cancel: CancellationToken,
) {
    let _ = (ctx, leader_rx, cancel);
    todo!("janitor")
}
