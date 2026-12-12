//! Leader lease loop.
//!
//! Every replica runs this loop for its whole life: try to acquire `LEADER_LEASE`
//! (`LeaseRepo::try_acquire_lease`) every `LeaseConfig::renew_interval`; once acquired,
//! create a `LeaderSession` (epoch plus a child cancellation token), recover orphaned runs,
//! start the leader-only tasks (scheduler, health prober, outbox dispatcher, janitor) and
//! keep renewing. If a renewal fails or returns `StoreError::Fenced`, cancel the session
//! immediately and go back to trying; followers keep trying, so failover is automatic. On
//! shutdown, wait for the leader tasks within their budgets and release the lease.
//! Publishes `is_leader` and `lease_epoch` in `EngineStatus`.
//!
//! Planned entry point:
//! `pub(crate) async fn run<D: Deps>(ctx: Arc<EngineContext<D>>, commands: mpsc::Receiver<Command>)`.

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
    leader_tx: watch::Sender<Option<LeaderSession>>,
    cancel: CancellationToken,
) {
    let _ = (ctx, leader_tx, cancel);
    todo!("leader lease loop")
}
