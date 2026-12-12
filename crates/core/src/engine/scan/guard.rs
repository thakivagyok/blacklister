//! Mass-clear guard wiring.
//!
//! The decision itself is pure ([`mass_clear_decision`], [`resolve_held_clears`]). The state
//! writer holds back every clear (`listed -> not_listed`) of a scan per RBL. When the scan's
//! observations are done, each RBL's held clears are compared with
//! [`StateRepo::listed_count`]: below the threshold they are committed; above it the zone is
//! probed again and the clears are committed only if it is `up`. Discarded clears are
//! counted as errors, so they change no state.
//!
//! This catches a resolver that starts answering NXDOMAIN for everything mid-scan: such
//! answers are no errors, so neither the state machine nor the circuit breaker would notice.

use std::{collections::BTreeMap, net::IpAddr, sync::Arc};

use jiff::Timestamp;

use super::prober::probe_and_record;
use crate::{
    domain::{
        FamilyHealth, HeldClears, MassClearDecision, Observation, RblId, Step, mass_clear_decision,
        resolve_held_clears,
    },
    engine::context::EngineContext,
    ports::Deps,
    storage::{LeaseEpoch, ListingState, ScanRun, StateRepo, StoreError},
};

/// One clear the writer holds back.
#[derive(Debug, Clone)]
pub(crate) struct HeldClear {
    /// The listing row as it was before the clearing observation.
    pub(crate) row: ListingState,
    /// The clearing observation.
    pub(crate) observation: Observation,
    /// The state machine step that completed the clear.
    pub(crate) step: Step,
    /// When the observation was made.
    pub(crate) at: Timestamp,
}

/// The clears held during one scan, per RBL.
#[derive(Debug, Default)]
pub(crate) struct HeldClearSet(BTreeMap<RblId, Vec<HeldClear>>);

impl HeldClearSet {
    /// Holds one clear.
    pub(crate) fn hold(&mut self, rbl_id: RblId, clear: HeldClear) {
        self.0.entry(rbl_id).or_default().push(clear);
    }

    /// Takes all held clears, per RBL.
    pub(crate) fn take(&mut self) -> BTreeMap<RblId, Vec<HeldClear>> {
        std::mem::take(&mut self.0)
    }
}

/// Which held clears of one RBL may be committed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Release {
    /// Below the threshold: all of them.
    All,
    /// Above the threshold and no re-probe allowed: none of them.
    Nothing,
    /// Above the threshold: those whose address family the re-probe verified as `up`.
    Verified(FamilyHealth),
}

impl Release {
    /// Whether the held clear of `ip` is committed.
    pub(crate) fn commits(self, ip: IpAddr) -> bool {
        match self {
            Self::All => true,
            Self::Nothing => false,
            Self::Verified(health) => resolve_held_clears(health.for_ip(ip)) == HeldClears::Commit,
        }
    }
}

/// Decides which of the `count` held clears of `rbl_id` may be committed.
///
/// Without `allow_reprobe` (the scan was cancelled or is shutting down) clears above the
/// threshold are discarded instead of re-probed. A re-probe releases clears only for the
/// families that its own round verified: a damped `up` after an inconclusive round is not
/// enough to commit a mass clear.
pub(crate) async fn release_held<D: Deps>(
    ctx: &Arc<EngineContext<D>>,
    epoch: LeaseEpoch,
    run: &ScanRun,
    rbl_id: RblId,
    count: u64,
    allow_reprobe: bool,
) -> Result<Release, StoreError> {
    let listed = ctx.deps.store().listed_count(rbl_id).await?;
    match mass_clear_decision(listed, count, &ctx.config.mass_clear) {
        MassClearDecision::Commit => Ok(Release::All),
        MassClearDecision::HoldAndReprobe if !allow_reprobe => {
            tracing::warn!(%rbl_id, listed, count, "mass clear held and discarded (scan ending)");
            Ok(Release::Nothing)
        }
        MassClearDecision::HoldAndReprobe => {
            tracing::warn!(%rbl_id, listed, count, "mass clear held; re-probing the zone");
            let health = probe_and_record(ctx, epoch, Some(&[rbl_id]), Some(run)).await?;
            let verified = health
                .get(&rbl_id)
                .map_or_else(FamilyHealth::default, |probed| probed.verified);
            if let Some(reason) = verified.skip_reason() {
                tracing::warn!(
                    %rbl_id,
                    count,
                    reason,
                    "mass clear discarded where the zone is not healthy"
                );
            }
            Ok(Release::Verified(verified))
        }
    }
}
