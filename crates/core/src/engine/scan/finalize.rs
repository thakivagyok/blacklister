//! Scan finalization and recovery of orphaned runs.
//!
//! When a run ends (completed, failed, cancelled or interrupted), one call to
//! `ScanRepo::finalize_run` sets the final status and inserts the digest outbox rows. The
//! digests are built here from `ScanRepo::events_for_scan` with `ScanDigest::build`, one per
//! enabled digest channel whose filter matches (`dedupe_key = digest_dedupe_key(scan_id)`);
//! runs with `notify = false` get none. A failed run also records a `scan.failed` event.
//! Digest rows are never written mid-scan, so a partial digest cannot be sent and a crash
//! cannot lose transitions that were already committed.
//!
//! Recovery: after acquiring the lease, the new leader finalizes every run returned by
//! `ScanRepo::running_runs` as `interrupted` under its own epoch, which emits their digests.
//!
//! Planned entry points:
//! `pub(crate) async fn finalize<D: Deps>(ctx: &EngineContext<D>, epoch: LeaseEpoch,
//! run: &ScanRun, status: ScanStatus, counters: ScanCounters, error: Option<String>)
//! -> Result<ScanRun, StoreError>` and
//! `pub(crate) async fn recover_orphaned_runs<D: Deps>(ctx: &EngineContext<D>,
//! session: &LeaderSession) -> Result<usize, StoreError>`.
