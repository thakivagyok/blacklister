//! On-demand checks and RBL tests, with their own budget.
//!
//! Backs `EngineHandle::check_now` and `EngineHandle::test_rbl`. Lookups go through a
//! dedicated semaphore and per-RBL rate limiter (`OnDemandConfig`), never through the limits
//! of scheduled scans, and nothing is written to listing state. When the budget cannot be
//! obtained within `OnDemandConfig::max_wait`, the request fails with
//! `EngineError::Saturated`. Available on every replica.
