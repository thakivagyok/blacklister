//! Mass-clear guard wiring.
//!
//! The decision itself is pure (`domain::mass_clear_decision`, `domain::resolve_held_clears`).
//! This module tracks, per RBL and scan, how many clears the writer is about to commit
//! against `StateRepo::listed_count`; when the decision is `HoldAndReprobe` the clears are
//! held back, the zone is probed again and the clears are committed only if it is `up`.
//! Discarded clears are counted as errors, so they change no state.
