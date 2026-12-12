//! The gauges a leader exports, and how they stop being exported.
//!
//! A gauge keeps its last value until something sets it again, so a value that no longer
//! applies (the health of a disabled RBL, the outbox size seen by a replica that lost
//! leadership) would be exported forever and keep its alert firing. Instead:
//!
//! - every gauge of the leader-only tasks goes through [`LeaderGauges`], which remembers the
//!   current value of each series while this replica leads;
//! - the lease loop re-emits those values on every renewal ([`LeaderGauges::refresh`]) and
//!   forgets them all when the term ends ([`LeaderGauges::end_term`]);
//! - the binary configures the Prometheus recorder to drop a gauge that has not been set
//!   for a while, so a forgotten series disappears from the scrape output.
//!
//! The prober forgets the health and circuit gauges of RBLs that are no longer enabled
//! ([`LeaderGauges::retain_rbls`]); the listings gauge keeps a disappeared `(rbl, severity)`
//! pair at zero while the term lasts.

use std::{
    collections::BTreeMap,
    sync::{Mutex, MutexGuard, PoisonError},
};

use crate::domain::RblZone;

/// One series of a leader-owned gauge.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum LeaderGauge {
    /// `blacklister_rbl_up{rbl}`.
    RblUp(RblZone),
    /// `blacklister_rbl_circuit_open{rbl}`.
    RblCircuitOpen(RblZone),
    /// `blacklister_listings{rbl,severity}`.
    Listings {
        /// The zone.
        rbl: String,
        /// The severity, or `unknown`.
        severity: String,
    },
    /// `blacklister_scan_last_success_timestamp_seconds`.
    ScanLastSuccess,
    /// `blacklister_outbox_pending`.
    OutboxPending,
    /// `blacklister_outbox_dead`.
    OutboxDead,
    /// `blacklister_outbox_paused`.
    OutboxPaused,
}

impl LeaderGauge {
    /// The zone of an RBL gauge.
    const fn rbl_zone(&self) -> Option<&RblZone> {
        match self {
            Self::RblUp(zone) | Self::RblCircuitOpen(zone) => Some(zone),
            _ => None,
        }
    }

    /// Sets the series in the global `metrics` recorder.
    fn emit(&self, value: f64) {
        match self {
            Self::RblUp(zone) => {
                metrics::gauge!("blacklister_rbl_up", "rbl" => zone.to_string()).set(value);
            }
            Self::RblCircuitOpen(zone) => {
                metrics::gauge!("blacklister_rbl_circuit_open", "rbl" => zone.to_string())
                    .set(value);
            }
            Self::Listings { rbl, severity } => {
                metrics::gauge!(
                    "blacklister_listings",
                    "rbl" => rbl.clone(),
                    "severity" => severity.clone()
                )
                .set(value);
            }
            Self::ScanLastSuccess => {
                metrics::gauge!("blacklister_scan_last_success_timestamp_seconds").set(value);
            }
            Self::OutboxPending => metrics::gauge!("blacklister_outbox_pending").set(value),
            Self::OutboxDead => metrics::gauge!("blacklister_outbox_dead").set(value),
            Self::OutboxPaused => metrics::gauge!("blacklister_outbox_paused").set(value),
        }
    }
}

#[derive(Debug, Default)]
struct State {
    /// Whether this replica is in a leader term.
    leading: bool,
    /// The current value of every series set in this term.
    values: BTreeMap<LeaderGauge, f64>,
}

/// The current values of the leader-owned gauges of this replica.
#[derive(Debug, Default)]
pub(crate) struct LeaderGauges {
    state: Mutex<State>,
}

impl LeaderGauges {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Starts a leader term: gauges set from now on are exported.
    pub(crate) fn begin_term(&self) {
        let mut state = self.lock();
        state.leading = true;
        state.values.clear();
    }

    /// Ends the term: every value is forgotten and nothing is exported until the next term,
    /// even if a draining task still sets a gauge.
    pub(crate) fn end_term(&self) {
        let mut state = self.lock();
        state.leading = false;
        state.values.clear();
    }

    /// Sets a gauge; ignored outside a leader term.
    pub(crate) fn set(&self, gauge: LeaderGauge, value: f64) {
        let mut state = self.lock();
        if state.leading {
            gauge.emit(value);
            state.values.insert(gauge, value);
        }
    }

    /// Re-emits every current value, so the recorder does not drop it as idle.
    pub(crate) fn refresh(&self) {
        let state = self.lock();
        for (gauge, value) in &state.values {
            gauge.emit(*value);
        }
    }

    /// Forgets the RBL gauges of zones for which `keep` is false.
    pub(crate) fn retain_rbls(&self, keep: impl Fn(&RblZone) -> bool) {
        self.lock()
            .values
            .retain(|gauge, _| gauge.rbl_zone().is_none_or(&keep));
    }

    /// Sets `blacklister_listings` to `current` and every other pair set in this term to zero.
    pub(crate) fn set_listings(&self, current: &BTreeMap<(String, String), f64>) {
        let mut state = self.lock();
        if !state.leading {
            return;
        }
        for (gauge, value) in &mut state.values {
            if let LeaderGauge::Listings { rbl, severity } = gauge
                && !current.contains_key(&(rbl.clone(), severity.clone()))
            {
                *value = 0.0;
                gauge.emit(0.0);
            }
        }
        for ((rbl, severity), value) in current {
            let gauge = LeaderGauge::Listings {
                rbl: rbl.clone(),
                severity: severity.clone(),
            };
            gauge.emit(*value);
            state.values.insert(gauge, *value);
        }
    }

    /// The current values, for tests.
    #[cfg(test)]
    pub(crate) fn snapshot(&self) -> BTreeMap<LeaderGauge, f64> {
        self.lock().values.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn zone(name: &str) -> RblZone {
        RblZone::new(name).unwrap()
    }

    #[test]
    fn values_live_only_within_a_term() {
        let gauges = LeaderGauges::default();
        gauges.set(LeaderGauge::OutboxDead, 3.0);
        assert!(gauges.snapshot().is_empty(), "no term, nothing is kept");

        gauges.begin_term();
        gauges.set(LeaderGauge::OutboxDead, 3.0);
        gauges.set(LeaderGauge::RblUp(zone("a.example")), 1.0);
        assert_eq!(gauges.snapshot().len(), 2);

        gauges.end_term();
        assert!(gauges.snapshot().is_empty());
        gauges.set(LeaderGauge::OutboxDead, 4.0);
        assert!(
            gauges.snapshot().is_empty(),
            "a task draining after the term cannot export a value"
        );
    }

    #[test]
    fn rbl_gauges_of_disabled_zones_are_forgotten() {
        let gauges = LeaderGauges::default();
        gauges.begin_term();
        gauges.set(LeaderGauge::RblUp(zone("a.example")), 1.0);
        gauges.set(LeaderGauge::RblUp(zone("b.example")), 0.0);
        gauges.set(LeaderGauge::RblCircuitOpen(zone("b.example")), 1.0);
        gauges.set(LeaderGauge::OutboxPending, 2.0);

        gauges.retain_rbls(|zone| zone.as_str() == "a.example");
        assert_eq!(
            gauges.snapshot().into_keys().collect::<Vec<_>>(),
            [
                LeaderGauge::RblUp(zone("a.example")),
                LeaderGauge::OutboxPending
            ]
        );
    }

    #[test]
    fn disappeared_listing_pairs_drop_to_zero() {
        let gauges = LeaderGauges::default();
        gauges.begin_term();
        let pair = |rbl: &str, severity: &str| (rbl.to_owned(), severity.to_owned());
        gauges.set_listings(&BTreeMap::from([
            (pair("a.example", "high"), 2.0),
            (pair("b.example", "low"), 1.0),
        ]));
        gauges.set_listings(&BTreeMap::from([(pair("a.example", "high"), 1.0)]));

        let listings: Vec<f64> = gauges.snapshot().into_values().collect();
        assert_eq!(listings, [1.0, 0.0]);
    }
}
