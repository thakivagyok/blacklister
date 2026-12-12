//! One DNS lookup of an (IP, RBL) pair: A query, classification and, after a positive
//! answer, the TXT query. Shared by scans, on-demand checks and RBL tests.

use std::{net::IpAddr, time::Duration};

use tokio::time::Instant;

use super::metrics;
use crate::{
    domain::{
        DnsOutcome, Observation, QueryName, RblDefinition, RblHealthStatus, classify, query_name,
    },
    ports::Resolver,
};

/// Short label of an observation for `blacklister_rbl_queries_total{result}`.
pub(crate) const fn observation_label(observation: &Observation) -> &'static str {
    match observation {
        Observation::Listed { .. } => "listed",
        Observation::NotListed { .. } => "not_listed",
        Observation::Error { error } => error.label(),
    }
}

/// Looks up the A records of `name`, bounded by `timeout` in addition to the resolver's own
/// timeout.
pub(crate) async fn resolve_a<R: Resolver>(
    resolver: &R,
    name: &QueryName,
    timeout: Duration,
) -> DnsOutcome {
    tokio::time::timeout(timeout, resolver.lookup_a(name))
        .await
        .unwrap_or(DnsOutcome::Timeout)
}

/// Looks `ip` up in the zone of `rbl` and classifies the answer under `health`.
///
/// TXT records are fetched only after a positive answer and only if `fetch_txt` is set; a
/// failed or timed-out TXT lookup leaves the listing without TXT. Returns the observation and
/// how long the lookup took.
pub(crate) async fn lookup<R: Resolver>(
    resolver: &R,
    ip: IpAddr,
    rbl: &RblDefinition,
    health: RblHealthStatus,
    timeout: Duration,
    fetch_txt: bool,
) -> (Observation, Duration) {
    let started = Instant::now();
    let name = query_name(ip, &rbl.zone);
    let outcome = resolve_a(resolver, &name, timeout).await;
    let mut observation = classify(rbl, health, &outcome);
    if fetch_txt && matches!(observation, Observation::Listed { .. }) {
        let txt = tokio::time::timeout(timeout, resolver.lookup_txt(&name))
            .await
            .ok()
            .and_then(Result::ok);
        observation = observation.with_txt(txt);
    }
    let duration = started.elapsed();
    metrics::query(&rbl.zone, observation_label(&observation), duration);
    (observation, duration)
}

/// A duration in whole milliseconds, saturating.
pub(crate) fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}
