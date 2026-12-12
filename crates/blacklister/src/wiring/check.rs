//! `blacklister check <ip>`: a one-shot lookup that needs neither a running server nor a
//! writable database.
//!
//! Every zone is checked like an on-demand check of the engine, but without its store: the
//! RFC 5782 test points are probed first, so an NXDOMAIN is only reported as "not listed"
//! when the zone is demonstrably answering, then the address is looked up and classified
//! under that health. Nothing is stored.

use std::{fmt::Write as _, net::IpAddr, process::ExitCode, sync::Arc, time::Duration};

use blacklister_core::{
    domain::{
        DnsOutcome, HealthReport, IpFamily, Observation, ProbeResult, QueryName, RblDefinition,
        Severity, canonical_ip, classify, evaluate_health, family_health, probe_plan, query_name,
    },
    ports::Resolver,
};
use tokio::task::JoinSet;

/// The result of one zone.
#[derive(Debug, Clone)]
pub(crate) struct ZoneCheck {
    /// The zone's definition.
    pub(crate) definition: RblDefinition,
    /// Health according to the test points probed just before the lookup.
    pub(crate) health: HealthReport,
    /// The classified answer for the address.
    pub(crate) observation: Observation,
}

/// Checks `ip` on every zone of `definitions` that supports its address family, all zones
/// concurrently. Every DNS query is bounded by `timeout`. Results are sorted by zone.
pub(crate) async fn check_zones<R: Resolver>(
    resolver: Arc<R>,
    ip: IpAddr,
    definitions: Vec<RblDefinition>,
    timeout: Duration,
) -> Vec<ZoneCheck> {
    let ip = canonical_ip(ip);
    let mut lookups = JoinSet::new();
    for definition in definitions
        .into_iter()
        .filter(|definition| definition.families.supports(IpFamily::of(ip)))
    {
        let resolver = Arc::clone(&resolver);
        lookups.spawn(async move { check_zone(&*resolver, ip, definition, timeout).await });
    }
    let mut checks = Vec::new();
    while let Some(joined) = lookups.join_next().await {
        match joined {
            Ok(check) => checks.push(check),
            Err(error) => tracing::error!(%error, "zone check task failed"),
        }
    }
    checks.sort_by(|a, b| a.definition.zone.cmp(&b.definition.zone));
    checks
}

async fn check_zone<R: Resolver>(
    resolver: &R,
    ip: IpAddr,
    definition: RblDefinition,
    timeout: Duration,
) -> ZoneCheck {
    let mut results = Vec::new();
    // IPv6 test points matter only for an IPv6 address; the address is gated by its family.
    let plan = probe_plan(
        &definition,
        rand::random(),
        IpFamily::of(ip) == IpFamily::V6,
    );
    for probe in plan.iter().copied() {
        let outcome = resolve_a(resolver, &query_name(probe.ip, &definition.zone), timeout).await;
        results.push(ProbeResult { probe, outcome });
    }
    let health = evaluate_health(&definition, &plan, &results);
    let gate = family_health(health.status, &plan, &health).for_ip(ip);

    let name = query_name(ip, &definition.zone);
    let outcome = resolve_a(resolver, &name, timeout).await;
    let mut observation = classify(&definition, gate, &outcome);
    if definition.fetch_txt && matches!(observation, Observation::Listed { .. }) {
        let txt = tokio::time::timeout(timeout, resolver.lookup_txt(&name))
            .await
            .ok()
            .and_then(Result::ok);
        observation = observation.with_txt(txt);
    }
    ZoneCheck {
        definition,
        health,
        observation,
    }
}

async fn resolve_a<R: Resolver>(resolver: &R, name: &QueryName, timeout: Duration) -> DnsOutcome {
    tokio::time::timeout(timeout, resolver.lookup_a(name))
        .await
        .unwrap_or(DnsOutcome::Timeout)
}

/// One line per zone: `<zone>  listed|not listed|error  <details>`.
pub(crate) fn render(ip: IpAddr, checks: &[ZoneCheck]) -> String {
    let width = checks
        .iter()
        .map(|check| check.definition.zone.as_str().len())
        .max()
        .unwrap_or(0);
    let mut out = String::new();
    if checks.is_empty() {
        let _ = writeln!(out, "{ip}: no RBL zone supports this address family");
    }
    for check in checks {
        let zone = check.definition.zone.as_str();
        let detail = match &check.observation {
            Observation::Listed { codes, txt, .. } => {
                let severity = check
                    .definition
                    .severity_of(codes)
                    .map_or("unknown", Severity::as_str);
                let mut detail = format!("listed      {severity}");
                let meanings = check.definition.meanings_of(codes);
                if !meanings.is_empty() {
                    let _ = write!(detail, ": {}", meanings.join("; "));
                }
                if let Some(txt) = txt.as_ref().filter(|txt| !txt.is_empty()) {
                    let _ = write!(detail, " ({})", txt.join(" "));
                }
                detail
            }
            Observation::NotListed { .. } => "not listed".to_owned(),
            Observation::Error { error } => match check.health.reason() {
                Some(reason) => format!("error       {error} (zone health: {reason})"),
                None => format!("error       {error}"),
            },
        };
        let _ = writeln!(out, "{zone:<width$}  {detail}");
    }
    out
}

/// Exit code of `check` for a listed address. 1 and 2 are taken: every command exits 1 on an
/// error and clap exits 2 on a usage error.
pub(crate) const EXIT_LISTED: u8 = 3;
/// Exit code of `check` when the address is listed nowhere but at least one lookup failed, so
/// "clean" cannot be claimed.
pub(crate) const EXIT_INCONCLUSIVE: u8 = 4;

/// Exit code of `check`: [`EXIT_LISTED`] if the address is listed anywhere,
/// [`EXIT_INCONCLUSIVE`] if it is listed nowhere but a lookup failed, 0 if every lookup said
/// clean.
pub(crate) fn exit_code(checks: &[ZoneCheck]) -> ExitCode {
    let listed = checks
        .iter()
        .any(|check| matches!(check.observation, Observation::Listed { .. }));
    if listed {
        ExitCode::from(EXIT_LISTED)
    } else if checks.iter().any(|check| check.observation.is_error()) {
        ExitCode::from(EXIT_INCONCLUSIVE)
    } else {
        ExitCode::SUCCESS
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use blacklister_core::domain::{Families, RblZone};

    use super::*;
    use crate::dns::testing::DnsScript;

    fn zone(name: &str) -> RblZone {
        RblZone::new(name).unwrap()
    }

    #[tokio::test]
    async fn listed_clean_and_unhealthy_zones() {
        let listed: IpAddr = "192.0.2.99".parse().unwrap();
        let (healthy, broken) = (zone("bl.test"), zone("broken.test"));
        let dns = DnsScript::new()
            .rbl_test_points(&healthy)
            .listed(&healthy, listed, [Ipv4Addr::new(127, 0, 0, 2)])
            .start()
            .await
            .unwrap();
        let resolver = Arc::new(dns.resolver().unwrap());
        let mut v6_only = RblDefinition::simple(zone("v6.test"), "v6", Severity::Low);
        v6_only.families = Families::V6;
        let definitions = vec![
            RblDefinition::simple(healthy.clone(), "Test BL", Severity::High),
            RblDefinition::simple(broken.clone(), "Broken", Severity::Medium),
            v6_only,
        ];

        let checks = check_zones(
            Arc::clone(&resolver),
            listed,
            definitions.clone(),
            Duration::from_secs(2),
        )
        .await;
        assert_eq!(checks.len(), 2, "the IPv6-only zone is skipped");
        assert!(matches!(checks[0].observation, Observation::Listed { .. }));
        // `broken.test` has no test points: NXDOMAIN cannot be trusted.
        assert!(checks[1].observation.is_error());
        assert_eq!(exit_code(&checks), ExitCode::from(EXIT_LISTED));
        let text = render(listed, &checks);
        assert!(text.contains("bl.test      listed      high"), "{text}");
        assert!(text.contains("broken.test  error"), "{text}");

        let clean: IpAddr = "192.0.2.1".parse().unwrap();
        let checks = check_zones(
            Arc::clone(&resolver),
            clean,
            definitions[..1].to_vec(),
            Duration::from_secs(2),
        )
        .await;
        assert!(matches!(
            checks[0].observation,
            Observation::NotListed { .. }
        ));
        assert_eq!(exit_code(&checks), ExitCode::SUCCESS);

        let checks = check_zones(resolver, clean, definitions, Duration::from_secs(2)).await;
        assert_eq!(exit_code(&checks), ExitCode::from(EXIT_INCONCLUSIVE));
    }
}
