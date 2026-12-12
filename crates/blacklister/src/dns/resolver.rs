//! The hickory-based [`Resolver`].

use std::{net::IpAddr, num::NonZeroU32, time::Duration};

use blacklister_core::{
    domain::{DnsOutcome, QueryName},
    ports::{Resolver, TxtLookupError},
};
use hickory_resolver::{
    TokioResolver,
    config::{ConnectionConfig, NameServerConfig, ResolveHosts, ResolverConfig, ResolverOpts},
    lookup::Lookup,
    net::{DnsError, NetError, NoRecords, runtime::TokioRuntimeProvider},
    proto::{
        op::ResponseCode,
        rr::{Name, RData, RecordType},
    },
};

use super::config::{DnsConfig, DnsConfigError};

/// [`Resolver`] backed by a hickory stub resolver that forwards to the configured recursive
/// resolvers.
///
/// - Only the configured nameservers are used; the system configuration (`resolv.conf`,
///   hosts file) is never read.
/// - Cache lifetimes are capped by [`DnsConfig::cache_max_ttl`] and
///   [`DnsConfig::cache_max_negative_ttl`], so re-checks are real queries.
/// - SERVFAIL and transport failures move on to the next nameserver within an attempt; an
///   attempt is bounded by [`DnsConfig::timeout`], and only timeouts, SERVFAIL and transport
///   failures start another attempt.
/// - Every lookup is for a fully qualified name, so no search domain is ever appended.
#[derive(Debug, Clone)]
pub(crate) struct HickoryResolver {
    inner: TokioResolver,
    timeout: Duration,
    attempts: NonZeroU32,
}

impl HickoryResolver {
    /// Builds a resolver from `config`.
    ///
    /// Spawns nothing by itself, but lookups need a Tokio runtime.
    pub(crate) fn new(config: &DnsConfig) -> Result<Self, DnsConfigError> {
        config.check()?;

        let name_servers = config
            .nameservers
            .iter()
            .map(|addr| {
                let mut udp = ConnectionConfig::udp();
                udp.port = addr.port();
                let mut connections = vec![udp];
                if config.tcp_fallback {
                    let mut tcp = ConnectionConfig::tcp();
                    tcp.port = addr.port();
                    connections.push(tcp);
                }
                NameServerConfig::new(addr.ip(), true, connections)
            })
            .collect();

        let mut options = ResolverOpts::default();
        options.timeout = config.timeout;
        // Retries are ours (`Self::lookup`): hickory would also retry REFUSED and could exceed
        // the `timeout × attempts` bound.
        options.attempts = 0;
        // One nameserver at a time: parallel queries would double the load on the RBLs.
        options.num_concurrent_reqs = 1;
        options.use_hosts_file = ResolveHosts::Never;
        options.cache_size = config.cache_size;
        options.positive_max_ttl = Some(config.cache_max_ttl);
        options.negative_max_ttl = Some(config.cache_max_negative_ttl);

        let inner = TokioResolver::builder_with_config(
            ResolverConfig::from_name_servers(name_servers),
            TokioRuntimeProvider::default(),
        )
        .with_options(options)
        .build()
        .map_err(|error| DnsConfigError::Build(error.to_string()))?;

        Ok(Self {
            inner,
            timeout: config.timeout,
            attempts: config.attempts,
        })
    }

    /// Looks up `record_type` records of `name`, retrying retryable failures.
    async fn lookup(&self, name: &QueryName, record_type: RecordType) -> Result<Lookup, NetError> {
        let mut name = Name::from_ascii(name.as_str())?;
        // `QueryName` always ends in a dot; make sure hickory never appends a search domain.
        name.set_fqdn(true);
        self.lookup_name(name, record_type).await
    }

    /// The IPv4 and IPv6 addresses of a host name, through the configured resolvers only (no
    /// hosts file, no search domains). Used by the outbound HTTP client of the notifier, which
    /// checks every returned address before connecting.
    ///
    /// Addresses of one family are returned even if the other family's lookup failed; an
    /// error is returned only if neither lookup produced an address and one of them failed
    /// (NXDOMAIN and NODATA included).
    pub(crate) async fn lookup_host(&self, host: &str) -> Result<Vec<IpAddr>, NetError> {
        let mut name = Name::from_ascii(host)?;
        // A host name in a URL is absolute: never append a search domain.
        name.set_fqdn(true);
        let (v4, v6) = tokio::join!(
            self.lookup_name(name.clone(), RecordType::A),
            self.lookup_name(name, RecordType::AAAA),
        );
        let mut addresses = Vec::new();
        let mut failure = None;
        for result in [v4, v6] {
            match result {
                Ok(lookup) => {
                    addresses.extend(lookup.answers().iter().filter_map(
                        |record| match &record.data {
                            RData::A(a) => Some(IpAddr::V4(a.0)),
                            RData::AAAA(aaaa) => Some(IpAddr::V6(aaaa.0)),
                            _ => None,
                        },
                    ));
                }
                Err(error) => failure = Some(error),
            }
        }
        match failure {
            Some(error) if addresses.is_empty() => Err(error),
            _ => Ok(addresses),
        }
    }

    /// Looks up `record_type` records of the absolute `name`, retrying retryable failures.
    async fn lookup_name(&self, name: Name, record_type: RecordType) -> Result<Lookup, NetError> {
        let mut attempt = 1;
        loop {
            let result =
                tokio::time::timeout(self.timeout, self.inner.lookup(name.clone(), record_type))
                    .await
                    .unwrap_or(Err(NetError::Timeout));
            match result {
                Err(error) if attempt < self.attempts.get() && is_retryable(&error) => {
                    attempt += 1;
                }
                result => return result,
            }
        }
    }
}

impl Resolver for HickoryResolver {
    async fn lookup_a(&self, name: &QueryName) -> DnsOutcome {
        match self.lookup(name, RecordType::A).await {
            Ok(lookup) => outcome_from_lookup(&lookup),
            Err(error) => outcome_from_error(&error),
        }
    }

    async fn lookup_txt(&self, name: &QueryName) -> Result<Vec<String>, TxtLookupError> {
        match self.lookup(name, RecordType::TXT).await {
            Ok(lookup) => Ok(txt_strings(&lookup)),
            // NODATA or NXDOMAIN: the listing simply has no explanation.
            Err(NetError::Dns(DnsError::NoRecordsFound(_))) => Ok(Vec::new()),
            Err(error) => Err(TxtLookupError(describe(&error))),
        }
    }
}

/// Whether another attempt can produce a different result.
fn is_retryable(error: &NetError) -> bool {
    match error {
        NetError::Dns(DnsError::ResponseCode(ResponseCode::ServFail)) | NetError::Busy => true,
        // Truncated: TCP was already tried or is disabled, so a retry cannot help.
        NetError::Truncated => false,
        error => error.is_transport_error(),
    }
}

/// The A records of a successful lookup; NODATA if there are none (for example only a CNAME).
fn outcome_from_lookup(lookup: &Lookup) -> DnsOutcome {
    let addresses: Vec<_> = lookup
        .answers()
        .iter()
        .filter_map(|record| match &record.data {
            RData::A(a) => Some(a.0),
            _ => None,
        })
        .collect();
    if addresses.is_empty() {
        DnsOutcome::NoData
    } else {
        DnsOutcome::Answers { addresses }
    }
}

/// Maps every hickory failure to a [`DnsOutcome`].
fn outcome_from_error(error: &NetError) -> DnsOutcome {
    match error {
        NetError::Dns(DnsError::NoRecordsFound(NoRecords { response_code, .. })) => {
            match response_code {
                ResponseCode::NXDomain => DnsOutcome::NxDomain,
                ResponseCode::NoError => DnsOutcome::NoData,
                code => DnsOutcome::transport(format!("no records with response code {code}")),
            }
        }
        NetError::Dns(DnsError::ResponseCode(ResponseCode::ServFail)) => DnsOutcome::ServFail,
        NetError::Dns(DnsError::ResponseCode(ResponseCode::Refused)) => DnsOutcome::Refused,
        NetError::Timeout => DnsOutcome::Timeout,
        error => DnsOutcome::transport(describe(error)),
    }
}

/// A human-readable description of a failure for logs, metrics and the TXT error.
fn describe(error: &NetError) -> String {
    match error {
        NetError::Dns(DnsError::NoRecordsFound(NoRecords { response_code, .. })) => {
            format!("no records ({response_code})")
        }
        NetError::Dns(DnsError::ResponseCode(code)) => format!("response code {code}"),
        NetError::Timeout => "timed out".to_owned(),
        error => error.to_string(),
    }
}

/// One string per TXT record, its character strings concatenated (invalid UTF-8 replaced).
fn txt_strings(lookup: &Lookup) -> Vec<String> {
    lookup
        .answers()
        .iter()
        .filter_map(|record| match &record.data {
            RData::TXT(txt) => Some(
                txt.txt_data
                    .iter()
                    .map(|part| String::from_utf8_lossy(part))
                    .collect(),
            ),
            _ => None,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::{io, sync::Arc};

    use hickory_resolver::proto::op::Query;

    use super::*;

    fn no_records(code: ResponseCode) -> NetError {
        NoRecords::new(Query::query(Name::root(), RecordType::A), code).into()
    }

    fn rcode(code: ResponseCode) -> NetError {
        NetError::Dns(DnsError::ResponseCode(code))
    }

    #[test]
    fn every_error_maps_to_an_outcome() {
        let cases = [
            (no_records(ResponseCode::NXDomain), DnsOutcome::NxDomain),
            (no_records(ResponseCode::NoError), DnsOutcome::NoData),
            (rcode(ResponseCode::ServFail), DnsOutcome::ServFail),
            (rcode(ResponseCode::Refused), DnsOutcome::Refused),
            (NetError::Timeout, DnsOutcome::Timeout),
            (
                io::Error::from(io::ErrorKind::TimedOut).into(),
                DnsOutcome::Timeout,
            ),
        ];
        for (error, expected) in cases {
            assert_eq!(outcome_from_error(&error), expected, "{error:?}");
        }

        let transport = [
            no_records(ResponseCode::YXDomain),
            rcode(ResponseCode::FormErr),
            rcode(ResponseCode::NotImp),
            rcode(ResponseCode::NotAuth),
            rcode(ResponseCode::Unknown(3841)),
            NetError::Dns(DnsError::DnssecBogus),
            NetError::Io(Arc::new(io::Error::from(io::ErrorKind::ConnectionRefused))),
            NetError::ConnectionClosed,
            NetError::NoConnections,
            NetError::Busy,
            NetError::Truncated,
            NetError::QueryCaseMismatch,
            NetError::Message("broken"),
            NetError::Msg("broken".to_owned()),
        ];
        for error in transport {
            assert!(
                matches!(outcome_from_error(&error), DnsOutcome::Transport { .. }),
                "{error:?}"
            );
        }
    }

    #[test]
    fn only_transient_failures_are_retried() {
        for error in [
            rcode(ResponseCode::ServFail),
            NetError::Timeout,
            NetError::Busy,
            NetError::ConnectionClosed,
            NetError::NoConnections,
            NetError::Io(Arc::new(io::Error::from(io::ErrorKind::ConnectionRefused))),
        ] {
            assert!(is_retryable(&error), "{error:?}");
        }
        for error in [
            no_records(ResponseCode::NXDomain),
            no_records(ResponseCode::NoError),
            rcode(ResponseCode::Refused),
            rcode(ResponseCode::FormErr),
            NetError::Truncated,
            NetError::QueryCaseMismatch,
        ] {
            assert!(!is_retryable(&error), "{error:?}");
        }
    }

    #[test]
    fn descriptions_name_the_failure() {
        assert_eq!(
            describe(&rcode(ResponseCode::ServFail)),
            "response code Server Failure"
        );
        assert_eq!(describe(&NetError::Timeout), "timed out");
        assert!(describe(&no_records(ResponseCode::NXDomain)).starts_with("no records"));
    }
}
