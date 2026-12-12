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
use crate::config::SecretString;

/// Query-name suffix of the Spamhaus DQS zones (see [`SPAMHAUS_DQS_PARENT`]).
///
/// [`SPAMHAUS_DQS_PARENT`]: blacklister_core::domain::SPAMHAUS_DQS_PARENT
const DQS_SUFFIX: &str = ".dq.spamhaus.net.";

/// Stands in for the DQS key in error messages.
const REDACTED_KEY: &str = "<dqs-key>";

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
/// - A query name in a Spamhaus DQS zone gets the configured key inserted in front of the
///   list label (`<reversed ip>.<key>.zen.dq.spamhaus.net.`). Zones, query names and
///   everything derived from them (events, logs, metric labels) never contain the key, and it
///   is redacted from error messages. Without a key such a lookup fails without a query.
#[derive(Debug, Clone)]
pub(crate) struct HickoryResolver {
    inner: TokioResolver,
    timeout: Duration,
    attempts: NonZeroU32,
    dqs_key: Option<SecretString>,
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
            dqs_key: config.spamhaus_dqs_key.clone(),
        })
    }

    /// The name sent to the resolvers for `name`: `name` itself, or for a Spamhaus DQS zone
    /// `name` with the DQS key in front of the list label. The error is a description
    /// without the key.
    fn wire_name(&self, name: &QueryName) -> Result<Name, String> {
        let parsed = match name.as_str().strip_suffix(DQS_SUFFIX) {
            Some(prefix) => {
                let Some(key) = &self.dqs_key else {
                    return Err(format!(
                        "{name} is in a Spamhaus DQS zone, but dns.spamhaus_dqs_key is not set"
                    ));
                };
                // `RblZone` allows exactly one label (the list) in front of the DQS parent,
                // and a query name has the reversed address in front of the zone.
                let Some((address, list)) = prefix.rsplit_once('.') else {
                    return Err(format!("{name} has no address labels"));
                };
                Name::from_ascii(format!(
                    "{address}.{key}.{list}{DQS_SUFFIX}",
                    key = key.expose()
                ))
            }
            None => Name::from_ascii(name.as_str()),
        };
        let mut wire = parsed.map_err(|error| self.redact(error.to_string()))?;
        // `QueryName` always ends in a dot; make sure hickory never appends a search domain.
        wire.set_fqdn(true);
        Ok(wire)
    }

    /// `message` with the DQS key replaced, in case a resolver error quotes the query name.
    fn redact(&self, message: String) -> String {
        match &self.dqs_key {
            Some(key) if message.contains(key.expose()) => {
                message.replace(key.expose(), REDACTED_KEY)
            }
            _ => message,
        }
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
        let name = match self.wire_name(name) {
            Ok(name) => name,
            Err(message) => return DnsOutcome::transport(message),
        };
        match self.lookup_name(name, RecordType::A).await {
            Ok(lookup) => outcome_from_lookup(&lookup),
            Err(error) => match outcome_from_error(&error) {
                DnsOutcome::Transport { message } => DnsOutcome::transport(self.redact(message)),
                outcome => outcome,
            },
        }
    }

    async fn lookup_txt(&self, name: &QueryName) -> Result<Vec<String>, TxtLookupError> {
        let name = self.wire_name(name).map_err(TxtLookupError)?;
        match self.lookup_name(name, RecordType::TXT).await {
            Ok(lookup) => Ok(txt_strings(&lookup)),
            // NODATA or NXDOMAIN: the listing simply has no explanation.
            Err(NetError::Dns(DnsError::NoRecordsFound(_))) => Ok(Vec::new()),
            Err(error) => Err(TxtLookupError(self.redact(describe(&error)))),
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

    #[test]
    fn the_dqs_key_is_redacted_from_errors() {
        let resolver = HickoryResolver::new(&DnsConfig {
            spamhaus_dqs_key: Some(SecretString::new("abc123".to_owned())),
            ..DnsConfig::new(["192.0.2.53:53".parse().unwrap()])
        })
        .unwrap();
        assert_eq!(
            resolver.redact("bad name 1.abc123.zen.dq.spamhaus.net.".to_owned()),
            "bad name 1.<dqs-key>.zen.dq.spamhaus.net."
        );
    }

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
