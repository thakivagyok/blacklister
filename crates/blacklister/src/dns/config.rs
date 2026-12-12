//! Settings of the DNS adapter.

use std::{net::SocketAddr, num::NonZeroU32, time::Duration};

use crate::config::SecretString;

/// Default timeout of one query attempt.
pub(crate) const DEFAULT_TIMEOUT: Duration = Duration::from_secs(2);
/// Default number of attempts per lookup.
pub(crate) const DEFAULT_ATTEMPTS: NonZeroU32 = match NonZeroU32::new(2) {
    Some(attempts) => attempts,
    None => NonZeroU32::MIN,
};
/// Default cap on how long a positive answer is cached.
pub(crate) const DEFAULT_CACHE_MAX_TTL: Duration = Duration::from_secs(30);
/// Default cap on how long a negative answer (NXDOMAIN, NODATA) is cached.
pub(crate) const DEFAULT_CACHE_MAX_NEGATIVE_TTL: Duration = Duration::from_secs(30);
/// Default number of cached responses.
pub(crate) const DEFAULT_CACHE_SIZE: u64 = 4_096;

/// How [`HickoryResolver`](super::HickoryResolver) talks to the recursive resolvers.
///
/// The resolver never reads the system configuration (`/etc/resolv.conf`, `/etc/hosts`):
/// everything it uses is in here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DnsConfig {
    /// Recursive resolvers with their ports, tried in order of measured latency. Each one is
    /// queried over UDP, and over TCP as well when [`tcp_fallback`](Self::tcp_fallback) is
    /// set.
    pub(crate) nameservers: Vec<SocketAddr>,
    /// Timeout of one attempt. A lookup takes at most `timeout × attempts`.
    pub(crate) timeout: Duration,
    /// Attempts per lookup, including the first. Only timeouts, SERVFAIL and transport
    /// errors are retried; NXDOMAIN, NODATA and REFUSED are final.
    pub(crate) attempts: NonZeroU32,
    /// Repeat a truncated UDP answer over TCP. Without it a truncated answer is a transport
    /// error.
    pub(crate) tcp_fallback: bool,
    /// Upper bound of the cache lifetime of a positive answer, whatever its TTL. Keep it small
    /// so that re-checks are real queries; zero disables caching of positive answers.
    pub(crate) cache_max_ttl: Duration,
    /// Upper bound of the cache lifetime of NXDOMAIN and NODATA answers; zero disables
    /// negative caching.
    pub(crate) cache_max_negative_ttl: Duration,
    /// Maximum number of cached responses.
    pub(crate) cache_size: u64,
    /// Spamhaus DQS key, inserted into the query names of zones under `dq.spamhaus.net`.
    /// Without it those lookups fail instead of being sent.
    pub(crate) spamhaus_dqs_key: Option<SecretString>,
}

impl DnsConfig {
    /// A configuration for `nameservers` with default timeouts and cache limits.
    pub(crate) fn new(nameservers: impl IntoIterator<Item = SocketAddr>) -> Self {
        Self {
            nameservers: nameservers.into_iter().collect(),
            timeout: DEFAULT_TIMEOUT,
            attempts: DEFAULT_ATTEMPTS,
            tcp_fallback: true,
            cache_max_ttl: DEFAULT_CACHE_MAX_TTL,
            cache_max_negative_ttl: DEFAULT_CACHE_MAX_NEGATIVE_TTL,
            cache_size: DEFAULT_CACHE_SIZE,
            spamhaus_dqs_key: None,
        }
    }

    /// The longest a single lookup can take: `timeout × attempts`.
    pub(crate) fn lookup_deadline(&self) -> Duration {
        self.timeout.saturating_mul(self.attempts.get())
    }

    /// Checks the invariants [`HickoryResolver::new`](super::HickoryResolver::new) relies on.
    pub(crate) fn check(&self) -> Result<(), DnsConfigError> {
        if self.nameservers.is_empty() {
            return Err(DnsConfigError::NoNameservers);
        }
        if let Some(addr) = self.nameservers.iter().find(|addr| addr.port() == 0) {
            return Err(DnsConfigError::ZeroPort(*addr));
        }
        if self.timeout.is_zero() {
            return Err(DnsConfigError::ZeroTimeout);
        }
        Ok(())
    }
}

/// An unusable [`DnsConfig`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum DnsConfigError {
    /// No nameserver is configured.
    #[error("at least one DNS nameserver is required")]
    NoNameservers,
    /// A nameserver address has port 0.
    #[error("DNS nameserver {0} has port 0")]
    ZeroPort(SocketAddr),
    /// The query timeout is zero.
    #[error("the DNS query timeout must be positive")]
    ZeroTimeout,
    /// hickory rejected the configuration.
    #[error("cannot build the DNS resolver: {0}")]
    Build(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_and_deadline() {
        let config = DnsConfig::new(["192.0.2.53:53".parse().unwrap()]);
        assert_eq!(config.attempts.get(), 2);
        assert!(config.tcp_fallback);
        assert_eq!(config.lookup_deadline(), Duration::from_secs(4));
        assert_eq!(config.check(), Ok(()));
    }

    #[test]
    fn check_rejects_unusable_configs() {
        assert_eq!(
            DnsConfig::new([]).check(),
            Err(DnsConfigError::NoNameservers)
        );

        let zero_port: SocketAddr = "192.0.2.53:0".parse().unwrap();
        assert_eq!(
            DnsConfig::new([zero_port]).check(),
            Err(DnsConfigError::ZeroPort(zero_port))
        );

        let mut config = DnsConfig::new(["192.0.2.53:53".parse().unwrap()]);
        config.timeout = Duration::ZERO;
        assert_eq!(config.check(), Err(DnsConfigError::ZeroTimeout));
    }
}
