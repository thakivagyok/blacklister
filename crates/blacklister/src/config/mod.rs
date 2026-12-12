//! Configuration: TOML file plus `BLACKLISTER_*` environment overrides (figment), `*_FILE`
//! secret variants, and validation that collects every error before anything starts.
//!
//! Loading runs in three phases, each of which reports all of its problems at once:
//!
//! 1. **Extract** ([`load`]): every section is deserialized on its own with
//!    `deny_unknown_fields`, so a typo in `[dns]` does not hide one in `[scan]`.
//! 2. **Validate** ([`raw`]): `*_file` secrets are read, then the garde rules run (ranges,
//!    cron and time zone, resolvers, database URL, SMTP sender, keyrings).
//! 3. **Convert**: the validated values are parsed into the typed [`Config`] (durations,
//!    socket addresses, keyrings, [`ScanSchedule`]), so the rest of the program never sees a
//!    string where a type belongs.
//!
//! Environment variables use a double underscore for nesting:
//! `BLACKLISTER_DNS__TIMEOUT_MS=3000`, `BLACKLISTER_SECURITY__PEPPER_FILES__P1=/run/secrets/p`.

mod load;
mod raw;
mod secret;
mod validate;

use std::{
    net::SocketAddr,
    num::{NonZeroU8, NonZeroU32, NonZeroUsize},
    time::Duration,
};

use blacklister_core::{
    domain::{BackoffPolicy, CidrLimits, MassClearConfig},
    engine::{CircuitBreakerConfig, DnsConfig, EngineConfig, OutboxConfig, ScanSchedule},
    storage::RetentionPolicy,
};
use ipnet::IpNet;

pub(crate) use self::{
    load::{ConfigError, Sources, listen_address},
    raw::{LogFormat, SmtpTls},
    secret::SecretString,
    validate::DatabaseKind,
};
use crate::crypto::keyring::{EncryptionKeyring, PepperRing};

/// The validated configuration of one process.
#[derive(Debug, Clone)]
pub(crate) struct Config {
    /// `[server]`.
    pub(crate) server: ServerConfig,
    /// `[database]`.
    pub(crate) database: DatabaseConfig,
    /// `[dns]`.
    pub(crate) dns: DnsSettings,
    /// `[scan]`.
    pub(crate) scan: ScanSettings,
    /// `[notify]`.
    pub(crate) notify: NotifySettings,
    /// `[security]`.
    pub(crate) security: SecuritySettings,
    /// `[observability]`.
    pub(crate) observability: ObservabilitySettings,
    /// `[retention]`.
    pub(crate) retention: RetentionPolicy,
    /// `[legacy]`.
    pub(crate) legacy: LegacySettings,
}

/// The HTTP server.
#[derive(Debug, Clone)]
pub(crate) struct ServerConfig {
    /// Address of the API, `/docs`, `/livez` and `/readyz`.
    pub(crate) listen: SocketAddr,
    /// Request timeout (SSE streams are exempt).
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "read by the HTTP API (`crate::api`), merged separately"
        )
    )]
    pub(crate) request_timeout: Duration,
    /// Body limit of ordinary requests.
    #[expect(
        dead_code,
        reason = "read by the HTTP API (`crate::api`), merged separately"
    )]
    pub(crate) body_limit_bytes: usize,
    /// Body limit of `POST /targets/import`.
    #[expect(
        dead_code,
        reason = "read by the HTTP API (`crate::api`), merged separately"
    )]
    pub(crate) import_body_limit_bytes: usize,
    /// Total graceful-shutdown budget.
    pub(crate) shutdown_timeout: Duration,
}

/// A database URL whose scheme selects the backend. The URL may contain a password, so it is
/// a secret.
#[derive(Clone)]
pub(crate) struct DatabaseUrl {
    kind: DatabaseKind,
    url: SecretString,
}

impl DatabaseUrl {
    /// The URL used when none is configured: a SQLite file in the working directory.
    pub(crate) const DEFAULT: &str = "sqlite://blacklister.db";

    /// Parses a URL with scheme `sqlite:`, `postgres:` or `postgresql:`.
    pub(crate) fn parse(url: SecretString) -> Result<Self, String> {
        Ok(Self {
            kind: validate::database_kind(url.expose())?,
            url,
        })
    }

    /// The backend.
    pub(crate) const fn kind(&self) -> DatabaseKind {
        self.kind
    }

    /// The full URL, credentials included.
    pub(crate) fn expose(&self) -> &str {
        self.url.expose()
    }
}

impl std::fmt::Debug for DatabaseUrl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DatabaseUrl({:?}, <redacted>)", self.kind)
    }
}

/// The storage backend.
#[derive(Debug, Clone)]
pub(crate) struct DatabaseConfig {
    /// Connection URL.
    pub(crate) url: DatabaseUrl,
    /// Pool size.
    pub(crate) max_connections: NonZeroU32,
    /// SQLite: `VACUUM INTO` backup before migrations.
    #[cfg_attr(
        not(feature = "sqlite"),
        expect(dead_code, reason = "only SQLite takes pre-migration backups")
    )]
    pub(crate) backup_before_migrate: bool,
    /// Run migrations when `serve` starts.
    pub(crate) migrate_on_start: bool,
}

/// DNS resolution.
#[derive(Debug, Clone)]
pub(crate) struct DnsSettings {
    /// Recursive resolvers, none of them public unless allowed.
    pub(crate) resolvers: Vec<SocketAddr>,
    /// Whether public resolvers were explicitly allowed.
    pub(crate) allow_public_resolvers: bool,
    /// Timeout of one query.
    pub(crate) timeout: Duration,
    /// Attempts per query.
    pub(crate) attempts: NonZeroU8,
    /// Upper bound of positive cache TTLs.
    pub(crate) cache_max_ttl: Duration,
    /// Upper bound of negative cache TTLs.
    pub(crate) cache_max_negative_ttl: Duration,
    /// Spamhaus DQS key, if configured.
    pub(crate) spamhaus_dqs_key: Option<SecretString>,
}

/// Defaults for RBLs created without explicit limits.
#[derive(Debug, Clone, Copy)]
#[expect(
    dead_code,
    reason = "read by the HTTP API (`POST /rbls`), merged separately"
)]
pub(crate) struct RblDefaults {
    /// Listed observations required before a listing is reported.
    pub(crate) confirm_listed: NonZeroU8,
    /// Not-listed observations required before a clear is reported.
    pub(crate) confirm_cleared: NonZeroU8,
    /// Queries per second per zone.
    pub(crate) max_qps: NonZeroU32,
    /// In-flight queries per zone.
    pub(crate) max_concurrency: NonZeroU32,
}

/// Scheduled scans.
#[derive(Debug, Clone)]
pub(crate) struct ScanSettings {
    /// Cron expression and time zone.
    pub(crate) schedule: ScanSchedule,
    /// Scan when this replica first becomes leader.
    pub(crate) startup_scan: bool,
    /// Scan after a missed scheduled time.
    pub(crate) catch_up: bool,
    /// Global in-flight DNS queries.
    pub(crate) max_concurrency: NonZeroUsize,
    /// Delay of the targeted re-check of a pending change.
    pub(crate) recheck_delay: Duration,
    /// Circuit breaker threshold in percent of the last lookups.
    pub(crate) circuit_breaker_max_error_percent: u8,
    /// Mass-clear guard threshold in percent of an RBL's listed addresses.
    pub(crate) mass_clear_max_share_percent: u8,
    /// Interval of health probes between scans.
    pub(crate) health_probe_interval: Duration,
    /// Largest accepted target blocks.
    #[cfg_attr(
        all(not(test), not(feature = "sqlite")),
        expect(
            dead_code,
            reason = "read by `import-legacy` (feature `sqlite`) and by the HTTP API, which is \
                      merged separately"
        )
    )]
    pub(crate) cidr_limits: CidrLimits,
    /// Defaults of new RBLs.
    #[expect(
        dead_code,
        reason = "read by the HTTP API (`crate::api`), merged separately"
    )]
    pub(crate) rbl_defaults: RblDefaults,
}

/// SMTP credentials.
#[derive(Debug, Clone)]
pub(crate) struct SmtpCredentials {
    /// User name.
    pub(crate) username: String,
    /// Password.
    pub(crate) password: SecretString,
}

/// Outgoing email; present only when enabled.
#[derive(Debug, Clone)]
pub(crate) struct EmailSettings {
    /// SMTP server host name.
    pub(crate) smtp_host: String,
    /// SMTP server port.
    pub(crate) smtp_port: u16,
    /// Transport security.
    pub(crate) tls: SmtpTls,
    /// Credentials, if the server requires authentication.
    pub(crate) credentials: Option<SmtpCredentials>,
    /// Sender mailbox (`addr@domain` or `Name <addr@domain>`).
    pub(crate) from: String,
}

/// Notification delivery.
#[derive(Debug, Clone)]
pub(crate) struct NotifySettings {
    /// Retry policy of the outbox.
    pub(crate) backoff: BackoffPolicy,
    /// Hosts that bypass the outbound SSRF guard.
    pub(crate) allowed_internal_hosts: Vec<String>,
    /// SMTP, when email channels are enabled.
    pub(crate) email: Option<EmailSettings>,
}

/// Authentication, encryption and request limits.
#[derive(Debug, Clone)]
pub(crate) struct SecuritySettings {
    /// API-key peppers; the active one hashes new keys.
    pub(crate) peppers: PepperRing,
    /// Channel-secret encryption keys; the active one seals new secrets.
    pub(crate) encryption_keys: EncryptionKeyring,
    /// Reverse proxies whose forwarding headers are trusted.
    #[expect(
        dead_code,
        reason = "read by the HTTP API (`crate::api`), merged separately"
    )]
    pub(crate) trusted_proxies: Vec<IpNet>,
    /// Accept private and reserved targets (tests only).
    #[cfg_attr(
        not(feature = "sqlite"),
        expect(
            dead_code,
            reason = "read by `import-legacy` (feature `sqlite`) and by the HTTP API, which is \
                      merged separately"
        )
    )]
    pub(crate) allow_private_targets: bool,
    /// Requests per minute per client address.
    #[expect(
        dead_code,
        reason = "read by the HTTP API (`crate::api`), merged separately"
    )]
    pub(crate) rate_limit_per_ip_per_minute: NonZeroU32,
    /// Requests per minute per API key.
    #[expect(
        dead_code,
        reason = "read by the HTTP API (`crate::api`), merged separately"
    )]
    pub(crate) rate_limit_per_key_per_minute: NonZeroU32,
    /// Failed authentications per minute per client address.
    #[expect(
        dead_code,
        reason = "read by the HTTP API (`crate::api`), merged separately"
    )]
    pub(crate) auth_failure_limit_per_minute: NonZeroU32,
}

/// Logs and metrics.
#[derive(Debug, Clone)]
pub(crate) struct ObservabilitySettings {
    /// Address of the Prometheus listener.
    pub(crate) metrics_listen: SocketAddr,
    /// Log output format.
    pub(crate) log_format: LogFormat,
    /// `tracing` `EnvFilter` directives.
    pub(crate) log_level: String,
}

/// Compatibility with the `NestJS` version, kept for one release.
#[derive(Debug, Clone)]
pub(crate) struct LegacySettings {
    /// Serve `GET /api/v1/check` and `GET /` (with `Deprecation` and `Sunset` headers) and
    /// accept the key imported by `import-legacy`.
    pub(crate) enabled: bool,
    /// The old `API_KEY`, used by `import-legacy` when `--api-key` is not given.
    #[cfg_attr(
        all(not(test), not(feature = "sqlite")),
        expect(
            dead_code,
            reason = "read by `import-legacy`, which needs feature `sqlite`"
        )
    )]
    pub(crate) api_key: Option<SecretString>,
}

impl Config {
    /// Loads and validates the configuration from `sources`.
    pub(crate) fn load(sources: &Sources) -> Result<Self, ConfigError> {
        load::load(sources)
    }

    /// The engine configuration derived from `[scan]`, `[dns]`, `[notify]` and
    /// `[retention]`. Settings without a configuration key keep the engine defaults.
    pub(crate) fn engine_config(&self) -> EngineConfig {
        let defaults = EngineConfig::default();
        EngineConfig {
            schedule: Some(self.scan.schedule.clone()),
            startup_scan: self.scan.startup_scan,
            catch_up: self.scan.catch_up,
            dns: DnsConfig {
                max_concurrency: self.scan.max_concurrency.get(),
                timeout: self.dns.timeout,
            },
            recheck_delay: self.scan.recheck_delay,
            health_interval: self.scan.health_probe_interval,
            circuit_breaker: CircuitBreakerConfig {
                max_error_percent: self.scan.circuit_breaker_max_error_percent,
                ..CircuitBreakerConfig::default()
            },
            mass_clear: MassClearConfig {
                max_share_percent: self.scan.mass_clear_max_share_percent,
                ..MassClearConfig::default()
            },
            outbox: OutboxConfig {
                backoff: self.notify.backoff,
                ..OutboxConfig::default()
            },
            retention: self.retention,
            ..defaults
        }
    }
}

#[cfg(test)]
mod tests;
