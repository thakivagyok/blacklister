//! Reading the sources, collecting problems and converting into the typed [`Config`].

use std::{
    collections::BTreeMap,
    fmt,
    net::SocketAddr,
    num::{NonZeroU8, NonZeroU32, NonZeroUsize},
    path::PathBuf,
    time::Duration,
};

use blacklister_core::{
    domain::{BackoffPolicy, CidrLimits},
    storage::RetentionPolicy,
};
use figment::{
    Figment,
    providers::{Env, Format as _, Toml},
    value::Value,
};
use garde::Validate as _;
use serde::de::DeserializeOwned;

use super::{
    Config, DatabaseConfig, DatabaseUrl, DnsSettings, EmailSettings, LegacySettings,
    NotifySettings, ObservabilitySettings, RblDefaults, ScanSettings, SecretString,
    SecuritySettings, ServerConfig, SmtpCredentials,
    raw::{
        LogFormat, Problem, RawConfig, RawDatabase, RawDns, RawEmail, RawLegacy, RawNotify,
        RawObservability, RawRetention, RawScan, RawSecurity, RawServer, SECTIONS,
    },
    validate,
};
use crate::crypto::keyring::{EncryptionKey, KeyId, Keyring, KeyringError, Pepper};

/// Prefix of the environment variables.
pub(crate) const ENV_PREFIX: &str = "BLACKLISTER_";

/// Environment variables with the prefix that are command line options, not configuration
/// keys (lowercase, after the prefix).
const ENV_IGNORED: [&str; 2] = ["config", "log_format"];

/// Where the configuration comes from.
#[derive(Debug, Clone, Default)]
pub(crate) struct Sources {
    /// The TOML file (`--config`); `None` means environment and defaults only.
    pub(crate) file: Option<PathBuf>,
    /// `--log-format`, which overrides `observability.log_format`.
    pub(crate) log_format: Option<LogFormat>,
}

/// One configuration problem.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ConfigProblem {
    /// Dotted key path such as `dns.resolvers[0]`; empty for whole-file problems.
    pub(crate) path: String,
    /// What is wrong.
    pub(crate) message: String,
}

/// Every problem found in the configuration.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) struct ConfigError {
    /// The problems, in file order where known.
    pub(crate) problems: Vec<ConfigProblem>,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self.problems.len();
        let noun = if count == 1 { "problem" } else { "problems" };
        writeln!(f, "invalid configuration ({count} {noun}):")?;
        for problem in &self.problems {
            if problem.path.is_empty() {
                writeln!(f, "  - {}", problem.message)?;
            } else {
                writeln!(f, "  - {}: {}", problem.path, problem.message)?;
            }
        }
        Ok(())
    }
}

impl ConfigError {
    fn from_problems(problems: Vec<Problem>) -> Self {
        Self {
            problems: problems
                .into_iter()
                .map(|(path, message)| ConfigProblem { path, message })
                .collect(),
        }
    }
}

/// The merged sources: defaults (in the raw types), then the file, then the environment.
fn figment(sources: &Sources) -> Result<Figment, ConfigError> {
    let mut figment = Figment::new();
    if let Some(file) = &sources.file {
        if !file.is_file() {
            return Err(ConfigError::from_problems(vec![(
                String::new(),
                format!("configuration file `{}` does not exist", file.display()),
            )]));
        }
        figment = figment.merge(Toml::file_exact(file));
    }
    Ok(figment.merge(Env::prefixed(ENV_PREFIX).split("__").ignore(&ENV_IGNORED)))
}

/// Renders a figment error as problems: one per error, with the key path and the source
/// (file or environment variable) of the offending value.
///
/// `extract_inner(section)` appends the section to the end of the error path instead of
/// prepending it; `section` moves it back to the front.
fn figment_problems(error: figment::Error, section: Option<&str>, problems: &mut Vec<Problem>) {
    for error in error {
        let mut path = error.path.clone();
        if let Some(section) = section
            && path.last().is_some_and(|last| last == section)
        {
            path.pop();
            path.insert(0, section.to_owned());
        }
        if let figment::error::Kind::UnknownField(field, _) = &error.kind
            && path.last() != Some(field)
        {
            path.push(field.clone());
        }
        let source = error
            .metadata
            .as_ref()
            .map(|metadata| match &metadata.source {
                Some(figment::Source::File(file)) => format!(" (in {})", file.display()),
                _ if metadata.name.contains("environment") => {
                    let var = path
                        .iter()
                        .map(|key| key.to_ascii_uppercase())
                        .collect::<Vec<_>>()
                        .join("__");
                    format!(" (from {ENV_PREFIX}{var})")
                }
                _ => format!(" (from {})", metadata.name),
            });
        problems.push((
            path.join("."),
            format!("{}{}", error.kind, source.unwrap_or_default()),
        ));
    }
}

/// Deserializes one section, or its defaults if it is absent.
fn section<T: DeserializeOwned + Default>(
    figment: &Figment,
    name: &str,
    problems: &mut Vec<Problem>,
) -> T {
    if !figment.contains(name) {
        return T::default();
    }
    figment.extract_inner(name).unwrap_or_else(|error| {
        figment_problems(error, Some(name), problems);
        T::default()
    })
}

/// Phase 1: deserializes every section, collecting all extraction problems.
fn extract(figment: &Figment) -> Result<RawConfig, Vec<Problem>> {
    let mut problems = Vec::new();
    match figment.extract::<BTreeMap<String, Value>>() {
        Ok(top) => {
            for key in top.keys().filter(|key| !SECTIONS.contains(&key.as_str())) {
                problems.push((
                    key.clone(),
                    format!(
                        "unknown section or key `{key}`, expected one of: {}",
                        SECTIONS.join(", ")
                    ),
                ));
            }
        }
        Err(error) => figment_problems(error, None, &mut problems),
    }
    let raw = RawConfig {
        server: section::<RawServer>(figment, "server", &mut problems),
        database: section::<RawDatabase>(figment, "database", &mut problems),
        dns: section::<RawDns>(figment, "dns", &mut problems),
        scan: section::<RawScan>(figment, "scan", &mut problems),
        notify: section::<RawNotify>(figment, "notify", &mut problems),
        security: section::<RawSecurity>(figment, "security", &mut problems),
        observability: section::<RawObservability>(figment, "observability", &mut problems),
        retention: section::<RawRetention>(figment, "retention", &mut problems),
        legacy: section::<RawLegacy>(figment, "legacy", &mut problems),
    };
    if problems.is_empty() {
        Ok(raw)
    } else {
        Err(problems)
    }
}

/// Loads, validates and converts the configuration.
pub(super) fn load(sources: &Sources) -> Result<Config, ConfigError> {
    let figment = figment(sources)?;
    let mut raw = extract(&figment).map_err(ConfigError::from_problems)?;

    // Phase 2: secrets, then the rules. Both report everything they find.
    let mut problems = Vec::new();
    raw.resolve_secrets(&mut problems);
    if let Err(report) = raw.validate() {
        for (path, error) in report.iter() {
            problems.push((path.to_string(), error.message().to_owned()));
        }
    }
    if !problems.is_empty() {
        return Err(ConfigError::from_problems(problems));
    }

    // Phase 3: everything is known to be valid; conversion only changes representation.
    let mut config = convert(raw).map_err(|problem| ConfigError::from_problems(vec![problem]))?;
    check_shutdown_budget(&config).map_err(|problem| ConfigError::from_problems(vec![problem]))?;
    if let Some(format) = sources.log_format {
        config.observability.log_format = format;
    }
    Ok(config)
}

/// The graceful shutdown runs its phases one after another (HTTP drain, in-flight DNS
/// lookups, the state writer, the outbox dispatcher), so `server.shutdown_timeout` must cover
/// their sum, or a slow shutdown is cut short and reported as failed.
fn check_shutdown_budget(config: &Config) -> Result<(), Problem> {
    let shutdown = config.engine_config().shutdown;
    let needed = crate::wiring::serve::HTTP_DRAIN_BUDGET
        .saturating_add(config.dns.lookup_deadline())
        .saturating_add(shutdown.writer)
        .saturating_add(shutdown.outbox);
    if config.server.shutdown_timeout >= needed {
        return Ok(());
    }
    Err((
        "server.shutdown_timeout_secs".to_owned(),
        format!(
            "must be at least {}s: the HTTP drain, one DNS lookup deadline \
             (dns.timeout_ms x dns.attempts), the state writer and the outbox dispatcher \
             stop one after another",
            needed.as_secs_f64().ceil()
        ),
    ))
}

/// Reads only `server.listen`, for `healthcheck`, which must work even when unrelated
/// settings (such as secrets mounted only into the server) are unavailable.
pub(crate) fn listen_address(sources: &Sources) -> Result<SocketAddr, ConfigError> {
    let figment = figment(sources)?;
    let listen = if figment.contains("server.listen") {
        figment
            .extract_inner::<String>("server.listen")
            .map_err(|error| {
                let mut problems = Vec::new();
                figment_problems(error, Some("server.listen"), &mut problems);
                ConfigError::from_problems(problems)
            })?
    } else {
        RawServer::default().listen
    };
    validate::parse_socket_addr(&listen)
        .map_err(|message| ConfigError::from_problems(vec![("server.listen".to_owned(), message)]))
}

/// Shorthand for a conversion failure at `path`.
fn at<T, E: fmt::Display>(path: &str, result: Result<T, E>) -> Result<T, Problem> {
    result.map_err(|error| (path.to_owned(), error.to_string()))
}

fn non_zero_u32(path: &str, value: u32) -> Result<NonZeroU32, Problem> {
    NonZeroU32::new(value).ok_or_else(|| (path.to_owned(), "must be positive".to_owned()))
}

fn non_zero_u8(path: &str, value: u8) -> Result<NonZeroU8, Problem> {
    NonZeroU8::new(value).ok_or_else(|| (path.to_owned(), "must be positive".to_owned()))
}

fn days(value: u32) -> Duration {
    Duration::from_hours(24) * value
}

/// Builds a keyring from validated `id -> base64` entries.
fn keyring<K>(
    path: &str,
    active: Option<String>,
    entries: BTreeMap<String, SecretString>,
    parse: impl Fn(&str, &str) -> Result<K, KeyringError>,
) -> Result<Keyring<K>, Problem> {
    let mut keys = BTreeMap::new();
    for (id, value) in entries {
        let key = at(path, parse(&id, value.expose()))?;
        keys.insert(at(path, KeyId::parse(&id))?, key);
    }
    let active = active.ok_or_else(|| (path.to_owned(), "no active key".to_owned()))?;
    at(path, Keyring::new(at(path, KeyId::parse(&active))?, keys))
}

/// Phase 3: the typed configuration.
fn convert(raw: RawConfig) -> Result<Config, Problem> {
    let RawConfig {
        server,
        database,
        dns,
        scan,
        notify,
        security,
        observability,
        retention,
        legacy,
    } = raw;
    Ok(Config {
        server: convert_server(&server)?,
        database: convert_database(database)?,
        dns: convert_dns(dns)?,
        scan: convert_scan(&scan)?,
        notify: convert_notify(notify)?,
        security: convert_security(security)?,
        observability: ObservabilitySettings {
            metrics_listen: at(
                "observability.metrics_listen",
                validate::parse_socket_addr(&observability.metrics_listen),
            )?,
            log_format: observability.log_format,
            log_level: observability.log_level,
        },
        retention: convert_retention(&retention),
        legacy: LegacySettings {
            enabled: legacy.enabled,
            api_key: legacy.api_key,
        },
    })
}

fn convert_server(server: &RawServer) -> Result<ServerConfig, Problem> {
    Ok(ServerConfig {
        listen: at("server.listen", validate::parse_socket_addr(&server.listen))?,
        request_timeout: Duration::from_secs(server.request_timeout_secs),
        body_limit_bytes: at(
            "server.body_limit_bytes",
            usize::try_from(server.body_limit_bytes),
        )?,
        import_body_limit_bytes: at(
            "server.import_body_limit_bytes",
            usize::try_from(server.import_body_limit_bytes),
        )?,
        shutdown_timeout: Duration::from_secs(server.shutdown_timeout_secs),
    })
}

fn convert_database(database: RawDatabase) -> Result<DatabaseConfig, Problem> {
    let url = database
        .url
        .unwrap_or_else(|| SecretString::new(DatabaseUrl::DEFAULT.to_owned()));
    Ok(DatabaseConfig {
        url: at("database.url", DatabaseUrl::parse(url))?,
        max_connections: non_zero_u32("database.max_connections", database.max_connections)?,
        backup_before_migrate: database.backup_before_migrate,
        migrate_on_start: database.migrate_on_start,
    })
}

fn convert_dns(dns: RawDns) -> Result<DnsSettings, Problem> {
    let resolvers = dns
        .resolvers
        .iter()
        .map(|resolver| {
            at(
                "dns.resolvers",
                validate::check_resolver(resolver, dns.allow_public_resolvers),
            )
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(DnsSettings {
        resolvers,
        allow_public_resolvers: dns.allow_public_resolvers,
        timeout: Duration::from_millis(dns.timeout_ms),
        attempts: non_zero_u8("dns.attempts", dns.attempts)?,
        cache_max_ttl: Duration::from_secs(dns.cache_max_ttl_secs.into()),
        cache_max_negative_ttl: Duration::from_secs(dns.cache_max_negative_ttl_secs.into()),
        spamhaus_dqs_key: dns.spamhaus_dqs_key,
    })
}

fn convert_scan(scan: &RawScan) -> Result<ScanSettings, Problem> {
    let max_concurrency = at(
        "scan.max_concurrency",
        usize::try_from(scan.max_concurrency),
    )?;
    let defaults = &scan.rbl_defaults;
    Ok(ScanSettings {
        schedule: at(
            "scan.cron",
            validate::parse_schedule(&scan.cron, &scan.timezone),
        )?,
        startup_scan: scan.startup_scan,
        catch_up: scan.catch_up,
        max_concurrency: NonZeroUsize::new(max_concurrency).ok_or_else(|| {
            (
                "scan.max_concurrency".to_owned(),
                "must be positive".to_owned(),
            )
        })?,
        recheck_delay: Duration::from_secs(scan.recheck_delay_secs),
        circuit_breaker_max_error_percent: scan.circuit_breaker_max_error_percent,
        mass_clear_max_share_percent: scan.mass_clear_max_share_percent,
        health_probe_interval: Duration::from_secs(scan.health_probe_interval_secs),
        cidr_limits: CidrLimits {
            min_v4_prefix: scan.min_ipv4_prefix_len,
            min_v6_prefix: scan.min_ipv6_prefix_len,
        },
        max_addresses: scan.max_addresses,
        rbl_defaults: RblDefaults {
            confirm_listed: non_zero_u8(
                "scan.rbl_defaults.confirm_listed",
                defaults.confirm_listed,
            )?,
            confirm_cleared: non_zero_u8(
                "scan.rbl_defaults.confirm_cleared",
                defaults.confirm_cleared,
            )?,
            max_qps: non_zero_u32("scan.rbl_defaults.max_qps", defaults.max_qps)?,
            max_concurrency: non_zero_u32(
                "scan.rbl_defaults.max_concurrency",
                defaults.max_concurrency,
            )?,
        },
    })
}

fn convert_email(email: RawEmail) -> Result<Option<EmailSettings>, Problem> {
    if !email.enabled {
        return Ok(None);
    }
    let credentials = match (email.username, email.password) {
        (Some(username), Some(password)) => Some(SmtpCredentials { username, password }),
        (None, None) => None,
        _ => {
            return Err((
                "notify.email".to_owned(),
                "set both `username` and `password` (or `password_file`), or neither".to_owned(),
            ));
        }
    };
    Ok(Some(EmailSettings {
        smtp_host: email
            .smtp_host
            .ok_or_else(|| ("notify.email.smtp_host".to_owned(), "required".to_owned()))?,
        smtp_port: email.smtp_port,
        tls: email.tls,
        credentials,
        from: email
            .from
            .ok_or_else(|| ("notify.email.from".to_owned(), "required".to_owned()))?,
    }))
}

fn convert_notify(notify: RawNotify) -> Result<NotifySettings, Problem> {
    Ok(NotifySettings {
        backoff: BackoffPolicy {
            cap: Duration::from_secs(notify.max_backoff_secs),
            max_attempts: notify.max_attempts,
            ..BackoffPolicy::default()
        },
        allowed_internal_hosts: notify.allowed_internal_hosts,
        email: convert_email(notify.email)?,
    })
}

fn convert_security(security: RawSecurity) -> Result<SecuritySettings, Problem> {
    Ok(SecuritySettings {
        peppers: keyring(
            "security.peppers",
            security.active_pepper,
            security.peppers,
            Pepper::from_base64,
        )?,
        encryption_keys: keyring(
            "security.encryption_keys",
            security.active_encryption_key,
            security.encryption_keys,
            EncryptionKey::from_base64,
        )?,
        trusted_proxies: security
            .trusted_proxies
            .iter()
            .map(|proxy| at("security.trusted_proxies", validate::parse_cidr(proxy)))
            .collect::<Result<_, _>>()?,
        client_ip_header: security.client_ip_header,
        allow_private_targets: security.allow_private_targets,
        rate_limit_per_ip_per_minute: non_zero_u32(
            "security.rate_limit_per_ip_per_minute",
            security.rate_limit_per_ip_per_minute,
        )?,
        rate_limit_per_key_per_minute: non_zero_u32(
            "security.rate_limit_per_key_per_minute",
            security.rate_limit_per_key_per_minute,
        )?,
        auth_failure_limit_per_minute: non_zero_u32(
            "security.auth_failure_limit_per_minute",
            security.auth_failure_limit_per_minute,
        )?,
        legacy_key_failure_limit_per_minute: non_zero_u32(
            "security.legacy_key_failure_limit_per_minute",
            security.legacy_key_failure_limit_per_minute,
        )?,
        rate_limit_ipv6_prefix_len: security.rate_limit_ipv6_prefix_len,
        rate_limit_max_tracked_clients: at(
            "security.rate_limit_max_tracked_clients",
            usize::try_from(security.rate_limit_max_tracked_clients)
                .ok()
                .and_then(NonZeroUsize::new)
                .ok_or("must be positive"),
        )?,
    })
}

fn convert_retention(retention: &RawRetention) -> RetentionPolicy {
    RetentionPolicy {
        events: days(retention.events_days),
        probes: days(retention.rbl_probes_days),
        scan_runs: days(retention.scan_runs_days),
        notifications: days(retention.notifications_days),
        delivery_attempts: days(retention.delivery_attempts_days),
        audit_log: days(retention.audit_log_days),
        orphaned_states: days(retention.orphaned_state_days),
    }
}
