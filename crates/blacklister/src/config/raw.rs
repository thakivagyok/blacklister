//! The configuration as written: serde structures mirroring the TOML file and the
//! `BLACKLISTER_*` environment variables, with garde rules.
//!
//! Every section rejects unknown keys and has a default for every key, so an empty file is a
//! complete configuration except for the keyrings. Secrets are [`SecretString`]s with a
//! `*_file` sibling; [`RawConfig::resolve_secrets`] folds the files in before validation so
//! that the rules see one value per secret. Secret settings never have a default: a default
//! would count as "set" and conflict with the `*_file` variant.

use std::{collections::BTreeMap, path::PathBuf};

use blacklister_core::domain::{
    DEFAULT_CONFIRM_CLEARED, DEFAULT_CONFIRM_LISTED, DEFAULT_MAX_CONCURRENCY, DEFAULT_MAX_QPS,
};
use garde::Validate;
use serde::Deserialize;

use super::{
    secret::{SecretString, resolve_secret},
    validate,
};

/// A problem found while loading: the dotted key path and a message.
pub(super) type Problem = (String, String);

/// The whole file. Sections are extracted one by one (see `load`), so this type only exists
/// to run the garde rules across sections.
#[derive(Debug, Default, Validate)]
pub(super) struct RawConfig {
    #[garde(dive)]
    pub(super) server: RawServer,
    #[garde(dive)]
    pub(super) database: RawDatabase,
    #[garde(dive)]
    pub(super) dns: RawDns,
    #[garde(dive)]
    pub(super) scan: RawScan,
    #[garde(dive)]
    pub(super) notify: RawNotify,
    #[garde(dive)]
    pub(super) security: RawSecurity,
    #[garde(dive)]
    pub(super) observability: RawObservability,
    #[garde(dive)]
    pub(super) retention: RawRetention,
    #[garde(dive)]
    pub(super) legacy: RawLegacy,
}

/// Names of the top-level sections, in file order.
pub(super) const SECTIONS: [&str; 9] = [
    "server",
    "database",
    "dns",
    "scan",
    "notify",
    "security",
    "observability",
    "retention",
    "legacy",
];

impl RawConfig {
    /// Replaces every `*_file` setting by the content of the file, so validation sees one
    /// value per secret. Problems (both variants set, unreadable file) are appended.
    pub(super) fn resolve_secrets(&mut self, problems: &mut Vec<Problem>) {
        self.database.url = resolve_secret(
            "database.url",
            self.database.url.take(),
            self.database.url_file.take().as_deref(),
            problems,
        );
        self.dns.spamhaus_dqs_key = resolve_secret(
            "dns.spamhaus_dqs_key",
            self.dns.spamhaus_dqs_key.take(),
            self.dns.spamhaus_dqs_key_file.take().as_deref(),
            problems,
        );
        self.notify.email.password = resolve_secret(
            "notify.email.password",
            self.notify.email.password.take(),
            self.notify.email.password_file.take().as_deref(),
            problems,
        );
        self.legacy.api_key = resolve_secret(
            "legacy.api_key",
            self.legacy.api_key.take(),
            self.legacy.api_key_file.take().as_deref(),
            problems,
        );
        merge_key_files(
            "security.peppers",
            "security.pepper_files",
            &mut self.security.peppers,
            std::mem::take(&mut self.security.pepper_files),
            problems,
        );
        merge_key_files(
            "security.encryption_keys",
            "security.encryption_key_files",
            &mut self.security.encryption_keys,
            std::mem::take(&mut self.security.encryption_key_files),
            problems,
        );
    }
}

/// Moves `<id> = <file>` entries into the `<id> = <value>` map of a keyring.
fn merge_key_files(
    path: &str,
    files_path: &str,
    values: &mut BTreeMap<String, SecretString>,
    files: BTreeMap<String, PathBuf>,
    problems: &mut Vec<Problem>,
) {
    for (id, file) in files {
        if values.contains_key(&id) {
            problems.push((
                format!("{path}.{id}"),
                format!("key `{id}` is set in both `{path}` and `{files_path}`"),
            ));
            continue;
        }
        match SecretString::from_file(&file) {
            Ok(secret) => {
                values.insert(id, secret);
            }
            Err(message) => problems.push((format!("{files_path}.{id}"), message)),
        }
    }
}

/// `[server]`.
#[derive(Debug, Deserialize, Validate)]
#[serde(default, deny_unknown_fields)]
pub(super) struct RawServer {
    /// Address of the API.
    #[garde(custom(validate::socket_addr))]
    pub(super) listen: String,
    #[garde(range(min = 1, max = 3600))]
    pub(super) request_timeout_secs: u64,
    #[garde(range(min = 1024))]
    pub(super) body_limit_bytes: u64,
    #[garde(range(min = 1024))]
    pub(super) import_body_limit_bytes: u64,
    #[garde(range(min = 1, max = 3600))]
    pub(super) shutdown_timeout_secs: u64,
}

impl Default for RawServer {
    fn default() -> Self {
        Self {
            listen: "0.0.0.0:3000".to_owned(),
            request_timeout_secs: 30,
            body_limit_bytes: 1_048_576,
            import_body_limit_bytes: 10_485_760,
            shutdown_timeout_secs: 25,
        }
    }
}

/// `[database]`.
#[derive(Debug, Deserialize, Validate)]
#[serde(default, deny_unknown_fields)]
pub(super) struct RawDatabase {
    /// `None` after secret resolution means "use the default SQLite file".
    #[garde(custom(validate::database_url))]
    pub(super) url: Option<SecretString>,
    #[garde(skip)]
    pub(super) url_file: Option<PathBuf>,
    #[garde(range(min = 1, max = 1000))]
    pub(super) max_connections: u32,
    #[garde(skip)]
    pub(super) backup_before_migrate: bool,
    #[garde(skip)]
    pub(super) migrate_on_start: bool,
}

impl Default for RawDatabase {
    fn default() -> Self {
        Self {
            url: None,
            url_file: None,
            max_connections: 10,
            backup_before_migrate: true,
            migrate_on_start: true,
        }
    }
}

/// `[dns]`.
#[derive(Debug, Deserialize, Validate)]
#[serde(default, deny_unknown_fields)]
pub(super) struct RawDns {
    #[garde(
        length(min = 1, max = 8),
        inner(custom(validate::resolver(self.allow_public_resolvers)))
    )]
    pub(super) resolvers: Vec<String>,
    #[garde(skip)]
    pub(super) allow_public_resolvers: bool,
    #[garde(range(min = 100, max = 60_000))]
    pub(super) timeout_ms: u64,
    #[garde(range(min = 1, max = 10))]
    pub(super) attempts: u8,
    #[garde(range(max = 86_400))]
    pub(super) cache_max_ttl_secs: u32,
    #[garde(range(max = 86_400))]
    pub(super) cache_max_negative_ttl_secs: u32,
    #[garde(custom(validate::dqs_key))]
    pub(super) spamhaus_dqs_key: Option<SecretString>,
    #[garde(skip)]
    pub(super) spamhaus_dqs_key_file: Option<PathBuf>,
}

impl Default for RawDns {
    fn default() -> Self {
        Self {
            resolvers: vec!["127.0.0.1".to_owned()],
            allow_public_resolvers: false,
            timeout_ms: 3000,
            attempts: 2,
            cache_max_ttl_secs: 60,
            cache_max_negative_ttl_secs: 30,
            spamhaus_dqs_key: None,
            spamhaus_dqs_key_file: None,
        }
    }
}

/// `[scan]`.
#[derive(Debug, Deserialize, Validate)]
#[serde(default, deny_unknown_fields)]
pub(super) struct RawScan {
    #[garde(custom(validate::schedule(&self.timezone)))]
    pub(super) cron: String,
    #[garde(custom(validate::time_zone))]
    pub(super) timezone: String,
    #[garde(skip)]
    pub(super) startup_scan: bool,
    #[garde(skip)]
    pub(super) catch_up: bool,
    #[garde(range(min = 1, max = 4096))]
    pub(super) max_concurrency: u32,
    #[garde(range(min = 1, max = 86_400))]
    pub(super) recheck_delay_secs: u64,
    #[garde(range(min = 1, max = 100))]
    pub(super) circuit_breaker_max_error_percent: u8,
    #[garde(range(min = 1, max = 100))]
    pub(super) mass_clear_max_share_percent: u8,
    #[garde(range(min = 10, max = 86_400))]
    pub(super) health_probe_interval_secs: u64,
    #[garde(range(min = 16, max = 32))]
    pub(super) min_ipv4_prefix_len: u8,
    #[garde(range(min = 96, max = 128))]
    pub(super) min_ipv6_prefix_len: u8,
    #[garde(range(min = 1, max = 1_000_000_000))]
    pub(super) max_addresses: u64,
    #[garde(dive)]
    pub(super) rbl_defaults: RawRblDefaults,
}

impl Default for RawScan {
    fn default() -> Self {
        Self {
            cron: "0 */4 * * *".to_owned(),
            timezone: "UTC".to_owned(),
            startup_scan: true,
            catch_up: true,
            max_concurrency: 64,
            recheck_delay_secs: 60,
            circuit_breaker_max_error_percent: 50,
            mass_clear_max_share_percent: 20,
            health_probe_interval_secs: 600,
            min_ipv4_prefix_len: 20,
            min_ipv6_prefix_len: 120,
            max_addresses: 1_000_000,
            rbl_defaults: RawRblDefaults::default(),
        }
    }
}

/// `[scan.rbl_defaults]`: values for RBLs created without them.
#[derive(Debug, Deserialize, Validate)]
#[serde(default, deny_unknown_fields)]
pub(super) struct RawRblDefaults {
    #[garde(range(min = 1, max = 10))]
    pub(super) confirm_listed: u8,
    #[garde(range(min = 1, max = 10))]
    pub(super) confirm_cleared: u8,
    #[garde(range(min = 1, max = 10_000))]
    pub(super) max_qps: u32,
    #[garde(range(min = 1, max = 1024))]
    pub(super) max_concurrency: u32,
}

impl Default for RawRblDefaults {
    fn default() -> Self {
        Self {
            confirm_listed: DEFAULT_CONFIRM_LISTED.get(),
            confirm_cleared: DEFAULT_CONFIRM_CLEARED.get(),
            max_qps: DEFAULT_MAX_QPS.get(),
            max_concurrency: DEFAULT_MAX_CONCURRENCY.get(),
        }
    }
}

/// `[notify]`.
#[derive(Debug, Deserialize, Validate)]
#[serde(default, deny_unknown_fields)]
pub(super) struct RawNotify {
    #[garde(range(min = 1, max = 100))]
    pub(super) max_attempts: u32,
    #[garde(range(min = 60, max = 604_800))]
    pub(super) max_backoff_secs: u64,
    #[garde(inner(custom(validate::hostname)))]
    pub(super) allowed_internal_hosts: Vec<String>,
    #[garde(dive)]
    pub(super) email: RawEmail,
}

impl Default for RawNotify {
    fn default() -> Self {
        Self {
            max_attempts: 12,
            max_backoff_secs: 21_600,
            allowed_internal_hosts: Vec::new(),
            email: RawEmail::default(),
        }
    }
}

/// Transport security of the SMTP connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum SmtpTls {
    /// Plain connection upgraded with `STARTTLS` (port 587).
    #[default]
    Starttls,
    /// Implicit TLS (port 465).
    Tls,
    /// No encryption; for local test servers only.
    None,
}

/// `[notify.email]`. Only validated when enabled.
#[derive(Debug, Deserialize, Validate)]
#[serde(default, deny_unknown_fields)]
pub(super) struct RawEmail {
    #[garde(skip)]
    pub(super) enabled: bool,
    #[garde(custom(validate::required_hostname(self.enabled)))]
    pub(super) smtp_host: Option<String>,
    #[garde(range(min = 1))]
    pub(super) smtp_port: u16,
    #[garde(skip)]
    pub(super) tls: SmtpTls,
    #[garde(custom(validate::credentials(self.enabled, self.password.is_some())))]
    pub(super) username: Option<String>,
    #[garde(skip)]
    pub(super) password: Option<SecretString>,
    #[garde(skip)]
    pub(super) password_file: Option<PathBuf>,
    #[garde(custom(validate::sender(self.enabled)))]
    pub(super) from: Option<String>,
}

impl Default for RawEmail {
    fn default() -> Self {
        Self {
            enabled: false,
            smtp_host: None,
            smtp_port: 587,
            tls: SmtpTls::Starttls,
            username: None,
            password: None,
            password_file: None,
            from: None,
        }
    }
}

/// The forwarding header that trusted proxies put the client address in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum ClientIpHeader {
    /// `X-Forwarded-For`, walked right to left.
    #[default]
    XForwardedFor,
    /// `Forwarded` (RFC 7239), walked right to left.
    Forwarded,
    /// `X-Real-IP`, a single address set by the proxy.
    XRealIp,
}

/// `[security]`.
#[derive(Debug, Deserialize, Validate)]
#[serde(default, deny_unknown_fields)]
pub(super) struct RawSecurity {
    #[garde(custom(validate::keyring_active(&self.peppers)))]
    pub(super) active_pepper: Option<String>,
    #[garde(custom(validate::keyring_entries(validate::KeyKind::Pepper)))]
    pub(super) peppers: BTreeMap<String, SecretString>,
    #[garde(skip)]
    pub(super) pepper_files: BTreeMap<String, PathBuf>,
    #[garde(custom(validate::keyring_active(&self.encryption_keys)))]
    pub(super) active_encryption_key: Option<String>,
    #[garde(custom(validate::keyring_entries(validate::KeyKind::Encryption)))]
    pub(super) encryption_keys: BTreeMap<String, SecretString>,
    #[garde(skip)]
    pub(super) encryption_key_files: BTreeMap<String, PathBuf>,
    #[garde(inner(custom(validate::cidr)))]
    pub(super) trusted_proxies: Vec<String>,
    #[garde(skip)]
    pub(super) client_ip_header: ClientIpHeader,
    #[garde(skip)]
    pub(super) allow_private_targets: bool,
    #[garde(range(min = 1))]
    pub(super) rate_limit_per_ip_per_minute: u32,
    #[garde(range(min = 1))]
    pub(super) rate_limit_per_key_per_minute: u32,
    #[garde(range(min = 1))]
    pub(super) auth_failure_limit_per_minute: u32,
    #[garde(range(min = 1))]
    pub(super) legacy_key_failure_limit_per_minute: u32,
    #[garde(range(min = 32, max = 128))]
    pub(super) rate_limit_ipv6_prefix_len: u8,
    #[garde(range(min = 1000, max = 10_000_000))]
    pub(super) rate_limit_max_tracked_clients: u32,
}

impl Default for RawSecurity {
    fn default() -> Self {
        Self {
            active_pepper: None,
            peppers: BTreeMap::new(),
            pepper_files: BTreeMap::new(),
            active_encryption_key: None,
            encryption_keys: BTreeMap::new(),
            encryption_key_files: BTreeMap::new(),
            trusted_proxies: Vec::new(),
            client_ip_header: ClientIpHeader::XForwardedFor,
            allow_private_targets: false,
            rate_limit_per_ip_per_minute: 600,
            rate_limit_per_key_per_minute: 1200,
            auth_failure_limit_per_minute: 10,
            legacy_key_failure_limit_per_minute: 30,
            rate_limit_ipv6_prefix_len: 64,
            rate_limit_max_tracked_clients: 100_000,
        }
    }
}

/// Log output format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "snake_case")]
pub(crate) enum LogFormat {
    /// One JSON object per line (production).
    #[default]
    Json,
    /// Human-readable, colored when attached to a terminal.
    Pretty,
}

/// `[observability]`.
#[derive(Debug, Deserialize, Validate)]
#[serde(default, deny_unknown_fields)]
pub(super) struct RawObservability {
    #[garde(custom(validate::socket_addr))]
    pub(super) metrics_listen: String,
    #[garde(skip)]
    pub(super) log_format: LogFormat,
    #[garde(length(min = 1, max = 1024))]
    pub(super) log_level: String,
}

impl Default for RawObservability {
    fn default() -> Self {
        Self {
            metrics_listen: "127.0.0.1:9090".to_owned(),
            log_format: LogFormat::Json,
            log_level: "info,blacklister=info,sqlx=warn".to_owned(),
        }
    }
}

/// `[retention]`, in days.
#[derive(Debug, Deserialize, Validate)]
#[expect(
    clippy::struct_field_names,
    reason = "the field names are the TOML keys"
)]
#[serde(default, deny_unknown_fields)]
pub(super) struct RawRetention {
    #[garde(range(min = 1, max = 3650))]
    pub(super) events_days: u32,
    #[garde(range(min = 1, max = 3650))]
    pub(super) audit_log_days: u32,
    #[garde(range(min = 1, max = 3650))]
    pub(super) scan_runs_days: u32,
    #[garde(range(min = 1, max = 3650))]
    pub(super) notifications_days: u32,
    #[garde(range(min = 1, max = 3650))]
    pub(super) delivery_attempts_days: u32,
    #[garde(range(min = 1, max = 3650))]
    pub(super) rbl_probes_days: u32,
    #[garde(range(min = 1, max = 3650))]
    pub(super) orphaned_state_days: u32,
}

impl Default for RawRetention {
    fn default() -> Self {
        Self {
            events_days: 400,
            audit_log_days: 400,
            scan_runs_days: 90,
            notifications_days: 90,
            delivery_attempts_days: 30,
            rbl_probes_days: 7,
            orphaned_state_days: 30,
        }
    }
}

/// `[legacy]`: compatibility with the `NestJS` version for one release.
#[derive(Debug, Default, Deserialize, Validate)]
#[serde(default, deny_unknown_fields)]
pub(super) struct RawLegacy {
    #[garde(skip)]
    pub(super) enabled: bool,
    #[garde(custom(validate::legacy_api_key))]
    pub(super) api_key: Option<SecretString>,
    #[garde(skip)]
    pub(super) api_key_file: Option<PathBuf>,
}
