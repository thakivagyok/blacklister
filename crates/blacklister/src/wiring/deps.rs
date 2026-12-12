//! [`ProdDeps`]: the one concrete dependency bundle of the binary, and how it is built from
//! the configuration.

use std::{net::IpAddr, num::NonZeroU32};

use blacklister_core::ports::{Deps, SystemClock};
use ipnet::IpNet;

use super::store::AnyStore;
use crate::{
    config::{Config, DnsSettings, EmailSettings, NotifySettings, SmtpTls},
    crypto::keyring::EncryptionKeyring,
    dns::{self, DnsConfigError, HickoryResolver},
    notify::{
        ChannelNotifier, NotifierBuildError, NotifyConfig,
        email::{self, SmtpAuth, SmtpConfig},
        http::{Allowlist, HttpConfig},
        secret::PlainSecret,
    },
};

/// The notifier of the binary: channel secrets are decrypted with the configured keyring.
pub(crate) type ProdNotifier = ChannelNotifier<EncryptionKeyring>;

/// The dependency bundle the engine and the API run on: the storage backend chosen at boot,
/// the hickory resolver, the channel notifier and the system clock.
#[derive(Debug)]
pub(crate) struct ProdDeps {
    store: AnyStore,
    resolver: HickoryResolver,
    notifier: ProdNotifier,
    clock: SystemClock,
}

/// Why [`ProdDeps`] could not be built.
#[derive(Debug, thiserror::Error)]
pub(crate) enum DepsError {
    /// The DNS settings are unusable.
    #[error(transparent)]
    Dns(#[from] DnsConfigError),
    /// The notifier could not be built (SMTP settings, HTTP client).
    #[error(transparent)]
    Notifier(#[from] NotifierBuildError),
}

impl ProdDeps {
    /// Assembles the bundle from already built parts.
    pub(crate) const fn new(
        store: AnyStore,
        resolver: HickoryResolver,
        notifier: ProdNotifier,
    ) -> Self {
        Self {
            store,
            resolver,
            notifier,
            clock: SystemClock,
        }
    }

    /// Builds resolver and notifier from `config` around an opened `store`.
    pub(crate) fn from_config(config: &Config, store: AnyStore) -> Result<Self, DepsError> {
        let resolver = HickoryResolver::new(&resolver_config(&config.dns))?;
        let notifier = ChannelNotifier::new(
            notify_config(&config.notify, &config.dns),
            config.security.encryption_keys.clone(),
        )?;
        Ok(Self::new(store, resolver, notifier))
    }
}

impl Deps for ProdDeps {
    type Store = AnyStore;
    type Resolver = HickoryResolver;
    type Notifier = ProdNotifier;
    type Clock = SystemClock;

    fn store(&self) -> &AnyStore {
        &self.store
    }

    fn resolver(&self) -> &HickoryResolver {
        &self.resolver
    }

    fn notifier(&self) -> &ProdNotifier {
        &self.notifier
    }

    fn clock(&self) -> &SystemClock {
        &self.clock
    }
}

/// The DNS adapter settings of `[dns]`.
pub(crate) fn resolver_config(dns: &DnsSettings) -> dns::DnsConfig {
    dns::DnsConfig {
        timeout: dns.timeout,
        attempts: NonZeroU32::from(dns.attempts),
        cache_max_ttl: dns.cache_max_ttl,
        cache_max_negative_ttl: dns.cache_max_negative_ttl,
        spamhaus_dqs_key: dns.spamhaus_dqs_key.clone(),
        ..dns::DnsConfig::new(dns.resolvers.iter().copied())
    }
}

/// The notifier settings of `[notify]`; webhook and Slack hosts are resolved through the
/// resolvers of `[dns]`.
fn notify_config(notify: &NotifySettings, dns: &DnsSettings) -> NotifyConfig {
    NotifyConfig {
        smtp: notify.email.as_ref().map(smtp_config),
        http: HttpConfig {
            dns: resolver_config(dns),
            allowlist: allowlist(&notify.allowed_internal_hosts),
            ..HttpConfig::default()
        },
    }
}

/// The SMTP relay of `[notify.email]`.
fn smtp_config(email: &EmailSettings) -> SmtpConfig {
    let tls = match email.tls {
        SmtpTls::Starttls => email::SmtpTls::StartTls,
        SmtpTls::Tls => email::SmtpTls::Tls,
        SmtpTls::None => email::SmtpTls::None,
    };
    SmtpConfig {
        port: Some(email.smtp_port),
        auth: email.credentials.as_ref().map(|credentials| SmtpAuth {
            username: credentials.username.clone(),
            password: PlainSecret::new(credentials.password.expose()),
        }),
        ..SmtpConfig::new(email.smtp_host.clone(), tls, email.from.clone())
    }
}

/// Splits `notify.allowed_internal_hosts` into networks (CIDRs and IP literals) and host
/// names.
fn allowlist(entries: &[String]) -> Allowlist {
    let mut allowlist = Allowlist::default();
    for entry in entries.iter().map(|entry| entry.trim()) {
        if let Ok(net) = entry.parse::<IpNet>() {
            allowlist.cidrs.push(net);
        } else if let Ok(ip) = entry.parse::<IpAddr>() {
            allowlist.cidrs.push(IpNet::from(ip));
        } else {
            allowlist.hosts.push(entry.to_owned());
        }
    }
    allowlist
}

#[cfg(test)]
mod tests {
    use std::{num::NonZeroU8, time::Duration};

    use super::*;

    #[test]
    fn allowlist_separates_networks_and_hosts() {
        let list = allowlist(&[
            "10.0.0.0/8".to_owned(),
            "127.0.0.1".to_owned(),
            " hooks.internal ".to_owned(),
        ]);
        assert_eq!(
            list.cidrs,
            vec![
                "10.0.0.0/8".parse::<IpNet>().unwrap(),
                "127.0.0.1/32".parse().unwrap()
            ]
        );
        assert_eq!(list.hosts, vec!["hooks.internal".to_owned()]);
    }

    #[test]
    fn resolver_config_follows_the_dns_section() {
        let settings = DnsSettings {
            resolvers: vec!["192.0.2.53:53".parse().unwrap()],
            allow_public_resolvers: false,
            timeout: Duration::from_millis(1500),
            attempts: NonZeroU8::new(3).unwrap(),
            cache_max_ttl: Duration::from_secs(60),
            cache_max_negative_ttl: Duration::from_secs(30),
            spamhaus_dqs_key: None,
        };
        let config = resolver_config(&settings);
        assert_eq!(config.nameservers, settings.resolvers);
        assert_eq!(config.timeout, Duration::from_millis(1500));
        assert_eq!(config.attempts.get(), 3);
        assert_eq!(config.cache_max_ttl, Duration::from_secs(60));
        assert_eq!(config.cache_max_negative_ttl, Duration::from_secs(30));
        assert!(config.tcp_fallback);

        // Webhook and Slack hosts are resolved through the same resolvers.
        let notify = NotifySettings {
            backoff: blacklister_core::domain::BackoffPolicy::default(),
            allowed_internal_hosts: Vec::new(),
            email: None,
        };
        assert_eq!(notify_config(&notify, &settings).http.dns, config);
    }
}
