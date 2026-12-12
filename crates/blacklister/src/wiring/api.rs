//! How the HTTP API is configured from [`Config`]: its non-secret settings
//! ([`ApiConfig`]), its secrets ([`ApiSecrets`]) and the sealer of channel secrets.

use std::{num::NonZeroU32, sync::Arc, time::Duration};

use crate::{
    api::{
        client_ip,
        ratelimit::{RateLimitConfig, RateQuota},
        secrets::SecretSealer,
        state::{ApiConfig, ApiSecrets, LegacyConfig, RblDefaults},
    },
    config::{ClientIpHeader, Config},
};

/// The API settings of `[server]`, `[security]`, `[scan]` and `[legacy]`. Settings the
/// configuration file does not expose (SSE intervals, lease grace, maintenance interval,
/// legacy sunset dates) keep the API defaults.
pub(crate) fn api_config(config: &Config) -> ApiConfig {
    let security = &config.security;
    let per_minute = |limit: NonZeroU32| RateQuota::new(limit, Duration::from_mins(1));
    let rbl = &config.scan.rbl_defaults;
    ApiConfig {
        trusted_proxies: security.trusted_proxies.clone(),
        client_ip_header: match security.client_ip_header {
            ClientIpHeader::XForwardedFor => client_ip::ClientIpHeader::XForwardedFor,
            ClientIpHeader::Forwarded => client_ip::ClientIpHeader::Forwarded,
            ClientIpHeader::XRealIp => client_ip::ClientIpHeader::XRealIp,
        },
        rate_limits: RateLimitConfig {
            per_ip: per_minute(security.rate_limit_per_ip_per_minute),
            auth_failures: per_minute(security.auth_failure_limit_per_minute),
            per_key: per_minute(security.rate_limit_per_key_per_minute),
            legacy_failures: per_minute(security.legacy_key_failure_limit_per_minute),
            ipv6_prefix_len: security.rate_limit_ipv6_prefix_len,
            max_tracked: security.rate_limit_max_tracked_clients,
        },
        request_timeout: config.server.request_timeout,
        body_limit: config.server.body_limit_bytes,
        import_body_limit: config.server.import_body_limit_bytes,
        allow_private_targets: security.allow_private_targets,
        cidr_limits: config.scan.cidr_limits,
        rbl_defaults: RblDefaults {
            confirm_listed: rbl.confirm_listed,
            confirm_cleared: rbl.confirm_cleared,
            max_qps: rbl.max_qps,
            max_concurrency: rbl.max_concurrency,
        },
        legacy: LegacyConfig {
            enabled: config.legacy.enabled,
            ..LegacyConfig::default()
        },
        ..ApiConfig::default()
    }
}

/// The API key peppers, and the raw legacy key while the legacy compatibility is enabled.
pub(crate) fn api_secrets(config: &Config) -> ApiSecrets {
    let legacy_key = config
        .legacy
        .api_key
        .as_ref()
        .filter(|_| config.legacy.enabled)
        .map(|key| key.expose().as_bytes().to_vec());
    ApiSecrets {
        peppers: config.security.peppers.clone(),
        legacy_key,
    }
}

/// Channel secrets are sealed with the `security.encryption_keys` keyring.
pub(crate) fn api_sealer(config: &Config) -> Arc<dyn SecretSealer> {
    Arc::new(config.security.encryption_keys.clone())
}

#[cfg(test)]
mod tests {
    use blacklister_core::domain::ChannelId;

    use super::*;
    use crate::config::SecretString;

    fn config() -> Config {
        let toml = crate::wiring::tests::keyrings_toml();
        crate::wiring::tests::load_config(&toml)
    }

    #[test]
    fn settings_come_from_the_configuration() {
        let mut config = config();
        config.security.rate_limit_per_ip_per_minute = NonZeroU32::new(7).unwrap();
        config.security.allow_private_targets = true;
        config.security.client_ip_header = ClientIpHeader::XRealIp;
        config.security.rate_limit_ipv6_prefix_len = 56;
        config.server.body_limit_bytes = 1234;
        config.scan.rbl_defaults.max_qps = NonZeroU32::new(3).unwrap();
        config.legacy.enabled = false;

        let api = api_config(&config);
        assert_eq!(
            api.rate_limits.per_ip,
            RateQuota::new(NonZeroU32::new(7).unwrap(), Duration::from_mins(1))
        );
        assert!(api.allow_private_targets);
        assert_eq!(api.client_ip_header, client_ip::ClientIpHeader::XRealIp);
        assert_eq!(api.rate_limits.ipv6_prefix_len, 56);
        assert_eq!(
            api.rate_limits.legacy_failures,
            RateQuota::new(NonZeroU32::new(30).unwrap(), Duration::from_mins(1))
        );
        assert_eq!(api.rate_limits.max_tracked.get(), 100_000);
        assert_eq!(api.body_limit, 1234);
        assert_eq!(api.rbl_defaults.max_qps.get(), 3);
        assert!(!api.legacy.enabled);
        assert_eq!(api.sse_keep_alive, ApiConfig::default().sse_keep_alive);
    }

    #[test]
    fn the_legacy_key_is_only_used_while_legacy_is_enabled() {
        let mut config = config();
        config.legacy.api_key = Some(SecretString::new("old-key".to_owned()));
        config.legacy.enabled = true;
        assert_eq!(
            api_secrets(&config).legacy_key.as_deref(),
            Some(b"old-key".as_slice())
        );
        config.legacy.enabled = false;
        assert_eq!(api_secrets(&config).legacy_key, None);
    }

    #[test]
    fn the_sealer_uses_the_encryption_keyring() {
        let config = config();
        let sealer = api_sealer(&config);
        let channel = ChannelId::generate();
        let envelope = sealer.seal(channel, b"secret").unwrap();
        let plaintext = config
            .security
            .encryption_keys
            .decrypt(channel, &envelope)
            .unwrap();
        assert_eq!(plaintext.as_slice(), b"secret");
    }
}
