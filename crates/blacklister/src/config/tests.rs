//! Loading tests. `figment::Jail` isolates the environment and the working directory of each
//! test (the process environment cannot be changed safely otherwise).

#![expect(
    clippy::result_large_err,
    reason = "`figment::Jail` closures must return `figment::Result`"
)]

use std::time::Duration;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use figment::Jail;

use super::*;

fn key(fill: u8) -> String {
    STANDARD.encode([fill; 32])
}

/// The smallest valid configuration: both keyrings, given inline.
fn keyrings() -> String {
    format!(
        "[security]\nactive_pepper = \"p1\"\nactive_encryption_key = \"k1\"\n\
         [security.peppers]\np1 = \"{}\"\n[security.encryption_keys]\nk1 = \"{}\"\n",
        key(1),
        key(2)
    )
}

fn sources(jail: &Jail, file: Option<&str>) -> Sources {
    Sources {
        file: file.map(|name| jail.directory().join(name)),
        log_format: None,
    }
}

fn problems(error: &ConfigError) -> Vec<(&str, &str)> {
    error
        .problems
        .iter()
        .map(|problem| (problem.path.as_str(), problem.message.as_str()))
        .collect()
}

fn has_problem(error: &ConfigError, path: &str, needle: &str) -> bool {
    error
        .problems
        .iter()
        .any(|problem| problem.path == path && problem.message.contains(needle))
}

#[test]
fn defaults_apply_to_a_file_with_only_keyrings() {
    Jail::expect_with(|jail| {
        jail.clear_env();
        jail.create_file("config.toml", &keyrings())?;
        let config = Config::load(&sources(jail, Some("config.toml"))).unwrap();

        assert_eq!(config.server.listen, "0.0.0.0:3000".parse().unwrap());
        assert_eq!(config.server.request_timeout, Duration::from_secs(30));
        assert_eq!(config.database.url.kind(), DatabaseKind::Sqlite);
        assert_eq!(config.database.url.expose(), DatabaseUrl::DEFAULT);
        assert_eq!(config.dns.resolvers, vec!["127.0.0.1:53".parse().unwrap()]);
        assert_eq!(config.dns.timeout, Duration::from_secs(3));
        assert_eq!(config.scan.schedule.expression(), "0 */4 * * *");
        assert_eq!(config.scan.cidr_limits, CidrLimits::default());
        assert!(config.notify.email.is_none());
        assert_eq!(config.security.peppers.active_id().as_str(), "p1");
        assert_eq!(config.security.encryption_keys.active_id().as_str(), "k1");
        assert_eq!(config.observability.log_format, LogFormat::Json);
        assert_eq!(
            config.security.client_ip_header,
            ClientIpHeader::XForwardedFor
        );
        assert_eq!(config.retention, RetentionPolicy::default());
        Ok(())
    });
}

#[test]
fn environment_overrides_the_file() {
    Jail::expect_with(|jail| {
        jail.clear_env();
        jail.create_file(
            "config.toml",
            &format!(
                "{}\n[dns]\ntimeout_ms = 1000\nresolvers = [\"10.0.0.53\"]\n\
                 [server]\nlisten = \"127.0.0.1:8080\"\n",
                keyrings()
            ),
        )?;
        jail.set_env("BLACKLISTER_DNS__TIMEOUT_MS", 2500);
        jail.set_env(
            "BLACKLISTER_DNS__RESOLVERS",
            "[\"10.0.0.1\", \"10.0.0.2:5353\"]",
        );
        jail.set_env("BLACKLISTER_SCAN__CRON", "*/5 * * * *");
        jail.set_env("BLACKLISTER_SCAN__TIMEZONE", "Europe/Budapest");
        // Command line options with the prefix are not configuration keys.
        jail.set_env("BLACKLISTER_CONFIG", "/elsewhere.toml");
        jail.set_env("BLACKLISTER_LOG_FORMAT", "pretty");
        // Nor is the image tag that deploy/compose.yaml reads, often exported in the shell.
        jail.set_env("BLACKLISTER_VERSION", "v2026.12.0");
        let config = Config::load(&sources(jail, Some("config.toml"))).unwrap();

        assert_eq!(config.dns.timeout, Duration::from_millis(2500));
        assert_eq!(
            config.dns.resolvers,
            vec![
                "10.0.0.1:53".parse().unwrap(),
                "10.0.0.2:5353".parse().unwrap()
            ]
        );
        assert_eq!(config.server.listen, "127.0.0.1:8080".parse().unwrap());
        assert_eq!(
            config.scan.schedule.to_string(),
            "*/5 * * * * (Europe/Budapest)"
        );
        Ok(())
    });
}

#[test]
fn the_client_ip_header_is_one_of_three() {
    Jail::expect_with(|jail| {
        jail.clear_env();
        jail.create_file(
            "config.toml",
            &keyrings().replacen(
                "[security]\n",
                "[security]\nclient_ip_header = \"forwarded\"\n",
                1,
            ),
        )?;
        let config = Config::load(&sources(jail, Some("config.toml"))).unwrap();
        assert_eq!(config.security.client_ip_header, ClientIpHeader::Forwarded);

        jail.set_env("BLACKLISTER_SECURITY__CLIENT_IP_HEADER", "x-real-ip");
        let config = Config::load(&sources(jail, Some("config.toml"))).unwrap();
        assert_eq!(config.security.client_ip_header, ClientIpHeader::XRealIp);

        jail.set_env("BLACKLISTER_SECURITY__CLIENT_IP_HEADER", "true-client-ip");
        let error = Config::load(&sources(jail, Some("config.toml"))).unwrap_err();
        assert!(
            has_problem(&error, "security.client_ip_header", "x-forwarded-for")
                || error.to_string().contains("x-forwarded-for"),
            "{error}"
        );
        Ok(())
    });
}

#[test]
fn environment_alone_is_enough() {
    Jail::expect_with(|jail| {
        jail.clear_env();
        jail.set_env("BLACKLISTER_SECURITY__ACTIVE_PEPPER", "p1");
        jail.set_env("BLACKLISTER_SECURITY__PEPPERS__P1", key(1));
        jail.set_env("BLACKLISTER_SECURITY__ACTIVE_ENCRYPTION_KEY", "k1");
        jail.set_env("BLACKLISTER_SECURITY__ENCRYPTION_KEYS__K1", key(2));
        jail.set_env("BLACKLISTER_DATABASE__URL", "postgres://u:p@db/blacklister");
        let mut sources = sources(jail, None);
        sources.log_format = Some(LogFormat::Pretty);
        let config = Config::load(&sources).unwrap();
        assert_eq!(config.database.url.kind(), DatabaseKind::Postgres);
        assert!(!format!("{:?}", config.database.url).contains("u:p"));
        assert_eq!(config.observability.log_format, LogFormat::Pretty);
        Ok(())
    });
}

#[test]
fn secrets_are_read_from_files() {
    Jail::expect_with(|jail| {
        jail.clear_env();
        jail.create_file("pepper", &format!("{}\n", key(1)))?;
        jail.create_file("encryption_key", &key(2))?;
        jail.create_file("old_key", &key(3))?;
        jail.create_file("smtp_password", "hunter2\n")?;
        jail.create_file("database_url", "postgres://blacklister:pw@db/blacklister\n")?;
        jail.create_file("dqs", "abcdefghij0123456789abcdef\n")?;
        jail.create_file(
            "config.toml",
            "[security]\nactive_pepper = \"p1\"\nactive_encryption_key = \"k2\"\n\
             [security.encryption_key_files]\nk1 = \"old_key\"\n\
             [notify.email]\nenabled = true\nsmtp_host = \"smtp.example.org\"\n\
             username = \"blacklister\"\nfrom = \"Blacklister <alerts@example.org>\"\n",
        )?;
        let dir = jail.directory().to_path_buf();
        let path = |name: &str| dir.join(name).display().to_string();
        jail.set_env("BLACKLISTER_SECURITY__PEPPER_FILES__P1", path("pepper"));
        jail.set_env(
            "BLACKLISTER_SECURITY__ENCRYPTION_KEY_FILES__K2",
            path("encryption_key"),
        );
        jail.set_env(
            "BLACKLISTER_NOTIFY__EMAIL__PASSWORD_FILE",
            path("smtp_password"),
        );
        jail.set_env("BLACKLISTER_DATABASE__URL_FILE", path("database_url"));
        jail.set_env("BLACKLISTER_DNS__SPAMHAUS_DQS_KEY_FILE", path("dqs"));

        let config = Config::load(&sources(jail, Some("config.toml"))).unwrap();
        assert_eq!(
            config.database.url.expose(),
            "postgres://blacklister:pw@db/blacklister"
        );
        assert!(!config.engine_config().outbox.paused.email);
        let email = config.notify.email.unwrap();
        let credentials = email.credentials.unwrap();
        assert_eq!(credentials.username, "blacklister");
        assert_eq!(credentials.password.expose(), "hunter2");
        assert_eq!(
            config.dns.spamhaus_dqs_key.unwrap().expose(),
            "abcdefghij0123456789abcdef"
        );
        let ids: Vec<&str> = config
            .security
            .encryption_keys
            .ids()
            .into_iter()
            .map(crate::crypto::keyring::KeyId::as_str)
            .collect();
        assert_eq!(ids, ["k1", "k2"]);
        assert_eq!(config.security.encryption_keys.active_id().as_str(), "k2");
        Ok(())
    });
}

#[test]
fn a_secret_and_its_file_variant_conflict() {
    Jail::expect_with(|jail| {
        jail.clear_env();
        jail.create_file("pw", "x")?;
        jail.create_file(
            "config.toml",
            &format!("{}\n[notify.email]\npassword = \"inline\"\n", keyrings()),
        )?;
        jail.set_env(
            "BLACKLISTER_NOTIFY__EMAIL__PASSWORD_FILE",
            jail.directory().join("pw").display(),
        );
        jail.set_env("BLACKLISTER_SECURITY__PEPPER_FILES__P1", "/does/not/exist");
        jail.set_env(
            "BLACKLISTER_SECURITY__ENCRYPTION_KEY_FILES__K9",
            "/does/not/exist",
        );
        let error = Config::load(&sources(jail, Some("config.toml"))).unwrap_err();
        assert!(
            has_problem(&error, "notify.email.password", "not both"),
            "{error}"
        );
        assert!(
            has_problem(&error, "security.peppers.p1", "both"),
            "{error}"
        );
        assert!(
            has_problem(&error, "security.encryption_key_files.k9", "cannot read"),
            "{error}"
        );
        Ok(())
    });
}

#[test]
fn unknown_keys_are_rejected_in_every_section_at_once() {
    Jail::expect_with(|jail| {
        jail.clear_env();
        jail.create_file(
            "config.toml",
            &format!(
                "{}\n[dns]\ntimeout = 3\n[scan]\ncorn = \"* * * * *\"\n[surprise]\nx = 1\n",
                keyrings()
            ),
        )?;
        jail.set_env("BLACKLISTER_SERVER__LISTEN_ADDR", "0.0.0.0:1");
        let error = Config::load(&sources(jail, Some("config.toml"))).unwrap_err();
        assert!(
            has_problem(&error, "surprise", "unknown section"),
            "{error}"
        );
        assert!(
            has_problem(&error, "dns.timeout", "unknown field"),
            "{error}"
        );
        assert!(has_problem(&error, "scan.corn", "unknown field"), "{error}");
        assert!(
            has_problem(
                &error,
                "server.listen_addr",
                "BLACKLISTER_SERVER__LISTEN_ADDR"
            ),
            "{error}"
        );
        assert!(has_problem(&error, "dns.timeout", "config.toml"), "{error}");
        Ok(())
    });
}

#[test]
fn type_errors_name_their_source() {
    Jail::expect_with(|jail| {
        jail.clear_env();
        jail.create_file("config.toml", &keyrings())?;
        jail.set_env("BLACKLISTER_DNS__ATTEMPTS", "many");
        let error = Config::load(&sources(jail, Some("config.toml"))).unwrap_err();
        assert_eq!(
            problems(&error),
            [(
                "dns.attempts",
                "invalid type: found string \"many\", expected u8 \
                 (from BLACKLISTER_DNS__ATTEMPTS)"
            )]
        );
        Ok(())
    });
}

#[test]
fn every_validation_problem_is_reported() {
    let mut report = String::new();
    Jail::expect_with(|jail| {
        jail.clear_env();
        jail.create_file(
            "config.toml",
            &format!(
                "[server]\nlisten = \"localhost\"\nrequest_timeout_secs = 0\n\
                 [database]\nurl = \"mysql://db/blacklister\"\nmax_connections = 0\n\
                 [dns]\nresolvers = [\"8.8.8.8\", \"10.0.0.53\", \"not-an-ip\"]\n\
                 [scan]\ncron = \"every hour\"\nmax_concurrency = 0\n\
                 mass_clear_max_share_percent = 101\nmin_ipv4_prefix_len = 8\n\
                 [scan.rbl_defaults]\nconfirm_cleared = 0\n\
                 [notify.email]\nenabled = true\nfrom = \"blacklister\"\nusername = \"u\"\n\
                 [security]\nactive_pepper = \"p2\"\ntrusted_proxies = [\"10.0.0.0/33\"]\n\
                 [security.peppers]\np1 = \"{}\"\n\
                 [security.encryption_keys]\n\"bad:id\" = \"{}\"\n\
                 [retention]\nevents_days = 0\n",
                STANDARD.encode([1_u8; 16]),
                key(2)
            ),
        )?;
        report = Config::load(&sources(jail, Some("config.toml")))
            .unwrap_err()
            .to_string();
        Ok(())
    });
    // Outside the jail, which changes the working directory insta relies on.
    insta::assert_snapshot!(report);
}

#[test]
fn missing_configuration_file_is_reported() {
    Jail::expect_with(|jail| {
        jail.clear_env();
        let error = Config::load(&sources(jail, Some("missing.toml"))).unwrap_err();
        assert!(error.to_string().contains("does not exist"), "{error}");
        Ok(())
    });
}

#[test]
fn public_resolvers_can_be_allowed_explicitly() {
    Jail::expect_with(|jail| {
        jail.clear_env();
        jail.create_file(
            "config.toml",
            &format!(
                "{}\n[dns]\nresolvers = [\"1.1.1.1\"]\nallow_public_resolvers = true\n",
                keyrings()
            ),
        )?;
        let config = Config::load(&sources(jail, Some("config.toml"))).unwrap();
        assert_eq!(config.dns.resolvers, vec!["1.1.1.1:53".parse().unwrap()]);
        Ok(())
    });
}

#[test]
fn numeric_secrets_from_the_environment_stay_text() {
    Jail::expect_with(|jail| {
        jail.clear_env();
        jail.create_file(
            "config.toml",
            &format!(
                "{}\n[notify.email]\nenabled = true\nsmtp_host = \"smtp.example.org\"\n\
                 username = \"blacklister\"\nfrom = \"Blacklister <alerts@example.org>\"\n",
                keyrings()
            ),
        )?;
        jail.set_env("BLACKLISTER_NOTIFY__EMAIL__PASSWORD", "0012345");
        let config = Config::load(&sources(jail, Some("config.toml"))).unwrap();
        // The environment provider parses numbers; leading zeros are lost, which is why
        // secrets belong in files. The value is still accepted as text.
        let credentials = config.notify.email.unwrap().credentials.unwrap();
        assert_eq!(credentials.password.expose(), "12345");
        Ok(())
    });
}

#[test]
fn engine_config_follows_the_settings() {
    Jail::expect_with(|jail| {
        jail.clear_env();
        jail.create_file(
            "config.toml",
            &format!(
                "{}\n[scan]\nmax_concurrency = 16\ncircuit_breaker_max_error_percent = 40\n\
                 mass_clear_max_share_percent = 25\nstartup_scan = false\n\
                 max_addresses = 5000\n\
                 [notify]\nmax_attempts = 5\nmax_backoff_secs = 3600\n\
                 [retention]\nevents_days = 10\n\
                 [dns]\ntimeout_ms = 1500\nattempts = 3\n",
                keyrings()
            ),
        )?;
        let config = Config::load(&sources(jail, Some("config.toml"))).unwrap();
        let engine = config.engine_config();
        assert!(engine.schedule.is_some());
        assert!(!engine.startup_scan);
        assert_eq!(engine.dns.max_concurrency, 16);
        // The overall lookup deadline (1500 ms × 3 attempts), not the per-attempt timeout.
        assert_eq!(engine.dns.timeout, Duration::from_millis(4500));
        assert_eq!(
            engine.dns.timeout,
            crate::wiring::deps::resolver_config(&config.dns).lookup_deadline()
        );
        assert_eq!(engine.circuit_breaker.max_error_percent, 40);
        assert_eq!(engine.mass_clear.max_share_percent, 25);
        assert_eq!(engine.max_scan_addresses, 5000);
        assert_eq!(engine.outbox.backoff.max_attempts, 5);
        assert_eq!(engine.outbox.backoff.cap, Duration::from_hours(1));
        assert_eq!(engine.retention.events, Duration::from_hours(240));
        // No `[notify.email]`: email notifications wait instead of failing.
        assert!(engine.outbox.paused.email);
        assert!(crate::wiring::api::api_config(&config).paused_kinds.email);
        Ok(())
    });
}

#[test]
fn healthcheck_reads_only_the_listen_address() {
    Jail::expect_with(|jail| {
        jail.clear_env();
        // No keyrings: the full configuration is invalid, the listen address is not.
        jail.create_file("config.toml", "[server]\nlisten = \"127.0.0.1:4000\"\n")?;
        let sources = sources(jail, Some("config.toml"));
        assert!(Config::load(&sources).is_err());
        assert_eq!(
            listen_address(&sources).unwrap(),
            "127.0.0.1:4000".parse().unwrap()
        );
        jail.set_env("BLACKLISTER_SERVER__LISTEN", "nonsense");
        assert!(listen_address(&sources).is_err());
        Ok(())
    });
}

#[test]
fn the_example_configuration_is_valid() {
    Jail::expect_with(|jail| {
        jail.clear_env();
        let example = include_str!("../../../../deploy/config.example.toml");
        jail.create_file("config.toml", example)?;
        jail.create_file("pepper", &key(1))?;
        jail.create_file("encryption_key", &key(2))?;
        // The example points at Docker secrets; redirect them into the jail.
        jail.set_env(
            "BLACKLISTER_SECURITY__PEPPER_FILES__P1",
            jail.directory().join("pepper").display(),
        );
        jail.set_env(
            "BLACKLISTER_SECURITY__ENCRYPTION_KEY_FILES__K1",
            jail.directory().join("encryption_key").display(),
        );
        let config = Config::load(&sources(jail, Some("config.toml")));
        assert!(config.is_ok(), "{}", config.unwrap_err());
        Ok(())
    });
}

#[test]
fn unknown_time_zone_is_reported_once() {
    Jail::expect_with(|jail| {
        jail.clear_env();
        jail.create_file(
            "config.toml",
            &format!("{}\n[scan]\ntimezone = \"Mars/Olympus\"\n", keyrings()),
        )?;
        let error = Config::load(&sources(jail, Some("config.toml"))).unwrap_err();
        assert_eq!(problems(&error).len(), 1, "{error}");
        assert!(
            has_problem(&error, "scan.timezone", "unknown time zone"),
            "{error}"
        );
        Ok(())
    });
}

#[test]
fn the_shutdown_timeout_covers_every_shutdown_phase() {
    Jail::expect_with(|jail| {
        jail.clear_env();
        // 5 s HTTP drain + 3 x 4 s DNS + 10 s writer + 5 s outbox + 2 s lease release
        // + 1 s closing = 35 s.
        let file = format!(
            "{}[server]\nshutdown_timeout_secs = 30\n[dns]\ntimeout_ms = 4000\nattempts = 3\n",
            keyrings()
        );
        jail.create_file("config.toml", &file)?;
        let error = Config::load(&sources(jail, Some("config.toml"))).unwrap_err();
        assert!(
            has_problem(&error, "server.shutdown_timeout_secs", "at least 35s"),
            "{error}"
        );

        jail.create_file("config.toml", &file.replace("= 30", "= 35"))?;
        Config::load(&sources(jail, Some("config.toml"))).unwrap();
        Ok(())
    });
}
