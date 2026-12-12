//! Tests of the assembled process: the server lifecycle and the scan-to-webhook path.

use std::num::NonZeroU32;
#[cfg(feature = "sqlite")]
use std::{future::Future, time::Duration};

#[cfg(feature = "sqlite")]
use tokio::time::Instant;

#[cfg(feature = "sqlite")]
use crate::config::{Config, Sources};
use crate::config::{DatabaseConfig, DatabaseUrl, SecretString};

#[cfg(all(feature = "sqlite", feature = "test-dns"))]
mod end_to_end;
#[cfg(feature = "sqlite")]
mod shutdown;

#[cfg(feature = "sqlite")]
/// Loads a configuration from `toml` in an isolated environment (no `BLACKLISTER_*`
/// variables of the test process leak in).
#[expect(
    clippy::result_large_err,
    reason = "`figment::Jail` closures must return `figment::Result`"
)]
fn load_config(toml: &str) -> Config {
    let mut config = None;
    figment::Jail::expect_with(|jail| {
        jail.clear_env();
        jail.create_file("config.toml", toml)?;
        let sources = Sources {
            file: Some(jail.directory().join("config.toml")),
            log_format: None,
        };
        config = Some(Config::load(&sources).unwrap());
        Ok(())
    });
    config.unwrap()
}

#[cfg(feature = "sqlite")]
/// The `[security]` section with one pepper and one encryption key.
fn keyrings_toml() -> String {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    format!(
        "[security]\nactive_pepper = \"p1\"\nactive_encryption_key = \"k1\"\n\
         [security.peppers]\np1 = \"{}\"\n[security.encryption_keys]\nk1 = \"{}\"\n",
        STANDARD.encode([1_u8; 32]),
        STANDARD.encode([2_u8; 32])
    )
}

#[cfg(feature = "sqlite")]
/// Polls `condition` every 50 ms until it holds; panics after `limit`.
async fn wait_until<F, Fut>(what: &str, limit: Duration, mut condition: F)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    let deadline = Instant::now() + limit;
    while !condition().await {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// A database configuration for `url` with backups before migrations.
pub(super) fn database_config(url: &str) -> DatabaseConfig {
    DatabaseConfig {
        url: DatabaseUrl::parse(SecretString::new(url.to_owned())).unwrap(),
        max_connections: NonZeroU32::new(4).unwrap(),
        backup_before_migrate: true,
        migrate_on_start: true,
    }
}
