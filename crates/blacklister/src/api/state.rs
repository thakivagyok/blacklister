//! Shared state of the HTTP API.

use std::{
    collections::HashMap,
    fmt,
    num::{NonZeroU8, NonZeroU32},
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, Instant},
};

use blacklister_core::{
    domain::{
        ApiKeyId, CidrLimits, DEFAULT_CONFIRM_CLEARED, DEFAULT_CONFIRM_LISTED,
        DEFAULT_MAX_CONCURRENCY, DEFAULT_MAX_QPS, RblDefinition,
    },
    engine::EngineHandle,
    ports::{Clock, Deps},
    storage::KeyRepo,
};
use ipnet::IpNet;
use jiff::Timestamp;
use tokio_util::sync::CancellationToken;

use super::{
    client_ip::{ClientIpHeader, TrustedProxies},
    error::ApiError,
    ratelimit::{RateLimitConfig, RateLimiters},
    secrets::SecretSealer,
};
use crate::crypto::keyring::PepperRing;

/// Default request body limit.
pub(crate) const DEFAULT_BODY_LIMIT: usize = 1024 * 1024;
/// Body limit of `POST /targets/import`.
pub(crate) const DEFAULT_IMPORT_BODY_LIMIT: usize = 10 * 1024 * 1024;

/// The legacy endpoints: whether they are served, and their deprecation and sunset
/// (`Deprecation` / `Sunset` headers).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LegacyConfig {
    /// Serve `GET /api/v1/check` and `GET /` and accept raw legacy keys.
    pub(crate) enabled: bool,
    /// When the legacy endpoints were deprecated (RFC 9745).
    pub(crate) deprecated_at: Timestamp,
    /// When they will be removed (RFC 8594).
    pub(crate) sunset_at: Timestamp,
}

impl Default for LegacyConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            deprecated_at: Timestamp::constant(1_798_761_600, 0), // 2027-01-01T00:00:00Z
            sunset_at: Timestamp::constant(1_814_400_000, 0),     // 2027-07-01T00:00:00Z
        }
    }
}

/// Limits of RBLs created through the API without explicit values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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

impl RblDefaults {
    /// Writes these limits into `definition`.
    pub(crate) const fn apply(self, definition: &mut RblDefinition) {
        definition.confirm_listed = self.confirm_listed;
        definition.confirm_cleared = self.confirm_cleared;
        definition.max_qps = self.max_qps;
        definition.max_concurrency = self.max_concurrency;
    }
}

impl Default for RblDefaults {
    fn default() -> Self {
        Self {
            confirm_listed: DEFAULT_CONFIRM_LISTED,
            confirm_cleared: DEFAULT_CONFIRM_CLEARED,
            max_qps: DEFAULT_MAX_QPS,
            max_concurrency: DEFAULT_MAX_CONCURRENCY,
        }
    }
}

/// Non-secret settings of the API.
#[derive(Debug, Clone)]
pub(crate) struct ApiConfig {
    /// Proxies whose forwarding header is believed. Empty by default.
    pub(crate) trusted_proxies: Vec<IpNet>,
    /// The forwarding header the trusted proxies put the client address in.
    pub(crate) client_ip_header: ClientIpHeader,
    /// Rate limit quotas.
    pub(crate) rate_limits: RateLimitConfig,
    /// Time to produce a response head (SSE streams are not affected once started).
    pub(crate) request_timeout: Duration,
    /// Request body limit.
    pub(crate) body_limit: usize,
    /// Request body limit of the target import.
    pub(crate) import_body_limit: usize,
    /// Accept private, loopback, link-local and reserved targets (tests only).
    pub(crate) allow_private_targets: bool,
    /// Size caps of targets.
    pub(crate) cidr_limits: CidrLimits,
    /// Limits of new RBLs that the request leaves out.
    pub(crate) rbl_defaults: RblDefaults,
    /// `/readyz` still reports ready this long after the leader lease expired.
    pub(crate) lease_grace: Duration,
    /// Keep-alive comment interval of SSE streams.
    pub(crate) sse_keep_alive: Duration,
    /// Minimum interval between two `progress` events of a scan stream.
    pub(crate) sse_progress_interval: Duration,
    /// How often idle rate limit buckets are pruned and key usage is flushed.
    pub(crate) maintenance_interval: Duration,
    /// Legacy endpoint deprecation.
    pub(crate) legacy: LegacyConfig,
}

impl Default for ApiConfig {
    fn default() -> Self {
        Self {
            trusted_proxies: Vec::new(),
            client_ip_header: ClientIpHeader::default(),
            rate_limits: RateLimitConfig::default(),
            request_timeout: Duration::from_secs(30),
            body_limit: DEFAULT_BODY_LIMIT,
            import_body_limit: DEFAULT_IMPORT_BODY_LIMIT,
            allow_private_targets: false,
            cidr_limits: CidrLimits::default(),
            rbl_defaults: RblDefaults::default(),
            lease_grace: Duration::from_secs(30),
            sse_keep_alive: Duration::from_secs(15),
            sse_progress_interval: Duration::from_millis(500),
            maintenance_interval: Duration::from_mins(1),
            legacy: LegacyConfig::default(),
        }
    }
}

/// Secret settings of the API. `Debug` redacts them.
#[derive(Clone)]
pub(crate) struct ApiSecrets {
    /// Peppers of API key hashes.
    pub(crate) peppers: PepperRing,
    /// The imported legacy `API_KEY`, if any.
    pub(crate) legacy_key: Option<Vec<u8>>,
}

impl fmt::Debug for ApiSecrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApiSecrets")
            .field("peppers", &self.peppers)
            .field(
                "legacy_key",
                &self.legacy_key.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

/// Coalesces `last_used_at` writes: uses are collected in memory and flushed periodically
/// with one `touch_api_keys` call.
#[derive(Debug, Default)]
pub(crate) struct KeyUsage(Mutex<HashMap<ApiKeyId, Timestamp>>);

impl KeyUsage {
    /// Records a use; the latest one per key wins.
    pub(crate) fn record(&self, id: ApiKeyId, at: Timestamp) {
        let mut uses = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let entry = uses.entry(id).or_insert(at);
        if *entry < at {
            *entry = at;
        }
    }

    /// Takes the recorded uses.
    pub(crate) fn drain(&self) -> Vec<(ApiKeyId, Timestamp)> {
        let mut uses = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        uses.drain().collect()
    }
}

struct Inner<D: Deps> {
    deps: Arc<D>,
    engine: Option<EngineHandle<D>>,
    config: ApiConfig,
    secrets: ApiSecrets,
    sealer: Arc<dyn SecretSealer>,
    trusted_proxies: TrustedProxies,
    limiters: RateLimiters,
    key_usage: KeyUsage,
    started: Instant,
    draining: CancellationToken,
}

/// Everything handlers and middleware share. Cheap to clone.
///
/// Generic over the dependency bundle, so tests run the real router against
/// `TestDeps` (in-memory store, fake clock) and production instantiates it once with
/// `ProdDeps`.
pub(crate) struct AppState<D: Deps> {
    inner: Arc<Inner<D>>,
}

impl<D: Deps> Clone for AppState<D> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl<D: Deps> fmt::Debug for AppState<D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppState")
            .field("config", &self.inner.config)
            .field("engine", &self.inner.engine.is_some())
            .finish_non_exhaustive()
    }
}

impl<D: Deps> AppState<D> {
    /// The state of a fully wired process.
    pub(crate) fn new(
        deps: Arc<D>,
        engine: EngineHandle<D>,
        config: ApiConfig,
        secrets: ApiSecrets,
        sealer: Arc<dyn SecretSealer>,
    ) -> Self {
        Self::build(deps, Some(engine), config, secrets, sealer)
    }

    /// A state without an engine: scan, check and test endpoints answer `503`. Used by tests
    /// of everything that does not need the engine.
    #[cfg(test)]
    pub(crate) fn without_engine(
        deps: Arc<D>,
        config: ApiConfig,
        secrets: ApiSecrets,
        sealer: Arc<dyn SecretSealer>,
    ) -> Self {
        Self::build(deps, None, config, secrets, sealer)
    }

    fn build(
        deps: Arc<D>,
        engine: Option<EngineHandle<D>>,
        config: ApiConfig,
        secrets: ApiSecrets,
        sealer: Arc<dyn SecretSealer>,
    ) -> Self {
        Self {
            inner: Arc::new(Inner {
                deps,
                engine,
                trusted_proxies: TrustedProxies::new(
                    config.trusted_proxies.clone(),
                    config.client_ip_header,
                ),
                limiters: RateLimiters::new(config.rate_limits),
                config,
                secrets,
                sealer,
                key_usage: KeyUsage::default(),
                started: Instant::now(),
                draining: CancellationToken::new(),
            }),
        }
    }

    /// The storage backend.
    pub(crate) fn store(&self) -> &D::Store {
        self.inner.deps.store()
    }

    /// The current time from the injected clock.
    pub(crate) fn now(&self) -> Timestamp {
        self.inner.deps.clock().now()
    }

    /// The engine, or `503` if this process runs without one.
    pub(crate) fn engine(&self) -> Result<&EngineHandle<D>, ApiError> {
        self.inner
            .engine
            .as_ref()
            .ok_or_else(|| ApiError::Unavailable("the scan engine is not running".to_owned()))
    }

    /// The configuration.
    pub(crate) fn config(&self) -> &ApiConfig {
        &self.inner.config
    }

    /// The secrets.
    pub(crate) fn secrets(&self) -> &ApiSecrets {
        &self.inner.secrets
    }

    /// The channel secret sealer.
    pub(crate) fn sealer(&self) -> &dyn SecretSealer {
        self.inner.sealer.as_ref()
    }

    /// The trusted proxies.
    pub(crate) fn trusted_proxies(&self) -> &TrustedProxies {
        &self.inner.trusted_proxies
    }

    /// The rate limiters.
    pub(crate) fn limiters(&self) -> &RateLimiters {
        &self.inner.limiters
    }

    /// The pending key usage.
    pub(crate) fn key_usage(&self) -> &KeyUsage {
        &self.inner.key_usage
    }

    /// Time since the state was created (the legacy status endpoint reports it as uptime).
    pub(crate) fn uptime(&self) -> Duration {
        self.inner.started.elapsed()
    }

    /// Marks the process as shutting down, before the listener stops accepting connections:
    /// `/readyz` answers `503` from now on and open scan event streams end, so that load
    /// balancers stop routing here and the HTTP drain is not held up by SSE clients.
    pub(crate) fn begin_draining(&self) {
        self.inner.draining.cancel();
    }

    /// Fires once [`begin_draining`](Self::begin_draining) was called.
    pub(crate) fn draining(&self) -> &CancellationToken {
        &self.inner.draining
    }

    /// One maintenance pass: prunes idle rate limit buckets and flushes key usage.
    pub(crate) async fn maintain(&self) {
        self.limiters().prune();
        let uses = self.key_usage().drain();
        if !uses.is_empty()
            && let Err(error) = self.store().touch_api_keys(&uses).await
        {
            tracing::warn!(%error, keys = uses.len(), "could not record API key usage");
        }
    }
}

/// Runs [`AppState::maintain`] every `maintenance_interval` until `cancel` fires, then once
/// more so that no key usage is lost. Spawn it on the process task tracker next to
/// [`serve`](super::serve).
pub(crate) async fn run_maintenance<D: Deps>(state: AppState<D>, cancel: CancellationToken) {
    let mut interval = tokio::time::interval(state.config().maintenance_interval);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            () = cancel.cancelled() => break,
            _ = interval.tick() => state.maintain().await,
        }
    }
    state.maintain().await;
}
