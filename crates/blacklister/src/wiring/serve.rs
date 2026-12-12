//! `blacklister serve`: starts the store, the engine, the API and the metrics listener, and
//! stops them again in the order of plan section 3.2.
//!
//! Shutdown, once SIGTERM or SIGINT arrives (all of it within `server.shutdown_timeout`):
//!
//! 1. the `draining` token fires: `/readyz` answers 503, the API stops accepting connections
//!    and drains in-flight requests for at most [`HTTP_DRAIN_BUDGET`];
//! 2. the engine is cancelled and awaited: scans stop, the state writer commits and
//!    finalizes a running scan as `interrupted`, the dispatcher releases its outbox claims,
//!    and the lease loop releases the leader lease last;
//! 3. the metrics listener stops and the connection pools are closed.

use std::{
    convert::Infallible, future::IntoFuture as _, net::SocketAddr, sync::Arc, time::Duration,
};

use anyhow::Context as _;
use axum::{Json, Router, extract::State, http::StatusCode, routing::get};
use blacklister_core::{
    engine::{Engine, EngineHandle},
    ports::Deps as _,
    storage::MaintenanceRepo as _,
};
use serde_json::json;
use tokio::{net::TcpListener, time::Instant};
use tokio_util::{sync::CancellationToken, task::TaskTracker};

use super::{
    bootstrap::prepare_store, commands::ServeOptions, deps::ProdDeps, store::open_store, telemetry,
};
use crate::config::Config;

/// Longest time in-flight HTTP requests get to finish once shutdown begins.
pub(crate) const HTTP_DRAIN_BUDGET: Duration = Duration::from_secs(5);

/// How long `/readyz` waits for the database before it reports 503.
const READINESS_PING_TIMEOUT: Duration = Duration::from_secs(2);

/// How often the Prometheus recorder runs its upkeep (histogram maintenance).
const METRICS_UPKEEP_INTERVAL: Duration = Duration::from_secs(5);

/// What the HTTP API is built from: the dependency bundle, the engine handle and the
/// lifecycle signals of the process.
#[derive(Debug, Clone)]
pub(crate) struct ServeState {
    /// Store, resolver, notifier and clock.
    pub(crate) deps: Arc<ProdDeps>,
    /// Scans, on-demand checks and engine status.
    pub(crate) engine: EngineHandle<ProdDeps>,
    /// Fires when shutdown begins: readiness turns 503 and long-lived streams should end.
    pub(crate) draining: CancellationToken,
    /// Fires when the engine is told to stop.
    pub(crate) engine_stopped: CancellationToken,
}

/// The HTTP application served on `server.listen`.
///
/// For now only the unauthenticated ops endpoints: `/healthz` and `/livez` (the process is
/// alive) and `/readyz` (200 while the database answers and the engine runs, 503 otherwise).
//
// TODO(api-merge): replace with crate::api::router(state)
pub(crate) fn api_router(state: ServeState) -> Router {
    Router::new()
        .route("/healthz", get(live))
        .route("/livez", get(live))
        .route("/readyz", get(ready))
        .with_state(state)
}

/// Liveness: answering at all is the signal.
async fn live() -> StatusCode {
    StatusCode::OK
}

/// Readiness: not draining, engine running, database reachable.
async fn ready(State(state): State<ServeState>) -> (StatusCode, Json<serde_json::Value>) {
    let unavailable = |reason: &str| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "status": "unavailable", "reason": reason })),
        )
    };
    if state.draining.is_cancelled() {
        return unavailable("shutting down");
    }
    if state.engine_stopped.is_cancelled() {
        return unavailable("engine stopped");
    }
    match tokio::time::timeout(READINESS_PING_TIMEOUT, state.deps.store().ping()).await {
        Ok(Ok(())) => {}
        Ok(Err(error)) => {
            tracing::warn!(%error, "readiness: database ping failed");
            return unavailable("database unreachable");
        }
        Err(_) => return unavailable("database timeout"),
    }
    let status = state.engine.status();
    (
        StatusCode::OK,
        Json(json!({ "status": "ready", "leader": status.is_leader })),
    )
}

/// `blacklister serve`: logging, TLS provider, then [`run`] until SIGTERM or SIGINT.
pub(crate) async fn serve(config: Config, options: ServeOptions) -> anyhow::Result<()> {
    telemetry::init_tracing(&config.observability)?;
    telemetry::install_tls_provider();
    let shutdown = CancellationToken::new();
    tokio::select! {
        result = run(config, options, shutdown.clone()) => result,
        never = cancel_on_signal(shutdown) => match never {},
    }
}

/// Binds the API and metrics listeners from the configuration, then [`run_with`].
pub(crate) async fn run(
    config: Config,
    options: ServeOptions,
    shutdown: CancellationToken,
) -> anyhow::Result<()> {
    let api = TcpListener::bind(config.server.listen)
        .await
        .with_context(|| format!("cannot listen on server.listen {}", config.server.listen))?;
    let metrics = TcpListener::bind(config.observability.metrics_listen)
        .await
        .with_context(|| {
            format!(
                "cannot listen on observability.metrics_listen {}",
                config.observability.metrics_listen
            )
        })?;
    run_with(config, options, Listeners { api, metrics }, shutdown).await
}

/// The two listening sockets of the server.
#[derive(Debug)]
pub(crate) struct Listeners {
    /// `server.listen`.
    pub(crate) api: TcpListener,
    /// `observability.metrics_listen`.
    pub(crate) metrics: TcpListener,
}

/// Runs the server on already bound listeners until `shutdown` fires, then shuts down within
/// `server.shutdown_timeout`. Returns an error if startup fails, the API server fails, or
/// shutdown overruns its budget.
pub(crate) async fn run_with(
    config: Config,
    options: ServeOptions,
    listeners: Listeners,
    shutdown: CancellationToken,
) -> anyhow::Result<()> {
    let store = open_store(&config.database).await?;
    prepare_store(&store, &config, options.migrate).await?;
    let deps = Arc::new(ProdDeps::from_config(&config, store.clone())?);
    if config.dns.allow_public_resolvers {
        tracing::warn!(
            "dns.allow_public_resolvers is set: several RBLs refuse or blind public resolvers, \
             so their results can be wrong (zone health will show it)"
        );
    }

    let engine_stopped = CancellationToken::new();
    let engine_tasks = TaskTracker::new();
    let engine = Engine::start(
        Arc::clone(&deps),
        config.engine_config(),
        engine_stopped.clone(),
        engine_tasks.clone(),
    );

    let servers = TaskTracker::new();
    let metrics = telemetry::metrics_handle();
    servers.spawn(run_metrics_upkeep(metrics, shutdown.clone()));
    servers.spawn(serve_metrics(listeners.metrics, metrics, shutdown.clone()));

    let state = ServeState {
        deps,
        engine,
        draining: shutdown.clone(),
        engine_stopped: engine_stopped.clone(),
    };
    tracing::info!(
        listen = %config.server.listen,
        metrics = %config.observability.metrics_listen,
        "blacklister is serving"
    );
    let api = axum::serve(
        listeners.api,
        api_router(state).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown.clone().cancelled_owned())
    .into_future();
    let mut api = std::pin::pin!(api);

    // Run until a shutdown is requested or the API server fails on its own.
    let api_failure = tokio::select! {
        result = &mut api => Some(result),
        () = shutdown.cancelled() => None,
    };
    let started = Instant::now();
    let deadline = started + config.server.shutdown_timeout;
    tracing::info!(budget = ?config.server.shutdown_timeout, "shutting down");
    shutdown.cancel();
    let mut overran = false;

    // 1. Drain HTTP.
    let api_result = if let Some(result) = api_failure {
        result.context("the API server failed")
    } else {
        let budget = HTTP_DRAIN_BUDGET.min(deadline.saturating_duration_since(Instant::now()));
        let drained = tokio::time::timeout(budget, &mut api).await;
        drained.map_or_else(
            |_| {
                tracing::warn!(?budget, "HTTP drain budget exceeded; closing connections");
                Ok(())
            },
            |result| result.context("the API server failed while draining"),
        )
    };

    // 2. Stop the engine: scans, writer, dispatcher, then the lease.
    engine_stopped.cancel();
    engine_tasks.close();
    if tokio::time::timeout_at(deadline, engine_tasks.wait())
        .await
        .is_err()
    {
        tracing::error!("the engine did not stop within the shutdown budget");
        overran = true;
    }

    // 3. Metrics listener and connection pools.
    servers.close();
    if tokio::time::timeout_at(deadline, servers.wait())
        .await
        .is_err()
    {
        tracing::error!("the metrics listener did not stop within the shutdown budget");
        overran = true;
    }
    if tokio::time::timeout_at(deadline, store.close())
        .await
        .is_err()
    {
        tracing::error!("database connections did not close within the shutdown budget");
        overran = true;
    }

    api_result?;
    anyhow::ensure!(
        !overran,
        "graceful shutdown exceeded server.shutdown_timeout ({:?})",
        config.server.shutdown_timeout
    );
    tracing::info!(took = ?started.elapsed(), "shutdown complete");
    Ok(())
}

/// Serves `GET /metrics` until `shutdown` fires.
async fn serve_metrics(
    listener: TcpListener,
    handle: &'static metrics_exporter_prometheus::PrometheusHandle,
    shutdown: CancellationToken,
) {
    let result = axum::serve(listener, telemetry::metrics_router(handle))
        .with_graceful_shutdown(shutdown.cancelled_owned())
        .await;
    if let Err(error) = result {
        tracing::error!(%error, "the metrics listener failed");
    }
}

/// Runs the recorder's periodic upkeep until `shutdown` fires.
async fn run_metrics_upkeep(
    handle: &'static metrics_exporter_prometheus::PrometheusHandle,
    shutdown: CancellationToken,
) {
    let mut interval = tokio::time::interval(METRICS_UPKEEP_INTERVAL);
    loop {
        tokio::select! {
            _ = interval.tick() => handle.run_upkeep(),
            () = shutdown.cancelled() => return,
        }
    }
}

/// Cancels `shutdown` on SIGTERM (container stop) or SIGINT (Ctrl-C), then never returns, so
/// it can race the server in a `select!` without ending it.
async fn cancel_on_signal(shutdown: CancellationToken) -> Infallible {
    wait_for_signal().await;
    tracing::info!("shutdown signal received");
    shutdown.cancel();
    std::future::pending().await
}

/// Waits for SIGTERM or SIGINT. A handler that cannot be installed is logged and ignored.
async fn wait_for_signal() {
    let interrupt = async {
        if let Err(error) = tokio::signal::ctrl_c().await {
            tracing::error!(%error, "cannot listen for SIGINT");
            std::future::pending::<()>().await;
        }
    };
    #[cfg(unix)]
    let terminate = async {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(error) => {
                tracing::error!(%error, "cannot listen for SIGTERM");
                std::future::pending::<()>().await;
            }
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        () = interrupt => {}
        () = terminate => {}
    }
}
