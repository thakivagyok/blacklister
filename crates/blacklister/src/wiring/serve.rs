//! `blacklister serve`: starts the store, the engine, the API and the metrics listener, and
//! stops them again in order.
//!
//! Shutdown, once SIGTERM or SIGINT arrives (all of it within `server.shutdown_timeout`):
//!
//! 1. `/readyz` turns `503` and open scan event streams end; the API keeps accepting
//!    connections for [`READINESS_GRACE`] so that probes and load balancers see it, then
//!    stops accepting and drains in-flight requests, all within [`HTTP_DRAIN_BUDGET`]; the
//!    API maintenance task then flushes key usage once more;
//! 2. the engine is cancelled and awaited: scans stop, the state writer commits and
//!    finalizes a running scan as `interrupted`, the dispatcher releases its outbox claims,
//!    and the lease loop releases the leader lease last;
//! 3. the metrics listener stops and the connection pools are closed, within
//!    [`CLOSE_BUDGET`].
//!
//! The configuration check makes `server.shutdown_timeout` cover the sum of these budgets
//! (plus one DNS lookup deadline), so a slow phase is cut short rather than the whole
//! shutdown.

use std::{convert::Infallible, sync::Arc, time::Duration};

use anyhow::Context as _;
use blacklister_core::engine::Engine;
use metrics_exporter_prometheus::PrometheusHandle;
use tokio::{net::TcpListener, time::Instant};
use tokio_util::{sync::CancellationToken, task::TaskTracker};

use super::{
    api::{api_config, api_sealer, api_secrets},
    bootstrap::prepare_store,
    commands::ServeOptions,
    deps::ProdDeps,
    store::open_store,
    telemetry,
};
use crate::{
    api::{self, state::AppState},
    config::Config,
};

/// Longest time in-flight HTTP requests get to finish once shutdown begins, including
/// [`READINESS_GRACE`].
pub(crate) const HTTP_DRAIN_BUDGET: Duration = Duration::from_secs(5);

/// How long the API keeps accepting connections after `/readyz` turned `503`, so that
/// readiness probes and load balancers notice before the listener closes.
pub(crate) const READINESS_GRACE: Duration = Duration::from_secs(1);

/// Longest time the metrics listener and the connection pools get to close, together.
pub(crate) const CLOSE_BUDGET: Duration = Duration::from_secs(1);

/// How often the Prometheus recorder runs its upkeep (histogram maintenance).
const METRICS_UPKEEP_INTERVAL: Duration = Duration::from_secs(5);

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
    // The recorder must exist before anything records: gauges such as `blacklister_leader`
    // are set only when they change, so a value recorded earlier would never be exported.
    let metrics = telemetry::metrics_handle();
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
    servers.spawn(run_metrics_upkeep(metrics, shutdown.clone()));
    servers.spawn(serve_metrics(
        listeners.metrics,
        metrics.clone(),
        shutdown.clone(),
    ));

    let state = AppState::new(
        deps,
        engine,
        api_config(&config),
        api_secrets(&config),
        api_sealer(&config),
    );
    let maintenance = CancellationToken::new();
    servers.spawn(api::state::run_maintenance(
        state.clone(),
        maintenance.clone(),
    ));
    tracing::info!(
        listen = %config.server.listen,
        metrics = %config.observability.metrics_listen,
        docs = api::DOCS_PATH,
        "blacklister is serving"
    );
    // Its own token: on shutdown the listener stays open until readiness has flipped.
    let stop_accepting = CancellationToken::new();
    let api = api::serve(
        listeners.api,
        api::router(state.clone()),
        stop_accepting.clone(),
    );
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

    // 1. Not ready any more, then drain HTTP.
    state.begin_draining();
    let api_result = if let Some(result) = api_failure {
        result.context("the API server failed")
    } else {
        let budget = HTTP_DRAIN_BUDGET.min(deadline.saturating_duration_since(Instant::now()));
        let drain_deadline = Instant::now() + budget;
        // Keep serving (now with `/readyz` at 503) until the grace period is over; the
        // server only returns this early if it fails.
        let early = tokio::time::timeout(READINESS_GRACE.min(budget), &mut api).await;
        stop_accepting.cancel();
        let drained = match early {
            Ok(result) => Ok(result),
            Err(_) => tokio::time::timeout_at(drain_deadline, &mut api).await,
        };
        drained.map_or_else(
            |_| {
                tracing::warn!(?budget, "HTTP drain budget exceeded; closing connections");
                Ok(())
            },
            |result| result.context("the API server failed while draining"),
        )
    };

    maintenance.cancel();

    // 2. Stop the engine: scans, writer, dispatcher, then the lease.
    engine_stopped.cancel();
    engine_tasks.close();
    let mut in_time = finish_by(deadline, "the engine", engine_tasks.wait()).await;

    // 3. Maintenance, metrics listener and connection pools.
    let close_deadline = deadline.min(Instant::now() + CLOSE_BUDGET);
    servers.close();
    in_time &= finish_by(close_deadline, "the metrics listener", servers.wait()).await;
    in_time &= finish_by(close_deadline, "the database pool", store.close()).await;

    api_result?;
    anyhow::ensure!(
        in_time,
        "graceful shutdown exceeded server.shutdown_timeout ({:?})",
        config.server.shutdown_timeout
    );
    tracing::info!(took = ?started.elapsed(), "shutdown complete");
    Ok(())
}

/// Awaits `task` until `deadline`. Returns `false`, after logging, if it does not finish in
/// time.
async fn finish_by(deadline: Instant, what: &str, task: impl Future<Output = ()>) -> bool {
    let finished = tokio::time::timeout_at(deadline, task).await.is_ok();
    if !finished {
        tracing::error!("{what} did not stop within the shutdown budget");
    }
    finished
}

/// Serves `GET /metrics` until `shutdown` fires.
async fn serve_metrics(
    listener: TcpListener,
    handle: PrometheusHandle,
    shutdown: CancellationToken,
) {
    let result = axum::serve(listener, api::ops::metrics_router(handle))
        .with_graceful_shutdown(shutdown.cancelled_owned())
        .await;
    if let Err(error) = result {
        tracing::error!(%error, "the metrics listener failed");
    }
}

/// Runs the recorder's periodic upkeep until `shutdown` fires.
async fn run_metrics_upkeep(handle: &'static PrometheusHandle, shutdown: CancellationToken) {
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
