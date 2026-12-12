//! `/api/v1/scans`: scan runs, their results, manual triggers and live progress.

use std::{
    collections::{HashSet, VecDeque},
    convert::Infallible,
    hash::Hash,
    net::IpAddr,
    time::Duration,
};

use axum::{
    Json,
    body::{Body, Bytes},
    extract::{FromRequest, OriginalUri, Request, State},
    http::{HeaderValue, StatusCode, header},
    response::{
        IntoResponse, Response,
        sse::{Event as SseEvent, KeepAlive, Sse},
    },
};
use blacklister_core::{
    domain::{EventId, ListingChange, RblId, ScanCounters, ScanRunId, TargetId},
    engine::{EngineError, ScanRequest, ScanStreamEvent},
    ports::Deps,
    storage::{
        EventFilter, EventRepo, RblRepo, ScanFilter, ScanRepo, ScanRun, ScanScope, Scope,
        StoreError, TargetRepo,
    },
};
use futures::{Stream, StreamExt as _};
use jiff::Timestamp;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tokio::{
    sync::broadcast::{self, error::RecvError},
    time::Instant,
};
use tokio_util::sync::CancellationToken;
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};

use super::{EventDto, RblRefDto, audit};
use crate::api::{
    auth::{Auth, RequireRead, RequireWrite},
    error::{ApiError, FieldError, Problem},
    extract::{ApiJson, ApiPath, ApiQuery},
    pagination::{PageBody, PageParams, Paginated},
    schemas::{ListingStatus, ScanStatus, ScanTrigger, Severity},
    state::AppState,
};

/// Most RBL or target ids in a scan scope.
const MAX_SCOPE_IDS: usize = 1000;

/// The scan routes.
pub(super) fn routes<D: Deps>() -> OpenApiRouter<AppState<D>> {
    OpenApiRouter::new()
        .routes(routes!(list_scans, trigger_scan))
        .routes(routes!(get_scan))
        .routes(routes!(scan_results))
        .routes(routes!(cancel_scan))
        .routes(routes!(scan_stream))
}

/// Progress and result counters of a scan run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
pub(crate) struct ScanCountersDto {
    /// Distinct addresses in scope.
    ips_total: u64,
    /// (IP, RBL) lookups planned.
    checks_total: u64,
    /// Lookups finished, including errors and skipped ones.
    checks_done: u64,
    /// Lookups that observed a listing.
    listed: u64,
    /// Lookups that observed no listing.
    not_listed: u64,
    /// Lookups that ended in an error (including skipped ones).
    errors: u64,
    /// Lookups skipped because the RBL was down or its circuit breaker open.
    skipped: u64,
    /// Confirmed state transitions recorded as events.
    transitions: u64,
}

impl From<ScanCounters> for ScanCountersDto {
    fn from(counters: ScanCounters) -> Self {
        Self {
            ips_total: counters.ips_total,
            checks_total: counters.checks_total,
            checks_done: counters.checks_done,
            listed: counters.listed,
            not_listed: counters.not_listed,
            errors: counters.errors,
            skipped: counters.skipped,
            transitions: counters.transitions,
        }
    }
}

/// Restriction of a scan; `null` means every enabled one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub(crate) struct ScanScopeDto {
    /// Only these RBLs.
    #[schema(value_type = Option<Vec<uuid::Uuid>>)]
    rbl_ids: Option<Vec<RblId>>,
    /// Only these targets.
    #[schema(value_type = Option<Vec<uuid::Uuid>>)]
    target_ids: Option<Vec<TargetId>>,
}

impl From<ScanScope> for ScanScopeDto {
    fn from(scope: ScanScope) -> Self {
        Self {
            rbl_ids: scope.rbl_ids,
            target_ids: scope.target_ids,
        }
    }
}

/// One scan run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub(crate) struct ScanRunDto {
    /// Id.
    #[schema(value_type = uuid::Uuid)]
    id: ScanRunId,
    /// What started the run.
    trigger: ScanTrigger,
    /// Lifecycle state.
    status: ScanStatus,
    /// Whether transitions of this run notify (`false` for baseline runs).
    notify: bool,
    /// Who asked for a manual run (API key name or `cli`).
    requested_by: Option<String>,
    /// Scope restriction.
    scope: ScanScopeDto,
    /// Start time.
    #[schema(value_type = String, format = DateTime)]
    started_at: Timestamp,
    /// End time; `null` while running.
    #[schema(value_type = Option<String>, format = DateTime)]
    finished_at: Option<Timestamp>,
    /// Progress and result counters.
    counters: ScanCountersDto,
    /// Error description of a failed run.
    error: Option<String>,
}

impl From<ScanRun> for ScanRunDto {
    fn from(run: ScanRun) -> Self {
        Self {
            id: run.id,
            trigger: run.trigger.into(),
            status: run.status.into(),
            notify: run.notify,
            requested_by: run.requested_by,
            scope: run.scope.into(),
            started_at: run.started_at,
            finished_at: run.finished_at,
            counters: run.counters.into(),
            error: run.error,
        }
    }
}

/// Filters of `GET /scans`.
#[derive(Debug, Clone, Default, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub(crate) struct ScanQuery {
    /// Only runs with this status.
    status: Option<ScanStatus>,
    /// Only runs with this trigger.
    trigger: Option<ScanTrigger>,
}

/// Lists scan runs.
#[utoipa::path(
    get,
    path = "/api/v1/scans",
    tag = "scans",
    params(ScanQuery, PageParams),
    security(("bearer" = ["read"]), ("api_key" = ["read"])),
    responses(
        (status = 200, description = "One page of runs, newest first", body = PageBody<ScanRunDto>),
        (status = 400, description = "Malformed query", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub(crate) async fn list_scans<D: Deps>(
    State(state): State<AppState<D>>,
    _auth: Auth<RequireRead>,
    OriginalUri(uri): OriginalUri,
    ApiQuery(query): ApiQuery<ScanQuery>,
    ApiQuery(page): ApiQuery<PageParams>,
) -> Result<Paginated<ScanRunDto>, ApiError> {
    let filter = ScanFilter {
        status: query.status.map(Into::into),
        trigger: query.trigger.map(Into::into),
    };
    let page = state
        .store()
        .list_runs(&filter, &page.to_request()?)
        .await?;
    Ok(Paginated::new(page.map(ScanRunDto::from), uri))
}

/// Returns one scan run.
#[utoipa::path(
    get,
    path = "/api/v1/scans/{id}",
    tag = "scans",
    params(("id" = uuid::Uuid, Path, description = "Scan run id")),
    security(("bearer" = ["read"]), ("api_key" = ["read"])),
    responses(
        (status = 200, description = "The run", body = ScanRunDto),
        (status = 404, description = "No such run", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub(crate) async fn get_scan<D: Deps>(
    State(state): State<AppState<D>>,
    _auth: Auth<RequireRead>,
    ApiPath(id): ApiPath<ScanRunId>,
) -> Result<Json<ScanRunDto>, ApiError> {
    Ok(Json(state.store().get_run(id).await?.into()))
}

/// Filters of `GET /scans/{id}/results`.
#[derive(Debug, Clone, Default, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub(crate) struct ResultQuery {
    /// Only events about this address.
    #[param(value_type = Option<String>, example = "198.51.100.7")]
    ip: Option<IpAddr>,
    /// Only events about this RBL.
    #[param(value_type = Option<uuid::Uuid>)]
    rbl_id: Option<RblId>,
}

/// Lists what a scan run recorded: its confirmed listing transitions (per address and RBL)
/// and its failure, if any.
///
/// Unchanged pairs are not recorded per run; the current state of every pair is under
/// `/listings`.
#[utoipa::path(
    get,
    path = "/api/v1/scans/{id}/results",
    tag = "scans",
    params(("id" = uuid::Uuid, Path, description = "Scan run id"), ResultQuery, PageParams),
    security(("bearer" = ["read"]), ("api_key" = ["read"])),
    responses(
        (status = 200, description = "One page of the run's events, newest first", body = PageBody<EventDto>),
        (status = 400, description = "Malformed query", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No such run", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub(crate) async fn scan_results<D: Deps>(
    State(state): State<AppState<D>>,
    _auth: Auth<RequireRead>,
    OriginalUri(uri): OriginalUri,
    ApiPath(id): ApiPath<ScanRunId>,
    ApiQuery(query): ApiQuery<ResultQuery>,
    ApiQuery(page): ApiQuery<PageParams>,
) -> Result<Paginated<EventDto>, ApiError> {
    let page = page.to_request()?;
    state.store().get_run(id).await?;
    let filter = EventFilter {
        scan_id: Some(id),
        ip: query.ip.map(|ip| ip.to_canonical()),
        rbl_id: query.rbl_id,
        ..EventFilter::default()
    };
    let page = state.store().list_events(&filter, &page).await?;
    Ok(Paginated::new(page.map(EventDto::from), uri))
}

/// A scan to start. Every field is optional, and so is the body itself.
#[derive(Debug, Clone, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct TriggerScan {
    /// Only these RBLs (at most 1000); every enabled RBL when absent.
    #[serde(default)]
    #[schema(value_type = Option<Vec<uuid::Uuid>>)]
    rbl_ids: Option<Vec<RblId>>,
    /// Only these targets (at most 1000); every enabled target when absent.
    #[serde(default)]
    #[schema(value_type = Option<Vec<uuid::Uuid>>)]
    target_ids: Option<Vec<TargetId>>,
    /// Run a baseline scan: establish listing state without notifying (default `false`).
    /// Requires the `admin` scope, because a baseline silently absorbs listings that would
    /// otherwise be reported.
    #[serde(default)]
    baseline: bool,
}

/// Reads an optional JSON body: an empty body is `T::default()`; anything else must be JSON.
async fn optional_json<T: DeserializeOwned + Default>(request: Request) -> Result<T, ApiError> {
    let (parts, body) = request.into_parts();
    let bytes = Bytes::from_request(Request::from_parts(parts.clone(), body), &())
        .await
        .map_err(|rejection| {
            if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE {
                ApiError::PayloadTooLarge
            } else {
                ApiError::bad_request(rejection.body_text())
            }
        })?;
    if bytes.iter().all(u8::is_ascii_whitespace) {
        return Ok(T::default());
    }
    let ApiJson(value) =
        ApiJson::<T>::from_request(Request::from_parts(parts, Body::from(bytes)), &()).await?;
    Ok(value)
}

/// Removes repeated ids, keeping the first occurrence.
fn dedupe<T: Copy + Eq + Hash>(items: Vec<T>) -> Vec<T> {
    let mut seen = HashSet::with_capacity(items.len());
    items
        .into_iter()
        .filter(|item| seen.insert(*item))
        .collect()
}

/// Checks the shape of one scope list: not empty, not too long.
fn check_scope_list<T>(list: Option<&Vec<T>>, pointer: &str, errors: &mut Vec<FieldError>) -> bool {
    match list {
        Some(ids) if ids.is_empty() => {
            errors.push(FieldError::body(
                pointer,
                "at least one id is required; omit the field to scan every enabled one",
            ));
            false
        }
        Some(ids) if ids.len() > MAX_SCOPE_IDS => {
            errors.push(FieldError::body(
                pointer,
                format!("at most {MAX_SCOPE_IDS} ids are allowed"),
            ));
            false
        }
        _ => true,
    }
}

/// Turns a `not found` from storage into a field error; other errors abort.
fn missing(
    result: Result<(), StoreError>,
    pointer: String,
    entity: &str,
    errors: &mut Vec<FieldError>,
) -> Result<(), ApiError> {
    match result {
        Ok(()) => Ok(()),
        Err(StoreError::NotFound { id, .. }) => {
            errors.push(FieldError::body(
                pointer,
                format!("no {entity} with id `{id}`"),
            ));
            Ok(())
        }
        Err(other) => Err(other.into()),
    }
}

/// Validates the scope against the store and builds the engine request.
async fn validate_trigger<D: Deps>(
    state: &AppState<D>,
    input: TriggerScan,
    requested_by: String,
) -> Result<ScanRequest, ApiError> {
    let mut errors = Vec::new();
    let check_rbls = check_scope_list(input.rbl_ids.as_ref(), "/rbl_ids", &mut errors);
    let check_targets = check_scope_list(input.target_ids.as_ref(), "/target_ids", &mut errors);
    if check_rbls && let Some(ids) = &input.rbl_ids {
        for (index, id) in ids.iter().enumerate() {
            let found = state.store().get_rbl(*id).await.map(drop);
            missing(found, format!("/rbl_ids/{index}"), "RBL", &mut errors)?;
        }
    }
    if check_targets && let Some(ids) = &input.target_ids {
        for (index, id) in ids.iter().enumerate() {
            let found = state.store().get_target(*id).await.map(drop);
            missing(found, format!("/target_ids/{index}"), "target", &mut errors)?;
        }
    }
    if !errors.is_empty() {
        return Err(ApiError::invalid_fields(errors));
    }
    let mut request = if input.baseline {
        ScanRequest::baseline(Some(requested_by))
    } else {
        ScanRequest::manual(Some(requested_by))
    };
    request.rbls = input.rbl_ids.map(dedupe);
    request.target_ids = input.target_ids.map(dedupe);
    Ok(request)
}

/// `202 Accepted` with a `Location` header and a JSON body.
fn accepted<T: Serialize>(location: &str, body: T) -> Response {
    let mut response = (StatusCode::ACCEPTED, Json(body)).into_response();
    if let Ok(value) = HeaderValue::from_str(location) {
        response.headers_mut().insert(header::LOCATION, value);
    }
    response
}

/// Starts a scan now.
///
/// Answers as soon as the run exists; follow it with `GET /scans/{id}` or the
/// `/scans/{id}/stream` event stream. Scans never overlap or queue: while one is running the
/// answer is `409` naming it in `scan_id`.
///
/// Scans run on the leader replica only. With several replicas behind a load balancer, a
/// follower answers `503` with the `not-leader` problem and `Retry-After` (seconds); retry,
/// ideally through the balancer so that another replica can take the request.
///
/// `write` starts ordinary scans; a baseline scan (`"baseline": true`), which records the
/// current state without notifying, needs `admin`. Both are written to the audit log
/// (`scan.trigger`, `scan.baseline`).
#[utoipa::path(
    post,
    path = "/api/v1/scans",
    tag = "scans",
    request_body = Option<TriggerScan>,
    security(("bearer" = ["write"]), ("api_key" = ["write"])),
    responses(
        (status = 202, description = "Started", body = ScanRunDto,
            headers(("Location" = String, description = "URL of the run"))),
        (status = 409, description = "A scan is already running", body = Problem, content_type = "application/problem+json"),
        (status = 415, description = "A body that is not JSON", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid scope", body = Problem, content_type = "application/problem+json"),
        (status = 503, description = "Not the leader (`not-leader`, with `Retry-After`), shutting down or engine unavailable", body = Problem, content_type = "application/problem+json",
            headers(("Retry-After" = u64, description = "Seconds to wait before retrying (`not-leader`)"))),
    ),
)]
pub(crate) async fn trigger_scan<D: Deps>(
    State(state): State<AppState<D>>,
    auth: Auth<RequireWrite>,
    request: Request,
) -> Result<Response, ApiError> {
    let input: TriggerScan = optional_json(request).await?;
    let baseline = input.baseline;
    if baseline {
        auth.principal().require(Scope::Admin)?;
    }
    let request = validate_trigger(&state, input, auth.principal().name.clone()).await?;
    let id = state.engine()?.trigger_scan(request).await?;
    let run = ScanRunDto::from(state.store().get_run(id).await?);
    audit(
        &state,
        auth.principal(),
        if baseline {
            "scan.baseline"
        } else {
            "scan.trigger"
        },
        "scan",
        Some(id.to_string()),
        serde_json::to_value(&run)
            .ok()
            .map(|after| serde_json::json!({ "after": after })),
    )
    .await;
    Ok(accepted(&format!("/api/v1/scans/{id}"), run))
}

/// Cancels a running scan.
///
/// Answers `202` once cancellation has been requested; the run then ends as `cancelled`
/// (observations already made are kept). Poll `GET /scans/{id}` or follow the stream to see
/// it end.
#[utoipa::path(
    post,
    path = "/api/v1/scans/{id}/cancel",
    tag = "scans",
    params(("id" = uuid::Uuid, Path, description = "Scan run id")),
    security(("bearer" = ["write"]), ("api_key" = ["write"])),
    responses(
        (status = 202, description = "Cancellation requested", body = ScanRunDto),
        (status = 404, description = "No such run", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "The run is not running (on this replica)", body = Problem, content_type = "application/problem+json"),
        (status = 503, description = "Not the leader (`not-leader`, with `Retry-After`) or engine unavailable", body = Problem, content_type = "application/problem+json",
            headers(("Retry-After" = u64, description = "Seconds to wait before retrying (`not-leader`)"))),
    ),
)]
pub(crate) async fn cancel_scan<D: Deps>(
    State(state): State<AppState<D>>,
    auth: Auth<RequireWrite>,
    ApiPath(id): ApiPath<ScanRunId>,
) -> Result<(StatusCode, Json<ScanRunDto>), ApiError> {
    let before = state.store().get_run(id).await?;
    if before.status.is_terminal() {
        return Err(ApiError::ScanNotRunning(format!(
            "scan {id} has already ended ({})",
            before.status.as_str()
        )));
    }
    state.engine()?.cancel_scan(id).await?;
    let before = ScanRunDto::from(before);
    audit(
        &state,
        auth.principal(),
        "scan.cancel",
        "scan",
        Some(id.to_string()),
        Some(serde_json::json!({ "before": before })),
    )
    .await;
    let run = ScanRunDto::from(state.store().get_run(id).await?);
    Ok((StatusCode::ACCEPTED, Json(run)))
}

/// Data of a `progress` event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub(crate) struct ScanProgressDto {
    /// The scan.
    #[schema(value_type = uuid::Uuid)]
    scan_id: ScanRunId,
    /// Current counters.
    counters: ScanCountersDto,
}

/// Data of a `transition` event: a committed listing change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub(crate) struct ScanTransitionDto {
    /// The scan.
    #[schema(value_type = uuid::Uuid)]
    scan_id: ScanRunId,
    /// Id of the recorded event.
    #[schema(value_type = uuid::Uuid)]
    event_id: EventId,
    /// When the change was confirmed.
    #[schema(value_type = String, format = DateTime)]
    occurred_at: Timestamp,
    /// The address.
    #[schema(value_type = String, example = "198.51.100.7")]
    ip: IpAddr,
    /// The RBL.
    rbl: RblRefDto,
    /// Status before the change.
    from: ListingStatus,
    /// Status after the change.
    to: ListingStatus,
    /// Severity of the listing.
    severity: Option<Severity>,
    /// Return codes of the listing (empty when cleared).
    #[schema(example = json!(["127.0.0.2"]))]
    codes: Vec<String>,
    /// Meanings of those codes.
    meanings: Vec<String>,
    /// TXT records. Untrusted input: escape before rendering.
    txt: Vec<String>,
    /// Labels of the targets covering the address.
    labels: Vec<String>,
}

impl ScanTransitionDto {
    fn new(scan_id: ScanRunId, change: ListingChange) -> Self {
        Self {
            scan_id,
            event_id: change.event_id,
            occurred_at: change.occurred_at,
            ip: change.ip,
            rbl: change.rbl.into(),
            from: change.from.into(),
            to: change.to.into(),
            severity: change.severity.map(Into::into),
            codes: change.codes.iter().map(ToString::to_string).collect(),
            meanings: change.meanings,
            txt: change.txt,
            labels: change.labels,
        }
    }
}

/// Data of an `rbl_skipped` event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub(crate) struct RblSkippedDto {
    /// The scan.
    #[schema(value_type = uuid::Uuid)]
    scan_id: ScanRunId,
    /// The RBL skipped for the rest of the scan.
    rbl: RblRefDto,
    /// Why (down, or circuit breaker open).
    reason: String,
}

/// Data of the `completed` event, always the last of a stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub(crate) struct ScanCompletedDto {
    /// The scan.
    #[schema(value_type = uuid::Uuid)]
    scan_id: ScanRunId,
    /// Final status.
    status: ScanStatus,
    /// Final counters.
    counters: ScanCountersDto,
}

/// The `data` of a scan stream event; the SSE `event` field names which one it is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
#[serde(untagged)]
pub(crate) enum ScanStreamData {
    /// `event: progress`.
    Progress(ScanProgressDto),
    /// `event: transition`.
    Transition(ScanTransitionDto),
    /// `event: rbl_skipped`.
    RblSkipped(RblSkippedDto),
    /// `event: completed`.
    Completed(ScanCompletedDto),
}

impl ScanStreamData {
    /// The SSE event name and data of an engine event.
    fn from_engine(event: ScanStreamEvent) -> (&'static str, Self) {
        match event {
            ScanStreamEvent::Progress { scan_id, counters } => (
                "progress",
                Self::Progress(ScanProgressDto {
                    scan_id,
                    counters: counters.into(),
                }),
            ),
            ScanStreamEvent::Transition { scan_id, change } => (
                "transition",
                Self::Transition(ScanTransitionDto::new(scan_id, change)),
            ),
            ScanStreamEvent::RblSkipped {
                scan_id,
                rbl,
                reason,
            } => (
                "rbl_skipped",
                Self::RblSkipped(RblSkippedDto {
                    scan_id,
                    rbl: rbl.into(),
                    reason,
                }),
            ),
            ScanStreamEvent::Completed {
                scan_id,
                status,
                counters,
            } => (
                "completed",
                Self::Completed(ScanCompletedDto {
                    scan_id,
                    status: status.into(),
                    counters: counters.into(),
                }),
            ),
        }
    }
}

/// Renders an engine event as an SSE event; `None` if it cannot be serialized.
fn sse_event(event: ScanStreamEvent) -> Option<SseEvent> {
    let (name, data) = ScanStreamData::from_engine(event);
    SseEvent::default().event(name).json_data(data).ok()
}

/// The events of a live scan stream: [`throttle_progress`], ending early once `draining`
/// fires so that open streams do not hold up the HTTP drain at shutdown.
fn live_events(
    receiver: broadcast::Receiver<ScanStreamEvent>,
    interval: Duration,
    draining: CancellationToken,
) -> impl Stream<Item = ScanStreamEvent> + Send + 'static {
    throttle_progress(receiver, interval).take_until(draining.cancelled_owned())
}

/// Forwards the events of a scan subscription, rate-limiting `progress`.
///
/// At most one `progress` event is emitted per `interval`; intermediate ones are dropped,
/// but the latest one is always emitted, either when the interval has passed or right
/// before `completed`. Other events are never dropped. Lagging (events the subscriber
/// missed) is skipped. The stream ends after `completed` or when the channel closes.
fn throttle_progress(
    receiver: broadcast::Receiver<ScanStreamEvent>,
    interval: Duration,
) -> impl Stream<Item = ScanStreamEvent> + Send + 'static {
    let throttle = ProgressThrottle {
        receiver,
        interval,
        last_progress: None,
        pending: None,
        ready: VecDeque::new(),
        finished: false,
    };
    futures::stream::unfold(throttle, |mut throttle| async move {
        throttle.next().await.map(|event| (event, throttle))
    })
}

/// State of [`throttle_progress`].
struct ProgressThrottle {
    receiver: broadcast::Receiver<ScanStreamEvent>,
    interval: Duration,
    /// When the last `progress` was emitted.
    last_progress: Option<Instant>,
    /// The newest `progress` not yet emitted.
    pending: Option<ScanStreamEvent>,
    /// Events to emit before receiving more.
    ready: VecDeque<ScanStreamEvent>,
    /// No more events will be received.
    finished: bool,
}

impl ProgressThrottle {
    async fn next(&mut self) -> Option<ScanStreamEvent> {
        loop {
            if let Some(event) = self.ready.pop_front() {
                return Some(event);
            }
            if self.finished {
                return None;
            }
            let flush_at = self
                .pending
                .as_ref()
                .and(self.last_progress)
                .map(|last| last + self.interval);
            tokio::select! {
                biased;
                received = self.receiver.recv() => self.accept(received),
                () = tokio::time::sleep_until(flush_at.unwrap_or_else(Instant::now)),
                    if flush_at.is_some() =>
                {
                    if let Some(progress) = self.pending.take() {
                        self.last_progress = Some(Instant::now());
                        return Some(progress);
                    }
                }
            }
        }
    }

    fn accept(&mut self, received: Result<ScanStreamEvent, RecvError>) {
        match received {
            Ok(event @ ScanStreamEvent::Progress { .. }) => {
                let now = Instant::now();
                if self
                    .last_progress
                    .is_none_or(|last| now >= last + self.interval)
                {
                    self.last_progress = Some(now);
                    self.pending = None;
                    self.ready.push_back(event);
                } else {
                    self.pending = Some(event);
                }
            }
            Ok(event @ ScanStreamEvent::Completed { .. }) => {
                self.ready.extend(self.pending.take());
                self.ready.push_back(event);
                self.finished = true;
            }
            Ok(event) => self.ready.push_back(event),
            Err(RecvError::Lagged(missed)) => {
                tracing::debug!(missed, "scan stream subscriber lagged; skipping events");
            }
            Err(RecvError::Closed) => {
                self.ready.extend(self.pending.take());
                self.finished = true;
            }
        }
    }
}

/// The `completed` event of a run that has ended, built from storage.
fn completed_from_run(run: &ScanRun) -> ScanStreamEvent {
    ScanStreamEvent::Completed {
        scan_id: run.id,
        status: run.status,
        counters: run.counters,
    }
}

/// Follows a scan live as Server-Sent Events.
///
/// Event names: `progress` (counters, at most one per configured interval, the latest always
/// delivered), `transition` (a committed listing change), `rbl_skipped` (an RBL is skipped
/// for the rest of the scan) and `completed` (final status and counters; the stream then
/// closes). The `data` of each event is a JSON object. A run that has already ended answers
/// with its `completed` event only. Delivery is best effort: a slow client may miss events;
/// the durable record is `GET /scans/{id}` and `/scans/{id}/results`.
#[utoipa::path(
    get,
    path = "/api/v1/scans/{id}/stream",
    tag = "scans",
    params(("id" = uuid::Uuid, Path, description = "Scan run id")),
    security(("bearer" = ["read"]), ("api_key" = ["read"])),
    responses(
        (status = 200, description = "An event stream; `data` is one of the listed objects", body = ScanStreamData, content_type = "text/event-stream"),
        (status = 404, description = "No such run", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "The run is running on another replica", body = Problem, content_type = "application/problem+json"),
        (status = 503, description = "Engine unavailable", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub(crate) async fn scan_stream<D: Deps>(
    State(state): State<AppState<D>>,
    _auth: Auth<RequireRead>,
    ApiPath(id): ApiPath<ScanRunId>,
) -> Result<Response, ApiError> {
    let keep_alive = KeepAlive::new().interval(state.config().sse_keep_alive);
    let run = state.store().get_run(id).await?;
    if run.status.is_terminal() {
        return Ok(finished_stream(&run, keep_alive));
    }
    let receiver = match state.engine()?.subscribe(id) {
        Ok(receiver) => receiver,
        Err(EngineError::ScanNotRunning(_)) => {
            // The run may have ended between the read and the subscription.
            let run = state.store().get_run(id).await?;
            if !run.status.is_terminal() {
                return Err(EngineError::ScanNotRunning(id).into());
            }
            return Ok(finished_stream(&run, keep_alive));
        }
        Err(error) => return Err(error.into()),
    };
    let events = live_events(
        receiver,
        state.config().sse_progress_interval,
        state.draining().clone(),
    )
    .filter_map(|event| std::future::ready(sse_event(event).map(Ok::<_, Infallible>)));
    Ok(Sse::new(events).keep_alive(keep_alive).into_response())
}

/// A stream of only the `completed` event of a run that has ended.
fn finished_stream(run: &ScanRun, keep_alive: KeepAlive) -> Response {
    let events = futures::stream::iter(sse_event(completed_from_run(run)).map(Ok::<_, Infallible>));
    Sse::new(events).keep_alive(keep_alive).into_response()
}

#[cfg(test)]
mod tests;
