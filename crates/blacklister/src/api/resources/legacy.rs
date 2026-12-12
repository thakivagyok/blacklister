//! The endpoints of the `NestJS` service, kept for one release with their old response shapes:
//! `GET /api/v1/check?ip=` (any API key, including the imported legacy key) and the
//! unauthenticated status page `GET /`. Both carry `Deprecation` (RFC 9745), `Sunset`
//! (RFC 8594) and a `Link` to the successor.

use std::{fmt::Write as _, net::IpAddr, time::Duration};

use axum::{
    Json,
    extract::State,
    http::{HeaderMap, HeaderValue, header},
    response::{IntoResponse, Response},
};
use blacklister_core::{
    domain::{Observation, ObservationError, is_global},
    engine::{IpCheck, RblCheck},
    ports::Deps,
    storage::{PageRequest, ScanFilter, ScanRepo},
};
use jiff::{Timestamp, fmt::rfc2822::DateTimePrinter};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};

use crate::api::{
    auth::{Auth, RequireChecks},
    error::{ApiError, FieldError, Problem, headers},
    extract::ApiQuery,
    state::{AppState, LegacyConfig},
};

/// Legacy routes that require authentication.
#[expect(
    deprecated,
    reason = "the legacy routes stay registered until their sunset"
)]
pub(super) fn protected_routes<D: Deps>() -> OpenApiRouter<AppState<D>> {
    OpenApiRouter::new().routes(routes!(legacy_check))
}

/// Legacy routes without authentication.
#[expect(
    deprecated,
    reason = "the legacy routes stay registered until their sunset"
)]
pub(super) fn public_routes<D: Deps>() -> OpenApiRouter<AppState<D>> {
    OpenApiRouter::new().routes(routes!(legacy_status))
}

/// The `Deprecation`, `Sunset` and `Link: rel="successor-version"` headers.
fn deprecation_headers(config: &LegacyConfig, successor: &str) -> HeaderMap {
    let mut map = HeaderMap::new();
    if let Ok(value) = HeaderValue::from_str(&format!("@{}", config.deprecated_at.as_second())) {
        map.insert(headers::DEPRECATION, value);
    }
    if let Some(value) = DateTimePrinter::new()
        .timestamp_to_rfc9110_string(&config.sunset_at)
        .ok()
        .and_then(|date| HeaderValue::from_str(&date).ok())
    {
        map.insert(headers::SUNSET, value);
    }
    if let Ok(value) = HeaderValue::from_str(&format!("<{successor}>; rel=\"successor-version\"")) {
        map.insert(header::LINK, value);
    }
    map
}

/// Query of the legacy check.
#[derive(Debug, Clone, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub(crate) struct LegacyCheckQuery {
    /// The address to check.
    #[param(example = "198.51.100.7")]
    ip: Option<String>,
}

/// Overall result of the legacy check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum LegacyOverallStatus {
    /// Listed on at least one RBL.
    Listed,
    /// Listed nowhere, every lookup succeeded.
    NotListed,
    /// Listed nowhere, but some lookups failed.
    PartialError,
}

/// Result of one RBL in the legacy check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum LegacyRblStatus {
    /// Listed.
    Listed,
    /// Not listed.
    NotListed,
    /// The DNS resolver failed (timeout, SERVFAIL, transport, rewritten answers).
    ErrorResolver,
    /// The RBL refused the query or is unhealthy.
    ErrorRblQuery,
    /// The RBL answered with codes its definition does not know.
    UnknownRblResponse,
}

/// One RBL of the legacy check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct LegacyRblResult {
    /// The RBL zone.
    #[schema(example = "zen.spamhaus.org")]
    rbl_domain: String,
    /// Result.
    status: LegacyRblStatus,
    /// Listing codes.
    #[serde(skip_serializing_if = "Option::is_none")]
    a_records: Option<Vec<String>>,
    /// TXT records of a listing.
    #[serde(skip_serializing_if = "Option::is_none")]
    txt_records: Option<Vec<String>>,
    /// Lookup time.
    #[serde(skip_serializing_if = "Option::is_none")]
    check_duration_ms: Option<u64>,
    /// Error description.
    #[serde(skip_serializing_if = "Option::is_none")]
    error_message: Option<String>,
}

impl From<RblCheck> for LegacyRblResult {
    fn from(check: RblCheck) -> Self {
        let mut result = Self {
            rbl_domain: check.rbl.zone.to_string(),
            status: LegacyRblStatus::NotListed,
            a_records: None,
            txt_records: None,
            check_duration_ms: Some(check.duration_ms),
            error_message: None,
        };
        match check.observation {
            Observation::Listed { codes, txt, .. } => {
                result.status = LegacyRblStatus::Listed;
                result.a_records = Some(codes.iter().map(ToString::to_string).collect());
                result.txt_records = txt;
            }
            Observation::NotListed { .. } => {}
            Observation::Error { error } => {
                result.status = match error {
                    ObservationError::UnknownCode { .. } => LegacyRblStatus::UnknownRblResponse,
                    ObservationError::Refused { .. }
                    | ObservationError::RblUnhealthy
                    | ObservationError::CircuitOpen => LegacyRblStatus::ErrorRblQuery,
                    ObservationError::Hijacked { .. }
                    | ObservationError::ServFail
                    | ObservationError::ServerRefused
                    | ObservationError::Timeout
                    | ObservationError::Transport { .. } => LegacyRblStatus::ErrorResolver,
                };
                result.error_message = Some(error.to_string());
            }
        }
        result
    }
}

/// Summary of the legacy check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct LegacySummary {
    /// Number of RBLs checked.
    total_rbls_checked: usize,
    /// Zones listing the address.
    rbls_listed_on: Vec<String>,
    /// Zones whose lookup failed.
    rbls_with_error: Vec<String>,
}

/// The legacy check response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct LegacyCheckResponse {
    /// The checked address.
    queried_ip: String,
    /// When the check ran.
    #[schema(value_type = String, format = DateTime)]
    check_timestamp: Timestamp,
    /// Overall result.
    overall_status: LegacyOverallStatus,
    /// One entry per RBL.
    rbl_results: Vec<LegacyRblResult>,
    /// Summary.
    summary: LegacySummary,
}

/// Builds the legacy response; `None` if every lookup failed.
fn legacy_response(check: IpCheck, now: Timestamp) -> Option<LegacyCheckResponse> {
    let results: Vec<LegacyRblResult> = check.results.into_iter().map(Into::into).collect();
    let mut listed_on = Vec::new();
    let mut with_error = Vec::new();
    for result in &results {
        match result.status {
            LegacyRblStatus::Listed => listed_on.push(result.rbl_domain.clone()),
            LegacyRblStatus::NotListed => {}
            _ => with_error.push(result.rbl_domain.clone()),
        }
    }
    if !results.is_empty() && with_error.len() == results.len() {
        return None;
    }
    let overall_status = if !listed_on.is_empty() {
        LegacyOverallStatus::Listed
    } else if with_error.is_empty() {
        LegacyOverallStatus::NotListed
    } else {
        LegacyOverallStatus::PartialError
    };
    Some(LegacyCheckResponse {
        queried_ip: check.ip.to_string(),
        check_timestamp: now,
        overall_status,
        summary: LegacySummary {
            total_rbls_checked: results.len(),
            rbls_listed_on: listed_on,
            rbls_with_error: with_error,
        },
        rbl_results: results,
    })
}

/// Parses and guards the `ip` parameter (`400` like the old service).
fn parse_ip(input: Option<&str>, allow_private: bool) -> Result<IpAddr, ApiError> {
    let invalid = |detail: &str| ApiError::BadRequest {
        detail: detail.to_owned(),
        errors: vec![FieldError::parameter("ip", detail)],
    };
    let ip = input
        .ok_or_else(|| invalid("the `ip` parameter is required"))?
        .trim()
        .parse::<IpAddr>()
        .map_err(|_| invalid("not an IP address"))?
        .to_canonical();
    if !allow_private && !is_global(ip) {
        return Err(invalid("non-global addresses are not checked"));
    }
    Ok(ip)
}

/// Checks an address against all enabled RBLs (deprecated; use `GET /api/v1/checks/{ip}`).
#[utoipa::path(
    get,
    path = "/api/v1/check",
    tag = "legacy",
    params(LegacyCheckQuery),
    security(("api_key" = ["checks:run"]), ("bearer" = ["checks:run"])),
    responses(
        (status = 200, description = "The old response shape", body = LegacyCheckResponse,
            headers(
                ("Deprecation" = String, description = "RFC 9745 deprecation date"),
                ("Sunset" = String, description = "RFC 8594 removal date"),
            )),
        (status = 400, description = "Missing or invalid `ip`", body = Problem, content_type = "application/problem+json"),
        (status = 503, description = "Every lookup failed or the check capacity is exhausted", body = Problem, content_type = "application/problem+json"),
    ),
)]
#[deprecated = "use GET /api/v1/checks/{ip}"]
pub(crate) async fn legacy_check<D: Deps>(
    State(state): State<AppState<D>>,
    _auth: Auth<RequireChecks>,
    ApiQuery(query): ApiQuery<LegacyCheckQuery>,
) -> Result<Response, ApiError> {
    let ip = parse_ip(query.ip.as_deref(), state.config().allow_private_targets)?;
    let headers = deprecation_headers(&state.config().legacy, &format!("/api/v1/checks/{ip}"));
    let checks = state.engine()?.check_now(vec![ip], None, true).await?;
    let check = checks
        .into_iter()
        .next()
        .ok_or_else(|| ApiError::Internal("the engine returned no result".to_owned()))?;
    let body = legacy_response(check, state.now()).ok_or_else(|| {
        ApiError::Unavailable("all RBL checks failed, unable to determine status".to_owned())
    })?;
    Ok((headers, Json(body)).into_response())
}

/// The old status page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct LegacyStatus {
    /// Always `OK`.
    #[schema(example = "OK")]
    status: &'static str,
    /// Process uptime, such as `1 day(s), 0 hour(s), 5 minute(s), 3 second(s)`.
    uptime: String,
    /// Start of the most recent scheduled scan.
    #[schema(value_type = Option<String>, format = DateTime)]
    last_scheduled_scan: Option<Timestamp>,
}

/// Formats an uptime like the old service (leading zero units omitted).
fn format_uptime(uptime: Duration) -> String {
    let total = uptime.as_secs();
    let (days, hours, minutes, seconds) = (
        total / 86_400,
        total % 86_400 / 3_600,
        total % 3_600 / 60,
        total % 60,
    );
    let mut text = String::new();
    if days > 0 {
        let _ = write!(text, "{days} day(s), ");
    }
    if hours > 0 || days > 0 {
        let _ = write!(text, "{hours} hour(s), ");
    }
    if minutes > 0 || hours > 0 || days > 0 {
        let _ = write!(text, "{minutes} minute(s), ");
    }
    let _ = write!(text, "{seconds} second(s)");
    text
}

/// The old status page (deprecated; use `/readyz` and `GET /api/v1/stats`).
#[utoipa::path(
    get,
    path = "/",
    tag = "legacy",
    responses(
        (status = 200, description = "The old status shape", body = LegacyStatus),
    ),
)]
#[deprecated = "use /readyz and GET /api/v1/stats"]
pub(crate) async fn legacy_status<D: Deps>(
    State(state): State<AppState<D>>,
) -> Result<Response, ApiError> {
    let filter = ScanFilter {
        trigger: Some(blacklister_core::domain::ScanTrigger::Schedule),
        ..ScanFilter::default()
    };
    let last = state
        .store()
        .list_runs(&filter, &PageRequest::first(1))
        .await?
        .items
        .into_iter()
        .next();
    let body = LegacyStatus {
        status: "OK",
        uptime: format_uptime(state.uptime()),
        last_scheduled_scan: last.map(|run| run.started_at),
    };
    let headers = deprecation_headers(&state.config().legacy, "/readyz");
    Ok((headers, Json(body)).into_response())
}

#[cfg(test)]
mod tests;
