//! `/api/v1/checks`: on-demand lookups that never change listing state.

use std::{collections::HashSet, net::IpAddr, str::FromStr};

use axum::{Json, extract::State};
use blacklister_core::{
    domain::{Observation, ObservationError, RblId, address_scope},
    engine::{IpCheck, RblCheck},
    ports::Deps,
};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};

use super::RblRefDto;
use crate::api::{
    auth::{Auth, RequireChecks},
    error::{ApiError, FieldError, Problem},
    extract::{ApiJson, ApiPath, ApiQuery},
    schemas::{ListingStatus, Severity},
    state::{ApiConfig, AppState},
};

/// Most addresses per batch.
const MAX_BATCH: usize = 20;

/// The check routes.
pub(super) fn routes<D: Deps>() -> OpenApiRouter<AppState<D>> {
    OpenApiRouter::new()
        .routes(routes!(check_ip))
        .routes(routes!(check_batch))
}

/// The outcome of one lookup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum CheckStatus {
    /// The RBL lists the address.
    Listed,
    /// The RBL does not list the address.
    NotListed,
    /// The lookup failed or its answer cannot be trusted.
    Error,
}

/// Why a lookup produced no usable answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub(crate) struct CheckErrorDto {
    /// Machine-readable kind.
    #[schema(example = "hijacked")]
    kind: String,
    /// Human-readable explanation.
    #[schema(
        example = "resolver returned non-DNSBL answers [203.0.113.9] (hijacked or rewritten)"
    )]
    detail: String,
}

impl From<&ObservationError> for CheckErrorDto {
    fn from(error: &ObservationError) -> Self {
        Self {
            kind: error.label().to_owned(),
            detail: error.to_string(),
        }
    }
}

/// The result of looking one address up in one RBL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub(crate) struct RblCheckDto {
    /// The RBL.
    rbl: RblRefDto,
    /// Outcome.
    status: CheckStatus,
    /// Severity of the listing, if listed.
    severity: Option<Severity>,
    /// Recognized listing return codes, if listed.
    #[schema(example = json!(["127.0.0.2"]))]
    codes: Vec<String>,
    /// Meanings of those codes.
    meanings: Vec<String>,
    /// Every A record of the answer, including codes the zone definition does not know.
    #[schema(example = json!(["127.0.0.2"]))]
    a_records: Vec<String>,
    /// TXT records of a listing; `null` unless requested with `include_txt` and fetched
    /// successfully. Untrusted input: escape before rendering.
    txt: Option<Vec<String>>,
    /// Why the lookup failed, for `error`.
    error: Option<CheckErrorDto>,
    /// Lookup time in milliseconds.
    duration_ms: u64,
}

fn addresses<T: ToString>(items: &[T]) -> Vec<String> {
    items.iter().map(ToString::to_string).collect()
}

impl From<RblCheck> for RblCheckDto {
    fn from(check: RblCheck) -> Self {
        let (status, codes, a_records, txt, error) = match &check.observation {
            Observation::Listed {
                codes,
                unknown_extra_codes,
                txt,
            } => {
                let mut all = codes.clone();
                all.extend(unknown_extra_codes.iter().copied());
                all.sort_unstable();
                all.dedup();
                (
                    CheckStatus::Listed,
                    addresses(codes),
                    addresses(&all),
                    txt.clone(),
                    None,
                )
            }
            Observation::NotListed { .. } => {
                (CheckStatus::NotListed, Vec::new(), Vec::new(), None, None)
            }
            Observation::Error { error } => {
                let a_records = match error {
                    ObservationError::Hijacked { answers } => addresses(answers),
                    ObservationError::Refused { code, .. } => vec![code.to_string()],
                    ObservationError::UnknownCode { codes } => addresses(codes),
                    _ => Vec::new(),
                };
                (
                    CheckStatus::Error,
                    Vec::new(),
                    a_records,
                    None,
                    Some(CheckErrorDto::from(error)),
                )
            }
        };
        Self {
            rbl: check.rbl.into(),
            status,
            severity: check.severity.map(Into::into),
            codes,
            meanings: check.meanings,
            a_records,
            txt,
            error,
            duration_ms: check.duration_ms,
        }
    }
}

/// The on-demand result for one address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub(crate) struct IpCheckDto {
    /// The address in canonical form (IPv4-mapped IPv6 becomes IPv4).
    #[schema(value_type = String, example = "198.51.100.7")]
    ip: IpAddr,
    /// `listed` if any RBL lists it; `unknown` if every lookup failed.
    status: ListingStatus,
    /// One entry per RBL checked, ordered by zone.
    results: Vec<RblCheckDto>,
}

impl From<IpCheck> for IpCheckDto {
    fn from(check: IpCheck) -> Self {
        Self {
            ip: check.ip,
            status: check.status.into(),
            results: check.results.into_iter().map(Into::into).collect(),
        }
    }
}

/// Parses an address, canonicalizes it and applies the private-address guard. Returns the
/// detail of the field error on failure.
fn validate_ip(config: &ApiConfig, input: &str) -> Result<IpAddr, String> {
    let ip = IpAddr::from_str(input.trim())
        .map_err(|_| format!("`{input}` is not an IPv4 or IPv6 address"))?
        .to_canonical();
    if !config.allow_private_targets {
        let scope = address_scope(ip);
        if !scope.is_global() {
            let scope = serde_json::to_value(scope)
                .ok()
                .and_then(|value| value.as_str().map(str::to_owned))
                .unwrap_or_default();
            return Err(format!(
                "{ip} is not a global address ({scope}); private, loopback, link-local and \
                 reserved addresses would leak internal addresses to public RBLs"
            ));
        }
    }
    Ok(ip)
}

/// Removes repeated ids, keeping the first occurrence.
fn dedupe<T: Copy + Eq + std::hash::Hash>(items: Vec<T>) -> Vec<T> {
    let mut seen = HashSet::with_capacity(items.len());
    items
        .into_iter()
        .filter(|item| seen.insert(*item))
        .collect()
}

/// Query parameters of `GET /checks/{ip}`.
#[derive(Debug, Clone, Default, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub(crate) struct CheckQuery {
    /// Comma-separated RBL ids; all enabled RBLs supporting the address family when absent.
    #[param(example = "01936f3e-8c5a-7b4e-9d2f-1a2b3c4d5e6f")]
    rbls: Option<String>,
    /// Also fetch TXT records of listings (default `false`).
    include_txt: Option<bool>,
}

impl CheckQuery {
    /// The requested RBLs; `None` for all enabled ones.
    fn rbl_ids(&self) -> Result<Option<Vec<RblId>>, ApiError> {
        let Some(list) = self.rbls.as_deref() else {
            return Ok(None);
        };
        let mut ids = Vec::new();
        for part in list
            .split(',')
            .map(str::trim)
            .filter(|part| !part.is_empty())
        {
            let id = RblId::from_str(part).map_err(|_| {
                ApiError::invalid_field(FieldError::parameter(
                    "rbls",
                    format!("`{part}` is not an RBL id"),
                ))
            })?;
            ids.push(id);
        }
        Ok((!ids.is_empty()).then(|| dedupe(ids)))
    }
}

/// Checks one address now.
///
/// The address is looked up in every enabled RBL that supports its family (or in the RBLs
/// given in `rbls`). Nothing is stored. Lookups use a budget of their own so they cannot
/// starve scheduled scans; when it is exhausted the answer is `503` with `Retry-After`.
#[utoipa::path(
    get,
    path = "/api/v1/checks/{ip}",
    tag = "checks",
    params(
        ("ip" = String, Path, description = "IPv4 or IPv6 address", example = "198.51.100.7"),
        CheckQuery,
    ),
    security(("bearer" = ["checks:run"]), ("api_key" = ["checks:run"])),
    responses(
        (status = 200, description = "The result", body = IpCheckDto),
        (status = 400, description = "Malformed query", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid or non-global address, unknown RBL", body = Problem, content_type = "application/problem+json"),
        (status = 503, description = "On-demand capacity exhausted (with `Retry-After`) or engine unavailable", body = Problem, content_type = "application/problem+json",
            headers(("Retry-After" = u64, description = "Seconds to wait"))),
    ),
)]
pub(crate) async fn check_ip<D: Deps>(
    State(state): State<AppState<D>>,
    _auth: Auth<RequireChecks>,
    ApiPath(ip): ApiPath<String>,
    ApiQuery(query): ApiQuery<CheckQuery>,
) -> Result<Json<IpCheckDto>, ApiError> {
    let ip = validate_ip(state.config(), &ip)
        .map_err(|detail| ApiError::invalid_field(FieldError::parameter("ip", detail)))?;
    let rbls = query.rbl_ids()?;
    let checks = state
        .engine()?
        .check_now(vec![ip], rbls, query.include_txt.unwrap_or(false))
        .await?;
    checks
        .into_iter()
        .next()
        .map(|check| Json(check.into()))
        .ok_or_else(|| ApiError::Internal(format!("the engine returned no result for {ip}")))
}

/// A batch of addresses to check.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct CheckRequest {
    /// 1 to 20 IPv4 or IPv6 addresses. Repeated addresses (after canonicalization) are
    /// checked once.
    #[schema(example = json!(["198.51.100.7", "2001:db8::1"]))]
    ips: Vec<String>,
    /// Only these RBLs; all enabled RBLs supporting each address family when absent.
    #[serde(default)]
    #[schema(value_type = Option<Vec<uuid::Uuid>>)]
    rbls: Option<Vec<RblId>>,
    /// Also fetch TXT records of listings (default `false`).
    #[serde(default)]
    include_txt: bool,
}

/// The results of a batch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub(crate) struct CheckBatchDto {
    /// One result per distinct address, in request order.
    checks: Vec<IpCheckDto>,
}

/// Checks up to 20 addresses now.
///
/// Every address is validated first; invalid ones are reported with JSON Pointers such as
/// `/ips/3`. Repeated addresses are checked once and reported once. Nothing is stored.
#[utoipa::path(
    post,
    path = "/api/v1/checks",
    tag = "checks",
    request_body = CheckRequest,
    security(("bearer" = ["checks:run"]), ("api_key" = ["checks:run"])),
    responses(
        (status = 200, description = "The results", body = CheckBatchDto),
        (status = 422, description = "Invalid fields", body = Problem, content_type = "application/problem+json"),
        (status = 503, description = "On-demand capacity exhausted (with `Retry-After`) or engine unavailable", body = Problem, content_type = "application/problem+json",
            headers(("Retry-After" = u64, description = "Seconds to wait"))),
    ),
)]
pub(crate) async fn check_batch<D: Deps>(
    State(state): State<AppState<D>>,
    _auth: Auth<RequireChecks>,
    ApiJson(input): ApiJson<CheckRequest>,
) -> Result<Json<CheckBatchDto>, ApiError> {
    if input.ips.is_empty() || input.ips.len() > MAX_BATCH {
        return Err(ApiError::invalid_field(FieldError::body(
            "/ips",
            format!("between 1 and {MAX_BATCH} addresses are required"),
        )));
    }
    let mut errors = Vec::new();
    let mut ips = Vec::with_capacity(input.ips.len());
    for (index, ip) in input.ips.iter().enumerate() {
        match validate_ip(state.config(), ip) {
            Ok(ip) => ips.push(ip),
            Err(detail) => errors.push(FieldError::body(format!("/ips/{index}"), detail)),
        }
    }
    if input.rbls.as_ref().is_some_and(Vec::is_empty) {
        errors.push(FieldError::body(
            "/rbls",
            "at least one RBL id is required; omit the field to check all enabled RBLs",
        ));
    }
    if !errors.is_empty() {
        return Err(ApiError::invalid_fields(errors));
    }
    let checks = state
        .engine()?
        .check_now(dedupe(ips), input.rbls.map(dedupe), input.include_txt)
        .await?;
    Ok(Json(CheckBatchDto {
        checks: checks.into_iter().map(Into::into).collect(),
    }))
}

#[cfg(test)]
mod tests;
