//! `/api/v1/listings` and `/api/v1/ips`: the current listing state of monitored addresses.

use std::{collections::HashMap, net::IpAddr};

use axum::{
    Json,
    extract::{OriginalUri, State},
};
use blacklister_core::{
    domain::{Observation, RblId, ScanRunId, TargetId, overall_status},
    ports::Deps,
    storage::{
        EventFilter, EventRepo, ListingFilter, ListingState, Page, RblFilter, RblRepo, StateRepo,
        TargetRepo,
    },
};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};

use super::{EventDto, RblRefDto, targets::TargetDto};
use crate::api::{
    auth::{Auth, RequireRead},
    error::{ApiError, FieldError, Problem},
    extract::{ApiPath, ApiQuery},
    pagination::{PageBody, PageParams, Paginated},
    schemas::{ListingSort, ListingStatus, Severity},
    state::AppState,
};

/// The listing and per-address routes.
pub(super) fn routes<D: Deps>() -> OpenApiRouter<AppState<D>> {
    OpenApiRouter::new()
        .routes(routes!(list_listings))
        .routes(routes!(get_ip))
        .routes(routes!(list_ip_events))
}

/// A change that has been observed but not yet confirmed (flap damping).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub(crate) struct PendingDto {
    /// The status the pair is moving towards.
    status: ListingStatus,
    /// Consecutive observations of that status so far.
    count: u8,
    /// When the first of those observations was made.
    #[schema(value_type = String, format = DateTime)]
    since: Timestamp,
}

/// The current state of one (IP, RBL) pair.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub(crate) struct ListingDto {
    /// The address (canonical form).
    #[schema(value_type = String, example = "198.51.100.7")]
    ip: IpAddr,
    /// The RBL.
    rbl: RblRefDto,
    /// Confirmed status.
    status: ListingStatus,
    /// Severity while listed; after a clearing, the severity the listing had.
    severity: Option<Severity>,
    /// When the current status was entered; `null` while unknown.
    #[schema(value_type = Option<String>, format = DateTime)]
    since: Option<Timestamp>,
    /// An unconfirmed change, if any.
    pending: Option<PendingDto>,
    /// Failed lookups since the last successful one.
    consecutive_errors: u32,
    /// When the pair was last looked up, successfully or not.
    #[schema(value_type = Option<String>, format = DateTime)]
    last_checked_at: Option<Timestamp>,
    /// When the pair was last looked up successfully.
    #[schema(value_type = Option<String>, format = DateTime)]
    last_success_at: Option<Timestamp>,
    /// A records of the last listing answer (recognized and unrecognized `127.0.0.0/8`
    /// codes); empty unless the last successful lookup was a listing.
    #[schema(value_type = Vec<String>, example = json!(["127.0.0.2"]))]
    a_records: Vec<String>,
    /// TXT records of the last listing answer, if they were fetched.
    txt: Option<Vec<String>>,
    /// The last lookup error; `null` after a successful lookup.
    last_error: Option<String>,
    /// The scan that last looked the pair up.
    #[schema(value_type = Option<uuid::Uuid>)]
    last_scan_id: Option<ScanRunId>,
}

impl ListingDto {
    /// The DTO of `row`, whose RBL is `rbl`.
    fn new(row: ListingState, rbl: RblRefDto) -> Self {
        let (a_records, txt) = match row.last_answer {
            Some(Observation::Listed {
                codes,
                unknown_extra_codes,
                txt,
            }) => {
                let mut codes: Vec<_> = codes.into_iter().chain(unknown_extra_codes).collect();
                codes.sort_unstable();
                codes.dedup();
                (codes.iter().map(ToString::to_string).collect(), txt)
            }
            _ => (Vec::new(), None),
        };
        Self {
            ip: row.ip,
            rbl,
            status: row.state.status.into(),
            severity: row.severity.map(Into::into),
            since: row.state.since,
            pending: row.state.pending.map(|pending| PendingDto {
                status: pending.status.into(),
                count: pending.count,
                since: pending.since,
            }),
            consecutive_errors: row.state.consecutive_errors,
            last_checked_at: row.last_checked_at,
            last_success_at: row.last_success_at,
            a_records,
            txt,
            last_error: row.last_error.map(|error| error.to_string()),
            last_scan_id: row.last_scan_id,
        }
    }
}

/// Converts rows into DTOs, attaching the RBL of each.
///
/// The catalog is small, so it is loaded whole. A row whose RBL vanished between the two
/// reads (deleting an RBL deletes its rows) is dropped.
async fn listing_dtos<D: Deps>(
    state: &AppState<D>,
    rows: Vec<ListingState>,
) -> Result<Vec<ListingDto>, ApiError> {
    if rows.is_empty() {
        return Ok(Vec::new());
    }
    let rbls: HashMap<RblId, RblRefDto> = state
        .store()
        .list_rbls(&RblFilter::default())
        .await?
        .into_iter()
        .map(|rbl| {
            (
                rbl.id,
                RblRefDto {
                    id: rbl.id,
                    zone: rbl.definition.zone.to_string(),
                    name: rbl.definition.name,
                },
            )
        })
        .collect();
    Ok(rows
        .into_iter()
        .filter_map(|row| {
            let rbl = rbls.get(&row.rbl_id)?.clone();
            Some(ListingDto::new(row, rbl))
        })
        .collect())
}

/// Filters of `GET /listings`.
#[derive(Debug, Clone, Default, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub(crate) struct ListingQuery {
    /// Only rows with this status.
    state: Option<ListingStatus>,
    /// Only rows of this RBL.
    #[param(value_type = Option<uuid::Uuid>)]
    rbl: Option<RblId>,
    /// Only rows whose severity is at least this (rows without a severity never match).
    severity: Option<Severity>,
    /// Only rows whose address is inside this target's block.
    #[param(value_type = Option<uuid::Uuid>)]
    target_id: Option<TargetId>,
    /// Only rows whose address is covered by an enabled target carrying this label.
    label: Option<String>,
    /// Only rows of this address (IPv4-mapped IPv6 addresses are unmapped).
    #[param(value_type = Option<String>, example = "198.51.100.7")]
    ip: Option<IpAddr>,
    /// Only rows whose status changed at or after this time (RFC 3339).
    #[param(value_type = Option<String>, format = DateTime, example = "2026-01-01T00:00:00Z")]
    changed_since: Option<Timestamp>,
    /// Order: `ip` (by address, then RBL; the default) or `recent` (most recently changed
    /// first).
    sort: Option<ListingSort>,
}

/// Lists the current state of (IP, RBL) pairs. Addresses no longer covered by an enabled
/// target are excluded.
#[utoipa::path(
    get,
    path = "/api/v1/listings",
    tag = "listings",
    params(ListingQuery, PageParams),
    security(("bearer" = ["read"]), ("api_key" = ["read"])),
    responses(
        (status = 200, description = "One page of listing rows in the requested order", body = PageBody<ListingDto>),
        (status = 400, description = "Malformed query", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid filter", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub(crate) async fn list_listings<D: Deps>(
    State(state): State<AppState<D>>,
    _auth: Auth<RequireRead>,
    OriginalUri(uri): OriginalUri,
    ApiQuery(query): ApiQuery<ListingQuery>,
    ApiQuery(page): ApiQuery<PageParams>,
) -> Result<Paginated<ListingDto>, ApiError> {
    if query.label.as_deref().is_some_and(str::is_empty) {
        return Err(ApiError::invalid_field(FieldError::parameter(
            "label",
            "must not be empty",
        )));
    }
    let filter = ListingFilter {
        status: query.state.map(Into::into),
        rbl_id: query.rbl,
        min_severity: query.severity.map(Into::into),
        target_id: query.target_id,
        label: query.label,
        ip: query.ip.map(|ip| ip.to_canonical()),
        changed_since: query.changed_since,
        include_orphans: false,
        sort: query.sort.map_or_default(Into::into),
    };
    let page = state
        .store()
        .list_listings(&filter, &page.to_request()?)
        .await?;
    let items = listing_dtos(&state, page.items).await?;
    Ok(Paginated::new(
        Page {
            items,
            next_cursor: page.next_cursor,
        },
        uri,
    ))
}

/// Everything known about one address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub(crate) struct IpSummaryDto {
    /// The address (canonical form).
    #[schema(value_type = String, example = "198.51.100.7")]
    ip: IpAddr,
    /// `listed` if any RBL lists it, `not_listed` if at least one RBL was checked and none
    /// lists it, `unknown` otherwise.
    status: ListingStatus,
    /// Number of RBLs that currently list it.
    listed_count: u32,
    /// One row per RBL the address has state for, ordered by RBL id.
    listings: Vec<ListingDto>,
    /// The enabled targets whose block contains the address, ordered by id.
    targets: Vec<TargetDto>,
}

/// Parses the `{ip}` path segment.
fn parse_ip(raw: &str) -> Result<IpAddr, ApiError> {
    raw.parse::<IpAddr>()
        .map(|ip| ip.to_canonical())
        .map_err(|_| {
            ApiError::invalid_field(FieldError::parameter(
                "ip",
                format!("`{raw}` is not an IPv4 or IPv6 address"),
            ))
        })
}

/// Summarizes one address: overall status, the state per RBL and the targets containing it.
#[utoipa::path(
    get,
    path = "/api/v1/ips/{ip}",
    tag = "listings",
    params(("ip" = String, Path, description = "IPv4 or IPv6 address", example = "198.51.100.7")),
    security(("bearer" = ["read"]), ("api_key" = ["read"])),
    responses(
        (status = 200, description = "The address", body = IpSummaryDto),
        (status = 404, description = "The address is in no enabled target and has no state", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Not an IP address", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub(crate) async fn get_ip<D: Deps>(
    State(state): State<AppState<D>>,
    _auth: Auth<RequireRead>,
    ApiPath(raw): ApiPath<String>,
) -> Result<Json<IpSummaryDto>, ApiError> {
    let ip = parse_ip(&raw)?;
    let rows = state.store().listing_states_for_ip(ip).await?;
    let targets = state.store().targets_covering(ip).await?;
    if rows.is_empty() && targets.is_empty() {
        return Err(ApiError::NotFound {
            entity: "ip",
            id: ip.to_string(),
        });
    }
    let listings = listing_dtos(&state, rows).await?;
    let status = overall_status(listings.iter().map(|row| row.status.into()));
    let listed = listings
        .iter()
        .filter(|row| row.status == ListingStatus::Listed)
        .count();
    Ok(Json(IpSummaryDto {
        ip,
        status: status.into(),
        listed_count: u32::try_from(listed).unwrap_or(u32::MAX),
        listings,
        targets: targets.into_iter().map(TargetDto::from).collect(),
    }))
}

/// Lists the events of one address, newest first.
#[utoipa::path(
    get,
    path = "/api/v1/ips/{ip}/events",
    tag = "listings",
    params(
        ("ip" = String, Path, description = "IPv4 or IPv6 address", example = "198.51.100.7"),
        PageParams,
    ),
    security(("bearer" = ["read"]), ("api_key" = ["read"])),
    responses(
        (status = 200, description = "One page of events, newest first", body = PageBody<EventDto>),
        (status = 400, description = "Malformed query", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Not an IP address", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub(crate) async fn list_ip_events<D: Deps>(
    State(state): State<AppState<D>>,
    _auth: Auth<RequireRead>,
    OriginalUri(uri): OriginalUri,
    ApiPath(raw): ApiPath<String>,
    ApiQuery(page): ApiQuery<PageParams>,
) -> Result<Paginated<EventDto>, ApiError> {
    let ip = parse_ip(&raw)?;
    let filter = EventFilter {
        ip: Some(ip),
        ..EventFilter::default()
    };
    let page = state
        .store()
        .list_events(&filter, &page.to_request()?)
        .await?;
    Ok(Paginated::new(page.map(EventDto::from), uri))
}

#[cfg(test)]
mod tests;
