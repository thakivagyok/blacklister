//! `/api/v1/events`: recorded listing transitions, RBL health changes and scan failures.

use std::net::IpAddr;

use axum::extract::{OriginalUri, State};
use blacklister_core::{
    domain::RblId,
    ports::Deps,
    storage::{EventFilter, EventRepo},
};
use jiff::Timestamp;
use serde::Deserialize;
use utoipa_axum::{router::OpenApiRouter, routes};

use super::EventDto;
use crate::api::{
    auth::{Auth, RequireRead},
    error::{ApiError, FieldError, Problem},
    extract::ApiQuery,
    pagination::{PageBody, PageParams, Paginated},
    schemas::EventType,
    state::AppState,
};

/// The event routes.
pub(super) fn routes<D: Deps>() -> OpenApiRouter<AppState<D>> {
    OpenApiRouter::new().routes(routes!(list_events))
}

/// Filters of `GET /events`.
#[derive(Debug, Clone, Default, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub(crate) struct EventQuery {
    /// Only events of this type.
    #[serde(rename = "type")]
    kind: Option<EventType>,
    /// Only events about this address (IPv4-mapped IPv6 addresses are unmapped).
    #[param(value_type = Option<String>, example = "198.51.100.7")]
    ip: Option<IpAddr>,
    /// Only events about this RBL.
    #[param(value_type = Option<uuid::Uuid>)]
    rbl: Option<RblId>,
    /// Only events at or after this time (RFC 3339, inclusive).
    #[param(value_type = Option<String>, format = DateTime, example = "2026-01-01T00:00:00Z")]
    since: Option<Timestamp>,
    /// Only events before this time (RFC 3339, exclusive). Must not be before `since`.
    #[param(value_type = Option<String>, format = DateTime, example = "2026-02-01T00:00:00Z")]
    until: Option<Timestamp>,
}

/// Lists events, newest first.
#[utoipa::path(
    get,
    path = "/api/v1/events",
    tag = "events",
    params(EventQuery, PageParams),
    security(("bearer" = ["read"]), ("api_key" = ["read"])),
    responses(
        (status = 200, description = "One page of events, newest first", body = PageBody<EventDto>),
        (status = 400, description = "Malformed query", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "`since` is after `until`", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub(crate) async fn list_events<D: Deps>(
    State(state): State<AppState<D>>,
    _auth: Auth<RequireRead>,
    OriginalUri(uri): OriginalUri,
    ApiQuery(query): ApiQuery<EventQuery>,
    ApiQuery(page): ApiQuery<PageParams>,
) -> Result<Paginated<EventDto>, ApiError> {
    if let (Some(since), Some(until)) = (query.since, query.until)
        && since > until
    {
        return Err(ApiError::invalid_field(FieldError::parameter(
            "until",
            "must not be before `since`",
        )));
    }
    let filter = EventFilter {
        kind: query.kind.map(Into::into),
        ip: query.ip.map(|ip| ip.to_canonical()),
        rbl_id: query.rbl,
        scan_id: None,
        since: query.since,
        until: query.until,
    };
    let page = state
        .store()
        .list_events(&filter, &page.to_request()?)
        .await?;
    Ok(Paginated::new(page.map(EventDto::from), uri))
}

#[cfg(test)]
mod tests;
