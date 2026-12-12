//! `/api/v1/notifications`: the notification outbox and its delivery attempts.

use axum::{
    Json,
    extract::{OriginalUri, State},
    http::StatusCode,
};
use blacklister_core::{
    domain::{ChannelId, NotificationId},
    ports::Deps,
    storage::{
        DeliveryAttempt, Notification, NotificationDetail, NotificationListFilter,
        NotificationStatus as DomainNotificationStatus, OutboxRepo,
    },
};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};

use super::audit;
use crate::api::{
    auth::{Auth, RequireRead, RequireWrite},
    error::{ApiError, Problem},
    extract::{ApiPath, ApiQuery},
    pagination::{PageBody, PageParams, Paginated},
    schemas::{AttemptOutcome, NotificationStatus, NotificationType},
    state::AppState,
};

/// The notification routes.
pub(super) fn routes<D: Deps>() -> OpenApiRouter<AppState<D>> {
    OpenApiRouter::new()
        .routes(routes!(list_notifications))
        .routes(routes!(get_notification, discard_notification))
        .routes(routes!(retry_notification))
}

/// One outbox row: one message for one channel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub(crate) struct NotificationDto {
    /// Id; also the `webhook-id` of every delivery attempt.
    #[schema(value_type = uuid::Uuid)]
    id: NotificationId,
    /// Destination channel.
    #[schema(value_type = uuid::Uuid)]
    channel_id: ChannelId,
    /// Kind of message.
    #[serde(rename = "type")]
    kind: NotificationType,
    /// Idempotency key, unique per channel (`scan:{id}` or `event:{id}`).
    #[schema(example = "scan:0190a5b4-0000-7000-8000-000000000000")]
    dedupe_key: String,
    /// Delivery state.
    status: NotificationStatus,
    /// Attempts started so far.
    attempts: u32,
    /// Earliest time of the next attempt.
    #[schema(value_type = String, format = DateTime)]
    next_attempt_at: Timestamp,
    /// Until when the current claim of a dispatcher is valid.
    #[schema(value_type = Option<String>, format = DateTime)]
    locked_until: Option<Timestamp>,
    /// Error of the last failed attempt.
    last_error: Option<String>,
    /// HTTP status of the last attempt, for HTTP channels.
    last_http_status: Option<u16>,
    /// Creation time.
    #[schema(value_type = String, format = DateTime)]
    created_at: Timestamp,
    /// Delivery time.
    #[schema(value_type = Option<String>, format = DateTime)]
    delivered_at: Option<Timestamp>,
}

impl From<Notification> for NotificationDto {
    fn from(notification: Notification) -> Self {
        Self {
            id: notification.id,
            channel_id: notification.channel_id,
            kind: notification.payload.kind().into(),
            dedupe_key: notification.dedupe_key,
            status: notification.status.into(),
            attempts: notification.attempts,
            next_attempt_at: notification.next_attempt_at,
            locked_until: notification.locked_until,
            last_error: notification.last_error,
            last_http_status: notification.last_http_status,
            created_at: notification.created_at,
            delivered_at: notification.delivered_at,
        }
    }
}

/// One delivery attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub(crate) struct DeliveryAttemptDto {
    /// Attempt number, starting at 1.
    attempt: u32,
    /// When the attempt started.
    #[schema(value_type = String, format = DateTime)]
    started_at: Timestamp,
    /// How long it took, in milliseconds.
    duration_ms: u64,
    /// How it ended.
    outcome: AttemptOutcome,
    /// HTTP status, for HTTP channels.
    http_status: Option<u16>,
    /// Error description.
    error: Option<String>,
}

impl From<DeliveryAttempt> for DeliveryAttemptDto {
    fn from(attempt: DeliveryAttempt) -> Self {
        Self {
            attempt: attempt.attempt,
            started_at: attempt.started_at,
            duration_ms: attempt.duration_ms,
            outcome: attempt.outcome.into(),
            http_status: attempt.http_status,
            error: attempt.error,
        }
    }
}

/// A notification with its message and delivery attempts.
#[derive(Debug, Clone, PartialEq, Serialize, ToSchema)]
pub(crate) struct NotificationDetailDto {
    /// The outbox row.
    #[serde(flatten)]
    notification: NotificationDto,
    /// The message: the Standard Webhooks envelope `{type, timestamp, data}` sent to
    /// webhooks.
    #[schema(value_type = Object)]
    payload: serde_json::Value,
    /// Delivery attempts, oldest first.
    attempts: Vec<DeliveryAttemptDto>,
}

impl From<NotificationDetail> for NotificationDetailDto {
    fn from(detail: NotificationDetail) -> Self {
        let payload =
            serde_json::to_value(&detail.notification.payload).unwrap_or(serde_json::Value::Null);
        Self {
            notification: detail.notification.into(),
            payload,
            attempts: detail.attempts.into_iter().map(Into::into).collect(),
        }
    }
}

/// Filters of `GET /notifications`.
#[derive(Debug, Clone, Default, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub(crate) struct NotificationQuery {
    /// Only notifications in this delivery state.
    status: Option<NotificationStatus>,
    /// Only notifications of this channel.
    #[param(value_type = Option<uuid::Uuid>)]
    channel_id: Option<ChannelId>,
}

/// Lists notifications.
#[utoipa::path(
    get,
    path = "/api/v1/notifications",
    tag = "notifications",
    params(NotificationQuery, PageParams),
    security(("bearer" = ["read"])),
    responses(
        (status = 200, description = "One page of notifications, newest first", body = PageBody<NotificationDto>),
        (status = 400, description = "Malformed query", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub(crate) async fn list_notifications<D: Deps>(
    State(state): State<AppState<D>>,
    _auth: Auth<RequireRead>,
    OriginalUri(uri): OriginalUri,
    ApiQuery(query): ApiQuery<NotificationQuery>,
    ApiQuery(page): ApiQuery<PageParams>,
) -> Result<Paginated<NotificationDto>, ApiError> {
    let filter = NotificationListFilter {
        status: query.status.map(Into::into),
        channel_id: query.channel_id,
    };
    let page = state
        .store()
        .list_notifications(&filter, &page.to_request()?)
        .await?;
    Ok(Paginated::new(page.map(NotificationDto::from), uri))
}

/// Returns one notification with its message and delivery attempts.
#[utoipa::path(
    get,
    path = "/api/v1/notifications/{id}",
    tag = "notifications",
    params(("id" = uuid::Uuid, Path, description = "Notification id")),
    security(("bearer" = ["read"])),
    responses(
        (status = 200, description = "The notification", body = NotificationDetailDto),
        (status = 404, description = "No such notification", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub(crate) async fn get_notification<D: Deps>(
    State(state): State<AppState<D>>,
    _auth: Auth<RequireRead>,
    ApiPath(id): ApiPath<NotificationId>,
) -> Result<Json<NotificationDetailDto>, ApiError> {
    Ok(Json(state.store().get_notification(id).await?.into()))
}

/// Discards a dead notification: the row and its delivery attempts are deleted, so the
/// message is never sent. Only `dead` notifications can be discarded; dead rows that are
/// neither retried nor discarded are deleted after `retention.dead_notifications_days`.
#[utoipa::path(
    delete,
    path = "/api/v1/notifications/{id}",
    tag = "notifications",
    params(("id" = uuid::Uuid, Path, description = "Notification id")),
    security(("bearer" = ["write"])),
    responses(
        (status = 204, description = "Discarded"),
        (status = 404, description = "No such notification", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "The notification is not dead", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub(crate) async fn discard_notification<D: Deps>(
    State(state): State<AppState<D>>,
    auth: Auth<RequireWrite>,
    ApiPath(id): ApiPath<NotificationId>,
) -> Result<StatusCode, ApiError> {
    let current = state.store().get_notification(id).await?.notification;
    ensure_dead(&current, "discarded")?;
    let before = NotificationDto::from(state.store().discard_notification(id).await?);
    audit(
        &state,
        auth.principal(),
        "notification.discard",
        "notification",
        Some(id.to_string()),
        Some(serde_json::json!({ "before": before })),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

/// A conflict unless `notification` is dead; `action` completes "only dead notifications can
/// be ...".
fn ensure_dead(notification: &Notification, action: &str) -> Result<(), ApiError> {
    if notification.status == DomainNotificationStatus::Dead {
        return Ok(());
    }
    let status = serde_json::to_value(NotificationStatus::from(notification.status))
        .ok()
        .and_then(|value| value.as_str().map(str::to_owned))
        .unwrap_or_default();
    Err(ApiError::Conflict(format!(
        "only dead notifications can be {action}; this one is {status}"
    )))
}

/// Retries a dead notification: it becomes `pending` with zero attempts, due now, and the
/// last error is cleared. Only `dead` notifications can be retried.
#[utoipa::path(
    post,
    path = "/api/v1/notifications/{id}/retry",
    tag = "notifications",
    params(("id" = uuid::Uuid, Path, description = "Notification id")),
    security(("bearer" = ["write"])),
    responses(
        (status = 200, description = "The revived notification", body = NotificationDto),
        (status = 404, description = "No such notification", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "The notification is not dead", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub(crate) async fn retry_notification<D: Deps>(
    State(state): State<AppState<D>>,
    auth: Auth<RequireWrite>,
    ApiPath(id): ApiPath<NotificationId>,
) -> Result<Json<NotificationDto>, ApiError> {
    let current = state.store().get_notification(id).await?.notification;
    ensure_dead(&current, "retried")?;
    let before = NotificationDto::from(current);
    let after = NotificationDto::from(state.store().revive_notification(id, state.now()).await?);
    audit(
        &state,
        auth.principal(),
        "notification.retry",
        "notification",
        Some(id.to_string()),
        Some(serde_json::json!({ "before": before, "after": after })),
    )
    .await;
    Ok(Json(after))
}

#[cfg(test)]
mod tests;
