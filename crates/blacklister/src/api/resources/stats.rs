//! `/api/v1/stats`: aggregate numbers for dashboards.

use axum::{Json, extract::State};
use blacklister_core::{
    domain::{RblId, ScanRunId},
    ports::Deps,
    storage::{ListingCount, OutboxRepo, ScanRepo, ScanRun, StateRepo},
};
use jiff::Timestamp;
use serde::Serialize;
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};

use crate::api::{
    auth::{Auth, RequireRead},
    error::ApiError,
    schemas::{ScanStatus, ScanTrigger, Severity},
    state::AppState,
};

/// The stats routes.
pub(super) fn routes<D: Deps>() -> OpenApiRouter<AppState<D>> {
    OpenApiRouter::new().routes(routes!(get_stats))
}

/// Aggregate numbers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub(crate) struct StatsDto {
    /// Listing numbers (rows of deleted targets excluded).
    listings: ListingStatsDto,
    /// Notification outbox numbers.
    outbox: OutboxStatsDto,
    /// Scan numbers.
    scans: ScanStatsDto,
}

/// Listing numbers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub(crate) struct ListingStatsDto {
    /// Distinct addresses with a recorded state.
    tracked_ips: u64,
    /// Distinct addresses listed on at least one RBL.
    listed_ips: u64,
    /// Listed (address, RBL) pairs.
    listed_pairs: u64,
    /// Listed pairs by RBL and severity.
    by_rbl: Vec<ListingCountDto>,
}

/// Listed pairs of one RBL at one severity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
pub(crate) struct ListingCountDto {
    /// The RBL.
    #[schema(value_type = uuid::Uuid)]
    rbl_id: RblId,
    /// Severity; `null` if unknown.
    severity: Option<Severity>,
    /// Number of listed pairs.
    count: u64,
}

impl From<ListingCount> for ListingCountDto {
    fn from(count: ListingCount) -> Self {
        Self {
            rbl_id: count.rbl_id,
            severity: count.severity.map(Severity::from),
            count: count.count,
        }
    }
}

/// Notification outbox numbers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
pub(crate) struct OutboxStatsDto {
    /// Waiting for delivery (paused ones included).
    pending: u64,
    /// Being delivered (paused ones included).
    sending: u64,
    /// Given up (retry with `POST /notifications/{id}/retry`).
    dead: u64,
    /// Pending or sending notifications of disabled channels: kept, and delivered once the
    /// channel is enabled again.
    paused: u64,
}

/// A scan run summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub(crate) struct ScanSummaryDto {
    /// Run id.
    #[schema(value_type = uuid::Uuid)]
    id: ScanRunId,
    /// What started it.
    trigger: ScanTrigger,
    /// Lifecycle state.
    status: ScanStatus,
    /// Start time.
    #[schema(value_type = String, format = DateTime)]
    started_at: Timestamp,
    /// End time; `null` while running.
    #[schema(value_type = Option<String>, format = DateTime)]
    finished_at: Option<Timestamp>,
}

impl From<ScanRun> for ScanSummaryDto {
    fn from(run: ScanRun) -> Self {
        Self {
            id: run.id,
            trigger: run.trigger.into(),
            status: run.status.into(),
            started_at: run.started_at,
            finished_at: run.finished_at,
        }
    }
}

/// Scan numbers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub(crate) struct ScanStatsDto {
    /// The running scan, if any.
    running: Option<ScanSummaryDto>,
    /// The most recent completed scan.
    last_completed: Option<ScanSummaryDto>,
}

/// Returns aggregate listing, outbox and scan numbers.
#[utoipa::path(
    get,
    path = "/api/v1/stats",
    tag = "stats",
    security(("bearer" = ["read"])),
    responses((status = 200, description = "Aggregate numbers", body = StatsDto)),
)]
pub(crate) async fn get_stats<D: Deps>(
    State(state): State<AppState<D>>,
    _auth: Auth<RequireRead>,
) -> Result<Json<StatsDto>, ApiError> {
    let store = state.store();
    let (listings, outbox, running, last_completed) = tokio::try_join!(
        store.listing_stats(),
        store.outbox_counts(state.config().paused_kinds),
        store.running_runs(),
        store.last_completed_run(),
    )?;
    Ok(Json(StatsDto {
        listings: ListingStatsDto {
            tracked_ips: listings.tracked_ips,
            listed_ips: listings.listed_ips,
            listed_pairs: listings.listed_pairs,
            by_rbl: listings.by_rbl.into_iter().map(Into::into).collect(),
        },
        outbox: OutboxStatsDto {
            pending: outbox.pending,
            sending: outbox.sending,
            dead: outbox.dead,
            paused: outbox.paused,
        },
        scans: ScanStatsDto {
            running: running.into_iter().next().map(Into::into),
            last_completed: last_completed.map(Into::into),
        },
    }))
}

#[cfg(test)]
mod tests {
    use axum::http::StatusCode;
    use serde_json::json;

    use crate::api::tests::TestApp;

    #[tokio::test]
    async fn empty_store() {
        let app = TestApp::new().await;
        let response = app.get("/api/v1/stats").token(&app.read).send().await;
        response.assert_status(StatusCode::OK);
        assert_eq!(
            response.json(),
            json!({
                "listings": { "tracked_ips": 0, "listed_ips": 0, "listed_pairs": 0, "by_rbl": [] },
                "outbox": { "pending": 0, "sending": 0, "dead": 0, "paused": 0 },
                "scans": { "running": null, "last_completed": null }
            })
        );
    }

    #[tokio::test]
    async fn notifications_of_disabled_channels_are_paused() {
        use blacklister_core::{
            domain::{
                ChannelId, NotificationData, NotificationFilter, NotificationId,
                NotificationPayload, TestMessage,
            },
            storage::{ChannelConfig, ChannelRepo, NewChannel, NewNotification, OutboxRepo},
        };

        let app = TestApp::new().await;
        let now = app.state.now();
        let channel_id = ChannelId::generate();
        app.store()
            .create_channel(
                NewChannel {
                    id: channel_id,
                    name: "off".to_owned(),
                    config: ChannelConfig::Email {
                        to: vec!["ops@example.com".to_owned()],
                        subject_prefix: None,
                    },
                    secret: None,
                    filter: NotificationFilter::default(),
                    digest: true,
                    enabled: false,
                },
                now,
            )
            .await
            .unwrap();
        app.store()
            .enqueue_notification(NewNotification {
                id: NotificationId::generate(),
                channel_id,
                dedupe_key: "event:1".to_owned(),
                payload: NotificationPayload {
                    timestamp: now,
                    data: NotificationData::Test(TestMessage {
                        channel_id,
                        message: "hello".to_owned(),
                    }),
                },
                suppressed: false,
                created_at: now,
            })
            .await
            .unwrap();
        let response = app.get("/api/v1/stats").token(&app.read).send().await;
        response.assert_status(StatusCode::OK);
        assert_eq!(
            response.json()["outbox"],
            json!({ "pending": 1, "sending": 0, "dead": 0, "paused": 1 })
        );
    }

    #[tokio::test]
    async fn requires_read() {
        let app = TestApp::new().await;
        app.get("/api/v1/stats")
            .send()
            .await
            .problem("unauthorized");
    }
}
