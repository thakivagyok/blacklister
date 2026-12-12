//! The notification outbox.

use std::{cmp::Reverse, time::Duration};

use jiff::Timestamp;

use super::{MemoryStore, State, count, paginate, plus};
use crate::{
    domain::NotificationId,
    storage::{
        AttemptOutcome, AttemptRecord, ClaimToken, ClaimedNotification, DeliveryAttempt,
        LeaseEpoch, MarkOutcome, NewNotification, Notification, NotificationClaim,
        NotificationDetail, NotificationListFilter, NotificationStatus, OutboxCounts, OutboxRepo,
        Page, PageRequest, PausedKinds, StoreError,
    },
};

impl State {
    /// Fences and checks that the row is `sending` under `claim`. Then records the attempt,
    /// stores its error and HTTP status on the row and returns the row for the caller to move
    /// to its next status; `None` for a stale claim (nothing written).
    fn finish_attempt(
        &mut self,
        epoch: LeaseEpoch,
        claim: NotificationClaim,
        attempt: AttemptRecord,
        outcome: AttemptOutcome,
    ) -> Result<Option<&mut Notification>, StoreError> {
        self.fence(epoch)?;
        let id = claim.id;
        let current = self.claims.get(&id).copied();
        let row = self
            .notifications
            .get_mut(&id)
            .ok_or_else(|| StoreError::not_found("notification", id))?;
        if row.status != NotificationStatus::Sending || current != Some(claim.token) {
            return Ok(None);
        }
        row.locked_until = None;
        row.last_http_status = attempt.http_status;
        row.last_error.clone_from(&attempt.error);
        self.attempts.push(DeliveryAttempt {
            notification_id: id,
            attempt: row.attempts,
            started_at: attempt.started_at,
            duration_ms: u64::try_from(attempt.duration.as_millis()).unwrap_or(u64::MAX),
            outcome,
            http_status: attempt.http_status,
            error: attempt.error,
        });
        Ok(Some(row))
    }
}

fn claimable(row: &Notification, now: Timestamp) -> bool {
    match row.status {
        NotificationStatus::Pending => row.next_attempt_at <= now,
        NotificationStatus::Sending => row.locked_until.is_none_or(|locked| locked <= now),
        NotificationStatus::Delivered
        | NotificationStatus::Dead
        | NotificationStatus::Suppressed => false,
    }
}

impl OutboxRepo for MemoryStore {
    async fn enqueue_notification(&self, new: NewNotification) -> Result<bool, StoreError> {
        let mut state = self.enter()?;
        if !state.channels.contains_key(&new.channel_id) {
            return Err(StoreError::not_found("channel", new.channel_id));
        }
        if state.has_dedupe_key(new.channel_id, &new.dedupe_key) {
            return Ok(false);
        }
        if state.notifications.contains_key(&new.id) {
            return Err(StoreError::Conflict(format!(
                "notification {} already exists",
                new.id
            )));
        }
        Ok(state.insert_notification(new))
    }

    async fn claim_notifications(
        &self,
        epoch: LeaseEpoch,
        limit: u32,
        now: Timestamp,
        lease: Duration,
        paused: PausedKinds,
    ) -> Result<Vec<ClaimedNotification>, StoreError> {
        let mut state = self.enter()?;
        state.fence(epoch)?;
        let state = &mut *state;
        let channels = &state.channels;
        // Rows of a disabled or paused channel wait until it can deliver again.
        let mut due: Vec<&mut Notification> = state
            .notifications
            .values_mut()
            .filter(|row| claimable(row, now))
            .filter(|row| {
                channels.get(&row.channel_id).is_some_and(|channel| {
                    channel.enabled && !paused.contains(channel.config.kind())
                })
            })
            .collect();
        due.sort_by_key(|row| (row.next_attempt_at, row.id));
        let locked_until = plus(now, lease);
        let mut claimed = Vec::new();
        for row in due
            .into_iter()
            .take(usize::try_from(limit).unwrap_or(usize::MAX))
        {
            row.status = NotificationStatus::Sending;
            row.locked_until = Some(locked_until);
            row.attempts = row.attempts.saturating_add(1);
            state.seq += 1;
            let token = ClaimToken(state.seq);
            state.claims.insert(row.id, token);
            claimed.push(ClaimedNotification {
                notification: row.clone(),
                token,
            });
        }
        Ok(claimed)
    }

    async fn mark_delivered(
        &self,
        epoch: LeaseEpoch,
        claim: NotificationClaim,
        attempt: AttemptRecord,
        now: Timestamp,
    ) -> Result<MarkOutcome, StoreError> {
        let mut state = self.enter()?;
        let Some(row) = state.finish_attempt(epoch, claim, attempt, AttemptOutcome::Delivered)?
        else {
            return Ok(MarkOutcome::Stale);
        };
        row.status = NotificationStatus::Delivered;
        row.delivered_at = Some(now);
        Ok(MarkOutcome::Recorded)
    }

    async fn mark_retry(
        &self,
        epoch: LeaseEpoch,
        claim: NotificationClaim,
        next_attempt_at: Timestamp,
        attempt: AttemptRecord,
    ) -> Result<MarkOutcome, StoreError> {
        let mut state = self.enter()?;
        let Some(row) = state.finish_attempt(epoch, claim, attempt, AttemptOutcome::Retryable)?
        else {
            return Ok(MarkOutcome::Stale);
        };
        row.status = NotificationStatus::Pending;
        row.next_attempt_at = next_attempt_at;
        Ok(MarkOutcome::Recorded)
    }

    async fn mark_dead(
        &self,
        epoch: LeaseEpoch,
        claim: NotificationClaim,
        attempt: AttemptRecord,
    ) -> Result<MarkOutcome, StoreError> {
        let mut state = self.enter()?;
        let Some(row) = state.finish_attempt(epoch, claim, attempt, AttemptOutcome::Permanent)?
        else {
            return Ok(MarkOutcome::Stale);
        };
        row.status = NotificationStatus::Dead;
        Ok(MarkOutcome::Recorded)
    }

    async fn release_notifications(
        &self,
        epoch: LeaseEpoch,
        claims: &[NotificationClaim],
    ) -> Result<u64, StoreError> {
        let mut state = self.enter()?;
        state.fence(epoch)?;
        let state = &mut *state;
        let mut released = 0;
        for claim in claims {
            if state.claims.get(&claim.id) == Some(&claim.token)
                && let Some(row) = state.notifications.get_mut(&claim.id)
                && row.status == NotificationStatus::Sending
            {
                row.status = NotificationStatus::Pending;
                row.locked_until = None;
                row.attempts = row.attempts.saturating_sub(1);
                released += 1;
            }
        }
        Ok(released)
    }

    async fn revive_notification(
        &self,
        id: NotificationId,
        now: Timestamp,
    ) -> Result<Notification, StoreError> {
        let mut state = self.enter()?;
        let row = state
            .notifications
            .get_mut(&id)
            .ok_or_else(|| StoreError::not_found("notification", id))?;
        if row.status != NotificationStatus::Dead {
            return Err(StoreError::Conflict(format!(
                "notification {id} is not dead"
            )));
        }
        row.status = NotificationStatus::Pending;
        row.attempts = 0;
        row.next_attempt_at = now;
        row.locked_until = None;
        row.last_error = None;
        row.last_http_status = None;
        Ok(row.clone())
    }

    async fn discard_notification(&self, id: NotificationId) -> Result<Notification, StoreError> {
        let mut state = self.enter()?;
        let row = state
            .notifications
            .get(&id)
            .ok_or_else(|| StoreError::not_found("notification", id))?;
        if row.status != NotificationStatus::Dead {
            return Err(StoreError::Conflict(format!(
                "notification {id} is not dead"
            )));
        }
        state
            .attempts
            .retain(|attempt| attempt.notification_id != id);
        state
            .notifications
            .remove(&id)
            .ok_or_else(|| StoreError::not_found("notification", id))
    }

    async fn list_notifications(
        &self,
        filter: &NotificationListFilter,
        page: &PageRequest,
    ) -> Result<Page<Notification>, StoreError> {
        let state = self.enter()?;
        let rows = state
            .notifications
            .values()
            .filter(|row| filter.status.is_none_or(|status| row.status == status))
            .filter(|row| {
                filter
                    .channel_id
                    .is_none_or(|channel_id| row.channel_id == channel_id)
            })
            .map(|row| (Reverse((row.created_at, row.id)), row.clone()))
            .collect();
        paginate(rows, page)
    }

    async fn get_notification(&self, id: NotificationId) -> Result<NotificationDetail, StoreError> {
        let state = self.enter()?;
        let notification = state
            .notifications
            .get(&id)
            .cloned()
            .ok_or_else(|| StoreError::not_found("notification", id))?;
        let mut attempts: Vec<DeliveryAttempt> = state
            .attempts
            .iter()
            .filter(|attempt| attempt.notification_id == id)
            .cloned()
            .collect();
        // Stable: attempts that started at the same instant stay in insertion order.
        attempts.sort_by_key(|attempt| attempt.started_at);
        Ok(NotificationDetail {
            notification,
            attempts,
        })
    }

    async fn outbox_counts(&self, paused: PausedKinds) -> Result<OutboxCounts, StoreError> {
        let state = self.enter()?;
        let of = |status| {
            count(
                state
                    .notifications
                    .values()
                    .filter(|row| row.status == status)
                    .count(),
            )
        };
        Ok(OutboxCounts {
            pending: of(NotificationStatus::Pending),
            sending: of(NotificationStatus::Sending),
            dead: of(NotificationStatus::Dead),
            paused: count(
                state
                    .notifications
                    .values()
                    .filter(|row| {
                        matches!(
                            row.status,
                            NotificationStatus::Pending | NotificationStatus::Sending
                        )
                    })
                    .filter(|row| {
                        state.channels.get(&row.channel_id).is_some_and(|channel| {
                            !channel.enabled || paused.contains(channel.config.kind())
                        })
                    })
                    .count(),
            ),
        })
    }
}
