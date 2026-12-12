//! State writer: the sole writer of scan results.
//!
//! Receives observations over a bounded channel, loads the affected rows
//! ([`StateRepo::listing_states_for_ips`]), applies [`step`] with the RBL's
//! [`DampingConfig`](crate::domain::DampingConfig), and commits batches with
//! [`ScanRepo::apply_batch`] under the session epoch: listing rows, events for transitions
//! ([`Transition::event_type`]) and for listings that stay listed but change
//! ([`listing_changed`]: `listing.changed`), and outbox rows for per-event channels whose
//! [`NotificationFilter`](crate::domain::NotificationFilter) matches, all in one transaction.
//! Runs with `notify = false` write events with [`EventSource::Baseline`] and no outbox rows.
//!
//! Also: publishes [`ScanStreamEvent::Progress`] (at most twice a second) and
//! [`ScanStreamEvent::Transition`], updates the run counters ([`ScanRepo::update_progress`]),
//! reports targeted re-checks of pending changes back to the runner, holds clears for the
//! mass-clear guard, wakes the outbox dispatcher after a commit that enqueued notifications,
//! and stops at once on [`StoreError::Fenced`].

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    net::{IpAddr, Ipv4Addr},
    sync::Arc,
    time::Duration,
};

use jiff::Timestamp;
use tokio::{
    sync::{broadcast, mpsc},
    time::Instant,
};
use tokio_util::sync::CancellationToken;

use super::{
    guard::{HeldClear, HeldClearSet, release_held},
    runner::ScanRbl,
};
use crate::domain::{Event, NotificationId};
use crate::{
    domain::{
        EventBody, EventId, EventSource, EventType, ListingChange, ListingDetail, ListingStatus,
        NotificationPayload, Observation, ObservationError, RblId, ScanCounters, Severity, Step,
        Transition, event_dedupe_key, listing_changed, step,
    },
    engine::{context::EngineContext, types::ScanStreamEvent},
    ports::Deps,
    storage::{
        Channel, LeaseEpoch, ListingState, NewNotification, ScanRepo, ScanRun, StateRepo,
        StoreError, TargetRepo, WriteBatch,
    },
};

/// Minimum gap between two progress updates (stream and storage): at most two per second.
const PROGRESS_INTERVAL: Duration = Duration::from_millis(500);
/// Upper bound of targeted re-checks of one pair within one scan.
const MAX_RECHECKS_PER_PAIR: u8 = 5;

/// One finished check, sent by a worker to the writer.
#[derive(Debug, Clone)]
pub(crate) struct Checked {
    /// The address.
    pub(crate) ip: IpAddr,
    /// The RBL.
    pub(crate) rbl_id: RblId,
    /// What the lookup found.
    pub(crate) observation: Observation,
    /// The lookup was skipped (RBL down or circuit breaker open).
    pub(crate) skipped: bool,
}

/// A targeted re-check of a pair whose change is pending.
#[derive(Debug, Clone, Copy)]
pub(crate) struct RecheckRequest {
    /// The address.
    pub(crate) ip: IpAddr,
    /// The RBL.
    pub(crate) rbl_id: RblId,
    /// How long to wait before the re-check.
    pub(crate) after: Duration,
}

/// What the writer reports to the runner after each commit.
#[derive(Debug, Clone, Default)]
pub(crate) struct Feedback {
    /// Checks processed (committed or held).
    pub(crate) processed: u64,
    /// Re-checks to schedule.
    pub(crate) rechecks: Vec<RecheckRequest>,
}

/// How the writer ended.
#[derive(Debug, Clone)]
pub(crate) enum WriterEnd {
    /// Everything received was committed (or deliberately discarded by the guard).
    Done,
    /// The epoch was fenced: this replica is no longer the leader and must not write.
    Fenced,
    /// Storage failed; the scan fails.
    Failed(StoreError),
}

/// The result of the writer.
#[derive(Debug, Clone)]
pub(crate) struct WriterResult {
    /// Final counters.
    pub(crate) counters: ScanCounters,
    /// How it ended.
    pub(crate) end: WriterEnd,
}

/// The outbox rows of one event for the enabled per-event (non-digest) channels among
/// `channels` whose filter matches.
pub(crate) fn event_notifications(
    channels: &[Channel],
    body: &EventBody,
    now: Timestamp,
) -> Vec<NewNotification> {
    let event_id = match body {
        EventBody::ListingListed(change)
        | EventBody::ListingCleared(change)
        | EventBody::ListingChanged(change) => change.event_id,
        EventBody::RblHealthChanged(change) => change.event_id,
        EventBody::ScanFailed(failure) => failure.event_id,
    };
    channels
        .iter()
        .filter(|channel| channel.enabled && !channel.digest && channel.filter.matches(body))
        .map(|channel| NewNotification {
            id: NotificationId::generate(),
            channel_id: channel.id,
            dedupe_key: event_dedupe_key(event_id),
            payload: NotificationPayload {
                timestamp: now,
                data: body.clone().into(),
            },
            suppressed: false,
            created_at: now,
        })
        .collect()
}

/// A confirmed transition, or a change of a listing that stays listed, waiting to be written
/// as an event.
struct NewTransition {
    ip: IpAddr,
    rbl: Arc<ScanRbl>,
    transition: Transition,
    observation: Observation,
    severity: Option<Severity>,
    /// Set for `listing.changed`: the listing before the change.
    previous: Option<PreviousListing>,
}

/// Codes and severity of a listing before it changed.
struct PreviousListing {
    codes: Option<Vec<Ipv4Addr>>,
    severity: Option<Severity>,
}

impl PreviousListing {
    /// The confirmed listing of `row`, if the pair is listed.
    fn of(row: &ListingState) -> Option<Self> {
        (row.state.status == ListingStatus::Listed).then(|| Self {
            codes: listed_codes(row.last_answer.as_ref()),
            severity: row.severity,
        })
    }

    /// `Some(self)` if `observation` (with `severity`) keeps the pair listed through `next`
    /// but changes the listing ([`listing_changed`]).
    fn changed_by(
        self,
        next: &Step,
        observation: &Observation,
        severity: Option<Severity>,
    ) -> Option<Self> {
        let Observation::Listed { codes, .. } = observation else {
            return None;
        };
        let changed = next.transition.is_none()
            && next.state.status == ListingStatus::Listed
            && listing_changed(
                &ListingDetail {
                    codes: self.codes.as_deref(),
                    severity: self.severity,
                },
                &ListingDetail {
                    codes: Some(codes),
                    severity,
                },
            );
        changed.then_some(self)
    }
}

/// The state writer of one scan.
pub(crate) struct Writer<D: Deps> {
    ctx: Arc<EngineContext<D>>,
    epoch: LeaseEpoch,
    run: ScanRun,
    rbls: HashMap<RblId, Arc<ScanRbl>>,
    /// Enabled channels (only per-event ones get rows from the writer).
    channels: Vec<Channel>,
    stream: broadcast::Sender<ScanStreamEvent>,
    feedback: mpsc::UnboundedSender<Feedback>,
    counters: ScanCounters,
    pending: Vec<Checked>,
    held: HeldClearSet,
    rechecks: HashMap<(IpAddr, RblId), u8>,
    last_progress: Option<Instant>,
}

impl<D: Deps> Writer<D> {
    /// A writer for `run`. `counters` carries the planned totals.
    #[expect(
        clippy::too_many_arguments,
        reason = "plain constructor of the writer's state"
    )]
    pub(crate) fn new(
        ctx: Arc<EngineContext<D>>,
        epoch: LeaseEpoch,
        run: ScanRun,
        rbls: HashMap<RblId, Arc<ScanRbl>>,
        channels: Vec<Channel>,
        stream: broadcast::Sender<ScanStreamEvent>,
        feedback: mpsc::UnboundedSender<Feedback>,
        counters: ScanCounters,
    ) -> Self {
        Self {
            ctx,
            epoch,
            run,
            rbls,
            channels,
            stream,
            feedback,
            counters,
            pending: Vec::new(),
            held: HeldClearSet::default(),
            rechecks: HashMap::new(),
            last_progress: None,
        }
    }

    /// Runs until the observation channel closes, then commits the rest and resolves the
    /// held clears. On a storage error it cancels `stop` (which stops the pipeline) and
    /// returns. Clears above the guard threshold are re-probed only if `scan_cancel` has not
    /// fired.
    pub(crate) async fn run(
        mut self,
        mut observations: mpsc::Receiver<Checked>,
        stop: CancellationToken,
        scan_cancel: CancellationToken,
    ) -> WriterResult {
        let end = match self.drain(&mut observations, &scan_cancel).await {
            Ok(()) => WriterEnd::Done,
            Err(StoreError::Fenced { .. }) => {
                tracing::warn!(scan = %self.run.id, "lease lost; the state writer stops");
                stop.cancel();
                WriterEnd::Fenced
            }
            Err(error) => {
                tracing::error!(scan = %self.run.id, %error, "state writer failed");
                stop.cancel();
                WriterEnd::Failed(error)
            }
        };
        WriterResult {
            counters: self.counters,
            end,
        }
    }

    async fn drain(
        &mut self,
        observations: &mut mpsc::Receiver<Checked>,
        scan_cancel: &CancellationToken,
    ) -> Result<(), StoreError> {
        let batch_size = self.ctx.config.writer.batch_size.max(1);
        let max_delay = self.ctx.config.writer.max_batch_delay;
        let mut deadline: Option<Instant> = None;
        loop {
            tokio::select! {
                message = observations.recv() => {
                    let Some(checked) = message else { break };
                    if self.pending.is_empty() {
                        deadline = Instant::now().checked_add(max_delay);
                    }
                    self.pending.push(checked);
                    if self.pending.len() >= batch_size {
                        self.flush().await?;
                        deadline = None;
                    }
                }
                () = sleep_until_opt(deadline), if deadline.is_some() => {
                    self.flush().await?;
                    deadline = None;
                }
            }
        }
        self.flush().await?;
        self.resolve_held(!scan_cancel.is_cancelled()).await?;
        self.publish_progress(true).await
    }

    fn count(&mut self, checked: &Checked) {
        let counters = &mut self.counters;
        counters.checks_done += 1;
        match &checked.observation {
            Observation::Listed { .. } => counters.listed += 1,
            Observation::NotListed { .. } => counters.not_listed += 1,
            Observation::Error { .. } => counters.errors += 1,
        }
        if checked.skipped {
            counters.skipped += 1;
        }
    }

    /// Applies and commits the pending observations.
    async fn flush(&mut self) -> Result<(), StoreError> {
        if self.pending.is_empty() {
            return Ok(());
        }
        let checks = std::mem::take(&mut self.pending);
        let processed = u64::try_from(checks.len()).unwrap_or(u64::MAX);
        let mut ips: Vec<IpAddr> = checks.iter().map(|checked| checked.ip).collect();
        ips.sort_unstable();
        ips.dedup();
        let mut rows: BTreeMap<(IpAddr, RblId), (ListingState, bool)> = self
            .ctx
            .deps
            .store()
            .listing_states_for_ips(&ips)
            .await?
            .into_iter()
            .map(|row| ((row.ip, row.rbl_id), (row, false)))
            .collect();

        let now = self.ctx.now();
        let mut transitions = Vec::new();
        let mut rechecks = Vec::new();
        for checked in &checks {
            self.count(checked);
            let Some(rbl) = self.rbls.get(&checked.rbl_id).cloned() else {
                continue;
            };
            let (row, dirty) = rows
                .entry((checked.ip, checked.rbl_id))
                .or_insert_with(|| (ListingState::new(checked.ip, checked.rbl_id), false));
            let next = step(&row.state, &checked.observation, &rbl.damping, now);
            if let Some(transition) = next.transition
                && transition.from == ListingStatus::Listed
                && transition.to == ListingStatus::NotListed
            {
                self.held.hold(
                    checked.rbl_id,
                    HeldClear {
                        row: row.clone(),
                        observation: checked.observation.clone(),
                        step: next,
                        at: now,
                    },
                );
                continue;
            }
            let severity = listing_severity(&rbl, &checked.observation);
            let previous = PreviousListing::of(row);
            row.record(
                &checked.observation,
                &next,
                severity,
                Some(self.run.id),
                now,
            );
            *dirty = true;
            let changed = previous
                .and_then(|previous| previous.changed_by(&next, &checked.observation, severity));
            if next.transition.is_some() || changed.is_some() {
                transitions.push(NewTransition {
                    ip: checked.ip,
                    rbl: Arc::clone(&rbl),
                    // A change keeps the pair listed.
                    transition: next.transition.unwrap_or(Transition {
                        from: ListingStatus::Listed,
                        to: ListingStatus::Listed,
                        at: now,
                    }),
                    observation: checked.observation.clone(),
                    severity: row.severity,
                    previous: changed,
                });
            }
            if let Some(recheck) = next.recheck {
                let rounds = self
                    .rechecks
                    .entry((checked.ip, checked.rbl_id))
                    .or_default();
                if *rounds < MAX_RECHECKS_PER_PAIR {
                    *rounds += 1;
                    self.counters.checks_total += 1;
                    rechecks.push(RecheckRequest {
                        ip: checked.ip,
                        rbl_id: checked.rbl_id,
                        after: recheck.after,
                    });
                }
            }
        }

        let states = rows
            .into_values()
            .filter_map(|(row, dirty)| dirty.then_some(row))
            .collect();
        self.commit(states, transitions, now).await?;
        // The runner only needs the count; a closed channel means it is gone already.
        let _ = self.feedback.send(Feedback {
            processed,
            rechecks,
        });
        self.publish_progress(false).await
    }

    /// Writes rows and the events of `transitions` (with their outbox rows) in one batch, then
    /// publishes the transitions.
    async fn commit(
        &mut self,
        states: Vec<ListingState>,
        transitions: Vec<NewTransition>,
        now: Timestamp,
    ) -> Result<(), StoreError> {
        let mut batch = WriteBatch {
            states,
            ..WriteBatch::default()
        };
        let mut changes = Vec::with_capacity(transitions.len());
        for new in transitions {
            let Some(event) = self.event(new).await? else {
                continue;
            };
            if self.run.notify {
                batch
                    .notifications
                    .extend(event_notifications(&self.channels, &event.body, now));
            }
            // A `listing.changed` is no status transition: neither counted nor streamed as one.
            if let EventBody::ListingListed(change) | EventBody::ListingCleared(change) =
                &event.body
            {
                changes.push(change.clone());
            }
            batch.events.push(event);
        }
        if batch.is_empty() {
            return Ok(());
        }
        let outcome = self.ctx.deps.store().apply_batch(self.epoch, batch).await?;
        if outcome.notifications_enqueued > 0 {
            self.ctx.wake_outbox();
        }
        self.counters.transitions += u64::try_from(changes.len()).unwrap_or(u64::MAX);
        for change in changes {
            // Nobody listening is fine: the durable record is in storage.
            let _ = self.stream.send(ScanStreamEvent::Transition {
                scan_id: self.run.id,
                change,
            });
        }
        Ok(())
    }

    /// The event recording a transition or listing change, if it is one.
    async fn event(&self, new: NewTransition) -> Result<Option<Event>, StoreError> {
        let kind = if new.previous.is_some() {
            EventType::ListingChanged
        } else {
            let Some(kind) = new.transition.event_type() else {
                return Ok(None);
            };
            kind
        };
        let labels: BTreeSet<String> = self
            .ctx
            .deps
            .store()
            .targets_covering(new.ip)
            .await?
            .into_iter()
            .flat_map(|target| target.labels)
            .collect();
        let definition = &new.rbl.rbl.definition;
        let (codes, txt) = match &new.observation {
            Observation::Listed { codes, txt, .. }
                if new.transition.to == ListingStatus::Listed =>
            {
                (codes.clone(), txt.clone().unwrap_or_default())
            }
            _ => (Vec::new(), Vec::new()),
        };
        let change = ListingChange {
            event_id: EventId::generate(),
            occurred_at: new.transition.at,
            ip: new.ip,
            rbl: new.rbl.reference.clone(),
            from: new.transition.from,
            to: new.transition.to,
            severity: new.severity,
            meanings: definition.meanings_of(&codes),
            codes,
            previous_codes: new.previous.as_ref().and_then(|p| p.codes.clone()),
            previous_severity: new.previous.as_ref().and_then(|p| p.severity),
            txt,
            labels: labels.into_iter().collect(),
        };
        let body = match kind {
            EventType::ListingCleared => EventBody::ListingCleared(change),
            EventType::ListingChanged => EventBody::ListingChanged(change),
            _ => EventBody::ListingListed(change),
        };
        Ok(Some(Event {
            scan_id: Some(self.run.id),
            source: if self.run.notify {
                EventSource::Scan
            } else {
                EventSource::Baseline
            },
            body,
        }))
    }

    /// Commits or discards the clears held by the mass-clear guard.
    async fn resolve_held(&mut self, allow_reprobe: bool) -> Result<(), StoreError> {
        for (rbl_id, clears) in self.held.take() {
            let Some(rbl) = self.rbls.get(&rbl_id).cloned() else {
                continue;
            };
            let count = u64::try_from(clears.len()).unwrap_or(u64::MAX);
            let release = release_held(
                &self.ctx,
                self.epoch,
                &self.run,
                rbl_id,
                count,
                allow_reprobe,
            )
            .await?;
            let now = self.ctx.now();
            let mut states = Vec::with_capacity(clears.len());
            let mut transitions = Vec::new();
            for clear in clears {
                let mut row = clear.row;
                if release.commits(row.ip) {
                    row.record(
                        &clear.observation,
                        &clear.step,
                        None,
                        Some(self.run.id),
                        clear.at,
                    );
                    if let Some(transition) = clear.step.transition {
                        transitions.push(NewTransition {
                            ip: row.ip,
                            rbl: Arc::clone(&rbl),
                            transition,
                            observation: clear.observation,
                            severity: row.severity,
                            previous: None,
                        });
                    }
                } else {
                    let error = Observation::Error {
                        error: ObservationError::RblUnhealthy,
                    };
                    let next = step(&row.state, &error, &rbl.damping, now);
                    row.record(&error, &next, None, Some(self.run.id), now);
                    self.counters.not_listed = self.counters.not_listed.saturating_sub(1);
                    self.counters.errors += 1;
                }
                states.push(row);
            }
            self.commit(states, transitions, now).await?;
        }
        Ok(())
    }

    /// Publishes the counters to subscribers, the status snapshot and storage, at most every
    /// [`PROGRESS_INTERVAL`] unless `force`.
    async fn publish_progress(&mut self, force: bool) -> Result<(), StoreError> {
        let now = Instant::now();
        if !force
            && self
                .last_progress
                .is_some_and(|last| now.duration_since(last) < PROGRESS_INTERVAL)
        {
            return Ok(());
        }
        self.last_progress = Some(now);
        let counters = self.counters;
        let _ = self.stream.send(ScanStreamEvent::Progress {
            scan_id: self.run.id,
            counters,
        });
        let id = self.run.id;
        self.ctx.status.send_modify(|status| {
            if let Some(current) = &mut status.current_scan
                && current.id == id
            {
                current.counters = counters;
            }
        });
        match self
            .ctx
            .deps
            .store()
            .update_progress(self.epoch, id, counters)
            .await
        {
            Err(error @ StoreError::Fenced { .. }) => Err(error),
            Err(error) => {
                tracing::warn!(scan = %id, %error, "storing scan progress failed");
                Ok(())
            }
            Ok(()) => Ok(()),
        }
    }
}

/// The recognized codes of the last answer of a listed pair, if that answer was a listing.
fn listed_codes(last_answer: Option<&Observation>) -> Option<Vec<Ipv4Addr>> {
    match last_answer {
        Some(Observation::Listed { codes, .. }) => Some(codes.clone()),
        _ => None,
    }
}

/// The severity of a listing observation on `rbl`.
fn listing_severity(rbl: &ScanRbl, observation: &Observation) -> Option<Severity> {
    match observation {
        Observation::Listed { codes, .. } => rbl.rbl.definition.severity_of(codes),
        _ => None,
    }
}

/// Sleeps until `deadline`; never completes without one.
pub(crate) async fn sleep_until_opt(deadline: Option<Instant>) {
    match deadline {
        Some(deadline) => tokio::time::sleep_until(deadline).await,
        None => std::future::pending().await,
    }
}
