//! Listing state, scan runs, the scan write path and events.

use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
};

use jiff::Timestamp;

use super::{MemoryStore, State, count, paginate};
use crate::{
    domain::{
        Event, ListingStatus, RblId, ScanCounters, ScanRunId, ScanStatus, Severity, TargetSet,
        coalesce,
    },
    storage::{
        BatchOutcome, EventFilter, EventRepo, FinalizeRun, LeaseEpoch, ListingCount, ListingFilter,
        ListingSort, ListingState, ListingStats, NewScanRun, Page, PageRequest, ScanFilter,
        ScanRepo, ScanRun, StateRepo, StoreError, WriteBatch,
    },
};

/// The target-dependent parts of a [`ListingFilter`], resolved once per listing.
struct ListingScope {
    /// Addresses covered by enabled targets; `None` when orphans are included.
    coverage: Option<TargetSet>,
    /// Addresses of the target named by the filter; empty if that target is unknown.
    target: Option<TargetSet>,
    /// Addresses covered by enabled targets carrying the label of the filter.
    labelled: Option<TargetSet>,
}

impl State {
    fn listing_scope(&self, filter: &ListingFilter) -> ListingScope {
        ListingScope {
            coverage: (!filter.include_orphans).then(|| self.coverage()),
            target: filter
                .target_id
                .map(|id| coalesce(self.targets.get(&id).map(|target| target.cidr))),
            labelled: filter.label.as_ref().map(|label| {
                coalesce(
                    self.targets
                        .values()
                        .filter(|target| target.enabled && target.labels.contains(label))
                        .map(|target| target.cidr),
                )
            }),
        }
    }

    fn running_run(&self) -> Option<&ScanRun> {
        self.runs
            .values()
            .find(|run| run.status == ScanStatus::Running)
    }
}

fn listing_matches(row: &ListingState, filter: &ListingFilter, scope: &ListingScope) -> bool {
    filter
        .status
        .is_none_or(|status| row.state.status == status)
        && filter.rbl_id.is_none_or(|rbl_id| row.rbl_id == rbl_id)
        && filter
            .min_severity
            .is_none_or(|min| row.severity.is_some_and(|severity| severity >= min))
        && filter.ip.is_none_or(|ip| row.ip == ip)
        && filter
            .changed_since
            .is_none_or(|since| row.state.since.is_some_and(|changed| changed >= since))
        && scope
            .coverage
            .as_ref()
            .is_none_or(|coverage| coverage.contains(row.ip))
        && scope
            .target
            .as_ref()
            .is_none_or(|target| target.contains(row.ip))
        && scope
            .labelled
            .as_ref()
            .is_none_or(|labelled| labelled.contains(row.ip))
}

fn event_matches(event: &Event, filter: &EventFilter) -> bool {
    filter.kind.is_none_or(|kind| event.kind() == kind)
        && filter.ip.is_none_or(|ip| event.ip() == Some(ip))
        && filter
            .rbl_id
            .is_none_or(|rbl_id| event.rbl_id() == Some(rbl_id))
        && filter
            .scan_id
            .is_none_or(|scan_id| event.scan_id == Some(scan_id))
        && filter
            .since
            .is_none_or(|since| event.occurred_at() >= since)
        && filter.until.is_none_or(|until| event.occurred_at() < until)
}

impl StateRepo for MemoryStore {
    async fn get_listing_state(
        &self,
        ip: IpAddr,
        rbl_id: RblId,
    ) -> Result<Option<ListingState>, StoreError> {
        let state = self.enter()?;
        Ok(state.listings.get(&(ip, rbl_id)).cloned())
    }

    async fn listing_states_for_ip(&self, ip: IpAddr) -> Result<Vec<ListingState>, StoreError> {
        let state = self.enter()?;
        Ok(state
            .listings
            .values()
            .filter(|row| row.ip == ip)
            .cloned()
            .collect())
    }

    async fn listing_states_for_ips(
        &self,
        ips: &[IpAddr],
    ) -> Result<Vec<ListingState>, StoreError> {
        let state = self.enter()?;
        let ips: BTreeSet<IpAddr> = ips.iter().copied().collect();
        Ok(state
            .listings
            .values()
            .filter(|row| ips.contains(&row.ip))
            .cloned()
            .collect())
    }

    async fn list_listings(
        &self,
        filter: &ListingFilter,
        page: &PageRequest,
    ) -> Result<Page<ListingState>, StoreError> {
        let state = self.enter()?;
        let scope = state.listing_scope(filter);
        let rows = state
            .listings
            .values()
            .filter(|row| listing_matches(row, filter, &scope));
        match filter.sort {
            ListingSort::Ip => paginate(
                rows.map(|row| ((row.ip, row.rbl_id), row.clone()))
                    .collect(),
                page,
            ),
            // `Reverse` of an `Option` puts rows that never changed (`None`) last.
            ListingSort::Recent => paginate(
                rows.map(|row| ((Reverse(row.state.since), row.ip, row.rbl_id), row.clone()))
                    .collect(),
                page,
            ),
        }
    }

    async fn listing_stats(&self) -> Result<ListingStats, StoreError> {
        let state = self.enter()?;
        let coverage = state.coverage();
        let mut tracked = BTreeSet::new();
        let mut listed = BTreeSet::new();
        let mut by_rbl: BTreeMap<(RblId, Option<Severity>), u64> = BTreeMap::new();
        for row in state
            .listings
            .values()
            .filter(|row| coverage.contains(row.ip))
        {
            tracked.insert(row.ip);
            if row.state.status == ListingStatus::Listed {
                listed.insert(row.ip);
                *by_rbl.entry((row.rbl_id, row.severity)).or_default() += 1;
            }
        }
        Ok(ListingStats {
            tracked_ips: count(tracked.len()),
            listed_ips: count(listed.len()),
            listed_pairs: by_rbl.values().sum(),
            by_rbl: by_rbl
                .into_iter()
                .map(|((rbl_id, severity), count)| ListingCount {
                    rbl_id,
                    severity,
                    count,
                })
                .collect(),
        })
    }

    async fn listed_count(&self, rbl_id: RblId) -> Result<u64, StoreError> {
        let state = self.enter()?;
        let coverage = state.coverage();
        let listed = state.listings.values().filter(|row| {
            row.rbl_id == rbl_id
                && row.state.status == ListingStatus::Listed
                && coverage.contains(row.ip)
        });
        Ok(count(listed.count()))
    }

    async fn prune_orphaned_states(&self, checked_before: Timestamp) -> Result<u64, StoreError> {
        let mut state = self.enter()?;
        Ok(state.prune_orphans(checked_before))
    }
}

impl ScanRepo for MemoryStore {
    async fn start_run(
        &self,
        epoch: LeaseEpoch,
        new: NewScanRun,
        now: Timestamp,
    ) -> Result<ScanRun, StoreError> {
        let mut state = self.enter_as("start_run")?;
        state.fence(epoch)?;
        if let Some(running) = state.running_run() {
            return Err(StoreError::AlreadyRunning { run_id: running.id });
        }
        let run = ScanRun {
            id: ScanRunId::generate(),
            trigger: new.trigger,
            status: ScanStatus::Running,
            notify: new.notify,
            requested_by: new.requested_by,
            scope: new.scope,
            lease_epoch: epoch,
            started_at: now,
            finished_at: None,
            counters: ScanCounters::default(),
            error: None,
        };
        state.runs.insert(run.id, run.clone());
        Ok(run)
    }

    async fn update_progress(
        &self,
        epoch: LeaseEpoch,
        id: ScanRunId,
        counters: ScanCounters,
    ) -> Result<(), StoreError> {
        let mut state = self.enter_as("update_progress")?;
        state.fence(epoch)?;
        let run = state
            .runs
            .get_mut(&id)
            .ok_or_else(|| StoreError::not_found("scan run", id))?;
        if run.status != ScanStatus::Running {
            return Err(StoreError::Conflict(format!("scan {id} is not running")));
        }
        run.counters = counters;
        Ok(())
    }

    async fn apply_batch(
        &self,
        epoch: LeaseEpoch,
        batch: WriteBatch,
    ) -> Result<BatchOutcome, StoreError> {
        let mut state = self.enter_as("apply_batch")?;
        state.fence(epoch)?;
        let mut outcome = BatchOutcome::default();
        for row in batch.states {
            // Like a foreign key with `ON DELETE CASCADE`: no rows for RBLs that are gone.
            if state.rbls.contains_key(&row.rbl_id) {
                state.listings.insert((row.ip, row.rbl_id), row);
                outcome.states_written += 1;
            }
        }
        for event in batch.events {
            outcome.events_written += u64::from(state.insert_event(event));
        }
        for new in batch.notifications {
            outcome.notifications_enqueued += u64::from(state.insert_notification(new));
        }
        for update in batch.rbl_health {
            if let Some(rbl) = state.rbls.get_mut(&update.rbl_id) {
                rbl.health = update.status;
                rbl.health_reason = update.reason;
                rbl.health_checked_at = Some(update.checked_at);
            }
        }
        Ok(outcome)
    }

    async fn events_for_scan(&self, id: ScanRunId) -> Result<Vec<Event>, StoreError> {
        let state = self.enter_as("events_for_scan")?;
        let mut events: Vec<Event> = state
            .events
            .values()
            .filter(|event| event.scan_id == Some(id))
            .cloned()
            .collect();
        events.sort_by_key(|event| (event.occurred_at(), event.id()));
        Ok(events)
    }

    async fn finalize_run(
        &self,
        epoch: LeaseEpoch,
        id: ScanRunId,
        finalize: FinalizeRun,
    ) -> Result<ScanRun, StoreError> {
        let mut state = self.enter_as("finalize_run")?;
        state.fence(epoch)?;
        let run = state
            .runs
            .get_mut(&id)
            .ok_or_else(|| StoreError::not_found("scan run", id))?;
        if run.status != ScanStatus::Running {
            return Err(StoreError::Conflict(format!("scan {id} is not running")));
        }
        if !finalize.status.is_terminal() {
            return Err(StoreError::Conflict(format!(
                "`{}` is not a terminal scan status",
                finalize.status.as_str()
            )));
        }
        run.status = finalize.status;
        run.counters = finalize.counters;
        run.error = finalize.error;
        run.finished_at = Some(finalize.finished_at);
        let run = run.clone();
        for event in finalize.events {
            state.insert_event(event);
        }
        for new in finalize.notifications {
            state.insert_notification(new);
        }
        Ok(run)
    }

    async fn list_runs(
        &self,
        filter: &ScanFilter,
        page: &PageRequest,
    ) -> Result<Page<ScanRun>, StoreError> {
        let state = self.enter_as("list_runs")?;
        let rows = state
            .runs
            .values()
            .filter(|run| filter.status.is_none_or(|status| run.status == status))
            .filter(|run| filter.trigger.is_none_or(|trigger| run.trigger == trigger))
            .map(|run| (Reverse((run.started_at, run.id)), run.clone()))
            .collect();
        paginate(rows, page)
    }

    async fn get_run(&self, id: ScanRunId) -> Result<ScanRun, StoreError> {
        let state = self.enter_as("get_run")?;
        state
            .runs
            .get(&id)
            .cloned()
            .ok_or_else(|| StoreError::not_found("scan run", id))
    }

    async fn running_runs(&self) -> Result<Vec<ScanRun>, StoreError> {
        let state = self.enter_as("running_runs")?;
        Ok(state
            .runs
            .values()
            .filter(|run| run.status == ScanStatus::Running)
            .cloned()
            .collect())
    }

    async fn last_completed_run(&self) -> Result<Option<ScanRun>, StoreError> {
        let state = self.enter_as("last_completed_run")?;
        Ok(state
            .runs
            .values()
            .filter(|run| run.status == ScanStatus::Completed)
            .max_by_key(|run| (run.started_at, run.id))
            .cloned())
    }
}

impl EventRepo for MemoryStore {
    async fn list_events(
        &self,
        filter: &EventFilter,
        page: &PageRequest,
    ) -> Result<Page<Event>, StoreError> {
        let state = self.enter()?;
        let rows = state
            .events
            .values()
            .filter(|event| event_matches(event, filter))
            .map(|event| (Reverse((event.occurred_at(), event.id())), event.clone()))
            .collect();
        paginate(rows, page)
    }
}
