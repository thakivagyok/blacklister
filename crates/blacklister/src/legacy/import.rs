//! The store part of the import: targets, the legacy key and `source = legacy` events.
//!
//! Idempotent by construction: targets are merged by block, the legacy key is created once
//! (`key_id = legacy`), and event ids are derived from the legacy row ids, so a repeated
//! import skips events that already exist. Listing state is never written: a baseline scan
//! establishes it (plan section 14).

use std::{
    collections::{BTreeMap, HashMap},
    fmt,
    time::Duration,
};

use blacklister_core::{
    domain::{
        Event, EventBody, EventId, EventSource, ListingChange, ListingStatus, RblRef, RblZone,
        Severity,
    },
    storage::{LEADER_LEASE, LeaseEpoch, NewApiKey, Rbl, Scope, Store, StoreError, WriteBatch},
};
use jiff::Timestamp;
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;

use super::plan::{ImportPlan, LegacyTransition, SkipReason, TransitionKind};
use crate::crypto::{apikey, keyring::PepperRing};

/// Events written per transaction.
const BATCH_SIZE: usize = 500;

/// Lifetime of the leader lease held during the import. Should an import outlive it and a
/// server take over, the next batch fails as fenced; rerunning the import is safe.
const LEASE_TTL: Duration = Duration::from_mins(15);

/// Options of [`import`].
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct ImportOptions {
    /// Report only; write nothing.
    pub(crate) dry_run: bool,
}

/// What happened to the legacy API key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyOutcome {
    /// No key was given.
    NotProvided,
    /// The key was (or, in a dry run, would be) created.
    Created,
    /// The same key was imported before.
    Unchanged,
    /// A different key is already stored as `legacy`; it is left untouched.
    Conflict,
}

/// Result of an import or dry run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ImportReport {
    /// Whether this was a dry run.
    pub(crate) dry_run: bool,
    /// Targets created (or that would be created).
    pub(crate) targets_created: u64,
    /// Targets that already existed.
    pub(crate) targets_existing: u64,
    /// Rejected `MONITORED_IPS` entries.
    pub(crate) targets_rejected: Vec<(String, String)>,
    /// Events written (in a dry run: events that would be written at most).
    pub(crate) events_imported: u64,
    /// Events that already existed (not known in a dry run).
    pub(crate) events_existing: u64,
    /// Rows not imported, by reason.
    pub(crate) skipped: BTreeMap<SkipReason, u64>,
    /// Rows per zone that is not in the catalog.
    pub(crate) unknown_zones: BTreeMap<String, u64>,
    /// The legacy key.
    pub(crate) api_key: KeyOutcome,
}

impl fmt::Display for ImportReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (header, would) = if self.dry_run {
            ("dry run, nothing written", "would be ")
        } else {
            ("import finished", "")
        };
        writeln!(f, "legacy import: {header}")?;
        writeln!(
            f,
            "  targets: {} {would}created, {} already present, {} rejected",
            self.targets_created,
            self.targets_existing,
            self.targets_rejected.len()
        )?;
        for (entry, reason) in &self.targets_rejected {
            writeln!(f, "    rejected `{entry}`: {reason}")?;
        }
        if self.dry_run {
            writeln!(
                f,
                "  events:  up to {} would be imported",
                self.events_imported
            )?;
        } else {
            writeln!(
                f,
                "  events:  {} imported, {} already present",
                self.events_imported, self.events_existing
            )?;
        }
        for (reason, count) in &self.skipped {
            writeln!(f, "    skipped {count}: {}", reason.describe())?;
        }
        for (zone, count) in &self.unknown_zones {
            writeln!(f, "      {zone}: {count}")?;
        }
        let key = match self.api_key {
            KeyOutcome::NotProvided => "not provided (pass --api-key or set API_KEY)".to_owned(),
            KeyOutcome::Created => format!("{would}created as `legacy` (scope checks:run)"),
            KeyOutcome::Unchanged => "already imported".to_owned(),
            KeyOutcome::Conflict => {
                "a different `legacy` key exists; left untouched (revoke it to re-import)"
                    .to_owned()
            }
        };
        writeln!(f, "  api key: {key}")?;
        writeln!(
            f,
            "  listing state is not imported; run a baseline scan next"
        )
    }
}

/// Why an import failed.
#[derive(Debug, thiserror::Error)]
pub(crate) enum ImportError {
    /// A running server holds the leader lease.
    #[error(
        "another blacklister instance holds the leader lease; stop the server before importing"
    )]
    LeaseHeld,
    /// The store failed.
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// A stable event id for a legacy row: a version 7 UUID with the time of the row and random
/// bits taken from a hash of the row id, so that a repeated import yields the same id.
fn event_id(transition: &LegacyTransition) -> EventId {
    let digest = Sha256::digest(format!("blacklister-legacy:{}", transition.legacy_id));
    let mut random = [0_u8; 10];
    random.copy_from_slice(&digest[..10]);
    let millis = u64::try_from(transition.at.as_millisecond()).unwrap_or(0);
    EventId::from_uuid(uuid::Builder::from_unix_timestamp_millis(millis, &random).into_uuid())
}

/// Builds the events of the transitions whose zone is in `catalog`.
fn build_events(transitions: &[LegacyTransition], catalog: &HashMap<RblZone, Rbl>) -> Vec<Event> {
    let mut severities: HashMap<(std::net::IpAddr, &RblZone), Severity> = HashMap::new();
    let mut events = Vec::new();
    for transition in transitions {
        let Some(rbl) = catalog.get(&transition.zone) else {
            continue;
        };
        let definition = &rbl.definition;
        let key = (transition.ip, &transition.zone);
        let (to, severity, meanings) = match transition.kind {
            TransitionKind::Listed => {
                let severity = definition.severity_of(&transition.codes);
                if let Some(severity) = severity {
                    severities.insert(key, severity);
                }
                (
                    ListingStatus::Listed,
                    severity,
                    definition.meanings_of(&transition.codes),
                )
            }
            TransitionKind::Cleared => (
                ListingStatus::NotListed,
                severities.remove(&key),
                Vec::new(),
            ),
        };
        let change = ListingChange {
            event_id: event_id(transition),
            occurred_at: transition.at,
            ip: transition.ip,
            rbl: RblRef {
                id: rbl.id,
                zone: definition.zone.clone(),
                name: definition.name.clone(),
            },
            from: transition.from,
            to,
            severity,
            codes: transition.codes.clone(),
            meanings,
            txt: transition.txt.clone(),
            previous_codes: None,
            previous_severity: None,
            labels: Vec::new(),
        };
        events.push(Event {
            scan_id: None,
            source: EventSource::Legacy,
            body: match transition.kind {
                TransitionKind::Listed => EventBody::ListingListed(change),
                TransitionKind::Cleared => EventBody::ListingCleared(change),
            },
        });
    }
    events
}

/// Imports (or with `dry_run` only reports) a plan into `store`.
///
/// The built-in catalog must be seeded first: history of zones that are not in the catalog is
/// reported and skipped. A real import holds the leader lease while it writes, so it fails
/// fast with [`ImportError::LeaseHeld`] while a server is running.
pub(crate) async fn import(
    store: &impl Store,
    plan: &ImportPlan,
    peppers: &PepperRing,
    options: ImportOptions,
    now: Timestamp,
) -> Result<ImportReport, ImportError> {
    let mut report = ImportReport {
        dry_run: options.dry_run,
        targets_created: 0,
        targets_existing: 0,
        targets_rejected: plan.rejected_targets.clone(),
        events_imported: 0,
        events_existing: 0,
        skipped: plan.skipped.clone(),
        unknown_zones: BTreeMap::new(),
        api_key: KeyOutcome::NotProvided,
    };

    // Map zones to catalog entries; count the rows of the others.
    let mut rows_per_zone: BTreeMap<&RblZone, u64> = BTreeMap::new();
    for transition in &plan.transitions {
        *rows_per_zone.entry(&transition.zone).or_default() += 1;
    }
    let mut catalog = HashMap::new();
    for (zone, rows) in rows_per_zone {
        if let Some(rbl) = store.get_rbl_by_zone(zone).await? {
            catalog.insert(zone.clone(), rbl);
        } else {
            report.unknown_zones.insert(zone.as_str().to_owned(), rows);
            *report
                .skipped
                .entry(SkipReason::ZoneNotInCatalog)
                .or_default() += rows;
        }
    }
    let events = build_events(&plan.transitions, &catalog);

    if options.dry_run {
        for target in &plan.targets {
            let exists = store
                .targets_covering(target.cidr.first())
                .await?
                .iter()
                .any(|existing| existing.cidr == target.cidr);
            if exists {
                report.targets_existing += 1;
            } else {
                report.targets_created += 1;
            }
        }
        report.api_key = legacy_key(store, plan, peppers, true, now).await?;
        report.events_imported = events.len() as u64;
        return Ok(report);
    }

    let holder = format!("import-legacy-{}", uuid::Uuid::now_v7());
    let lease = store
        .try_acquire_lease(LEADER_LEASE, &holder, now, LEASE_TTL)
        .await?
        .ok_or(ImportError::LeaseHeld)?;
    let result = write(store, plan, peppers, &events, lease.epoch, now, &mut report).await;
    // Give the lease back even after a failure, so a server can start right away.
    let released = store
        .release_lease(LEADER_LEASE, &holder, lease.epoch, now)
        .await;
    result?;
    released?;
    Ok(report)
}

/// The writing part of [`import`], under the lease.
async fn write(
    store: &impl Store,
    plan: &ImportPlan,
    peppers: &PepperRing,
    events: &[Event],
    epoch: LeaseEpoch,
    now: Timestamp,
    report: &mut ImportReport,
) -> Result<(), ImportError> {
    let targets = store.import_targets(plan.targets.clone(), now).await?;
    report.targets_created = targets.created;
    report.targets_existing = targets.existing;
    report.api_key = legacy_key(store, plan, peppers, false, now).await?;

    for chunk in events.chunks(BATCH_SIZE) {
        let outcome = store
            .apply_batch(
                epoch,
                WriteBatch {
                    events: chunk.to_vec(),
                    ..WriteBatch::default()
                },
            )
            .await?;
        report.events_imported += outcome.events_written;
        report.events_existing += (chunk.len() as u64).saturating_sub(outcome.events_written);
    }
    Ok(())
}

/// Creates the `legacy` key, or reports that it exists.
async fn legacy_key(
    store: &impl Store,
    plan: &ImportPlan,
    peppers: &PepperRing,
    dry_run: bool,
    now: Timestamp,
) -> Result<KeyOutcome, StoreError> {
    let Some(secret) = &plan.api_key else {
        return Ok(KeyOutcome::NotProvided);
    };
    if let Some(existing) = store.find_api_key(apikey::LEGACY_KEY_ID).await? {
        let same = peppers.get(&existing.pepper_id).is_some_and(|pepper| {
            let hash = apikey::hash_secret(pepper, secret.expose());
            bool::from(hash.as_slice().ct_eq(&existing.hash))
        });
        return Ok(if same {
            KeyOutcome::Unchanged
        } else {
            KeyOutcome::Conflict
        });
    }
    if !dry_run {
        let (pepper_id, pepper) = peppers.active();
        store
            .create_api_key(
                NewApiKey {
                    key_id: apikey::LEGACY_KEY_ID.to_owned(),
                    hash: apikey::hash_secret(pepper, secret.expose()).to_vec(),
                    pepper_id: pepper_id.to_string(),
                    scopes: [Scope::ChecksRun].into(),
                    name: apikey::LEGACY_KEY_ID.to_owned(),
                    expires_at: None,
                },
                now,
            )
            .await?;
    }
    Ok(KeyOutcome::Created)
}
