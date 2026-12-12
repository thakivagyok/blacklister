//! Contract tests for targets, the RBL catalog, channels, API keys and the audit log.

use std::{assert_matches, collections::BTreeSet};

use super::{
    assert_empty, at, attempt, cidr, collect_pages, health_event, ip, labelled_target, leader,
    listing_state, new_api_key, new_channel, new_notification, new_rbl, new_target, probe_record,
    write_events, write_states,
};
use crate::{
    domain::{ListingStatus, RblHealthStatus, RblId, RblZone, TargetId},
    storage::{
        ApiKeyPatch, AuditFilter, ChannelConfig, ChannelPatch, Cursor, EventFilter, ImportOutcome,
        ListingFilter, ListingSort, MarkOutcome, NewAuditEntry, NewChannel, NewRbl, NewTarget,
        NotificationListFilter, NotificationStatus, PageRequest, PausedKinds, RblFilter,
        RblHealthUpdate, RblSource, RblUpdate, ScanFilter, Scope, SecretEnvelope, Store,
        StoreError, Target, TargetFilter, TargetPatch,
    },
};

fn ids(targets: &[Target]) -> Vec<TargetId> {
    targets.iter().map(|target| target.id).collect()
}

async fn filtered<S: Store>(store: &S, filter: TargetFilter) -> Vec<TargetId> {
    ids(&store
        .list_targets(&filter, &PageRequest::default())
        .await
        .unwrap()
        .items)
}

// ---------------------------------------------------------------------------------------------
// Targets
// ---------------------------------------------------------------------------------------------

/// Targets can be created, read, listed and deleted; unknown ids are `NotFound`.
pub async fn targets_crud<S: Store>(store: &S) {
    let new = NewTarget {
        description: Some("Mail servers".to_owned()),
        ..labelled_target("192.0.2.0/24", &["mail"])
    };
    let created = store.create_target(new, at(0)).await.unwrap();
    assert_eq!(created.cidr, cidr("192.0.2.0/24"));
    assert_eq!(created.labels, vec!["mail".to_owned()]);
    assert_eq!(created.description.as_deref(), Some("Mail servers"));
    assert!(created.enabled);
    assert_eq!((created.created_at, created.updated_at), (at(0), at(0)));

    assert_eq!(store.get_target(created.id).await.unwrap(), created);
    let page = store
        .list_targets(&TargetFilter::default(), &PageRequest::default())
        .await
        .unwrap();
    assert_eq!(page.items, vec![created.clone()]);
    assert_eq!(page.next_cursor, None);

    store.delete_target(created.id).await.unwrap();
    assert_matches!(
        store.get_target(created.id).await,
        Err(StoreError::NotFound { .. })
    );
    assert_matches!(
        store
            .update_target(TargetId::generate(), TargetPatch::default(), at(1))
            .await,
        Err(StoreError::NotFound { .. })
    );
    let page = store
        .list_targets(&TargetFilter::default(), &PageRequest::default())
        .await
        .unwrap();
    assert_empty(page.items);
}

/// A block is unique among targets, on create and on update.
pub async fn targets_duplicate_cidr_conflicts<S: Store>(store: &S) {
    let first = store
        .create_target(new_target("192.0.2.0/24"), at(0))
        .await
        .unwrap();
    assert_matches!(
        store.create_target(new_target("192.0.2.0/24"), at(1)).await,
        Err(StoreError::Conflict(_))
    );
    let second = store
        .create_target(new_target("198.51.100.0/24"), at(1))
        .await
        .unwrap();

    let steal = TargetPatch {
        cidr: Some(first.cidr),
        labels: Some(vec!["x".to_owned()]),
        ..TargetPatch::default()
    };
    assert_matches!(
        store.update_target(second.id, steal, at(2)).await,
        Err(StoreError::Conflict(_))
    );
    // The failed update changed nothing.
    assert_eq!(store.get_target(second.id).await.unwrap(), second);

    // Setting a target's own block again is not a conflict.
    let same = TargetPatch {
        cidr: Some(first.cidr),
        ..TargetPatch::default()
    };
    assert_eq!(
        store
            .update_target(first.id, same, at(3))
            .await
            .unwrap()
            .cidr,
        first.cidr
    );
}

/// `None` leaves a field alone, `Some` replaces it, `Some(None)` clears the description.
pub async fn targets_patch_semantics<S: Store>(store: &S) {
    let new = NewTarget {
        description: Some("before".to_owned()),
        ..labelled_target("192.0.2.0/24", &["a", "b"])
    };
    let created = store.create_target(new, at(0)).await.unwrap();

    let untouched = store
        .update_target(created.id, TargetPatch::default(), at(10))
        .await
        .unwrap();
    assert_eq!(
        untouched,
        Target {
            updated_at: at(10),
            ..created.clone()
        }
    );

    let patch = TargetPatch {
        cidr: Some(cidr("198.51.100.0/25")),
        labels: Some(vec!["c".to_owned()]),
        description: Some(None),
        enabled: Some(false),
    };
    let updated = store
        .update_target(created.id, patch, at(20))
        .await
        .unwrap();
    assert_eq!(
        updated,
        Target {
            id: created.id,
            cidr: cidr("198.51.100.0/25"),
            labels: vec!["c".to_owned()],
            description: None,
            enabled: false,
            created_at: at(0),
            updated_at: at(20),
        }
    );
    assert_eq!(store.get_target(created.id).await.unwrap(), updated);

    let patch = TargetPatch {
        description: Some(Some("after".to_owned())),
        ..TargetPatch::default()
    };
    let updated = store
        .update_target(created.id, patch, at(30))
        .await
        .unwrap();
    assert_eq!(updated.description.as_deref(), Some("after"));
    assert_eq!(updated.labels, vec!["c".to_owned()]);
    assert!(!updated.enabled);
}

/// The target listing filters by label, enabled flag, contained address and text.
pub async fn targets_filters<S: Store>(store: &S) {
    let mail = NewTarget {
        description: Some("Mail relay".to_owned()),
        ..labelled_target("192.0.2.0/24", &["mail", "prod"])
    };
    let web = NewTarget {
        enabled: false,
        ..labelled_target("198.51.100.0/24", &["web"])
    };
    let edge = NewTarget {
        description: Some("IPv6 Edge".to_owned()),
        ..labelled_target("2001:db8::/120", &["prod"])
    };
    let mail = store.create_target(mail, at(0)).await.unwrap().id;
    let web = store.create_target(web, at(1)).await.unwrap().id;
    let edge = store.create_target(edge, at(2)).await.unwrap().id;

    let label = |label: &str| TargetFilter {
        label: Some(label.to_owned()),
        ..Default::default()
    };
    let q = |q: &str| TargetFilter {
        q: Some(q.to_owned()),
        ..Default::default()
    };
    let contains = |addr: &str| TargetFilter {
        contains_ip: Some(ip(addr)),
        ..Default::default()
    };

    assert_eq!(
        filtered(store, TargetFilter::default()).await,
        vec![mail, web, edge]
    );
    assert_eq!(filtered(store, label("prod")).await, vec![mail, edge]);
    assert_eq!(filtered(store, label("pro")).await, vec![]);
    let disabled = TargetFilter {
        enabled: Some(false),
        ..Default::default()
    };
    assert_eq!(filtered(store, disabled).await, vec![web]);
    assert_eq!(filtered(store, contains("192.0.2.77")).await, vec![mail]);
    assert_eq!(filtered(store, contains("2001:db8::5")).await, vec![edge]);
    assert_eq!(filtered(store, contains("203.0.113.1")).await, vec![]);
    // `q` matches the CIDR text, the description or a label, ignoring case.
    assert_eq!(filtered(store, q("RELAY")).await, vec![mail]);
    assert_eq!(filtered(store, q("198.51")).await, vec![web]);
    assert_eq!(filtered(store, q("WeB")).await, vec![web]);
    assert_eq!(filtered(store, q("edge")).await, vec![edge]);
    assert_eq!(filtered(store, q("no such thing")).await, vec![]);
    // All set fields must match.
    let combined = TargetFilter {
        enabled: Some(true),
        q: Some("mail".to_owned()),
        ..label("prod")
    };
    assert_eq!(filtered(store, combined).await, vec![mail]);
    let combined = TargetFilter {
        enabled: Some(true),
        ..label("web")
    };
    assert_eq!(filtered(store, combined).await, vec![]);
}

/// Walking the target listing with a small page size yields every target exactly once, in
/// id order, and the last page has no cursor.
pub async fn targets_pagination<S: Store>(store: &S) {
    let mut created = Vec::new();
    for n in 0..5 {
        let block = format!("192.0.2.{n}/32");
        created.push(
            store
                .create_target(new_target(&block), at(n))
                .await
                .unwrap(),
        );
    }
    let filter = TargetFilter::default();

    let first = store
        .list_targets(&filter, &PageRequest::first(2))
        .await
        .unwrap();
    assert_eq!(first.items, created[..2]);
    assert!(first.next_cursor.is_some());

    let walked = collect_pages(2, async |page| store.list_targets(&filter, &page).await).await;
    assert_eq!(walked, created);

    // A page that ends exactly at the last row has no cursor.
    let exact = store
        .list_targets(&filter, &PageRequest::first(5))
        .await
        .unwrap();
    assert_eq!(exact.items.len(), 5);
    assert_eq!(exact.next_cursor, None);

    // Filters apply before pagination.
    let filter = TargetFilter {
        contains_ip: Some(ip("192.0.2.3")),
        ..Default::default()
    };
    let walked = collect_pages(2, async |page| store.list_targets(&filter, &page).await).await;
    assert_eq!(walked, created[3..4]);
}

/// An import creates the blocks that do not exist and leaves existing targets untouched.
pub async fn targets_import_is_merge_only<S: Store>(store: &S) {
    let existing = store
        .create_target(labelled_target("192.0.2.0/24", &["old"]), at(0))
        .await
        .unwrap();

    let input = vec![
        labelled_target("192.0.2.0/24", &["new"]),
        labelled_target("198.51.100.0/24", &["first"]),
        labelled_target("198.51.100.0/24", &["duplicate"]),
        new_target("203.0.113.7/32"),
    ];
    let outcome = store.import_targets(input.clone(), at(5)).await.unwrap();
    assert_eq!(
        outcome,
        ImportOutcome {
            created: 2,
            existing: 2
        }
    );

    assert_eq!(store.get_target(existing.id).await.unwrap(), existing);
    let all = store
        .list_targets(&TargetFilter::default(), &PageRequest::default())
        .await
        .unwrap();
    assert_eq!(all.items.len(), 3);
    let imported = all
        .items
        .iter()
        .find(|target| target.cidr == cidr("198.51.100.0/24"))
        .unwrap();
    assert_eq!(imported.labels, vec!["first".to_owned()]);
    assert_eq!((imported.created_at, imported.updated_at), (at(5), at(5)));

    let again = store.import_targets(input, at(9)).await.unwrap();
    assert_eq!(
        again,
        ImportOutcome {
            created: 0,
            existing: 4
        }
    );
    assert_eq!(
        store.import_targets(Vec::new(), at(9)).await.unwrap(),
        ImportOutcome::default()
    );
}

/// `enabled_target_cidrs` returns the blocks of enabled targets, optionally restricted.
pub async fn targets_enabled_cidrs<S: Store>(store: &S) {
    assert_empty(store.enabled_target_cidrs(None).await.unwrap());
    let first = store
        .create_target(new_target("192.0.2.0/24"), at(0))
        .await
        .unwrap();
    let disabled = NewTarget {
        enabled: false,
        ..new_target("198.51.100.0/24")
    };
    let disabled = store.create_target(disabled, at(1)).await.unwrap();
    let third = store
        .create_target(new_target("2001:db8::/120"), at(2))
        .await
        .unwrap();

    let all: BTreeSet<_> = store
        .enabled_target_cidrs(None)
        .await
        .unwrap()
        .into_iter()
        .collect();
    assert_eq!(all, BTreeSet::from([first.cidr, third.cidr]));

    let only = [first.id, disabled.id, TargetId::generate()];
    assert_eq!(
        store.enabled_target_cidrs(Some(&only)).await.unwrap(),
        vec![first.cidr]
    );
    assert_empty(store.enabled_target_cidrs(Some(&[])).await.unwrap());
}

/// `targets_covering` returns the enabled targets containing an address, in id order.
pub async fn targets_covering<S: Store>(store: &S) {
    let wide = store
        .create_target(new_target("192.0.2.0/24"), at(0))
        .await
        .unwrap();
    let upper = store
        .create_target(new_target("192.0.2.128/25"), at(1))
        .await
        .unwrap();
    let lower_disabled = NewTarget {
        enabled: false,
        ..new_target("192.0.2.0/25")
    };
    store.create_target(lower_disabled, at(2)).await.unwrap();
    store
        .create_target(new_target("198.51.100.0/24"), at(3))
        .await
        .unwrap();

    assert_eq!(
        store.targets_covering(ip("192.0.2.200")).await.unwrap(),
        vec![wide.clone(), upper]
    );
    assert_eq!(
        store.targets_covering(ip("192.0.2.5")).await.unwrap(),
        vec![wide]
    );
    assert_empty(store.targets_covering(ip("203.0.113.1")).await.unwrap());
    assert_empty(store.targets_covering(ip("2001:db8::1")).await.unwrap());
}

/// Every paginated listing rejects a cursor it cannot decode with `Validation`.
pub async fn invalid_cursor_is_validation_error<S: Store>(store: &S) {
    let page = PageRequest::new(10, Some(Cursor::from_token("not a cursor!")));
    let invalid = |result: Result<(), StoreError>| {
        assert_matches!(result, Err(StoreError::Validation(_)));
    };
    invalid(
        store
            .list_targets(&TargetFilter::default(), &page)
            .await
            .map(drop),
    );
    invalid(store.list_probes(RblId::generate(), &page).await.map(drop));
    invalid(
        store
            .list_listings(&ListingFilter::default(), &page)
            .await
            .map(drop),
    );
    let recent = ListingFilter {
        sort: ListingSort::Recent,
        ..ListingFilter::default()
    };
    invalid(store.list_listings(&recent, &page).await.map(drop));
    invalid(
        store
            .list_runs(&ScanFilter::default(), &page)
            .await
            .map(drop),
    );
    invalid(
        store
            .list_events(&EventFilter::default(), &page)
            .await
            .map(drop),
    );
    invalid(
        store
            .list_notifications(&NotificationListFilter::default(), &page)
            .await
            .map(drop),
    );
    invalid(store.list_api_keys(&page).await.map(drop));
    invalid(
        store
            .list_audit(&AuditFilter::default(), &page)
            .await
            .map(drop),
    );
}

// ---------------------------------------------------------------------------------------------
// RBLs
// ---------------------------------------------------------------------------------------------

/// RBLs start with unknown health, are found by id and zone, and zones are unique.
pub async fn rbls_create_get_conflict<S: Store>(store: &S) {
    let new = new_rbl("bl.example.org");
    let created = store.create_rbl(new.clone(), at(0)).await.unwrap();
    assert_eq!(created.definition, new.definition);
    assert!(created.enabled);
    assert_eq!(created.source, RblSource::Custom);
    assert_eq!(created.health, RblHealthStatus::Unknown);
    assert_eq!(
        (created.health_reason.clone(), created.health_checked_at),
        (None, None)
    );
    assert_eq!((created.created_at, created.updated_at), (at(0), at(0)));

    assert_eq!(store.get_rbl(created.id).await.unwrap(), created);
    let zone: RblZone = "bl.example.org".parse().unwrap();
    assert_eq!(store.get_rbl_by_zone(&zone).await.unwrap(), Some(created));
    let other: RblZone = "other.example.org".parse().unwrap();
    assert_eq!(store.get_rbl_by_zone(&other).await.unwrap(), None);
    assert_matches!(
        store.get_rbl(RblId::generate()).await,
        Err(StoreError::NotFound { .. })
    );

    assert_matches!(
        store.create_rbl(new, at(1)).await,
        Err(StoreError::Conflict(_))
    );
}

/// Replacing the definition resets health; changing only the enabled flag does not. Health
/// updates do not bump `updated_at`.
pub async fn rbls_update_resets_health<S: Store>(store: &S) {
    let rbl = store
        .create_rbl(new_rbl("bl.example.org"), at(0))
        .await
        .unwrap();
    let other = store
        .create_rbl(new_rbl("other.example.org"), at(0))
        .await
        .unwrap();
    let up = RblHealthUpdate {
        rbl_id: rbl.id,
        status: RblHealthStatus::Up,
        reason: None,
        checked_at: at(5),
    };
    store.set_rbl_health(up).await.unwrap();
    assert_eq!(store.get_rbl(rbl.id).await.unwrap().updated_at, at(0));

    let disable = RblUpdate {
        definition: None,
        enabled: Some(false),
    };
    let disabled = store.update_rbl(rbl.id, disable, at(10)).await.unwrap();
    assert!(!disabled.enabled);
    assert_eq!(disabled.health, RblHealthStatus::Up);
    assert_eq!(disabled.health_checked_at, Some(at(5)));
    assert_eq!(disabled.updated_at, at(10));
    assert_eq!(disabled.definition, rbl.definition);

    let mut definition = rbl.definition.clone();
    definition.name = String::from("Renamed");
    definition.fetch_txt = false;
    let replace = RblUpdate {
        definition: Some(definition.clone()),
        enabled: None,
    };
    let replaced = store.update_rbl(rbl.id, replace, at(20)).await.unwrap();
    assert_eq!(replaced.definition, definition);
    assert!(!replaced.enabled);
    assert_eq!(replaced.health, RblHealthStatus::Unknown);
    assert_eq!(
        (replaced.health_reason.clone(), replaced.health_checked_at),
        (None, None)
    );
    assert_eq!((replaced.created_at, replaced.updated_at), (at(0), at(20)));
    assert_eq!(store.get_rbl(rbl.id).await.unwrap(), replaced);

    // The zone of another RBL cannot be taken, and the failed update changes nothing.
    let mut stolen = definition;
    stolen.zone = other.definition.zone.clone();
    let steal = RblUpdate {
        definition: Some(stolen),
        enabled: Some(true),
    };
    assert_matches!(
        store.update_rbl(rbl.id, steal, at(30)).await,
        Err(StoreError::Conflict(_))
    );
    assert_eq!(store.get_rbl(rbl.id).await.unwrap(), replaced);

    assert_matches!(
        store
            .update_rbl(RblId::generate(), RblUpdate::default(), at(30))
            .await,
        Err(StoreError::NotFound { .. })
    );
}

/// Deleting an RBL removes its listing rows and probes; events keep their snapshot.
pub async fn rbls_delete_cascades<S: Store>(store: &S) {
    let epoch = leader(store).await;
    let doomed = store
        .create_rbl(new_rbl("doomed.example.org"), at(0))
        .await
        .unwrap();
    let kept = store
        .create_rbl(new_rbl("kept.example.org"), at(0))
        .await
        .unwrap();
    let addr = ip("192.0.2.1");
    let states = vec![
        listing_state(addr, doomed.id, ListingStatus::Listed, at(1)),
        listing_state(addr, kept.id, ListingStatus::Listed, at(1)),
    ];
    write_states(store, epoch, states).await;
    let event = health_event(&doomed, at(2));
    write_events(store, epoch, vec![event.clone()]).await;
    let probes = vec![
        probe_record(doomed.id, at(3), true),
        probe_record(kept.id, at(3), true),
    ];
    store.record_probes(probes).await.unwrap();

    store.delete_rbl(doomed.id).await.unwrap();

    assert_matches!(
        store.get_rbl(doomed.id).await,
        Err(StoreError::NotFound { .. })
    );
    assert_eq!(
        store.get_listing_state(addr, doomed.id).await.unwrap(),
        None
    );
    assert!(
        store
            .get_listing_state(addr, kept.id)
            .await
            .unwrap()
            .is_some()
    );
    let page = PageRequest::default();
    assert_empty(store.list_probes(doomed.id, &page).await.unwrap().items);
    assert_eq!(
        store.list_probes(kept.id, &page).await.unwrap().items.len(),
        1
    );
    let events = store
        .list_events(&EventFilter::default(), &page)
        .await
        .unwrap();
    assert_eq!(events.items, vec![event]);
}

/// Seeding inserts missing zones only and never touches rows an operator may have edited.
pub async fn rbls_seed_is_idempotent<S: Store>(store: &S) {
    let builtin = |zone: &str| NewRbl {
        source: RblSource::Builtin,
        ..new_rbl(zone)
    };
    let seeded = store
        .seed_rbls(
            vec![builtin("a.example.org"), builtin("b.example.org")],
            at(0),
        )
        .await;
    assert_eq!(seeded.unwrap(), 2);

    let zone: RblZone = "a.example.org".parse().unwrap();
    let a = store.get_rbl_by_zone(&zone).await.unwrap().unwrap();
    let disable = RblUpdate {
        definition: None,
        enabled: Some(false),
    };
    let edited = store.update_rbl(a.id, disable, at(5)).await.unwrap();

    let mut changed = builtin("a.example.org");
    changed.definition.name = String::from("Changed upstream");
    let entries = vec![changed, builtin("b.example.org"), builtin("c.example.org")];
    assert_eq!(store.seed_rbls(entries.clone(), at(10)).await.unwrap(), 1);
    assert_eq!(store.get_rbl(a.id).await.unwrap(), edited);

    assert_eq!(store.seed_rbls(entries, at(20)).await.unwrap(), 0);
    let all = store.list_rbls(&RblFilter::default()).await.unwrap();
    assert_eq!(all.len(), 3);
    assert!(all.iter().all(|rbl| rbl.source == RblSource::Builtin));
    assert_eq!(all[2].created_at, at(10));
}

/// `set_rbl_health` stores status, reason and time and returns the previous status.
pub async fn rbls_health_returns_previous<S: Store>(store: &S) {
    let rbl = store
        .create_rbl(new_rbl("bl.example.org"), at(0))
        .await
        .unwrap();
    let down = RblHealthUpdate {
        rbl_id: rbl.id,
        status: RblHealthStatus::Down,
        reason: Some("wildcard answer".to_owned()),
        checked_at: at(5),
    };
    assert_eq!(
        store.set_rbl_health(down).await.unwrap(),
        RblHealthStatus::Unknown
    );
    let stored = store.get_rbl(rbl.id).await.unwrap();
    assert_eq!(stored.health, RblHealthStatus::Down);
    assert_eq!(stored.health_reason.as_deref(), Some("wildcard answer"));
    assert_eq!(stored.health_checked_at, Some(at(5)));

    let up = RblHealthUpdate {
        rbl_id: rbl.id,
        status: RblHealthStatus::Up,
        reason: None,
        checked_at: at(9),
    };
    assert_eq!(
        store.set_rbl_health(up.clone()).await.unwrap(),
        RblHealthStatus::Down
    );
    assert_eq!(store.set_rbl_health(up).await.unwrap(), RblHealthStatus::Up);
    let stored = store.get_rbl(rbl.id).await.unwrap();
    assert_eq!(
        (stored.health, stored.health_reason),
        (RblHealthStatus::Up, None)
    );
    assert_eq!(stored.health_checked_at, Some(at(9)));
}

/// Probe history is per RBL, newest first, paginated; probes of unknown RBLs are skipped.
pub async fn rbls_probes_newest_first<S: Store>(store: &S) {
    let rbl = store
        .create_rbl(new_rbl("bl.example.org"), at(0))
        .await
        .unwrap();
    let other = store
        .create_rbl(new_rbl("other.example.org"), at(0))
        .await
        .unwrap();
    let probes = vec![
        probe_record(rbl.id, at(3), true),
        probe_record(rbl.id, at(1), false),
        probe_record(RblId::generate(), at(9), true),
        probe_record(rbl.id, at(5), true),
        probe_record(other.id, at(4), true),
    ];
    store.record_probes(probes).await.unwrap();
    store
        .record_probes(vec![
            probe_record(rbl.id, at(2), true),
            probe_record(rbl.id, at(4), false),
        ])
        .await
        .unwrap();

    let expected: Vec<_> = [(5, true), (4, false), (3, true), (2, true), (1, false)]
        .into_iter()
        .map(|(second, passed)| probe_record(rbl.id, at(second), passed))
        .collect();
    let all = store
        .list_probes(rbl.id, &PageRequest::default())
        .await
        .unwrap();
    assert_eq!(all.items, expected);
    assert_eq!(all.next_cursor, None);
    let walked = collect_pages(2, async |page| store.list_probes(rbl.id, &page).await).await;
    assert_eq!(walked, expected);

    let others = store
        .list_probes(other.id, &PageRequest::default())
        .await
        .unwrap();
    assert_eq!(others.items, vec![probe_record(other.id, at(4), true)]);
}

/// The RBL listing is ordered by zone and filters by enabled flag and source.
pub async fn rbls_list_filter_and_order<S: Store>(store: &S) {
    let builtin = NewRbl {
        source: RblSource::Builtin,
        ..new_rbl("a.example.org")
    };
    let disabled = NewRbl {
        enabled: false,
        ..new_rbl("b.example.org")
    };
    store
        .create_rbl(new_rbl("c.example.org"), at(0))
        .await
        .unwrap();
    store.create_rbl(builtin, at(1)).await.unwrap();
    store.create_rbl(disabled, at(2)).await.unwrap();

    let zones = async |filter: RblFilter| -> Vec<String> {
        let rbls = store.list_rbls(&filter).await.unwrap();
        rbls.iter()
            .map(|rbl| rbl.definition.zone.to_string())
            .collect()
    };
    assert_eq!(
        zones(RblFilter::default()).await,
        ["a.example.org", "b.example.org", "c.example.org"]
    );
    let enabled = RblFilter {
        enabled: Some(true),
        source: None,
    };
    assert_eq!(zones(enabled).await, ["a.example.org", "c.example.org"]);
    let builtin = RblFilter {
        enabled: None,
        source: Some(RblSource::Builtin),
    };
    assert_eq!(zones(builtin).await, ["a.example.org"]);
    let disabled_custom = RblFilter {
        enabled: Some(false),
        source: Some(RblSource::Custom),
    };
    assert_eq!(zones(disabled_custom).await, ["b.example.org"]);
    let disabled_builtin = RblFilter {
        enabled: Some(false),
        source: Some(RblSource::Builtin),
    };
    assert_empty(zones(disabled_builtin).await);
}

// ---------------------------------------------------------------------------------------------
// Channels
// ---------------------------------------------------------------------------------------------

/// Channels keep the caller-chosen id and can be read, updated and deleted.
pub async fn channels_crud<S: Store>(store: &S) {
    let new = new_channel("ops");
    let created = store.create_channel(new.clone(), at(0)).await.unwrap();
    assert_eq!(created.id, new.id);
    assert_eq!(created.name, "ops");
    assert_eq!(created.config, new.config);
    assert_eq!(created.secret, None);
    assert_eq!(created.filter, new.filter);
    assert_eq!((created.digest, created.enabled), (false, true));
    assert_eq!((created.created_at, created.updated_at), (at(0), at(0)));
    assert_eq!(store.get_channel(new.id).await.unwrap(), created);

    let patch = ChannelPatch {
        name: Some("on-call".to_owned()),
        digest: Some(true),
        enabled: Some(false),
        ..ChannelPatch::default()
    };
    let updated = store.update_channel(new.id, patch, at(5)).await.unwrap();
    assert_eq!(updated.name, "on-call");
    assert_eq!((updated.digest, updated.enabled), (true, false));
    assert_eq!(updated.config, new.config);
    assert_eq!((updated.created_at, updated.updated_at), (at(0), at(5)));
    assert_eq!(store.get_channel(new.id).await.unwrap(), updated);

    store.delete_channel(new.id).await.unwrap();
    assert_matches!(
        store.get_channel(new.id).await,
        Err(StoreError::NotFound { .. })
    );
    assert_matches!(
        store
            .update_channel(new.id, ChannelPatch::default(), at(6))
            .await,
        Err(StoreError::NotFound { .. })
    );
}

/// A channel id is unique and the kind of a channel cannot change.
pub async fn channels_conflicts<S: Store>(store: &S) {
    let new = new_channel("ops");
    let created = store.create_channel(new.clone(), at(0)).await.unwrap();
    let duplicate = NewChannel {
        name: "other".to_owned(),
        ..new
    };
    assert_matches!(
        store.create_channel(duplicate, at(1)).await,
        Err(StoreError::Conflict(_))
    );

    let email = ChannelConfig::Email {
        to: vec!["ops@example.org".to_owned()],
        subject_prefix: None,
    };
    let patch = ChannelPatch {
        name: Some("x".to_owned()),
        config: Some(email),
        ..ChannelPatch::default()
    };
    assert_matches!(
        store.update_channel(created.id, patch, at(2)).await,
        Err(StoreError::Conflict(_))
    );
    assert_eq!(store.get_channel(created.id).await.unwrap(), created);

    let moved = ChannelConfig::Webhook {
        url: "https://new.example.org/hook".to_owned(),
        allow_internal: true,
    };
    let patch = ChannelPatch {
        config: Some(moved.clone()),
        ..ChannelPatch::default()
    };
    assert_eq!(
        store
            .update_channel(created.id, patch, at(3))
            .await
            .unwrap()
            .config,
        moved
    );
}

/// The secret envelope is stored verbatim, replaced by `Some(Some(..))` and removed by
/// `Some(None)`.
pub async fn channels_secret_patch<S: Store>(store: &S) {
    let first = SecretEnvelope::new(b"v1:k1:nonce:ciphertext".to_vec());
    let new = NewChannel {
        secret: Some(first.clone()),
        ..new_channel("ops")
    };
    let id = store.create_channel(new, at(0)).await.unwrap().id;
    assert_eq!(
        store.get_channel(id).await.unwrap().secret,
        Some(first.clone())
    );

    let rename = ChannelPatch {
        name: Some("renamed".to_owned()),
        ..ChannelPatch::default()
    };
    assert_eq!(
        store
            .update_channel(id, rename, at(1))
            .await
            .unwrap()
            .secret,
        Some(first)
    );

    let second = SecretEnvelope::new(vec![0, 159, 146, 150, 255]);
    let replace = ChannelPatch {
        secret: Some(Some(second.clone())),
        ..ChannelPatch::default()
    };
    assert_eq!(
        store
            .update_channel(id, replace, at(2))
            .await
            .unwrap()
            .secret,
        Some(second.clone())
    );
    assert_eq!(store.get_channel(id).await.unwrap().secret, Some(second));

    let clear = ChannelPatch {
        secret: Some(None),
        ..ChannelPatch::default()
    };
    assert_eq!(
        store.update_channel(id, clear, at(3)).await.unwrap().secret,
        None
    );
    assert_eq!(store.get_channel(id).await.unwrap().secret, None);
}

/// The channel listing is ordered by id and filters by enabled flag.
pub async fn channels_list_enabled_filter<S: Store>(store: &S) {
    assert_empty(store.list_channels(None).await.unwrap());
    let a = store.create_channel(new_channel("a"), at(0)).await.unwrap();
    let b = NewChannel {
        enabled: false,
        ..new_channel("b")
    };
    let b = store.create_channel(b, at(1)).await.unwrap();
    let c = store.create_channel(new_channel("c"), at(2)).await.unwrap();

    assert_eq!(
        store.list_channels(None).await.unwrap(),
        vec![a.clone(), b.clone(), c.clone()]
    );
    assert_eq!(store.list_channels(Some(true)).await.unwrap(), vec![a, c]);
    assert_eq!(store.list_channels(Some(false)).await.unwrap(), vec![b]);
}

/// Deleting a channel removes its notifications and their attempts, and nothing else.
pub async fn channels_delete_cascades<S: Store>(store: &S) {
    let epoch = leader(store).await;
    let doomed = store
        .create_channel(new_channel("doomed"), at(0))
        .await
        .unwrap()
        .id;
    let kept = store
        .create_channel(new_channel("kept"), at(0))
        .await
        .unwrap()
        .id;
    let tried = new_notification(doomed, "k1", at(1));
    let waiting = new_notification(doomed, "k2", at(50));
    let other = new_notification(kept, "k1", at(50));
    for new in [&tried, &waiting, &other] {
        assert!(store.enqueue_notification(new.clone()).await.unwrap());
    }
    let claimed = store
        .claim_notifications(epoch, 10, at(2), super::LEASE_TTL, PausedKinds::NONE)
        .await
        .unwrap();
    assert_eq!(claimed.len(), 1);
    assert_eq!(claimed[0].notification.id, tried.id);
    assert_eq!(
        store
            .mark_retry(
                epoch,
                claimed[0].claim(),
                at(60),
                attempt(at(2), Some("boom"))
            )
            .await
            .unwrap(),
        MarkOutcome::Recorded
    );

    store.delete_channel(doomed).await.unwrap();

    for id in [tried.id, waiting.id] {
        assert_matches!(
            store.get_notification(id).await,
            Err(StoreError::NotFound { .. })
        );
    }
    let left = store
        .list_notifications(&NotificationListFilter::default(), &PageRequest::default())
        .await
        .unwrap();
    assert_eq!(left.items.len(), 1);
    assert_eq!(left.items[0].id, other.id);
    assert_eq!(left.items[0].status, NotificationStatus::Pending);
    assert_eq!(
        store
            .outbox_counts(PausedKinds::NONE)
            .await
            .unwrap()
            .pending,
        1
    );
}

// ---------------------------------------------------------------------------------------------
// API keys
// ---------------------------------------------------------------------------------------------

/// Keys are found by record id and by public `key_id` (revoked ones too); `key_id` is unique.
pub async fn keys_create_find_conflict<S: Store>(store: &S) {
    let new = new_api_key("abc123");
    let created = store.create_api_key(new.clone(), at(0)).await.unwrap();
    assert_eq!(created.key_id, "abc123");
    assert_eq!(created.hash, new.hash);
    assert_eq!(created.pepper_id, new.pepper_id);
    assert_eq!(created.scopes, new.scopes);
    assert_eq!(created.name, new.name);
    assert_eq!(
        (created.expires_at, created.revoked_at, created.last_used_at),
        (None, None, None)
    );
    assert_eq!(created.created_at, at(0));

    assert_eq!(store.get_api_key(created.id).await.unwrap(), created);
    assert_eq!(
        store.find_api_key("abc123").await.unwrap(),
        Some(created.clone())
    );
    assert_eq!(store.find_api_key("abc12").await.unwrap(), None);
    assert_matches!(
        store.get_api_key(crate::domain::ApiKeyId::generate()).await,
        Err(StoreError::NotFound { .. })
    );
    assert_matches!(
        store.create_api_key(new, at(1)).await,
        Err(StoreError::Conflict(_))
    );

    let revoked = store.revoke_api_key(created.id, at(2)).await.unwrap();
    assert_eq!(store.find_api_key("abc123").await.unwrap(), Some(revoked));
}

/// The key listing is ordered by id, includes revoked keys and paginates.
pub async fn keys_list_pagination<S: Store>(store: &S) {
    let mut created = Vec::new();
    for n in 0..5 {
        created.push(
            store
                .create_api_key(new_api_key(&format!("key{n}")), at(n))
                .await
                .unwrap(),
        );
    }
    created[1] = store.revoke_api_key(created[1].id, at(9)).await.unwrap();

    let all = store.list_api_keys(&PageRequest::default()).await.unwrap();
    assert_eq!(all.items, created);
    assert_eq!(all.next_cursor, None);
    let walked = collect_pages(2, async |page| store.list_api_keys(&page).await).await;
    assert_eq!(walked, created);
}

/// Key patches change only the given fields; `Some(None)` removes the expiry.
pub async fn keys_update_patch<S: Store>(store: &S) {
    let new = crate::storage::NewApiKey {
        expires_at: Some(at(100)),
        ..new_api_key("abc123")
    };
    let created = store.create_api_key(new, at(0)).await.unwrap();

    let unchanged = store
        .update_api_key(created.id, ApiKeyPatch::default())
        .await
        .unwrap();
    assert_eq!(unchanged, created);

    let rename = ApiKeyPatch {
        name: Some("renamed".to_owned()),
        ..ApiKeyPatch::default()
    };
    let renamed = store.update_api_key(created.id, rename).await.unwrap();
    assert_eq!(renamed.name, "renamed");
    assert_eq!(
        (renamed.expires_at, renamed.scopes.clone()),
        (Some(at(100)), created.scopes.clone())
    );

    let scopes = BTreeSet::from([Scope::Write, Scope::ChecksRun]);
    let patch = ApiKeyPatch {
        scopes: Some(scopes.clone()),
        expires_at: Some(None),
        ..Default::default()
    };
    let patched = store.update_api_key(created.id, patch).await.unwrap();
    assert_eq!(patched.scopes, scopes);
    assert_eq!(patched.expires_at, None);
    assert_eq!(patched.name, "renamed");
    assert_eq!(store.get_api_key(created.id).await.unwrap(), patched);

    let extend = ApiKeyPatch {
        expires_at: Some(Some(at(200))),
        ..ApiKeyPatch::default()
    };
    assert_eq!(
        store
            .update_api_key(created.id, extend)
            .await
            .unwrap()
            .expires_at,
        Some(at(200))
    );

    assert_matches!(
        store
            .update_api_key(crate::domain::ApiKeyId::generate(), ApiKeyPatch::default())
            .await,
        Err(StoreError::NotFound { .. })
    );
}

/// Revoking twice keeps the first revocation time.
pub async fn keys_revoke_idempotent<S: Store>(store: &S) {
    let key = store
        .create_api_key(new_api_key("abc123"), at(0))
        .await
        .unwrap();
    assert!(key.is_active(at(1)));
    let revoked = store.revoke_api_key(key.id, at(5)).await.unwrap();
    assert_eq!(revoked.revoked_at, Some(at(5)));
    assert!(!revoked.is_active(at(6)));
    let again = store.revoke_api_key(key.id, at(9)).await.unwrap();
    assert_eq!(again, revoked);
    assert_eq!(store.get_api_key(key.id).await.unwrap(), revoked);
    assert_matches!(
        store
            .revoke_api_key(crate::domain::ApiKeyId::generate(), at(9))
            .await,
        Err(StoreError::NotFound { .. })
    );
}

/// `touch_api_keys` only moves `last_used_at` forward and ignores unknown ids.
pub async fn keys_touch<S: Store>(store: &S) {
    let a = store
        .create_api_key(new_api_key("a"), at(0))
        .await
        .unwrap()
        .id;
    let b = store
        .create_api_key(new_api_key("b"), at(0))
        .await
        .unwrap()
        .id;
    let unknown = crate::domain::ApiKeyId::generate();
    let used = async |id| store.get_api_key(id).await.unwrap().last_used_at;

    store.touch_api_keys(&[]).await.unwrap();
    store
        .touch_api_keys(&[(a, at(10)), (unknown, at(10))])
        .await
        .unwrap();
    assert_eq!((used(a).await, used(b).await), (Some(at(10)), None));

    store.touch_api_keys(&[(a, at(5))]).await.unwrap();
    assert_eq!(used(a).await, Some(at(10)));

    store
        .touch_api_keys(&[(a, at(20)), (b, at(7))])
        .await
        .unwrap();
    assert_eq!((used(a).await, used(b).await), (Some(at(20)), Some(at(7))));

    // Several uses of one key in a single call: the latest wins, whatever the order.
    store
        .touch_api_keys(&[(a, at(30)), (a, at(25)), (b, at(8)), (b, at(9))])
        .await
        .unwrap();
    assert_eq!((used(a).await, used(b).await), (Some(at(30)), Some(at(9))));
}

// ---------------------------------------------------------------------------------------------
// Audit log
// ---------------------------------------------------------------------------------------------

fn audit_entry(action: &str, resource: &str, resource_id: &str) -> NewAuditEntry {
    NewAuditEntry {
        actor_key_id: None,
        action: action.to_owned(),
        resource: resource.to_owned(),
        resource_id: Some(resource_id.to_owned()),
        diff: None,
    }
}

/// Audit entries are stored as given and filtered by actor, resource, resource id and time.
pub async fn audit_append_and_filters<S: Store>(store: &S) {
    let actor = store
        .create_api_key(new_api_key("admin"), at(0))
        .await
        .unwrap()
        .id;
    let diff = serde_json::json!({ "before": null, "after": { "cidr": "192.0.2.0/24" } });
    let first = NewAuditEntry {
        actor_key_id: Some(actor),
        diff: Some(diff),
        ..audit_entry("target.create", "target", "t1")
    };
    let second = audit_entry("rbl.update", "rbl", "r1");
    let third = NewAuditEntry {
        actor_key_id: Some(actor),
        ..audit_entry("target.delete", "target", "t2")
    };

    let e1 = store.append_audit(first.clone(), at(1)).await.unwrap();
    assert_eq!(e1.actor_key_id, first.actor_key_id);
    assert_eq!(
        (e1.action.as_str(), e1.resource.as_str()),
        ("target.create", "target")
    );
    assert_eq!(e1.resource_id, first.resource_id);
    assert_eq!(e1.diff, first.diff);
    assert_eq!(e1.at, at(1));
    let e2 = store.append_audit(second, at(2)).await.unwrap();
    let e3 = store.append_audit(third, at(3)).await.unwrap();

    let list = async |filter: AuditFilter| {
        store
            .list_audit(&filter, &PageRequest::default())
            .await
            .unwrap()
            .items
    };
    assert_eq!(
        list(AuditFilter::default()).await,
        vec![e3.clone(), e2.clone(), e1.clone()]
    );
    let by_actor = AuditFilter {
        actor_key_id: Some(actor),
        ..AuditFilter::default()
    };
    assert_eq!(list(by_actor).await, vec![e3.clone(), e1.clone()]);
    let by_resource = AuditFilter {
        resource: Some("target".to_owned()),
        ..AuditFilter::default()
    };
    assert_eq!(list(by_resource).await, vec![e3.clone(), e1.clone()]);
    let by_id = AuditFilter {
        resource_id: Some("t1".to_owned()),
        ..AuditFilter::default()
    };
    assert_eq!(list(by_id).await, vec![e1.clone()]);
    // `since` is inclusive, `until` exclusive.
    let since = AuditFilter {
        since: Some(at(2)),
        ..AuditFilter::default()
    };
    assert_eq!(list(since).await, vec![e3.clone(), e2.clone()]);
    let until = AuditFilter {
        until: Some(at(2)),
        ..AuditFilter::default()
    };
    assert_eq!(list(until).await, vec![e1]);
    let window = AuditFilter {
        since: Some(at(2)),
        until: Some(at(3)),
        ..AuditFilter::default()
    };
    assert_eq!(list(window).await, vec![e2]);
    let none = AuditFilter {
        resource: Some("rbl".to_owned()),
        actor_key_id: Some(actor),
        ..AuditFilter::default()
    };
    assert_empty(list(none).await);
}

/// The audit listing is newest first (time, then id) and paginates.
pub async fn audit_order_pagination<S: Store>(store: &S) {
    let mut appended = Vec::new();
    for (n, second) in [10, 20, 20, 30, 5].into_iter().enumerate() {
        let entry = audit_entry("target.update", "target", &format!("t{n}"));
        appended.push(store.append_audit(entry, at(second)).await.unwrap());
    }
    // Times 30, 20 (the later entry first), 20, 10, 5.
    let expected: Vec<_> = [3, 2, 1, 0, 4]
        .into_iter()
        .map(|n: usize| appended[n].clone())
        .collect();

    let filter = AuditFilter::default();
    let all = store
        .list_audit(&filter, &PageRequest::default())
        .await
        .unwrap();
    assert_eq!(all.items, expected);
    let walked = collect_pages(2, async |page| store.list_audit(&filter, &page).await).await;
    assert_eq!(walked, expected);
}
