//! Runs the storage contract suite against the in-memory store, plus tests of the store's
//! own test-support features.

use std::net::Ipv4Addr;

use blacklister_core::{
    domain::Cidr,
    storage::{NewTarget, PageRequest, ScanRepo, StoreError, TargetFilter, TargetRepo},
    testkit::{Fault, MemoryStore, test_epoch},
};

blacklister_core::storage_contract_tests!(async { MemoryStore::new() });

fn target() -> NewTarget {
    NewTarget::new(Cidr::from(Ipv4Addr::new(192, 0, 2, 1)))
}

async fn target_count(store: &MemoryStore) -> Result<usize, StoreError> {
    let page = store
        .list_targets(&TargetFilter::default(), &PageRequest::default())
        .await?;
    Ok(page.items.len())
}

#[tokio::test]
async fn memory_store_clones_share_state() {
    let store = MemoryStore::new();
    let clone = store.clone();
    let created = clone.create_target(target(), test_epoch()).await.unwrap();
    assert_eq!(store.get_target(created.id).await.unwrap(), created);
    assert_eq!(target_count(&MemoryStore::new()).await, Ok(0));
}

#[tokio::test]
async fn memory_store_fail_next_injects_backend_errors() {
    let store = MemoryStore::new();
    let injected = StoreError::Backend("injected failure".to_owned());
    store.fail_next(2);

    assert_eq!(
        store.create_target(target(), test_epoch()).await,
        Err(injected.clone())
    );
    let listing = store
        .list_targets(&TargetFilter::default(), &PageRequest::default())
        .await;
    assert_eq!(listing, Err(injected));

    // Failed calls touched nothing, and the third call works again.
    assert_eq!(target_count(&store).await, Ok(0));
    store.create_target(target(), test_epoch()).await.unwrap();
    assert_eq!(target_count(&store).await, Ok(1));
}

#[tokio::test]
async fn memory_store_counts_calls() {
    let store = MemoryStore::new();
    assert_eq!(store.call_count(), 0);
    store.fail_next(1);
    assert!(store.create_target(target(), test_epoch()).await.is_err());
    store.create_target(target(), test_epoch()).await.unwrap();
    assert_eq!(store.call_count(), 2);
}

#[tokio::test]
async fn memory_store_inject_targets_one_method() {
    let store = MemoryStore::new();
    store.inject("running_runs", Fault::Error, 2);
    // Other methods are unaffected.
    assert_eq!(target_count(&store).await, Ok(0));
    assert_eq!(
        store.running_runs().await,
        Err(StoreError::Backend(
            "injected failure of running_runs".to_owned()
        ))
    );
    assert!(store.running_runs().await.is_err());
    assert_eq!(store.running_runs().await, Ok(Vec::new()));
    // `0` removes a fault.
    store.inject("running_runs", Fault::Error, 5);
    store.inject("running_runs", Fault::Error, 0);
    assert_eq!(store.running_runs().await, Ok(Vec::new()));
}

#[tokio::test]
async fn memory_store_inject_can_panic() {
    let store = MemoryStore::new();
    store.inject("running_runs", Fault::Panic, 1);
    let panicking = store.clone();
    let result = tokio::spawn(async move { panicking.running_runs().await }).await;
    assert!(result.unwrap_err().is_panic());
    // The store stays usable, and the fault was used up.
    assert_eq!(store.running_runs().await, Ok(Vec::new()));
    assert_eq!(target_count(&store).await, Ok(0));
}
