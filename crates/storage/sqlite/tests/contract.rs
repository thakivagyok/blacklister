//! Runs the shared storage contract suite against [`SqliteStore`], one fresh temporary
//! database file per test.

#![expect(
    clippy::unwrap_used,
    reason = "test helpers outside `#[test]` functions; a failed unwrap is a test failure"
)]

use std::path::PathBuf;

use blacklister_core::storage::MaintenanceRepo;
use storage_sqlite::{SqliteOptions, SqliteStore};

/// A new, migrated database in its own directory under the target directory.
///
/// The directory is kept (not deleted on drop): the pools open connections lazily and must
/// find the file for as long as the store lives, and `cargo clean` removes it.
async fn make_store() -> SqliteStore {
    let dir: PathBuf = tempfile::Builder::new()
        .prefix("contract-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap()
        .keep();
    let url = format!("sqlite://{}", dir.join("blacklister.db").display());
    let store = SqliteStore::connect(&url, &SqliteOptions::default())
        .await
        .unwrap();
    store.migrate().await.unwrap();
    store
}

blacklister_core::storage_contract_tests!(make_store());
