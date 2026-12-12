//! `open_store` scheme selection and `AnyStore` delegation.

use super::*;
use crate::wiring::tests::database_config;

#[cfg(feature = "sqlite")]
mod sqlite {
    use blacklister_core::{
        domain::{CatalogOptions, builtin_catalog},
        storage::RblSource,
    };

    use super::*;

    /// A fresh, migrated in-memory store behind the enum, for the contract suite.
    async fn make_store() -> AnyStore {
        let store = open_store(&database_config("sqlite::memory:"))
            .await
            .unwrap();
        assert!(matches!(store, AnyStore::Sqlite(_)));
        store.migrate().await.unwrap();
        store
    }

    // Every storage contract test, run through the `match` of `AnyStore`.
    blacklister_core::storage_contract_tests!(make_store());

    #[tokio::test]
    async fn sqlite_urls_open_the_sqlite_backend() {
        let dir = tempfile::tempdir().unwrap();
        let url = format!("sqlite://{}", dir.path().join("x.db").display());
        let store = open_store(&database_config(&url)).await.unwrap();
        assert!(matches!(store, AnyStore::Sqlite(_)));
        assert_eq!(
            store
                .migrate_with_backup(&database_config(&url), Timestamp::now())
                .await
                .unwrap(),
            MigrationOutcome::Migrated,
            "a new database has nothing to back up"
        );
        store.ping().await.unwrap();
        store.close().await;
    }

    #[tokio::test]
    async fn existing_store_is_never_created() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("missing.db");
        let url = format!("sqlite://{}", path.display());
        let error = open_existing_store(&database_config(&url))
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            OpenStoreError::Connect {
                kind: DatabaseKind::Sqlite,
                ..
            }
        ));
        assert!(!path.exists());
    }

    #[tokio::test]
    async fn backup_copies_the_database_once() {
        let dir = tempfile::tempdir().unwrap();
        let url = format!("sqlite://{}", dir.path().join("live.db").display());
        let store = open_store(&database_config(&url)).await.unwrap();
        store.migrate().await.unwrap();
        let catalog = builtin_catalog(&CatalogOptions::default()).unwrap();
        let entries: Vec<NewRbl> = catalog
            .into_iter()
            .map(|entry| NewRbl {
                definition: entry.definition,
                enabled: entry.enabled,
                source: RblSource::Builtin,
            })
            .collect();
        let seeded = store.seed_rbls(entries, Timestamp::now()).await.unwrap();

        let copy = dir.path().join("copy.db");
        store.backup_to(&copy).await.unwrap();
        assert!(matches!(
            store.backup_to(&copy).await,
            Err(StoreError::Conflict(_))
        ));

        let url = format!("sqlite://{}", copy.display());
        let restored = open_existing_store(&database_config(&url)).await.unwrap();
        let rbls = restored.list_rbls(&RblFilter::default()).await.unwrap();
        assert_eq!(u64::try_from(rbls.len()).unwrap(), seeded);
    }

    #[test]
    fn backups_go_next_to_the_database_file() {
        assert_eq!(
            sqlite_backup_dir("sqlite:///data/blacklister.db?mode=rwc"),
            PathBuf::from("/data")
        );
        assert_eq!(
            sqlite_backup_dir("sqlite://var/db/b.db"),
            PathBuf::from("var/db")
        );
        assert_eq!(
            sqlite_backup_dir("sqlite://blacklister.db"),
            PathBuf::from(".")
        );
        assert_eq!(sqlite_backup_dir("sqlite::memory:"), PathBuf::from("."));
    }
}

#[cfg(feature = "postgres")]
#[tokio::test]
async fn postgres_urls_open_the_postgres_backend() {
    // An invalid port fails while parsing, before any network access: enough to show that
    // both schemes are routed to the Postgres backend.
    for url in [
        "postgres://u@localhost:99999/db",
        "postgresql://u@localhost:99999/db",
    ] {
        let error = open_store(&database_config(url)).await.unwrap_err();
        assert!(
            matches!(
                error,
                OpenStoreError::Connect {
                    kind: DatabaseKind::Postgres,
                    source: StoreError::Validation(_),
                }
            ),
            "{url}: {error}"
        );
    }
}

#[cfg(not(feature = "postgres"))]
#[tokio::test]
async fn postgres_urls_need_the_postgres_feature() {
    let error = open_store(&database_config("postgres://u@localhost/db"))
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        OpenStoreError::BackendDisabled {
            feature: "postgres",
            ..
        }
    ));
}

#[cfg(not(feature = "sqlite"))]
#[tokio::test]
async fn sqlite_urls_need_the_sqlite_feature() {
    let error = open_store(&database_config("sqlite::memory:"))
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        OpenStoreError::BackendDisabled {
            feature: "sqlite",
            ..
        }
    ));
}
