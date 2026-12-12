//! Test databases.
//!
//! Every test gets a fresh, migrated database:
//!
//! - If `DATABASE_URL` names a Postgres server (CI provides one as a service container), a new
//!   database `blk_test_<uuid>` is created on it per test.
//! - Otherwise a throwaway Postgres container is started per test with testcontainers.
//!   `cargo nextest` runs every test in its own process, so a container shared through a
//!   static would not be shared anyway, and a static is never dropped (the container would
//!   leak). Instead each test owns its [`TestDatabase`]; dropping it removes the container.
//!
//! The contract suite's macro only takes a store, so [`fresh_store`] hands the database to a
//! task on the test's runtime: when the test ends, the runtime shuts down, drops the task and
//! with it the container.

#![expect(
    clippy::unwrap_used,
    reason = "test fixtures: failing to set up a database fails the test"
)]

use std::time::Duration;

use blacklister_core::storage::MaintenanceRepo as _;
use sqlx::{AssertSqlSafe, Connection as _, Executor as _, PgConnection};
use storage_postgres::{PgStore, PgStoreOptions};
use testcontainers_modules::{
    postgres::Postgres,
    testcontainers::{ContainerAsync, ImageExt as _, runners::AsyncRunner as _},
};
use uuid::Uuid;

/// Image tag of the throwaway server: the current major version.
const POSTGRES_TAG: &str = "19-alpine";

/// Pool settings of test stores: small pools, so many tests can share one server.
pub(crate) fn test_options() -> PgStoreOptions {
    PgStoreOptions {
        max_connections: 4,
        acquire_timeout: Duration::from_secs(30),
        ..PgStoreOptions::default()
    }
}

/// A fresh, empty database for one test. Keep it alive while the test runs.
pub(crate) struct TestDatabase {
    /// Connection URL of the database.
    pub(crate) url: String,
    /// The throwaway server, if one was started; dropping it removes the container.
    _container: Option<ContainerAsync<Postgres>>,
}

/// Creates a fresh, empty database for one test.
pub(crate) async fn fresh_database() -> TestDatabase {
    match std::env::var("DATABASE_URL") {
        Ok(url) if url.starts_with("postgres://") || url.starts_with("postgresql://") => {
            TestDatabase {
                url: database_on_server(&url).await,
                _container: None,
            }
        }
        _ => database_in_container().await,
    }
}

/// A fresh, migrated store for one test, for the contract suite (see the module docs).
pub(crate) async fn fresh_store() -> PgStore {
    let database = fresh_database().await;
    let store = connect(&database.url, true).await;
    tokio::spawn(async move {
        let _database = database;
        std::future::pending::<()>().await;
    });
    store
}

/// Opens a store on `url`, migrating it if asked to.
pub(crate) async fn connect(url: &str, migrate: bool) -> PgStore {
    let store = PgStore::connect(url, &test_options()).await.unwrap();
    if migrate {
        store.migrate().await.unwrap();
    }
    store
}

/// Creates a new database on the server of `admin_url` and returns its URL.
async fn database_on_server(admin_url: &str) -> String {
    let name = format!("blk_test_{}", Uuid::now_v7().simple());
    let mut admin = PgConnection::connect(admin_url).await.unwrap();
    // The name is generated here (hex digits only), so the formatted statement is safe.
    admin
        .execute(AssertSqlSafe(format!(r#"CREATE DATABASE "{name}""#)))
        .await
        .unwrap();
    admin.close().await.unwrap();
    let mut url = url_without_database(admin_url);
    url.push('/');
    url.push_str(&name);
    url
}

/// `admin_url` without its path (database name) and query.
fn url_without_database(admin_url: &str) -> String {
    let scheme_end = admin_url.find("://").map_or(0, |at| at + 3);
    let path_start = admin_url[scheme_end..]
        .find(['/', '?'])
        .map_or(admin_url.len(), |at| scheme_end + at);
    admin_url[..path_start].to_owned()
}

/// Starts a throwaway Postgres container.
async fn database_in_container() -> TestDatabase {
    let container = Postgres::default()
        .with_tag(POSTGRES_TAG)
        .with_startup_timeout(Duration::from_secs(120))
        .start()
        .await
        .unwrap();
    let host = container.get_host().await.unwrap();
    let port = container.get_host_port_ipv4(5432).await.unwrap();
    TestDatabase {
        url: format!("postgres://postgres:postgres@{host}:{port}/postgres"),
        _container: Some(container),
    }
}

#[test]
fn database_names_are_replaced_in_urls() {
    assert_eq!(
        url_without_database("postgres://u:p@localhost:5432/db?sslmode=disable"),
        "postgres://u:p@localhost:5432"
    );
    assert_eq!(
        url_without_database("postgres://localhost"),
        "postgres://localhost"
    );
}
