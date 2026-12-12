//! Integration tests of the PostgreSQL backend: the shared storage contract suite plus tests of
//! what only a multi-connection database can show (concurrent claims, lease races, fencing
//! against in-flight transactions).
//!
//! Each test runs against its own fresh database; see [`harness`].

mod concurrency;
mod harness;

/// The shared storage contract suite: identical behaviour to the in-memory store.
mod contract {
    blacklister_core::storage_contract_tests!(crate::harness::fresh_store());
}
