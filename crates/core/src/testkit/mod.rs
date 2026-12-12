//! Test support, behind the `testkit` feature: in-memory fakes for every port and the storage
//! contract test suite.
//!
//! - [`MemoryStore`] implements every storage trait faithfully (fencing, the single running
//!   scan, keyset pagination, retention), so engine and API tests run without a database.
//! - [`FakeResolver`], [`FakeNotifier`] and [`ManualClock`] script the outside world;
//!   [`TestDeps`] bundles them into a [`Deps`](crate::ports::Deps).
//! - [`storage_contract_tests!`](crate::storage_contract_tests) generates the shared
//!   repository contract tests for a backend; [`contract`] holds the test bodies.

pub mod contract;
mod fakes;
mod memory;

pub use self::{
    fakes::{FakeNotifier, FakeResolver, ManualClock, SentNotification, TestDeps, test_epoch},
    memory::{Fault, MemoryStore},
};
