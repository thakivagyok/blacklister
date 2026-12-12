//! Core of blacklister: the pure domain model, the storage abstraction, the ports to the outside
//! world and the scan engine.
//!
//! The crate deliberately has no database, DNS, HTTP or SMTP dependencies:
//!
//! - [`domain`] is pure (no `async`, no IO): types, DNS answer classification, the per
//!   (IP, RBL) state machine, CIDR handling and the notification payloads.
//! - [`storage`] defines the repository traits every backend implements and the row types
//!   that cross that boundary.
//! - [`ports`] defines the remaining outbound interfaces ([`ports::Resolver`],
//!   [`ports::Notifier`], [`ports::Clock`]) and the [`ports::Deps`] bundle.
//! - [`engine`] drives scans, health probes, the notification outbox and retention on top of
//!   those traits.
//! - `testkit` (feature `testkit`) provides in-memory fakes and the storage contract tests.

#![warn(missing_docs)]

pub mod domain;
pub mod engine;
pub mod ports;
pub mod storage;
#[cfg(feature = "testkit")]
pub mod testkit;
