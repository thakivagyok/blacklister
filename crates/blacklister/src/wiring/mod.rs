//! Wiring: builds the one concrete dependency bundle of the binary ([`deps::ProdDeps`]),
//! opens the storage backend chosen by the database URL ([`store::open_store`]), and starts
//! and stops the API and the engine ([`serve`]).
//!
//! - [`commands`]: the facade every CLI command that needs the store, DNS or the engine
//!   calls;
//! - [`store`]: `AnyStore`, the enum over the storage backends;
//! - [`deps`]: `ProdDeps` and how resolver and notifier are built from the configuration;
//! - [`bootstrap`]: migrations and the built-in catalog;
//! - [`serve`]: the server lifecycle;
//! - [`api`]: the HTTP API settings, secrets and secret sealer taken from the configuration;
//! - [`telemetry`]: logging, metrics and the TLS provider;
//! - [`check`]: the one-shot `check` command.

pub(crate) mod api;
pub(crate) mod bootstrap;
pub(crate) mod check;
pub(crate) mod commands;
pub(crate) mod deps;
pub(crate) mod serve;
pub(crate) mod store;
pub(crate) mod telemetry;

#[cfg(test)]
mod tests;
