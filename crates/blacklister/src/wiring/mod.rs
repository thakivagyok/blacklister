//! Wiring: builds the one concrete dependency bundle of the binary (`ProdDeps`), opens the
//! storage backend chosen by the database URL, and starts and stops the API and the engine.

pub(crate) mod commands;
pub(crate) mod store;
