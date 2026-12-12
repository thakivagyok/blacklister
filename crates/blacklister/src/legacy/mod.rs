//! `import-legacy`: migration from the `NestJS` version (plan section 14).
//!
//! 1. [`read_database`] reads `blacklist_history` from the old Prisma SQLite file.
//! 2. [`ImportPlan::build`] turns it and the old `MONITORED_IPS`, `RBL_DOMAINS_TO_USE` and
//!    `API_KEY` into targets and transitions, without a store.
//! 3. [`import()`] writes targets, the `legacy` API key (scope `checks:run`) and the
//!    transitions as `source = legacy` events; `--dry-run` only reports. Listing state is
//!    never imported.
//!
//! The module exists only with the `sqlite` feature: the old database is a SQLite file.

#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "used through `wiring::commands`, whose stubs the integrator implements"
    )
)]

mod import;
mod plan;
mod reader;

#[cfg_attr(
    not(test),
    expect(unused_imports, reason = "called by the wiring facade")
)]
pub(crate) use self::import::import;
pub(crate) use self::reader::read_database;
pub(crate) use self::{
    import::{ImportOptions, ImportReport},
    plan::{ImportPlan, PlanInput},
};

#[cfg(test)]
mod tests;
