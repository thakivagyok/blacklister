//! DNS adapter: the hickory-based implementation of
//! [`blacklister_core::ports::Resolver`], mapping resolver results to `DnsOutcome`
//! (NXDOMAIN vs NODATA, SERVFAIL, REFUSED, timeout) with capped cache TTLs.
//!
//! - [`HickoryResolver`] is built from a [`DnsConfig`] and never reads the system resolver
//!   configuration.
//! - [`public_resolver`] recognizes well-known public resolvers, which configuration
//!   validation rejects unless explicitly allowed.
//! - `testing` (tests and the `test-dns` feature) is an in-process fake DNS server for tests
//!   of this adapter and of the whole service.
#![cfg_attr(
    not(test),
    expect(
        dead_code,
        unused_imports,
        reason = "used by configuration validation and wiring, which land in later milestones"
    )
)]

mod config;
mod public;
mod resolver;
#[cfg(any(test, feature = "test-dns"))]
pub(crate) mod testing;
#[cfg(test)]
mod tests;

pub(crate) use self::{
    config::{DnsConfig, DnsConfigError},
    public::public_resolver,
    resolver::HickoryResolver,
};
