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

mod config;
mod public;
mod resolver;
#[cfg(any(test, feature = "test-dns"))]
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "the `test-dns` feature compiles the fake DNS server into the binary for \
                  end-to-end tests; the binary itself never starts it"
    )
)]
pub(crate) mod testing;
#[cfg(test)]
mod tests;

pub(crate) use self::{
    config::{DnsConfig, DnsConfigError},
    public::public_resolver,
    resolver::HickoryResolver,
};
