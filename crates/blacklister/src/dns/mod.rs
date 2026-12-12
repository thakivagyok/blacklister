//! DNS adapter: the hickory-based implementation of
//! [`blacklister_core::ports::Resolver`], mapping resolver results to `DnsOutcome`
//! (NXDOMAIN vs NODATA, SERVFAIL, REFUSED, timeout) with capped cache TTLs.
