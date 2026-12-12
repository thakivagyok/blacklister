# 0009. Ship a private recursive resolver (unbound)

- Status: Accepted
- Date: 2026-12-12

## Context

DNSBL operators rate-limit, blind or refuse queries from shared public resolvers; Spamhaus answers NXDOMAIN or error codes for 1.1.1.1 and 8.8.8.8, and several free zones fail through them. Rechecks must also be real queries, not cached answers hours old.

## Decision

The compose stack runs unbound (maintained `klutchell/unbound` image, tag and digest pinned) with full recursion and no forwarders, `cache-max-ttl: 60`, `cache-max-negative-ttl: 30`, `serve-expired: no`, `prefetch: no`, QNAME minimisation, and access control limited to the compose network, with no published port. Configuration validation rejects public resolvers unless `allow_public_resolvers = true`. An optional Spamhaus DQS key switches the zen zone to the DQS hostname, which is required from cloud egress ranges that Spamhaus refuses even via a private recursor.

## Consequences

- Reliable, attributable queries and capped caches; one more container to run.
- Cloud deployments still need a DQS key, and the egress IP should have meaningful reverse DNS.
- Spamhaus free-tier licensing for commercial monitoring of third-party IPs is an open question.
