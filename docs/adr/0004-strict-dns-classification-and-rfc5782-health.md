# 0004. Classify DNS answers strictly and verify zones with RFC 5782 test points

- Status: Accepted
- Date: 2026-12-12

## Context

The old implementation treated every answer that was not `127.0.0.x` as "not listed". Behind 8.8.8.8 every Spamhaus query returns NXDOMAIN or an error code, so a monitor that cannot see Spamhaus reported all addresses clean, including the 127.0.0.2 test point. Resolver rewriting, refused queries and unknown return codes must not be mistaken for a clean result.

## Decision

Classify each lookup with an ordered rule table (see [ARCHITECTURE.md](../../ARCHITECTURE.md)): answers outside 127/8 are `Hijacked`, codes in the RBL's error range are `Refused`, listed codes are `Listed`, only-unrecognised codes are an `UnknownCode` error, NXDOMAIN is "not listed" only while the zone is healthy, and SERVFAIL, REFUSED, timeouts and transport failures are errors. A failed TXT lookup never invalidates a positive A answer.

Probe every zone per RFC 5782 section 5 before each scan and every 10 minutes: 127.0.0.2 must be listed, 127.0.0.1 must be NXDOMAIN, and a random TEST-NET address must not be listed (wildcard detection), with per-zone overrides for known quirks (DroneBL, Suomispam). A failing zone is marked `down`; its results count as errors and a health event is emitted. A mass-clear guard additionally holds clears when one RBL would clear an implausible share of its listed IPs.

## Consequences

- A broken resolver or retired zone becomes a visible alert instead of silent false negatives.
- Extra DNS traffic for probes, and per-zone quirk tables to maintain.
- Classification is pure and table-driven, so every Spamhaus code and quirk has a golden test.
- The catalog drops dead zones and replaces overlapping Spamhaus lists by `zen`.
