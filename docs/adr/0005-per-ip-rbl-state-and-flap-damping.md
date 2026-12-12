# 0005. Track state per (IP, RBL) with asymmetric flap damping

- Status: Accepted
- Date: 2026-12-12

## Context

One failing RBL used to keep an IP listed indefinitely because status was a single flag per IP. Transient answers (a zone flapping, a one-off NXDOMAIN) produce noisy alerts if every observation is trusted immediately, but a missed listing is worse than a noisy one.

## Decision

Store `listing_state` per (ip, rbl): `unknown | listed | not_listed`, with a pending state and counter. An error never changes state; it only increments `consecutive_errors`. Damping defaults are asymmetric and configurable per RBL: `confirm_listed = 1`, `confirm_cleared = 2`. A pending change triggers a targeted re-check after about 60 s and expires after two scan intervals so stale evidence cannot combine with a new transient answer. The first observation of a new pair alerts if it is listed; only baseline and import runs (`notify = false`) stay silent. The overall status of an IP is derived from its rows, never stored.

## Consequences

- Unrelated RBL failures cannot hold or clear anything; clears need confirmation.
- More rows (IPs x RBLs) and a state machine that needs exhaustive transition tests.
- Orphaned state (IP no longer in any enabled target) is excluded from reads immediately and deleted after 30 days.
