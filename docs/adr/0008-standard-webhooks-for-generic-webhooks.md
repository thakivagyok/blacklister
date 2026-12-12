# 0008. Sign generic webhooks according to Standard Webhooks

- Status: Accepted
- Date: 2026-12-12

## Context

The generic webhook channel needs a signature scheme that receivers can verify with off-the-shelf libraries, protects against replay, and survives retries without rejecting legitimate redeliveries.

## Decision

Follow the [Standard Webhooks](https://www.standardwebhooks.com) specification: headers `webhook-id` (the notification id, stable across retries), `webhook-timestamp` (fresh on every attempt, so retries pass the receiver's replay window) and `webhook-signature: v1,<base64 HMAC-SHA256(key, "{id}.{ts}.{body}")>`, recomputed per attempt, where the key is the base64-decoded secret after stripping `whsec_`; several signatures are sent during secret rotation. The body is an envelope `{type, timestamp, data}` with types `scan.digest`, `listing.listed`, `listing.cleared`, `listing.changed` (a listing that stays listed but changes codes or rises in severity; `data` adds `previous_codes` and `previous_severity`), `rbl.health_changed`, `scan.failed` and `test`. Signing is implemented in-house with `hmac` and `sha2`; the `standardwebhooks` crate is a test-only dependency used to prove interoperability.

## Consequences

- Receivers can use any Standard Webhooks library; secrets rotate without downtime.
- A small amount of signing code to own, covered by reference-library tests.
- Outbound calls are additionally subject to the SSRF guard (https only, no redirects, non-global addresses rejected at connect time).
