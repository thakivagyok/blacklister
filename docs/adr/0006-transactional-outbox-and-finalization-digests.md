# 0006. Use a transactional outbox with scan-finalization digests

- Status: Accepted
- Date: 2026-12-12

## Context

State used to be committed before the notification was sent, and a notification library that returned an error object instead of throwing meant failed alerts were logged as sent and never retried. A crash between commit and send, or a partially written digest, can also lose or duplicate transitions.

## Decision

Write notifications as outbox rows in the same transaction as the events that cause them (per-event channels). Digest rows are created only in the scan finalization transaction, from that scan's committed events, filtered per channel; they are never written mid-scan, and interrupted or failed runs are finalized too. A dispatcher delivers at least once: `pending -> sending (lease) -> delivered`, retries with full-jitter exponential backoff capped at 6 h that honour `Retry-After`, and `dead` after a non-retryable error or 12 attempts, revivable through the API. Delivery results are checked explicitly (SMTP codes, HTTP status). Crashed `sending` rows are reclaimed after their lease expires. `dedupe_key` is unique per channel.

## Consequences

- No lost alerts and no "logged as sent" on failure; receivers must tolerate duplicates (at-least-once).
- An outbox table, a janitor and dead-letter handling to operate; `blacklister_outbox_dead` has an alert rule.
- Digests arrive when the scan ends, not while it runs.
