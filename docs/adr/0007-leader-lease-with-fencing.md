# 0007. Elect a leader with a database lease and fence its writes

- Status: Accepted
- Date: 2026-12-12

## Context

Multiple replicas on Postgres must not run the scheduler or dispatcher twice. `pg_try_advisory_lock` is session-scoped and is silently lost or leaked with pooled connections, and SQLite has no equivalent. Orphaned scans must be recovered, but only by the replica that is actually the leader.

## Decision

Use a table lease, `leases(name, holder_id, epoch, expires_at)`, renewed every 10 s with a 30 s expiry by every replica in a loop, so failover is automatic. Only the holder runs the scheduler, state writer, outbox dispatcher and janitor; they are cancelled immediately if renewal fails. Their writes carry the lease `epoch` and are rejected when stale (fencing). Orphaned `running` scans are recovered (finalized as `interrupted`, which also emits their digest) only after the lease is acquired. The API runs on every replica; `/readyz` depends on a fresh shared lease, not on being the leader. SQLite uses the same code path as a single instance.

## Consequences

- Correct behaviour under network partitions and pooled connections, at the price of a heartbeat write every 10 s.
- Up to about 30 s without a leader after a crash; `BlacklisterNoLeader` alerts at 2 min.
- Rate limits are per replica and documented as such.
