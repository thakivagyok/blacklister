# Runbooks

Use this page when an alert from
[`deploy/prometheus/alerts.yml`](../../deploy/prometheus/alerts.yml) fires, or when blacklister
misbehaves without an alert. There is one section per alert, named exactly like the alert, and
a few sections for situations that have no alert. Each section says what the signal means,
what usually causes it, how to diagnose it, how to fix it and when it clears.

## Before you start

The commands assume the compose stack from [deploy.md](deploy.md), run from the repository
root. Adapt them if you run the binary another way.

Set these variables for the API calls. Each step names the scope its key needs (`read`,
`write` or `admin`; `admin` implies the others).

```sh
export BLK=blk_...                      # an API key
API=http://127.0.0.1:3000/api/v1
```

Tools you will use:

- Logs, as JSON lines: `docker compose -f deploy/compose.yaml logs --since 1h blacklister`.
- Readiness: `curl -s http://127.0.0.1:3000/readyz`. It answers `200` with
  `"status":"ready"` when the database answers, the shared leader lease is fresh and the
  process is not shutting down, and `503` with `"status":"not_ready"` otherwise. The body
  names the failing part: `database` (`ok` or `failing`), `leader_lease` (`fresh`, `stale`,
  `missing` or `unknown`) and `shutting_down`.
- The container probe: `docker compose -f deploy/compose.yaml exec blacklister blacklister
  healthcheck` exits `0` when `/readyz` answers `2xx` and prints `unhealthy: ...` otherwise.
- One-off lookups that store nothing:
  `docker compose -f deploy/compose.yaml exec blacklister blacklister check <ip>`. It prints
  one line per zone and exits `0` if the address is clean everywhere, `1` if it is listed
  somewhere and `2` if it is listed nowhere but a lookup failed.
- Aggregate numbers: `curl -s -H "Authorization: Bearer $BLK" $API/stats` (`read`): listings,
  outbox counts, the running scan and the last completed scan.
- The metrics, described in [metrics.md](metrics.md).

## BlacklisterScanStale

### What it means

No scan has completed for more than two scan intervals, or no replica exports
`blacklister_scan_last_success_timestamp_seconds` at all for 10 minutes. The rule assumes the
default schedule of every 4 hours (8 hours = two intervals). While it fires, listings are not
refreshed and no listing alerts are sent.

### Likely causes

- No replica is the leader, so the scheduler does not run. See
  [BlacklisterNoLeader](#blacklisternoleader).
- Scans start but end as `failed`, `cancelled` or `interrupted`. A common failure is a target
  set larger than `scan.max_addresses`.
- One scan runs longer than the alert window. Scans never overlap, so a scan that takes longer
  than the cron interval delays the next one.
- No scan has ever completed on this database, for example a new installation with
  `scan.startup_scan = false`. The gauge is empty until the first scan completes, so the
  `absent()` branch fires after 10 minutes.
- `scan.cron` was changed to a longer interval than the rule assumes.

### Diagnose

1. Check that a replica leads: `curl -s http://127.0.0.1:3000/readyz` should report
   `"leader_lease":"fresh"`. If not, go to [BlacklisterNoLeader](#blacklisternoleader).
2. Look at the running and the last completed scan (`read`):

   ```sh
   curl -s -H "Authorization: Bearer $BLK" $API/stats
   ```

3. List recent failed runs and read their error (`read`):

   ```sh
   curl -s -H "Authorization: Bearer $BLK" "$API/scans?status=failed&limit=5"
   curl -s -H "Authorization: Bearer $BLK" "$API/scans/<scan-id>/results"
   ```

   A failed run also records a `scan.failed` event and notifies channels that subscribe to it.
4. Check the metrics `blacklister_scans_total` by `status` and `blacklister_scan_faults_total`
   by `kind` (see [metrics.md](metrics.md#scans)).
5. Search the logs for `scan started`, `scan not started: no longer the leader`,
   `a scan run is left running; recovering it as interrupted` and errors from the scheduler.

### Fix

- No leader: follow [BlacklisterNoLeader](#blacklisternoleader).
- Too many addresses: the error names `scan.max_addresses`. Raise `max_addresses` in the
  `[scan]` section (see [`deploy/config.example.toml`](../../deploy/config.example.toml)), or
  narrow or disable targets with `PATCH $API/targets/{id}` (`write`).
- Scans too slow: see [Resource expectations](deploy.md#resource-expectations). Reduce the
  number of addresses or enabled zones, or raise a zone's `max_qps` with `PATCH $API/rbls/{id}`
  (`admin`) only if the zone operator allows it.
- A different schedule: change the constant `2 * 4 * 3600` in the rule to two of your
  intervals, in seconds.
- To refresh at once, start a scan (`write`):

  ```sh
  curl -s -X POST -H "Authorization: Bearer $BLK" $API/scans
  ```

  It answers `409` (`scan-already-running`) while a scan runs, and `503` (`not-leader`) on a
  follower replica; retry through the load balancer.

### When it clears

When a scan completes. The gauge is set at once, and the rule resolves at its next
evaluation.

## BlacklisterRblDown

### What it means

`blacklister_rbl_up` has been `0` for one zone for an hour. blacklister checks every enabled
zone with RFC 5782 test points before every scan and every `scan.health_probe_interval_secs`
(600 seconds by default): `127.0.0.2` must be listed, `127.0.0.1` must not be, and a random
documentation address must not be (plus the IPv6 test points when IPv6 targets are monitored).
A zone that fails is `down`, and every answer from it counts as an error. Errors never change
listing state, so listings on this zone are not tracked while it is down.

The gauge is also `0` while the health is `unknown`, for example while probe rounds stay
inconclusive (timeouts, SERVFAIL). A wrong answer takes a zone down at once; inconclusive
rounds take it down after two rounds in a row.

### Likely causes

- The zone refuses the resolver. Spamhaus answers `127.255.255.254` to public or shared
  resolvers and `127.255.255.255` when the query volume is too high. From cloud egress ranges
  it can refuse even a private resolver.
- No Spamhaus DQS key in a cloud deployment. See
  [Use a Spamhaus DQS key](deploy.md#use-a-spamhaus-dqs-key).
- The resolver is broken or cannot reach the internet. If every zone is down at once, suspect
  the resolver, not the zones.
- The zone was retired or now answers for everything (wildcard).

### Diagnose

1. List the enabled zones with their health and reason (`read`):

   ```sh
   curl -s -H "Authorization: Bearer $BLK" "$API/rbls?enabled=true"
   ```

   Look at `health`, `health_reason` and `health_checked_at` of the zone.
2. Read the last 50 probes of the zone, newest first (`read`). Probes are kept for
   `retention.rbl_probes_days` (7 days by default).

   ```sh
   curl -s -H "Authorization: Bearer $BLK" $API/rbls/<rbl-id>/health
   ```

3. Probe the zone now without changing its stored health (`admin`); add an address to look it
   up as well:

   ```sh
   curl -s -X POST -H "Authorization: Bearer $BLK" -H 'Content-Type: application/json' \
     -d '{"ip":"127.0.0.2"}' $API/rbls/<rbl-id>/test
   ```

4. Look the test point up from the container, through the configured resolver:

   ```sh
   docker compose -f deploy/compose.yaml exec blacklister \
     blacklister check 127.0.0.2 --rbl zen.spamhaus.org
   ```

   A healthy zone reports `listed`. `dnsbl.dronebl.org` reports `not listed`: it answers
   the test address with its testing class, which is not a listing.
5. Check the resolver:

   ```sh
   docker compose -f deploy/compose.yaml exec unbound unbound-control -s 127.0.0.1@8953 status
   docker compose -f deploy/compose.yaml logs --since 1h unbound
   ```

6. Compare the `result` values of `blacklister_rbl_queries_total{rbl="<zone>"}`: `refused`
   points at the zone operator, `timeout`, `servfail` and `transport` at the resolver or the
   network.

### Fix

- Resolver refused: make sure `dns.resolvers` points at a private recursive resolver (the
  compose stack uses unbound at `172.28.53.53`) and that `dns.allow_public_resolvers` is
  `false`. Allow outbound DNS (UDP and TCP port 53) from the unbound container to the
  internet.
- Spamhaus from the cloud: configure a DQS key, then disable the public `zen.spamhaus.org`
  entry (see [Use a Spamhaus DQS key](deploy.md#use-a-spamhaus-dqs-key)).
- A zone you do not want, or one that is retired: disable it (`admin`). Built-in zones cannot
  be deleted.

  ```sh
  curl -s -X PATCH -H "Authorization: Bearer $BLK" -H 'Content-Type: application/json' \
    -d '{"enabled":false}' $API/rbls/<rbl-id>
  ```

- A custom zone whose test points differ from RFC 5782: set `health_overrides` with
  `PATCH $API/rbls/{id}` (`admin`; fields in the API reference at `/docs`). Changing any
  definition field resets the health to `unknown` until the next probe.

### When it clears

When a probe round passes and the zone is `up` again; probes run before each scan and every
`scan.health_probe_interval_secs`. Recovery from `down` to `up` is sent as an
`rbl.health_changed` notification.

A zone you disable or delete is no longer probed, and its `blacklister_rbl_up` series leaves
the scrape output about a minute after the next probe round. The alert for that zone then
resolves.

## BlacklisterOutboxDead

### What it means

At least one notification is `dead`: it failed permanently, or it failed
`notify.max_attempts` times (12 by default, with backoff capped at `notify.max_backoff_secs`,
6 hours by default). Dead notifications are never retried automatically. Retention deletes
them `retention.dead_notifications_days` after their last attempt (30 days by default), so
unless you act the alert stays for that long.

### Likely causes

Read `last_error` and `last_http_status` of the dead notifications. Typical errors:

- `channel secret cannot be decrypted: ...`: the encryption key that sealed the channel
  secret is not configured. See [rotate-secrets.md](rotate-secrets.md#rotate-the-encryption-key).
- An HTTP status other than `408`, `429` and `5xx`, or a `3xx` (redirects are not followed):
  the receiver rejected the request. Common: a wrong URL (`404`), a revoked Slack webhook, a
  receiver that rejects the signature (`401`, `403`).
- A blocked destination: the host resolves to a private or reserved address. Internal
  receivers need an entry in `notify.allowed_internal_hosts` and `allow_internal` on the
  channel.
- An SMTP `5xx` reply, such as a rejected recipient or failed authentication.
- Repeated timeouts or `5xx` until the attempts ran out: the receiver was down for longer than
  the retry schedule.

### Diagnose

1. List dead notifications (`read`; up to 500 per page with `limit`):

   ```sh
   curl -s -H "Authorization: Bearer $BLK" "$API/notifications?status=dead&limit=100"
   ```

2. Read one with its payload and every attempt (`read`):

   ```sh
   curl -s -H "Authorization: Bearer $BLK" $API/notifications/<notification-id>
   ```

3. Inspect the channel and send a live test message (`admin`). The test reports the outcome
   even when it fails.

   ```sh
   curl -s -H "Authorization: Bearer $BLK" $API/channels/<channel-id>
   curl -s -X POST -H "Authorization: Bearer $BLK" $API/channels/<channel-id>/test
   ```

4. `blacklister_notifications_total{status="dead"}` by `kind` shows which channel kind fails.

### Fix

1. Fix the cause: correct the channel with `PATCH $API/channels/{id}` (`admin`), restore the
   missing encryption key, enable email, or bring the receiver back.
2. Confirm with `POST $API/channels/{id}/test` that the channel now delivers.
3. Retry each dead notification (`write`). A retried notification becomes `pending` with zero
   attempts and is due at once. Only `dead` notifications can be retried; others answer `409`.

   ```sh
   curl -s -H "Authorization: Bearer $BLK" "$API/notifications?status=dead&limit=500" |
     jq -r '.items[].id' |
     while read -r id; do
       curl -s -o /dev/null -w "%{http_code} $id\n" -X POST \
         -H "Authorization: Bearer $BLK" "$API/notifications/$id/retry"
     done
   ```

   Repeat while `next_cursor` is not `null`.

If you do not want the messages any more, discard them (`write`). A discarded notification
is deleted with its delivery attempts and never sent. Only `dead` notifications can be
discarded; others answer `409`.

```sh
curl -s -H "Authorization: Bearer $BLK" "$API/notifications?status=dead&limit=500" |
  jq -r '.items[].id' |
  while read -r id; do
    curl -s -o /dev/null -w "%{http_code} $id\n" -X DELETE \
      -H "Authorization: Bearer $BLK" "$API/notifications/$id"
  done
```

Each run handles up to 500 notifications; repeat it until the list is empty. Deleting
the channel (`DELETE $API/channels/{id}`, `admin`) also removes all its notifications and
their delivery history.

### When it clears

When `blacklister_outbox_dead` is `0`, that is when every dead notification was retried (and
did not die again), discarded, removed by retention, or its channel was deleted. The leader refreshes the gauge every 5
seconds.

## BlacklisterNoLeader

### What it means

No replica reports `blacklister_leader = 1`, or no replica exports the metric, for 2 minutes.
Only the leader runs the scheduler, scans, the health prober, the notification dispatcher and
retention, so while no replica leads, nothing is scanned and nothing is sent. The API keeps
serving reads.

The leader holds a lease in the database for 30 seconds and renews it every 10 seconds.
Followers try to take it at the same pace. A leader whose renewals keep failing steps down 5
seconds before the lease expires.

### Likely causes

- Every replica is down. [BlacklisterDown](#blacklisterdown) usually fires as well.
- The database is unreachable or too slow, so the lease can be neither renewed nor taken.
- Prometheus does not scrape the leader, so the metric is missing although a replica leads.

### Diagnose

1. Check readiness on any replica:

   ```sh
   curl -s http://127.0.0.1:3000/readyz
   ```

   - `"database":"failing"`: the replica cannot reach the database. See
     [Startup fails with a database error](#startup-fails-with-a-database-error).
   - `"leader_lease":"stale"`: the lease expired more than 30 seconds ago and nobody took it.
   - `"leader_lease":"missing"`: no replica has ever taken the lease on this database.
   - `"leader_lease":"fresh"`: some replica holds the lease. Then the alert comes from the
     metric: check in Prometheus that every replica is scraped and that `blacklister_leader`
     is present (see [metrics.md](metrics.md#scans)).

2. Search the logs of every replica for `became leader`, `lost the leader lease; stepping
   down`, `leader lease renewal was rejected`, `renewing the leader lease failed; retrying`,
   `renewing the leader lease timed out` and `acquiring the leader lease failed`.
3. Check that the containers run: `docker compose -f deploy/compose.yaml ps`.

### Fix

- Replicas down: start them (`docker compose -f deploy/compose.yaml up -d`) and follow
  [BlacklisterDown](#blacklisterdown) if they do not stay up.
- Database problems: restore database connectivity. With the bundled Postgres, check
  `docker compose -f deploy/compose.yaml ps postgres` and its logs. The replicas take the lease
  again by themselves within about 10 seconds.
- A replica that logs renewal failures while the database is healthy: restart it
  (`docker compose -f deploy/compose.yaml restart blacklister`). On a graceful stop the leader
  releases the lease, so another replica can take over at once.

A scan that was running when the leader stopped is finalized as `interrupted`. The new leader
runs a catch-up scan if a scheduled scan was missed (`scan.catch_up`).

### When it clears

When one replica holds the lease and Prometheus scrapes `blacklister_leader = 1` from it.

## BlacklisterDown

### What it means

Prometheus could not scrape a blacklister instance of the job `blacklister` for 5 minutes.
Either the process is down, or its metrics listener is not reachable from Prometheus.

### Likely causes

- The container stopped or restarts in a loop, often because of a configuration or database
  error at startup.
- The metrics listener is on `127.0.0.1:9090` inside the container, which only the container
  itself can reach: `observability.metrics_listen` was set back to loopback, or the
  `BLACKLISTER_OBSERVABILITY__METRICS_LISTEN` line was removed from the compose file. See
  [Scrape the metrics](metrics.md#scrape-the-metrics).
- A network or firewall change between Prometheus and the container.

### Diagnose

1. Check the containers and their health:

   ```sh
   docker compose -f deploy/compose.yaml ps
   docker compose -f deploy/compose.yaml logs --since 30m blacklister
   ```

2. Read the scrape error on the Prometheus targets page (`connection refused`, timeout,
   unknown host).
3. If the process runs, probe it from inside the container:

   ```sh
   docker compose -f deploy/compose.yaml exec blacklister blacklister healthcheck
   ```

4. Confirm the listener address in the startup log line `blacklister is serving`, field
   `metrics`.

### Fix

- Startup errors: follow
  [Startup fails with a configuration error](#startup-fails-with-a-configuration-error) or
  [Startup fails with a database error](#startup-fails-with-a-database-error).
- Listener not reachable: set `observability.metrics_listen` and the port as described in
  [Scrape the metrics](metrics.md#scrape-the-metrics), then recreate the container.
- A replica that was removed on purpose: remove it from the scrape configuration.

### When it clears

At the first successful scrape.

## Startup fails with a configuration error

The process exits at once with `invalid configuration (N problems):` and one line per problem,
each with its key path, for example `security.peppers: add at least one pepper ...`. The
container restarts in a loop.

1. Validate the configuration with the same file, environment and secrets as the service:

   ```sh
   docker compose -f deploy/compose.yaml run --rm --no-deps blacklister config check
   ```

   It prints every problem at once and exits `1`, or prints `configuration is valid` and a
   summary without secrets.
2. Fix each problem. The keys, their defaults and their limits are in
   [`deploy/config.example.toml`](../../deploy/config.example.toml). Frequent problems:
   - an unknown key (typo, or a key in the wrong section);
   - a secret given twice, as value and as `*_file`;
   - a secret file that cannot be read: check that it is mounted and readable by uid 65532
     (see [Secret files and permissions](deploy.md#secret-files-and-permissions));
   - `server.shutdown_timeout_secs` too small after raising `dns.timeout_ms` or `dns.attempts`;
   - a public resolver in `dns.resolvers`.
3. Environment variables override the file. Check the `environment` of the service for
   `BLACKLISTER_*` variables that contradict `config.toml`.
4. Start again: `docker compose -f deploy/compose.yaml up -d blacklister`.

## Startup fails with a database error

The process exits with one of these messages:

| Message | Meaning and fix |
|---|---|
| `cannot open the Sqlite database: ...` or `cannot open the Postgres database: ...` | The database is unreachable, the credentials are wrong, or the SQLite file or its directory is not writable by uid 65532. Check `database.url` or the `database_url` secret, and that Postgres is healthy. |
| `database migration failed: ...` naming a migration that was previously applied but is missing | The database was migrated by a newer release than this binary. See [Roll back](upgrade.md#roll-back). |
| `database migration failed: ...` otherwise | A migration failed. Restore the backup taken before the upgrade (see [backup-restore.md](backup-restore.md)) and report the error. |
| `cannot seed the built-in RBL catalog: ...` | Often the schema is missing because migrations were skipped (`--no-migrate` or `database.migrate_on_start = false`) on a new database. Run `blacklister migrate`. |
| `cannot listen on server.listen ...` or `cannot listen on observability.metrics_listen ...` | The address is in use or not available in the container. |

## Notifications are delayed or paused

There is no alert for slow delivery. Watch `blacklister_outbox_pending` and
`blacklister_outbox_paused` (see [metrics.md](metrics.md#notifications)).

1. Check that a replica leads; only the leader dispatches. See
   [BlacklisterNoLeader](#blacklisternoleader).
2. Paused notifications belong to disabled channels, or to email channels while
   `notify.email.enabled` is `false`. They are kept, without using up attempts, and delivered
   when the channel is enabled again (`PATCH $API/channels/{id}` with `{"enabled":true}`,
   `admin`) or once SMTP is configured and blacklister restarted.
3. List pending notifications and their last error (`read`):

   ```sh
   curl -s -H "Authorization: Bearer $BLK" "$API/notifications?status=pending&limit=50"
   ```

   A notification that failed with a retryable error waits until `next_attempt_at`. The
   delay takes the receiver's `Retry-After` header into account.
4. Digest channels (`"digest": true`) receive one message when a scan ends, not one per event.

## A scan failed

A `scan.failed` notification arrived, or `GET $API/scans?status=failed` lists a run.

1. Read the run and its failure (`read`):

   ```sh
   curl -s -H "Authorization: Bearer $BLK" $API/scans/<scan-id>
   curl -s -H "Authorization: Bearer $BLK" $API/scans/<scan-id>/results
   ```

2. If the error names `scan.max_addresses`, the enabled targets cover more distinct addresses
   than the limit. Raise `scan.max_addresses`, or narrow or disable targets.
3. Storage errors point at the database: check its health and free disk space.
4. Start a new scan once the cause is fixed (`POST $API/scans`, `write`).

`interrupted` is not a failure: the leader stopped or lost the lease during the run, and the
run was finalized with what it had committed.

## API requests fail with 401, 429 or 503

Errors use `application/problem+json`; the `type` ends in a short name.

| Status and type | Meaning | What to do |
|---|---|---|
| `401` `unauthorized` | Missing, malformed, unknown, expired or revoked key, or a key hashed with a pepper that is no longer configured (logged as `API key was hashed with a pepper that is not configured`). | Check the key with `GET $API/me`. Create a new key if needed (see [rotate-secrets.md](rotate-secrets.md#replace-an-api-key)). |
| `403` `forbidden` | The key lacks the scope. | Use a key with the scope the endpoint needs (listed at `/docs`). |
| `429` `rate-limited` | The per-client, per-key or failed-authentication budget is used up. `Retry-After` says when to retry. | Slow the client down, or raise `security.rate_limit_per_ip_per_minute` or `security.rate_limit_per_key_per_minute`. Behind a proxy, set `security.trusted_proxies`, or every client shares the proxy's budget (see [deploy.md](deploy.md#put-a-reverse-proxy-in-front)). |
| `503` `not-leader` | `POST /scans` or `POST /scans/{id}/cancel` reached a follower. | Retry after `Retry-After`, through the load balancer. |
| `503` `checks-saturated` | On-demand check capacity is used up. | Retry after `Retry-After`. |
| `409` on `GET /scans/{id}/stream` | The run is running on another replica. | Read `GET /scans/{id}` instead, or connect to the leader. |
