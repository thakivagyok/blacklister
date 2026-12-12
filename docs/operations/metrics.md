# Metrics

Use this page when you set up Prometheus for blacklister, write a dashboard or an alert, or
need to know what a metric means while you work through a [runbook](runbooks.md). It lists
every metric the binary exports, with its type, labels and meaning, and shows how to make the
metrics endpoint reachable. The suggested alerting rules are in
[`deploy/prometheus/alerts.yml`](../../deploy/prometheus/alerts.yml).

## Scrape the metrics

blacklister serves Prometheus metrics on a separate listener, `observability.metrics_listen`
(see [`deploy/config.example.toml`](../../deploy/config.example.toml)), at the path `/metrics`.
The endpoint has no authentication. The API listener does not serve `/metrics`.

The default is `127.0.0.1:9090`. In the container that is the container's own loopback
interface, so nothing outside the container can scrape it, and
[`deploy/compose.yaml`](../../deploy/compose.yaml) publishes no metrics port. To scrape it:

1. Make the listener reach the network of the container. In `deploy/config.toml`:

   ```toml
   [observability]
   metrics_listen = "0.0.0.0:9090"
   ```

   or set `BLACKLISTER_OBSERVABILITY__METRICS_LISTEN=0.0.0.0:9090` in the `environment` of
   the `blacklister` service.

2. Choose one way for Prometheus to reach port 9090:

   - Run Prometheus on the compose network `internal` (Docker names it
     `blacklister_internal`) and scrape `blacklister:9090`.
   - Or publish the port on the host loopback interface by adding
     `"127.0.0.1:9090:9090"` to the `ports` of the `blacklister` service, and scrape
     `127.0.0.1:9090` from the host.

   Do not publish the port on a public interface. The metrics contain no IP addresses, but
   they show zone health, outbox sizes and zone names.

3. Name the scrape job `blacklister`. The `BlacklisterDown` rule selects
   `up{job="blacklister"}`.

   ```yaml
   scrape_configs:
     - job_name: blacklister
       static_configs:
         - targets: ["blacklister:9090"]
   ```

   With several replicas, scrape every replica, not the load balancer. On the compose network
   the service name resolves to every replica:

   ```yaml
   scrape_configs:
     - job_name: blacklister
       dns_sd_configs:
         - names: [blacklister]
           type: A
           port: 9090
   ```

4. Recreate the container so the new listener address takes effect:

   ```sh
   docker compose -f deploy/compose.yaml up -d --force-recreate blacklister
   ```

5. Check that the Prometheus target is `UP`.

## How the values behave

- Values live in the memory of one process. They start empty at every start and are not
  shared between replicas.
- A metric appears only after it is first recorded. For example,
  `blacklister_rbl_queries_total` is missing until the first lookup, and
  `blacklister_scan_last_success_timestamp_seconds` is missing until a replica becomes leader
  on a database with a completed scan.
- The scheduler, the scan runner, the health prober and the outbox dispatcher run on the
  leader replica only, so most metrics come from the leader. The leader sets its gauges again
  every 10 seconds, at each lease renewal.
- A gauge that is not set for 60 seconds leaves the scrape output. So a replica that loses
  leadership stops exporting the outbox, RBL, listing and scan gauges within a minute, and the
  `blacklister_rbl_up` and `blacklister_rbl_circuit_open` series of a zone that is disabled or
  deleted disappear after the next probe round. `blacklister_leader` is set on every lease
  attempt, by leaders and followers alike. Counters and summaries never expire.
- Histograms are exported as Prometheus summaries: one series per quantile (`0`, `0.5`, `0.9`,
  `0.95`, `0.99`, `0.999`, `1`) plus `_sum` and `_count`. There are no `_bucket` series.
- The exporter writes `# TYPE` lines but no `# HELP` lines.
- No metric carries an IP address label. The `rbl` label holds the DNS zone of an RBL. A
  Spamhaus DQS zone is labelled without the key (`zen.dq.spamhaus.net`).

## Metric reference

All names start with `blacklister_`. 15 metrics in total.

### DNS lookups and zones

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| `blacklister_rbl_queries_total` | counter | `rbl`, `result` | Classified lookups of an address in a zone, from scans and on-demand checks. |
| `blacklister_rbl_query_duration_seconds` | summary | `rbl` | Time of one lookup, retries included. |
| `blacklister_rbl_up` | gauge | `rbl` | `1` if the zone's health is `up` after the last probe round, `0` if it is `down` or still `unknown`. Exported only for enabled zones, from the first probe round of the leader's term. |
| `blacklister_rbl_circuit_open` | gauge | `rbl` | `1` while the circuit breaker of the zone is open in the current scan, `0` after it is reset. |
| `blacklister_listings` | gauge | `rbl`, `severity` | Listed (address, RBL) pairs per zone and severity, read from the database when a replica becomes leader and whenever a scan is finalized. A combination that disappears is set to `0`. |

Values of `result`: `listed`, `not_listed`, and the error kinds `hijacked` (an answer outside
`127.0.0.0/8`), `refused` (an RBL error code such as `127.255.255.254`), `unknown_code`,
`servfail`, `server_refused` (DNS REFUSED), `timeout`, `transport`, `rbl_unhealthy` (the zone
is not `up`, so the answer is ignored) and `circuit_open` (the lookup was skipped).

Values of `severity`: `info`, `low`, `medium`, `high`, `critical`, and `unknown` for listed
pairs without a severity.

### Scans

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| `blacklister_scans_total` | counter | `trigger`, `status` | Scan runs finalized by this process. |
| `blacklister_scan_duration_seconds` | summary | `trigger` | Duration of finalized scan runs. |
| `blacklister_scan_last_success_timestamp_seconds` | gauge | none | Unix time at which the last `completed` scan finished, read from the database when a replica becomes leader and set again when the leader completes a scan. |
| `blacklister_scan_faults_total` | counter | `kind` | Recoverable faults in the scan lifecycle. |
| `blacklister_leader` | gauge | `replica` | `1` while this replica holds the leader lease, `0` otherwise. `replica` is an id that each process generates at start. |

Values of `trigger`: `startup`, `schedule`, `catchup`, `manual`, `baseline`.

Values of `status`: `completed`, `failed`, `cancelled`, `interrupted`.

Values of `kind`:

| `kind` | Meaning |
|---|---|
| `finalize_retried` | Finalizing a run failed and is retried. |
| `finalize_gave_up` | Finalizing gave up; the run stays `running` until a leader recovers it. |
| `task_failed` | A scan task panicked or was aborted; the run is finalized as `failed`. |
| `orphan_recovered` | A leader finalized a run left `running` as `interrupted`. |
| `start_failed` | Starting a scheduled, startup or catch-up scan failed; it is retried. |

### Notifications

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| `blacklister_notifications_total` | counter | `kind`, `status` | Recorded delivery attempts. |
| `blacklister_outbox_pending` | gauge | none | Notifications waiting for delivery, paused ones included. |
| `blacklister_outbox_dead` | gauge | none | Notifications that gave up (`dead`). They wait for a manual retry or discard until retention deletes them. |
| `blacklister_outbox_paused` | gauge | none | Pending or sending notifications of disabled channels, and of email channels while `notify.email.enabled` is `false`. They are delivered once the channel can send again. |
| `blacklister_outbox_stale_results_total` | counter | `kind` | Delivery results discarded because another attempt had taken over the claim. |

Values of `kind`: `email`, `slack`, `webhook`, and `unknown` when the channel kind could not be
determined. Values of `status`: `delivered`, `retry` (failed, retried later), `dead`.

The outbox gauges are refreshed by the dispatcher on the leader every 5 seconds.

## Useful queries

Error share of lookups per zone over 15 minutes:

```promql
sum by (rbl) (rate(blacklister_rbl_queries_total{result!~"listed|not_listed"}[15m]))
/
sum by (rbl) (rate(blacklister_rbl_queries_total[15m]))
```

Zones that are not `up`:

```promql
blacklister_rbl_up == 0
```

Hours since the last completed scan:

```promql
(time() - max(blacklister_scan_last_success_timestamp_seconds)) / 3600
```

Listed pairs at `high` severity or worse:

```promql
sum by (rbl) (blacklister_listings{severity=~"high|critical"})
```

Failed deliveries per channel kind over one hour:

```promql
sum by (kind) (increase(blacklister_notifications_total{status!="delivered"}[1h]))
```
