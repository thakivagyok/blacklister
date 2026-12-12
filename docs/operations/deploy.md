# Deploy blacklister

Use this page to install blacklister with Docker Compose for the first time, to switch the
database to Postgres, to put it behind a TLS reverse proxy, to make the metrics reachable, or to
run several replicas. It follows [`deploy/compose.yaml`](../../deploy/compose.yaml) and
[`deploy/config.example.toml`](../../deploy/config.example.toml); every configuration key
mentioned here is documented in that file.

## What runs

The compose project is named `blacklister` and has three services on one network, `internal`
(subnet `172.28.53.0/24`):

| Service | What it does | Exposed |
|---|---|---|
| `blacklister` | The API, the scheduler and the notification dispatcher (`blacklister serve`). Runs as uid 65532 on a read-only root file system with `/tmp` on tmpfs. Data lives in the volume `blacklister-data`, mounted at `/data`. | API on `127.0.0.1:3000` of the host (`BLACKLISTER_PORT` changes the host port) |
| `unbound` | A private recursive, validating resolver at `172.28.53.53`. It resolves from the root servers and answers only the compose network. | Nothing |
| `postgres` | Postgres 19, only with the `postgres` profile. Data in the volume `postgres-data`. | Nothing |

`deploy/config.toml` is mounted read-only at `/etc/blacklister/config.toml`, and
`BLACKLISTER_CONFIG` points every subcommand at it. Secrets are files mounted under
`/run/secrets/`.

The SQLite database is `/data/blacklister.db` unless `database.url` says otherwise.

## Before you start

You need:

- Docker with the compose plugin, on `linux/amd64` or `linux/arm64`.
- Outbound DNS (UDP and TCP port 53) from the unbound container to the internet.
- Outbound HTTPS for Slack and webhook channels, and SMTP access if you send email.
- Public IP addresses to monitor. Private, loopback and documentation ranges are rejected as
  targets unless `security.allow_private_targets = true`, which is meant for tests.

Run every command from the repository root. The compose file resolves its relative paths
against `deploy/`.

## Deploy with SQLite

SQLite is the default. It supports one instance.

1. Get the files:

   ```sh
   git clone https://github.com/thakivagyok/blacklister && cd blacklister
   ```

2. Create the configuration:

   ```sh
   cp deploy/config.example.toml deploy/config.toml
   ```

   Edit `deploy/config.toml`. At least review `[scan]` (schedule and time zone),
   `[notify.email]` if you send email, and `[security]`. The example already points the
   keyrings at the secret files of the next step.

3. Create the secrets (see [Secret files and permissions](#secret-files-and-permissions)):

   ```sh
   mkdir -p deploy/secrets && chmod 0700 deploy/secrets && (umask 077
     openssl rand -base64 32 > deploy/secrets/pepper
     openssl rand -base64 32 > deploy/secrets/encryption_key
     : > deploy/secrets/postgres_password
     chmod 0444 deploy/secrets/*)
   ```

   `pepper` hashes API keys and `encryption_key` encrypts channel secrets. Back both up now
   (see [backup-restore.md](backup-restore.md#what-to-back-up)): without them, API keys and
   channel secrets cannot be used.

4. Validate the configuration with the files and secrets the service will see:

   ```sh
   docker compose -f deploy/compose.yaml run --rm --no-deps blacklister config check
   ```

   It prints `configuration is valid` and a summary, or every problem at once.

5. Start the stack:

   ```sh
   docker compose -f deploy/compose.yaml up -d
   ```

   Compose pulls `ghcr.io/thakivagyok/blacklister:${BLACKLISTER_VERSION:-latest}`, or builds
   the image from the repository if it cannot pull it. Pin a release with
   `BLACKLISTER_VERSION` (see [upgrade.md](upgrade.md#image-tags)).

6. Check that it is ready:

   ```sh
   docker compose -f deploy/compose.yaml ps
   curl -s http://127.0.0.1:3000/readyz
   ```

   `/readyz` answers `{"status":"ready",...}` once the database answers and the instance holds
   the leader lease, normally within seconds. The container health check probes the same
   endpoint.

7. [Create the first admin API key](#create-the-first-admin-api-key).

On first start blacklister creates the database, applies the migrations and seeds the built-in
RBL catalog. If `scan.catch_up` or `scan.startup_scan` is on (the default), a first scan runs
at once.

## Secret files and permissions

Compose mounts file secrets as they are: it ignores `uid`, `gid` and `mode` of file secrets
outside Swarm mode. The containers run as non-root users (blacklister as uid 65532, the
Alpine `postgres` image as uid 70), so on a Linux host they must be able to read the files.
Use one of these:

- Files `0444` inside a `0700` directory, as in the commands above. The directory keeps other
  host users out; the containers see only the files, not the directory.
- Files `0400`, owned by the container user:
  `sudo chown 65532 deploy/secrets/pepper deploy/secrets/encryption_key` and
  `sudo chown 70 deploy/secrets/postgres_password`.

Docker Desktop and OrbStack remap file ownership, so the mode does not matter there.

Every secret setting has a `*_file` variant (environment: `..._FILE`). Give either the value or
the file, never both. A file may end in one newline; it is stripped. Keyring entries take one
file per key id, for example `BLACKLISTER_SECURITY__PEPPER_FILES__P1=/run/secrets/pepper`
(environment variables lowercase the id, so this is id `p1`).

`deploy/config.toml` and `deploy/secrets/` are in `.gitignore`.

## Deploy with Postgres

Use Postgres when you want several replicas. There is no command that copies data from SQLite
to Postgres, so choose the backend before you add targets and channels.

1. Follow steps 1 to 3 of [Deploy with SQLite](#deploy-with-sqlite). Leave `[database] url`
   unset in `deploy/config.toml`.
2. Create the Postgres password and the database URL. Hex keeps the password URL-safe. Do this
   before Postgres starts for the first time: it reads the password only when it creates its
   data directory.

   ```sh
   (umask 077; f=deploy/secrets; rm -f $f/postgres_password $f/database_url
     openssl rand -hex 24 > $f/postgres_password
     printf 'postgres://blacklister:%s@postgres/blacklister\n' "$(cat $f/postgres_password)" \
       > $f/database_url
     chmod 0444 $f/postgres_password $f/database_url)
   ```

3. In `deploy/compose.yaml`, uncomment three things:
   - `BLACKLISTER_DATABASE__URL_FILE: /run/secrets/database_url` in the `environment` of
     `blacklister`;
   - `- database_url` in the `secrets` of `blacklister`;
   - the top-level `database_url` secret with `file: ./secrets/database_url`.
4. Enable the profile for this and every later compose command, then start:

   ```sh
   export COMPOSE_PROFILES=postgres
   docker compose -f deploy/compose.yaml up -d
   ```

   `--profile postgres` on each command does the same. Without the profile, compose neither
   starts nor stops the `postgres` service.

5. Continue with step 6 of [Deploy with SQLite](#deploy-with-sqlite).

To use your own Postgres server instead, put its URL in `deploy/secrets/database_url`, do steps
3 and 5, and leave the profile off. Each replica opens up to `database.max_connections`
connections (10 by default).

## Create the first admin API key

There is no open endpoint that creates keys. Create the first one with the CLI inside the
running container:

```sh
docker compose -f deploy/compose.yaml exec blacklister \
  blacklister keys create --scope admin --name bootstrap
```

The output shows the token once:

```text
created API key `bootstrap` (id 01a269af-082e-7527-ac65-f8f7804d4192, key_id CZ6zBOS9, scopes admin)

  blk_CZ6zBOS9_...

Store the token now: it is shown only once.
```

Options of `keys create`:

- `--scope` (repeatable, required): `read`, `write`, `admin` or `checks:run`. `admin` implies
  `write` and `read`, and `write` implies `read`. Managing RBLs, channels and API keys needs
  `admin`; targets, scans and notification retries need `write` (a baseline scan needs
  `admin`). `checks:run` allows on-demand checks only.
- `--name` (required): 1 to 100 characters.
- `--expires-in-days`: 1 to 3650.

`blacklister keys list` shows every key without secrets. Create everyday keys with narrower
scopes through `POST /api/v1/api-keys` (admin), and keep the bootstrap key offline or revoke it.

The API reference is served at `http://127.0.0.1:3000/docs`; the OpenAPI document at
`/api/v1/openapi.json`.

## Spamhaus terms

Spamhaus ZEN is in the built-in catalog and enabled by default. Spamhaus decides who may query
it for free; as of December 2026 its terms say:

- The public mirrors (`zen.spamhaus.org`) are free for non-commercial use by small and medium
  sized organisations, at volumes reasonable for that use, queried through a resolver on
  your own network. The bundled unbound is one.
- The free Data Query Service (`zen.dq.spamhaus.net` with a key) is for non-commercial small
  organisations and individuals, up to 100,000 queries a day.
- Commercial use, such as monitoring addresses for customers or as an ISP, needs a paid
  subscription.

Each scan sends one ZEN query per monitored address, plus a few health probes, so the daily
volume is about the number of addresses times the scans per day. Read the current terms
([public mirrors](https://www.spamhaus.org/blocklists/dnsbl-fair-use-policy/),
[free DQS](https://www.spamhaus.com/terms-of-use-fair-use-policy-for-free-data-query-service/))
before you rely on them. If your use does not qualify, get a subscription and set its key
(next section), or disable the zone (`admin`):

```sh
curl -s -X PATCH -H "Authorization: Bearer $BLK" -H 'Content-Type: application/json' \
  -d '{"enabled":false}' http://127.0.0.1:3000/api/v1/rbls/<id-of-zen.spamhaus.org>
```

## Use a Spamhaus DQS key

Spamhaus may answer error codes to queries from cloud and hosting ranges even through your own
resolver. blacklister then marks `zen.spamhaus.org` `down` and reports its lookups as errors,
instead of reporting addresses as clean. A free Spamhaus Data Query Service (DQS) key fixes
that.

1. Get a key from
   [Spamhaus](https://www.spamhaus.com/free-trial/sign-up-for-a-free-data-query-service-account/).
   It consists of letters and digits only.
2. Store it as a secret file:

   ```sh
   (umask 077; printf '%s\n' 'YOUR_DQS_KEY' > deploy/secrets/spamhaus_dqs_key
     chmod 0444 deploy/secrets/spamhaus_dqs_key)
   ```

3. In `deploy/compose.yaml`, add `BLACKLISTER_DNS__SPAMHAUS_DQS_KEY_FILE:
   /run/secrets/spamhaus_dqs_key` to the `environment` of `blacklister`, `- spamhaus_dqs_key`
   to its `secrets`, and a top-level secret:

   ```yaml
   secrets:
     spamhaus_dqs_key:
       file: ./secrets/spamhaus_dqs_key
   ```

4. Validate and recreate the container:

   ```sh
   docker compose -f deploy/compose.yaml run --rm --no-deps blacklister config check
   docker compose -f deploy/compose.yaml up -d --force-recreate blacklister
   ```

5. At start, blacklister adds the catalog entry `Spamhaus ZEN (DQS)` with the zone
   `zen.dq.spamhaus.net`. The key is added to each query on the wire; zone names, events,
   logs and metric labels never contain it. Seeding never changes existing entries, so on a database that
   already has `zen.spamhaus.org`, both are enabled now. Disable the public one (`admin`):

   ```sh
   curl -s -H "Authorization: Bearer $BLK" "http://127.0.0.1:3000/api/v1/rbls?source=builtin"
   curl -s -X PATCH -H "Authorization: Bearer $BLK" -H 'Content-Type: application/json' \
     -d '{"enabled":false}' http://127.0.0.1:3000/api/v1/rbls/<id-of-zen.spamhaus.org>
   ```

6. Check the new zone's health with `GET /api/v1/rbls/{id}/health` after the next probe round.

## Put a reverse proxy in front

The API speaks plain HTTP and is published on the host loopback interface only. To reach it
from elsewhere, put a TLS-terminating reverse proxy in front of it.

1. Point the proxy at `127.0.0.1:3000` on the host, or at `blacklister:3000` if the proxy runs
   on the compose network.
2. Find the address the proxy connects from. With `security.trusted_proxies` empty, send one
   request through the proxy and read the `client.address` field of the `request finished` log
   line:

   ```sh
   docker compose -f deploy/compose.yaml logs --since 5m blacklister | grep 'request finished'
   ```

3. Trust that address (or its network) and name the header your proxy sets:

   ```toml
   [security]
   trusted_proxies = ["172.28.53.1"]   # example: the address found in step 2
   client_ip_header = "x-forwarded-for"
   ```

   - `x-forwarded-for` (default): for nginx with
     `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`, Traefik and HAProxy
     `option forwardfor`. The list is read from the right, skipping trusted addresses.
   - `x-real-ip`: for a proxy that overwrites `X-Real-IP` with the client address, such as
     nginx `proxy_set_header X-Real-IP $remote_addr;`.
   - `forwarded` (RFC 7239): only if your proxy appends to the `Forwarded` header. Most proxies
     pass a client-supplied `Forwarded` header through unchanged.

   Only the named header is read, and only from a trusted peer. Without this setting every
   client behind the proxy shares one rate-limit budget, the proxy's.
4. Recreate the container and repeat step 2: `client.address` must now show the real client.
5. For the scan event stream `GET /api/v1/scans/{id}/stream` (Server-Sent Events), disable
   response buffering in the proxy (nginx: `proxy_buffering off;`) and allow idle reads of at
   least 15 seconds: the stream sends a keep-alive comment every 15 seconds.

Do not route `/metrics` through the proxy; the metrics listener is separate (see
[Expose metrics to Prometheus](#expose-metrics-to-prometheus)).

## Expose metrics to Prometheus

The compose file has the metrics listener on port 9090 of the container and publishes it on
the host loopback interface as `127.0.0.1:9464`. A Prometheus on the compose network scrapes
`blacklister:9090`; one on the host scrapes `127.0.0.1:9464`. The scrape configuration is in
[metrics.md](metrics.md#scrape-the-metrics). The suggested alerting rules are in
[`deploy/prometheus/alerts.yml`](../../deploy/prometheus/alerts.yml); each links to its section
in [runbooks.md](runbooks.md).

## Run several replicas

Replicas need Postgres. Do not scale the service on SQLite.

How replicas share the work:

- Every replica serves the whole API and on-demand checks (`/api/v1/checks`).
- One replica, the leader, runs the scheduler, the scans, the RBL health prober, the
  notification dispatcher and retention. It holds a lease in the database that lasts 30
  seconds and is renewed every 10 seconds; followers try to take it at the same pace. Writes
  of the leader are fenced by the lease epoch, so a former leader cannot write scan results
  or deliveries.
- On a graceful stop the leader releases the lease, so a follower takes over within about 10
  seconds. A running scan is finalized as `interrupted`.
- On a follower, `POST /api/v1/scans` and `POST /api/v1/scans/{id}/cancel` answer `503` with
  the `not-leader` problem and a `Retry-After` header; clients should retry through the load
  balancer. `GET /api/v1/scans/{id}/stream` answers `409` for a run on another replica.
- Rate limits (`security.rate_limit_*`) are counted per replica, so the effective limit behind
  a load balancer is the configured limit times the number of replicas that a client reaches.
- Each replica exports its own metrics. Scrape every replica.

What `/readyz` means here: it answers `200` when this replica reaches the database, the shared
leader lease is fresh (held by any replica, or expired less than 30 seconds ago) and this
replica is not shutting down. It is a check of the cluster, not of leadership: while no replica
holds the lease, every replica answers `503`. On shutdown, `/readyz` turns `503` at once, the
listener keeps accepting connections for 1 more second, and in-flight requests get up to 5
seconds in total. `/livez` answers `200` whenever the process serves HTTP.

Steps:

1. [Deploy with Postgres](#deploy-with-postgres).
2. Create an override file `deploy/compose.replicas.yaml` that removes the fixed port, so the
   replicas do not compete for it:

   ```yaml
   services:
     blacklister:
       ports: !reset []
   ```

3. Add a load balancer to the same override file, on the `internal` network, that forwards to
   `blacklister:3000`. Docker DNS resolves the service name to every replica. Use `/readyz` as
   its health check if requests should go only to replicas that are ready; use `/livez` if the
   API should stay reachable while no replica leads.
4. Start the replicas:

   ```sh
   docker compose -f deploy/compose.yaml -f deploy/compose.replicas.yaml up -d \
     --scale blacklister=2
   ```

5. Create the admin key on any one replica, as in
   [Create the first admin API key](#create-the-first-admin-api-key).

Migrations run once even when replicas start together: Postgres serializes them with an
advisory lock.

## Resource expectations

These follow from the defaults; measure your own deployment before sizing tightly.

- DNS queries per scan: one lookup per (address, enabled zone) pair, a TXT lookup after each
  positive answer of zones that fetch TXT, and up to 3 health probes per zone (5 for IPv6
  zones when IPv6 targets are in scope) before each scan and every
  `scan.health_probe_interval_secs`. A probe that fails inconclusively is asked again.
- Scan duration: each zone gets at most `max_qps` queries per second (20 by default, set per
  RBL) and `max_concurrency` in flight (8), with `scan.max_concurrency` (64) in flight across
  all zones. Zones are queried in parallel, so a scan takes at least the number of addresses
  divided by 20 seconds: about 3.5 minutes for 4,096 addresses and about 55 minutes for 65,536.
  Scans never overlap, so keep a scan shorter than the cron interval (4 hours by default). The
  default `scan.max_addresses` of 1,000,000 would take about 14 hours.
- One lookup waits at most `dns.timeout_ms` times `dns.attempts` (6 seconds by default).
- Shutdown needs the HTTP drain (5 seconds), one lookup deadline, 10 seconds for the state
  writer, 5 seconds for the dispatcher, 2 seconds to release the leader lease and 1 second to
  close the metrics listener and the pools: 29 seconds by default. `server.shutdown_timeout_secs`
  (30) must cover that sum, and the compose `stop_grace_period` (35 seconds) must exceed it. If
  you raise `dns.timeout_ms` or `dns.attempts`, raise both.
- Database connections: up to `database.max_connections` (10) per replica. On SQLite this is
  the number of reader connections.
- unbound is configured with a 32 MB message cache and a 64 MB RRset cache.
- Rate-limit memory is bounded by `security.rate_limit_max_tracked_clients` (100,000) per
  bucket family.
- Disk: the database grows with targets, events and notifications; the janitor deletes old
  rows hourly as set in `[retention]`. SQLite pre-migration backups and `db backup` files are
  written to `/data` and are not removed automatically (see
  [backup-restore.md](backup-restore.md#pre-migration-backups)).
