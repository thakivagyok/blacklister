# blacklister

[![CI](https://github.com/thakivagyok/blacklister/actions/workflows/ci.yml/badge.svg)](https://github.com/thakivagyok/blacklister/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/thakivagyok/blacklister?sort=semver)](https://github.com/thakivagyok/blacklister/releases)
[![Image](https://img.shields.io/badge/ghcr.io-blacklister-blue?logo=docker)](https://github.com/thakivagyok/blacklister/pkgs/container/blacklister)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

A DNSBL monitor for IP addresses and CIDR ranges. It scans your addresses against
real-time blocklists on a schedule, tells you when one is listed or cleared, and is
built to be trusted: a lookup error is never mistaken for "clean", and an alert that
failed to send is retried instead of forgotten.

Written in Rust (edition 2024, stable toolchain). One static binary, SQLite by default
or Postgres (tested on 19) for multiple replicas, container image signed and scanned.

> This is a ground-up rewrite of the earlier NestJS version. See
> [Migrating from the NestJS version](#migrating-from-the-nestjs-version) and
> [docs/rust-rewrite-plan.md](docs/rust-rewrite-plan.md) for why it is a redesign and
> not a port.

## What it does

- Monitors IPv4/IPv6 addresses and CIDR ranges against a curated, health-checked catalog
  of RBL zones (Spamhaus ZEN, Barracuda, SpamCop, DroneBL, Mailspike, and more); zones
  are editable at runtime.
- Classifies every DNS answer strictly (listed, not listed, or an error with a reason)
  and verifies each zone with RFC 5782 test points, so a resolver that answers NXDOMAIN
  for everything is detected rather than reported as a clean bill of health.
- Tracks state per (IP, RBL) with flap damping: errors never change state, and
  clears need confirmation while new listings alert immediately.
- Notifies through email, Slack and signed webhooks ([Standard Webhooks](https://www.standardwebhooks.com)),
  using a transactional outbox with retries, backoff and dead-letter handling.
- Exposes a REST API (OpenAPI 3.1 and a Scalar UI at `/docs`), a Server-Sent Events
  stream for live scan progress, Prometheus metrics and health endpoints.

## Why a rewrite

The previous implementation had design-level defects: any DNS answer that was not
`127.0.0.x` counted as clean (so Spamhaus was silently "clean" behind 8.8.8.8), state
was committed before the notification was sent, and one failing RBL could keep an IP
listed forever. The full review is in [docs/rust-rewrite-plan.md](docs/rust-rewrite-plan.md);
the decisions that came out of it are recorded in [docs/adr](docs/adr).

## Quick start

Requires Docker with the compose plugin.

```sh
git clone https://github.com/thakivagyok/blacklister && cd blacklister

cp deploy/config.example.toml deploy/config.toml
mkdir -p deploy/secrets && chmod 0700 deploy/secrets && (umask 077
  openssl rand -base64 32 > deploy/secrets/pepper
  openssl rand -base64 32 > deploy/secrets/encryption_key
  : > deploy/secrets/postgres_password
  chmod 0444 deploy/secrets/*)

# Builds the image from deploy/Dockerfile unless it can pull a published one.
docker compose -f deploy/compose.yaml up -d

# Create the first admin API key (shown once)
docker compose -f deploy/compose.yaml exec blacklister \
  blacklister keys create --scope admin --name bootstrap
```

Why the secret files are world-readable: Compose bind-mounts file secrets unchanged
(`uid`, `gid` and `mode` under `secrets:` apply only in Swarm mode), and the service runs
as uid 65532, which cannot read a `0600` file owned by you on a Linux host. The `0700`
directory keeps other host users out; inside the container only the files are mounted.
Docker Desktop and OrbStack remap ownership on bind mounts, so the mode does not matter
there. Alternatively keep the files `0400` and `sudo chown 65532 deploy/secrets/*` (and
uid 70, the Alpine `postgres` user, for `postgres_password`).

Then add a target and look at the result:

```sh
export BLK=blk_...   # the key printed above
export CIDR=192.0.2.0/28   # replace with your own public addresses: private, loopback
                           # and documentation ranges like this one are rejected
curl -H "Authorization: Bearer $BLK" -H 'Content-Type: application/json' \
  -d "{\"cidr\":\"$CIDR\",\"labels\":[\"mail\"]}" http://127.0.0.1:3000/api/v1/targets
curl -H "Authorization: Bearer $BLK" -X POST http://127.0.0.1:3000/api/v1/scans
curl -H "Authorization: Bearer $BLK" 'http://127.0.0.1:3000/api/v1/listings?state=listed'
```

Interactive API docs are at <http://127.0.0.1:3000/docs>. One-off check without the
server: `blacklister check 127.0.0.2`.

The compose stack contains the service and a private recursive
[unbound](https://nlnetlabs.nl/projects/unbound/) resolver. A private recursor is
required in practice: Spamhaus and others refuse or blind public resolvers. From cloud
egress ranges Spamhaus may still answer error codes; set a free DQS key in `[dns]` there
(the health check marks the zone `down` if it is needed and missing).

## Configuration

A TOML file (`--config`, or `BLACKLISTER_CONFIG`) plus `BLACKLISTER_*` environment overrides
(`BLACKLISTER_DNS__TIMEOUT_MS=3000`), validated at start with all errors reported at once
(`blacklister config check`). Secrets accept `*_file` variants for Docker and Kubernetes
secrets (`BLACKLISTER_DATABASE__URL_FILE`); keyring entries take a file per key id
(`BLACKLISTER_SECURITY__PEPPER_FILES__P1`,
`BLACKLISTER_SECURITY__ENCRYPTION_KEY_FILES__K1`). Every option is documented in
[deploy/config.example.toml](deploy/config.example.toml).

| Section | Controls |
|---|---|
| `[server]` | listen address, timeouts, body limits, shutdown budget |
| `[database]` | `sqlite://` or `postgres://` URL, pool size, pre-migration backup |
| `[dns]` | resolver addresses, timeouts, cache TTL caps, optional Spamhaus DQS key |
| `[scan]` | cron and timezone, startup scan and catch-up, concurrency, circuit breaker, mass-clear guard |
| `[notify]`, `[notify.email]` | retry policy, SMTP, outbound SSRF allow-list |
| `[security]` | API-key pepper keyring, encryption keyring, trusted proxies, rate limits |
| `[observability]` | metrics address, log format and level |
| `[retention]` | per-table retention in days |
| `[legacy]` | NestJS-compatible endpoints and the imported `API_KEY`, for one release |

Targets, RBL zones, notification channels and API keys are runtime data managed through
the API and CLI, not configuration.

## API overview

Base path `/api/v1`, JSON in snake_case, errors as `application/problem+json`, cursor
pagination, bearer-token auth with `read`, `write` and `admin` scopes. The full contract
is the generated OpenAPI document at `/api/v1/openapi.json`.

| Resource | Endpoints |
|---|---|
| Targets | `GET/POST /targets`, `GET/PATCH/DELETE /targets/{id}`, `POST /targets/import` |
| Checks (on demand, no state change) | `GET /checks/{ip}`, `POST /checks` |
| Listings and events | `GET /listings`, `GET /ips/{ip}`, `GET /ips/{ip}/events`, `GET /events` |
| Scans | `GET/POST /scans`, `GET /scans/{id}`, `POST /scans/{id}/cancel`, `GET /scans/{id}/results`, `GET /scans/{id}/stream` (SSE) |
| RBLs | `GET/POST /rbls`, `GET/PATCH/DELETE /rbls/{id}`, `GET /rbls/{id}/health`, `POST /rbls/{id}/test` |
| Notifications | `/channels` (+ `/test`), `GET /notifications`, `POST /notifications/{id}/retry` |
| API keys | `GET/POST /api-keys`, `GET/PATCH/DELETE /api-keys/{id}`, `GET /me` |
| Stats and audit | `GET /stats`, `GET /audit-log` (admin) |
| Operations (unauthenticated) | `/livez`, `/readyz`, `/metrics` (separate listener), `/docs` |

With several replicas (Postgres), every replica serves the whole API, but scans run on the
leader only: `POST /scans` and `POST /scans/{id}/cancel` on a follower answer `503` with a
`not-leader` problem and `Retry-After`, so clients should retry, preferably through the load
balancer. Rate limits are per replica.

## Architecture

```mermaid
flowchart LR
    client([API clients]) --> api
    subgraph bin["blacklister (binary)"]
        api[axum API<br/>auth, rate limits, SSE]
        sched[Scheduler<br/>cron, startup, catch-up]
        runner[Scan runner<br/>worker pool]
        writer[State writer<br/>damping, batched tx]
        outbox[Outbox dispatcher<br/>retries, backoff]
        prober[Health prober<br/>RFC 5782]
    end
    api -- commands --> sched --> runner
    prober --> runner
    runner -- observations --> writer
    writer -- listing_state, events, outbox --> db[(SQLite or Postgres)]
    outbox --> db
    runner -- DNS --> unbound[unbound<br/>full recursion] --> rbl[(RBL zones)]
    outbox --> email[SMTP] & slack[Slack] & hook[Webhooks]
```

The domain logic (classification, state machine, damping) is pure code in
`blacklister-core` and tested without a database or network. Storage is a set of
repository traits implemented by two separate backend crates, chosen once at startup.
Details in [ARCHITECTURE.md](ARCHITECTURE.md).

## Development

Toolchain, hooks and the commit conventions are described in
[CONTRIBUTING.md](CONTRIBUTING.md). The short version:

```sh
just hooks   # install git hooks (prek)
just lint    # fmt, clippy -D warnings, typos, TOML format
just test    # nextest on SQLite and Postgres (testcontainers or DATABASE_URL)
just sqlx-prepare   # after changing SQL: refresh .sqlx/ of both storage crates
just ci      # everything CI runs
```

Quality gates: clippy pedantic with `-D warnings`, `unsafe_code = "forbid"`, no
`unwrap`/`expect` outside tests, cargo-deny, compile-time checked SQL for both backends
with offline metadata, coverage reports, Conventional Commits enforced locally and in CI.

## Migrating from the NestJS version

The old state is deliberately not imported (its "clean" results were unreliable); history,
targets and the API key are.

```sh
blacklister import-legacy --sqlite old.db \
  --monitored-ips "$MONITORED_IPS" --rbls "$RBL_DOMAINS_TO_USE" --dry-run
```

1. Run the import without `--dry-run` while the server is stopped (the import holds the
   leader lease and refuses to run next to a server): targets come from the old env var,
   previous listed/not-listed history becomes `legacy` events (zones missing from the new
   catalog, such as SORBS, are reported and skipped), and the old `API_KEY` (read from the
   `API_KEY` environment variable, `--api-key` or `[legacy] api_key_file`) becomes a
   `checks:run` key named `legacy`. Re-running the import is safe.
2. A mandatory baseline scan (`POST /api/v1/scans` with `{"baseline": true}`, `admin`
   scope) establishes state without sending notifications.
3. Run both versions side by side for a week and compare listings.
4. `GET /api/v1/check?ip=` and `GET /` keep working for one release with `Deprecation`
   and `Sunset` headers when `[legacy] enabled = true`.

The NestJS code has been removed; it remains in the git history (last commit `ce25f32` on
`main` before the rewrite). The image name `ghcr.io/thakivagyok/blacklister` is unchanged.

## Releases and supply chain

Releases are cut by release-plz from Conventional Commits and published as
`ghcr.io/thakivagyok/blacklister:vX.Y.Z` (also `vX.Y`, `vX`, `latest`) for
`linux/amd64` and `linux/arm64`. Images are built from a static musl binary on
distroless, carry an SBOM and provenance attestation, are scanned with Grype and signed
with cosign (keyless):

```sh
cosign verify ghcr.io/thakivagyok/blacklister:latest \
  --certificate-identity-regexp '^https://github.com/thakivagyok/blacklister/\.github/workflows/image\.yml@' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

See [SECURITY.md](SECURITY.md) for the threat model and how to report a vulnerability.

## License

[MIT](LICENSE)
