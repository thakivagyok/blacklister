<p align="center">
  <img src="docs/assets/banner.svg" alt="blacklister: know the minute your IPs land on a blocklist" width="100%">
</p>

<p align="center">
  <strong>Self-hosted DNSBL monitoring for the IPs that send your mail.</strong><br>
  Scans your addresses and ranges against real-time blocklists, alerts you on Slack, email or a signed
  webhook when one is listed or cleared, and is built so that an alert is never silently lost.
</p>

<p align="center">
  <a href="https://github.com/thakivagyok/blacklister/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/thakivagyok/blacklister/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://github.com/thakivagyok/blacklister/releases"><img alt="Release" src="https://img.shields.io/github/v/release/thakivagyok/blacklister?sort=semver&color=7c5cff"></a>
  <a href="https://github.com/thakivagyok/blacklister/pkgs/container/blacklister"><img alt="Image" src="https://img.shields.io/badge/ghcr.io-blacklister-2496ED?logo=docker&logoColor=white"></a>
  <img alt="Rust 1.100+" src="https://img.shields.io/badge/rust-1.100%2B-f74c00?logo=rust&logoColor=white">
  <img alt="unsafe forbidden" src="https://img.shields.io/badge/unsafe-forbidden-3ee6a8">
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-blue"></a>
</p>

<p align="center">
  <a href="#-quick-start">Quick start</a> ·
  <a href="#-how-it-works">How it works</a> ·
  <a href="#-api">API</a> ·
  <a href="#%EF%B8%8F-configuration">Configuration</a> ·
  <a href="ARCHITECTURE.md">Architecture</a> ·
  <a href="docs/adr">Decisions</a>
</p>

---

## The problem

When one of your mail IPs lands on Spamhaus, your mail stops arriving, and usually nobody
tells you. Most blocklist checkers make it worse in quiet ways:

| What goes wrong | A typical checker | blacklister |
|---|---|---|
| Spamhaus refuses queries from public resolvers like `8.8.8.8` (`127.255.255.254`) | reports **clean** | reports an **error**, marks the zone down and alerts you |
| A resolver answers NXDOMAIN for everything | reports **clean** | caught by [RFC 5782](https://www.rfc-editor.org/rfc/rfc5782) test-point probes |
| The Slack or webhook call fails | alert is **lost** | transactional outbox: retries, backoff, dead letters, manual retry |
| The process crashes mid-scan | half a scan, no record | the run is recovered and finalized, and pending alerts survive the restart |
| One RBL times out | listing **flaps** or sticks forever | errors never change state; clears need confirmation |
| An IP already on PBL also lands on SBL | nothing, it was already listed | `listing.changed` with the new severity |
| Two replicas run | **duplicate** alerts | leader lease with epoch fencing: one scanner, every replica serves the API |

## ✨ Features

<table>
<tr>
<td width="50%" valign="top">

**🎯 Accurate by construction**<br>
Every DNS answer is classified strictly (listed, not listed, or an error with a reason).
Zones are health-checked continuously. A bundled
[unbound](https://nlnetlabs.nl/projects/unbound/) resolver means Spamhaus actually answers.

</td>
<td width="50%" valign="top">

**📬 Alerts that arrive**<br>
Email, Slack and [Standard Webhooks](https://www.standardwebhooks.com)-signed HTTP, filtered
by severity and label. State, events and outgoing notifications are committed in one
transaction, then delivered with retries.

</td>
</tr>
<tr>
<td valign="top">

**🗺️ IPs and whole ranges**<br>
IPv4 and IPv6 addresses and CIDR ranges, deduplicated and coalesced. A curated catalog of
RBL zones (Spamhaus ZEN, SpamCop, Barracuda, Mailspike, UCEPROTECT, PSBL, DroneBL,
blocklist.de, SpamRATS), editable at runtime.

</td>
<td valign="top">

**🔌 API-first**<br>
REST API with OpenAPI 3.1 and interactive docs at `/docs`, live scan progress over
Server-Sent Events, on-demand checks, scoped API keys and an audit log.

</td>
</tr>
<tr>
<td valign="top">

**📈 Operable**<br>
Prometheus metrics, `/livez` and `/readyz`, structured JSON logs, cron schedules with
time zones, catch-up after downtime, graceful shutdown and a one-command backup.

</td>
<td valign="top">

**🪶 Tiny footprint**<br>
One static binary on a distroless image. SQLite out of the box, Postgres when you want
replicas. Images are signed with cosign and ship with an SBOM.

</td>
</tr>
</table>

## 🚀 Quick start

You need Docker with the compose plugin. The stack is blacklister plus a private unbound
resolver.

```sh
git clone https://github.com/thakivagyok/blacklister && cd blacklister

# 1. Configuration and secrets
cp deploy/config.example.toml deploy/config.toml
mkdir -p deploy/secrets && chmod 0700 deploy/secrets && (umask 077
  openssl rand -base64 32 > deploy/secrets/pepper
  openssl rand -base64 32 > deploy/secrets/encryption_key
  : > deploy/secrets/postgres_password
  chmod 0444 deploy/secrets/*)

# 2. Start (builds the image unless a published one can be pulled)
docker compose -f deploy/compose.yaml up -d

# 3. Create the first admin API key (shown once)
docker compose -f deploy/compose.yaml exec blacklister \
  blacklister keys create --scope admin --name bootstrap
```

Then point it at your addresses:

```sh
export BLK=blk_...              # the key from step 3
export CIDR=203.0.113.0/28      # replace with your own public range
API=http://127.0.0.1:3000/api/v1

curl -H "Authorization: Bearer $BLK" -H 'Content-Type: application/json' \
  -d "{\"cidr\":\"$CIDR\",\"labels\":[\"mail\"]}" $API/targets     # watch it
curl -H "Authorization: Bearer $BLK" -X POST $API/scans            # scan now
curl -H "Authorization: Bearer $BLK" "$API/listings?state=listed"  # what's listed
```

Open **<http://127.0.0.1:3000/docs>** to explore the API interactively.

<details>
<summary><b>Why are the secret files world-readable?</b></summary>

Compose bind-mounts file secrets unchanged (`uid`, `gid` and `mode` under `secrets:` only
apply in Swarm mode), and the service runs as uid 65532, which cannot read a `0600` file
owned by you on a Linux host. The `0700` directory keeps other host users out; inside the
container only the files are mounted. Docker Desktop and OrbStack remap ownership, so the
mode does not matter there. Alternatively keep the files `0400` and
`sudo chown 65532 deploy/secrets/*` (uid 70, the Alpine `postgres` user, for
`postgres_password`).

Private, loopback and documentation ranges are rejected as targets unless
`[security] allow_private_targets = true`.
</details>

<details>
<summary><b>Running in the cloud?</b></summary>

Spamhaus may answer error codes to cloud egress ranges even through your own resolver. Get a
free [Data Query Service](https://www.spamhaus.com/free-trial/sign-up-for-a-free-data-query-service-account/)
key and set it in `[dns]`. Without it the health check marks the zone `down` and tells you,
instead of pretending everything is clean.
</details>

### One-off checks, no server needed

`blacklister check` looks an address up on every catalog zone and exits `1` if it is listed:

```console
$ blacklister check 127.0.0.2
all.spamrats.com        listed      medium: listed
b.barracudacentral.org  error       DNS server failure (SERVFAIL)
bl.mailspike.net        listed      high: active spam wave; worst reputation (L5)
bl.spamcop.net          listed      high: listed
psbl.surriel.com        listed      medium: listed
zen.spamhaus.org        listed      critical: SBL (Spamhaus Block List); XBL (exploited or infected host); PBL (ISP maintained policy list)
…
$ echo $?
1
```

Note the Barracuda line: a failed lookup is reported as an error and never as "not listed".

## 🧠 How it works

```mermaid
flowchart LR
    you([You / your tools]) -->|REST · SSE| api

    subgraph bl["blacklister"]
        direction TB
        api["API<br/>auth · rate limits · OpenAPI"]
        sched["Scheduler<br/>cron · catch-up · leader only"]
        runner["Scan runner<br/>per-zone budgets · circuit breaker"]
        prober["Health prober<br/>RFC 5782 test points"]
        writer["State writer<br/>damping · one transaction"]
        outbox["Outbox dispatcher<br/>retries · backoff · dead letters"]
    end

    api --> sched --> runner
    prober -.->|zone health| runner
    runner <-->|DNS| unbound[["unbound<br/>full recursion"]]
    unbound <--> rbl[("RBL zones")]
    runner --> writer --> db[("SQLite / Postgres")]
    outbox <--> db
    outbox --> slack["Slack"] & mail["Email"] & hook["Webhooks"]

    classDef core fill:#1d1250,stroke:#7c5cff,color:#fff
    classDef ext fill:#0a0f1f,stroke:#3ee6a8,color:#fff
    class api,sched,runner,prober,writer,outbox core
    class unbound,rbl,db,slack,mail,hook ext
    style bl fill:#121433,stroke:#7c5cff,color:#cfc6ff
```

### From DNS answer to alert

The listing state, the event and the outgoing notifications are written together, so a
listing can never be recorded without its alert, and an alert is never marked sent unless
the receiver accepted it.

```mermaid
sequenceDiagram
    autonumber
    participant S as Scheduler
    participant R as Runner
    participant D as unbound → RBL
    participant W as State writer
    participant DB as Database
    participant O as Outbox
    participant H as Your webhook

    S->>R: scan (cron, startup, catch-up or API)
    R->>D: 2.0.0.127.zen.spamhaus.org A?
    D-->>R: 127.0.0.4
    R->>W: listed · critical (XBL)
    W->>DB: BEGIN state + event + outbox row (lease-fenced) COMMIT
    O->>DB: claim due notifications
    O->>H: POST, signed (webhook-id / -timestamp / -signature)
    alt 2xx
        O->>DB: delivered
    else error or timeout
        O->>DB: retry with backoff, dead after max attempts
    end
```

### The state of every (IP, RBL) pair

```mermaid
stateDiagram-v2
    direction LR
    [*] --> Unknown
    Unknown --> Listed: listed answer, alert at once
    Unknown --> NotListed: clean answer from a healthy zone
    NotListed --> Listed: listed answer, alert at once
    Listed --> Listed: codes or severity changed, listing.changed
    Listed --> Clearing: clean answer
    Clearing --> Listed: listed again
    Clearing --> NotListed: confirmed by the next scan, listing.cleared
    note right of Listed
        Timeouts, SERVFAIL, refusals and
        unhealthy zones never change state.
    end note
```

New listings alert on the first sighting, clears need confirmation, and a mass-clear guard
re-probes a zone before believing that it cleared many addresses at once.

## 📡 Notifications

| Event | When |
|---|---|
| `listing.listed` | an address appears on a zone |
| `listing.changed` | an address stays listed but its codes change or its severity rises |
| `listing.cleared` | a listing is confirmed gone |
| `rbl.health_changed` | a zone goes down (refusing, lying or unreachable) or comes back |
| `scan.failed` / `scan.digest` | a scan failed / summary at the end of a scan |

Webhooks follow the [Standard Webhooks](https://www.standardwebhooks.com) spec, so any of
its libraries can verify them:

```json
{
  "type": "listing.listed",
  "timestamp": "2026-12-12T09:14:03Z",
  "data": {
    "event_id": "0193b6f4-…",
    "occurred_at": "2026-12-12T09:14:03Z",
    "ip": "203.0.113.7",
    "rbl": { "id": "0193b6f2-…", "zone": "zen.spamhaus.org", "name": "Spamhaus ZEN" },
    "from": "not_listed",
    "to": "listed",
    "severity": "critical",
    "codes": ["127.0.0.4"],
    "meanings": ["XBL (exploited or infected host)"],
    "txt": ["Listed by XBL, see https://check.spamhaus.org/query/ip/203.0.113.7"],
    "labels": ["mail"]
  }
}
```

## 🔌 API

Base path `/api/v1`: snake_case JSON, `application/problem+json` errors, cursor pagination,
bearer tokens with `read`, `write` and `admin` scopes. The full contract is served at
`/api/v1/openapi.json`.

| Resource | Endpoints |
|---|---|
| Targets | `GET/POST /targets` · `GET/PATCH/DELETE /targets/{id}` · `POST /targets/import` |
| Checks (on demand, no state change) | `GET /checks/{ip}` · `POST /checks` |
| Listings and events | `GET /listings` · `GET /ips/{ip}` · `GET /ips/{ip}/events` · `GET /events` |
| Scans | `GET/POST /scans` · `GET /scans/{id}` · `POST /scans/{id}/cancel` · `GET /scans/{id}/results` · `GET /scans/{id}/stream` (SSE) |
| RBLs | `GET/POST /rbls` · `GET/PATCH/DELETE /rbls/{id}` · `GET /rbls/{id}/health` · `POST /rbls/{id}/test` |
| Notifications | `/channels` (+ `/test`) · `GET /notifications` · `POST /notifications/{id}/retry` |
| API keys | `GET/POST /api-keys` · `GET/PATCH/DELETE /api-keys/{id}` · `GET /me` |
| Stats and audit | `GET /stats` · `GET /audit-log` (admin) |
| Operations (no auth) | `/livez` · `/readyz` · `/metrics` (separate listener) · `/docs` |

<details>
<summary><b>Running several replicas</b></summary>

With Postgres, every replica serves the whole API, but only the lease holder scans.
`POST /scans` and `POST /scans/{id}/cancel` on a follower answer `503 not-leader` with
`Retry-After`, so retry through the load balancer. Rate limits are per replica. A stopped
leader hands over within seconds; its in-flight run is finalized as `interrupted`.
</details>

## ⚙️ Configuration

One TOML file (`--config` or `BLACKLISTER_CONFIG`) plus `BLACKLISTER_*` environment
overrides such as `BLACKLISTER_DNS__TIMEOUT_MS=3000`. Every problem is reported at once,
before anything starts: run `blacklister config check`. Secrets take `*_file` variants for
Docker and Kubernetes secrets. Every option is documented in
[`deploy/config.example.toml`](deploy/config.example.toml).

| Section | Controls |
|---|---|
| `[server]` | listen address, timeouts, body limits, shutdown budget |
| `[database]` | `sqlite://` or `postgres://` URL, pool size, backup before migrating |
| `[dns]` | resolvers, timeouts, cache caps, optional Spamhaus DQS key |
| `[scan]` | cron and time zone, startup scan, catch-up, concurrency, circuit breaker, mass-clear guard |
| `[notify]` · `[notify.email]` | retry policy, SMTP, outbound allow-list |
| `[security]` | API-key pepper and encryption keyrings, trusted proxies, rate limits |
| `[observability]` | metrics address, log format and level |
| `[retention]` | how long each kind of record is kept |
| `[legacy]` | endpoints compatible with the NestJS version, for one release |

Targets, zones, channels and API keys are runtime data, managed through the API and CLI.

<details>
<summary><b>CLI reference</b></summary>

```text
blacklister serve              run the API, scheduler and notifier
blacklister check <ip>         one-off lookup on every zone (exit 1 = listed)
blacklister config check       validate the configuration and print a summary
blacklister migrate            apply database migrations
blacklister db backup <path>   consistent SQLite backup while running
blacklister keys create|list   manage API keys
blacklister secrets rotate     re-encrypt channel secrets under the active key
blacklister import-legacy      migrate data from the NestJS version
blacklister healthcheck        container health probe
```
</details>

## 🛡️ Security and supply chain

- API keys are `blk_…` tokens stored as HMAC-SHA256 with a rotatable pepper and compared
  in constant time. Channel secrets are sealed with AES-256-GCM.
- Outgoing webhooks are HTTPS only, resolved through your resolver, checked against
  private ranges and pinned to the checked address, so DNS rebinding cannot redirect them.
- Releases are cut by release-plz from Conventional Commits and published for
  `linux/amd64` and `linux/arm64` as a static musl binary on distroless. Each image ships
  with an SBOM and provenance, is scanned with Grype and signed keylessly with cosign:

```sh
cosign verify ghcr.io/thakivagyok/blacklister:latest \
  --certificate-identity-regexp '^https://github.com/thakivagyok/blacklister/\.github/workflows/image\.yml@' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

[SECURITY.md](SECURITY.md) has the threat model and how to report a vulnerability.

## 🦀 Built with care

Rust 2024 on stable, `unsafe` forbidden, no `unwrap` outside tests, clippy pedantic with
`-D warnings`, SQL checked at compile time against both SQLite and Postgres, and over 800
tests, including a storage contract suite that runs every backend through the same
scenarios and end-to-end tests against a fake DNS server.

```text
crates/
├── core/               domain logic, storage traits, scan engine (no I/O of its own)
├── storage/sqlite/     SQLite backend
├── storage/postgres/   Postgres backend
└── blacklister/        the binary: API, DNS, notifications, config, CLI
```

```sh
just hooks    # git hooks: fmt, clippy, typos, commit message rules
just test     # every test on both backends
just ci       # everything CI runs
```

Read [ARCHITECTURE.md](ARCHITECTURE.md) for the design, [docs/adr](docs/adr) for the
decisions behind it, and [CONTRIBUTING.md](CONTRIBUTING.md) before opening a PR.

## 🔁 Coming from the NestJS version?

<details>
<summary><b>Migration guide</b></summary>

This is a ground-up redesign, not a port: the old version counted resolver refusals as
clean, committed state before sending alerts, and let one failing zone keep an address
listed forever. [docs/rust-rewrite-plan.md](docs/rust-rewrite-plan.md) has the full story.

History, targets and the API key are imported; listing state is not, because the old
"clean" results cannot be trusted.

```sh
blacklister import-legacy --sqlite old.db \
  --monitored-ips "$MONITORED_IPS" --rbls "$RBL_DOMAINS_TO_USE" --dry-run
```

1. Run the import without `--dry-run` while the server is stopped. Targets come from the
   old environment variable, history becomes `legacy` events (zones missing from the new
   catalog are reported and skipped), and the old `API_KEY` becomes a `checks:run` key named
   `legacy`. Re-running is safe.
2. Run a baseline scan (`POST /api/v1/scans` with `{"baseline": true}`, `admin` scope) to
   establish state without sending notifications.
3. Compare listings with the old version for a while. Its code is in the git history
   (`ce25f32` on `main`); the image name `ghcr.io/thakivagyok/blacklister` is unchanged.
4. `GET /api/v1/check?ip=` and `GET /` keep working for one release, with `Deprecation` and
   `Sunset` headers, while `[legacy] enabled = true`.
</details>

## License

[MIT](LICENSE) © Kristóf Takács
