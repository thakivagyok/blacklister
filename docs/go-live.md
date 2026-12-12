# Go-live tracker

Everything standing between this repository and its first release. A living list, edited in
place as items close. The decisions it rests on are in the [decision log](decisions.md); open
questions are in [clarifications](clarifications.md); what the system must do is in
[requirements](requirements.md).

## How to read this

**Priority**: how much it matters.

| | Meaning |
|---|---|
| **P0** | Blocker. Releasing without it is broken or impossible. |
| **P1** | Must close before the affected part carries real traffic. |
| **P2** | Hardening. Survivable at release, wanted within weeks. |
| **P3** | Backlog. Real, but survivable indefinitely. |

**When**: the moment it needs doing.

| Tag | Meaning |
|---|---|
| `NOW` | Can be done in the repository today. |
| `DECIDE-FIRST` | A decision has to be made before any work can start. Usually also a clarification. |
| `PRE-RELEASE` | Before the first tagged release. |
| `AT-DEPLOY` | On a live environment: infrastructure, DNS, secrets, configuration. |
| `POST-RELEASE` | After the first release, ongoing. |

**Status**

| Mark | Meaning |
|---|---|
| ✅ | Done. Change landed, tests cover it. |
| 🟡 | Partly done. The item says what is left. |
| ⬜ | Not started. |

## Items

| # | Item | Priority | When | Status | Notes |
|---|---|---|---|---|---|
| 1 | Push `feat/rust-rewrite` and open the pull request to `main` | P0 | `DECIDE-FIRST` | ✅ | Merged as [#1](https://github.com/thakivagyok/blacklister/pull/1) on 2026-12-12. |
| 2 | First green run of `ci.yml` on GitHub Actions | P0 | `PRE-RELEASE` | ✅ | All checks passed on [#1](https://github.com/thakivagyok/blacklister/pull/1), with one job per check. |
| 3 | Release credentials and squash-merge setting | P0 | `PRE-RELEASE` | ⬜ | Decided: a GitHub App (decision [0017](decisions.md#0017-release-automation-authenticates-as-a-github-app)). Create it with Contents and Pull requests read and write, install it on this repository only, set the variable `RELEASE_APP_CLIENT_ID` (the App's client ID) and the secret `RELEASE_APP_PRIVATE_KEY`; the release jobs are skipped until the variable exists. Allow squash merges only, with the PR title as commit title and an empty body. |
| 4 | First release pull request from release-plz, tag and signed multi-arch image | P0 | `PRE-RELEASE` | ⬜ | Depends on 2 and 3. Then run the cosign command from the README against the published image. |
| 5 | Deliver email through a real SMTP server | P1 | `PRE-RELEASE` | ⬜ | Email delivery is covered by tests against a fake SMTP server only. Check STARTTLS and implicit TLS, authentication, and a permanent 5xx becoming `dead`. |
| 6 | Run the compose stack on a Linux host | P1 | `PRE-RELEASE` | ⬜ | Smoke-tested on macOS (OrbStack) only, for SQLite and Postgres. Check secret file permissions and the unbound container on a real Linux Docker host. |
| 7 | Check that `/docs` renders in a browser | P2 | `NOW` | ✅ | Checked: the page renders under its CSP and Test Request reaches the API. Scalar's AI agent and hosted-client link needed `api.scalar.com` and `client.scalar.com`, which the CSP blocks, so both are turned off (§41). |
| 8 | Decide how metrics are exposed in compose | P2 | `DECIDE-FIRST` | ✅ | Compose network `blacklister:9090` and host loopback `127.0.0.1:9464` (§67, decision [0015](decisions.md#0015-the-compose-stack-publishes-metrics-on-the-host-loopback-interface)). |
| 9 | Align the channels API and delivery on plain-http internal receivers | P2 | `DECIDE-FIRST` | ✅ | The API accepts `http` for webhooks with `allow_internal`; delivery still requires the operator's allowlist (§50, decision [0014](decisions.md#0014-allowlisted-internal-webhook-receivers-may-use-plain-http)). |
| 10 | Classify DroneBL's testing class outside the health probe | P3 | `DECIDE-FIRST` | ✅ | Class 1 is an ignored code, so any lookup reads it as not listed; the health probe still accepts it (§12, decision [0013](decisions.md#0013-dronebls-testing-class-reads-as-not-listed-on-every-lookup)). |
| 11 | Licensing note for Spamhaus | P2 | `DECIDE-FIRST` | ✅ | ZEN stays enabled; the README, the example configuration and deploy.md state the terms (§8, decision [0016](decisions.md#0016-spamhaus-zen-stays-enabled-by-default-with-its-terms-documented)). |
| 12 | Upgrade to axum 0.9 once released | P3 | `POST-RELEASE` | ⬜ | Decision [0001](decisions.md#0001-write-the-service-in-rust-on-plain-axum) keeps the `serve` wiring in one module for this. |
| 13 | Give `blacklister check` an exit code that clap does not use | P2 | `NOW` | ✅ | `check` exits 3 when listed and 4 when nothing is listed but a lookup failed; 1 stays the generic error and 2 clap's usage error (§69). |
| 14 | Pause email notifications while SMTP is not configured | P2 | `NOW` | ✅ | With `notify.email.enabled = false`, email notifications are not claimed and count as paused, like those of a disabled channel (§34). |
| 15 | Test the global and per-RBL concurrency limits directly | P3 | `NOW` | ✅ | Scan tests check peak in-flight lookups globally and per RBL, and the spacing of the per-RBL rate limit (§24). |
| 16 | Count lease release, metrics listener and pool close in the shutdown budget | P3 | `NOW` | ✅ | The lease release (2 s) and closing the metrics listener and pools (1 s) have their own budgets, and the configuration check adds them (§66). |
| 17 | Keep the Spamhaus DQS key out of zone names | P1 | `NOW` | ✅ | The zone is `zen.dq.spamhaus.net`; the DNS adapter adds the key on the wire only, and a zone with a key in it is rejected (§76). A new key keeps the same zone. |
| 18 | Reset gauges that no longer apply | P2 | `NOW` | ✅ | Leader gauges live for one term and are re-emitted at each renewal; the recorder drops a gauge idle for 60 seconds, and disabled zones are forgotten at the next probe round (§77). |
| 19 | Let operators discard dead notifications | P2 | `NOW` | ✅ | `DELETE /api/v1/notifications/{id}` (`write`) discards a dead notification, and the janitor deletes dead rows after `retention.dead_notifications_days` (30) (§30, §58). |
| 20 | Show each API key's pepper id | P3 | `NOW` | ✅ | API key responses carry `pepper_id` and `keys list` has a `PEPPER` column (§42). |
| 21 | Prune old SQLite backups | P3 | `NOW` | ✅ | After a migration, only the newest `database.keep_migration_backups` (3) pre-migration copies are kept (§78). Copies written by `db backup` stay; their location is the operator's choice. |

## Blocked on someone else

- **Release credentials (item 3)**: waiting on the owner. See clarification [2026-12-12]
  (Release automation credentials).
- **Pushing the branch (item 1)**: waiting on the owner's go-ahead.
