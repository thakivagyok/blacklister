# Operations

Use these pages when you run blacklister: to install it, upgrade it, back it up, rotate its
secrets, or respond to an alert. They are written for the person who operates the service, not
for someone changing its code; for that, start with [ARCHITECTURE.md](../../ARCHITECTURE.md)
and [CONTRIBUTING.md](../../CONTRIBUTING.md). The examples use the Docker Compose stack in
[`deploy/`](../../deploy/compose.yaml) and are run from the repository root.

## How-to guides

| Page | Use it to | For |
|---|---|---|
| [deploy.md](deploy.md) | Install with compose on SQLite or Postgres, create the first admin key, add a Spamhaus DQS key, put a TLS proxy in front, expose metrics, run replicas. | Whoever installs or reshapes a deployment |
| [upgrade.md](upgrade.md) | Pick and verify an image, apply migrations, upgrade one instance or several, roll back. | Whoever applies releases |
| [backup-restore.md](backup-restore.md) | Back up and restore SQLite and Postgres, and the keys a restore needs. | Whoever owns the data |
| [rotate-secrets.md](rotate-secrets.md) | Rotate the API key pepper, the encryption key, webhook signing secrets, API keys, the DQS key and the SMTP password. | Whoever owns the secrets |
| [runbooks.md](runbooks.md) | Diagnose and fix each Prometheus alert, and common failures without an alert. | Whoever is on call |

## Reference

| Topic | Where |
|---|---|
| Configuration: every key, its default and its limits | [`deploy/config.example.toml`](../../deploy/config.example.toml); validate with `blacklister config check` |
| HTTP API | The interactive reference at `/docs` and the OpenAPI document at `/api/v1/openapi.json` on a running server |
| Command line | `blacklister --help` and `blacklister <command> --help` |
| Metrics | [metrics.md](metrics.md) |
| Alerting rules | [`deploy/prometheus/alerts.yml`](../../deploy/prometheus/alerts.yml); each rule links to its section in [runbooks.md](runbooks.md) |
| Compose stack | [`deploy/compose.yaml`](../../deploy/compose.yaml), [`deploy/unbound.conf`](../../deploy/unbound.conf) |
| What the system guarantees | [requirements](../requirements.md) |
| Threat model and reporting vulnerabilities | [SECURITY.md](../../SECURITY.md) |

## Commands at a glance

```text
blacklister serve [--no-migrate]          run the API, scheduler and notifier
blacklister config check                  validate the configuration and print a summary
blacklister migrate                       apply database migrations and exit
blacklister keys create --name <name> --scope <scope> [--expires-in-days <days>]
blacklister keys list                     list API keys (never their secrets)
blacklister db backup <path>              consistent SQLite backup while running
blacklister secrets rotate [--dry-run]    re-encrypt channel secrets with the active key
blacklister check <ip> [--rbl <zone>]     one-off lookup; exit 0 clean, 3 listed, 4 lookup failed
blacklister healthcheck [--url <url>]     probe /readyz (container health check)
```

Every command reads the same configuration: `--config <path>` or `BLACKLISTER_CONFIG`, plus
`BLACKLISTER_*` environment variables. In the compose stack, run them in the container:

```sh
docker compose -f deploy/compose.yaml exec blacklister blacklister <command>
```
