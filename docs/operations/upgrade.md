# Upgrade

Use this page when you move a running blacklister to a newer release, or back to an older one.
It covers the published image tags, how to verify an image before you run it, how database
migrations are applied, and what a rollback can and cannot do. It assumes the compose
deployment from [deploy.md](deploy.md).

## Image tags

Releases are published to `ghcr.io/thakivagyok/blacklister` for `linux/amd64` and
`linux/arm64`. Versions are calendar versions `vYYYY.M.N` in UTC: `v2026.12.0` is the first
release of December 2026, `v2026.12.1` the next one that month. A version number says when a
release was made, not how much it changed; read the release notes before you upgrade. Each
release gets these image tags:

| Tag | Points to |
|---|---|
| `vYYYY.M.N` | Exactly that release. |
| `vYYYY.M` | The latest release of that month. |
| `latest` | The latest release. |
| `sha-<short commit>` | The build of one commit. |

The compose file uses `ghcr.io/thakivagyok/blacklister:${BLACKLISTER_VERSION:-latest}`. Pin an
exact release in production so that an unplanned pull cannot upgrade you:

```sh
export BLACKLISTER_VERSION=v2026.12.0
```

Release notes are on the [releases page](https://github.com/thakivagyok/blacklister/releases).

## Verify the image

Images are signed keylessly with cosign by the release workflow. Verify the tag you are about
to run (replace `latest` with it):

```sh
cosign verify ghcr.io/thakivagyok/blacklister:latest \
  --certificate-identity-regexp '^https://github.com/thakivagyok/blacklister/\.github/workflows/image\.yml@' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

The image also carries a build provenance attestation, which the GitHub CLI can verify:

```sh
gh attestation verify oci://ghcr.io/thakivagyok/blacklister:latest --owner thakivagyok
```

To run exactly what you verified, pin the digest that `cosign verify` printed instead of the
tag.

## Before you upgrade

1. Read the release notes of every release between yours and the target, especially breaking
   changes.
2. Validate your configuration against the new release. Unknown keys are errors, so a renamed
   or removed key stops the new release at start:

   ```sh
   BLACKLISTER_VERSION=v2026.12.0 docker compose -f deploy/compose.yaml run --rm --no-deps \
     blacklister config check
   ```

   This pulls the new image if needed. It does not touch the database.
3. Back up the database (see [backup-restore.md](backup-restore.md)). With SQLite and the
   default `database.backup_before_migrate = true`, blacklister also writes a copy before it
   migrates, but take your own backup as well: the copy stays in the same volume.

## Upgrade a single instance

1. Set the release and pull it:

   ```sh
   export BLACKLISTER_VERSION=v2026.12.0
   docker compose -f deploy/compose.yaml pull blacklister
   ```

   If you build the image yourself, run
   `docker compose -f deploy/compose.yaml build blacklister` instead.
2. Recreate the container:

   ```sh
   docker compose -f deploy/compose.yaml up -d blacklister
   ```

   The old process shuts down gracefully (an interrupted scan is finalized as `interrupted`),
   and the new one applies pending migrations at start.
3. Check the result:

   ```sh
   docker compose -f deploy/compose.yaml logs --since 5m blacklister | grep -i 'database'
   docker compose -f deploy/compose.yaml exec blacklister blacklister --version
   curl -s http://127.0.0.1:3000/readyz
   ```

   The log says `database schema is up to date`, or, on SQLite after a backup,
   `database migrated after a pre-migration backup` with the backup path.

## Upgrade several replicas

Migrations follow expand-and-contract: a release adds new schema without breaking the release
before it, and destructive changes come one release after the code stops using the old shape.
So the release before keeps working on the migrated schema, and old and new replicas can run
side by side while you replace them. Compose recreates every replica of the service in one
`up`; with another orchestrator, replace them one at a time.

1. Pull the new image as above.
2. Recreate the replicas:

   ```sh
   docker compose -f deploy/compose.yaml -f deploy/compose.replicas.yaml up -d \
     --scale blacklister=2 blacklister
   ```

   The first new replica that starts applies the migrations; Postgres serializes concurrent
   runs with an advisory lock. When the leader stops, a follower takes the lease.
3. Check `/readyz` through the load balancer and the version on each replica.

Skipping releases is safe for the schema (every pending migration is applied in order), but the
"release before keeps working" guarantee only holds for one release step. When you skip
releases, stop all replicas before you start the new release.

## How migrations run

- `database.migrate_on_start` (default `true`): `blacklister serve` applies pending migrations
  before it starts serving.
- `blacklister serve --no-migrate` skips them for one run, whatever the setting says.
- `blacklister migrate` applies pending migrations, seeds the built-in RBL catalog and exits.
  It prints `database is up to date`.
- `database.backup_before_migrate` (default `true`, SQLite only): before applying migrations to
  a database that already has some, blacklister writes a copy with `VACUUM INTO` next to the
  database file, named `blacklister-pre-migration-<UTC time>.db` (for example
  `blacklister-pre-migration-20261212T000000Z.db`). Nothing is copied when no migration is
  pending or the database is new. Postgres gets no automatic copy; use `pg_dump`.
- `database.keep_migration_backups` (default `3`, SQLite only): after a migration that wrote a
  new copy, only this many of the newest pre-migration copies are kept; older ones are deleted
  and logged. `0` keeps them all.

To migrate in a separate step, for example in a maintenance window:

1. Set `migrate_on_start = false` in the `[database]` section of `deploy/config.toml`.
2. Stop the service: `docker compose -f deploy/compose.yaml stop blacklister`.
3. Run the migration with the new image:

   ```sh
   docker compose -f deploy/compose.yaml run --rm --no-deps blacklister migrate
   ```

4. Start the service: `docker compose -f deploy/compose.yaml up -d blacklister`.

On SQLite, stop the service before step 3, so the migration does not compete with a running
server for the database.

## Roll back

Migrations are forward-only: there are no down migrations, and no command reverts one.

A release refuses to migrate a database that has a migration it does not know. Started with
migrations on, an older release therefore exits with `database migration failed: ...`, naming a
migration that was previously applied but is missing.

To go back one release after an upgrade that applied migrations:

1. Set the earlier release: `export BLACKLISTER_VERSION=<earlier tag>`.
2. Start it without migrations. Either set `migrate_on_start = false` in `[database]`, or add
   `BLACKLISTER_DATABASE__MIGRATE_ON_START: "false"` to the `environment` of the service.
3. Recreate the container: `docker compose -f deploy/compose.yaml up -d blacklister`.
4. Check `/readyz` and the logs.
5. Turn migrations back on when you upgrade again.

Because of expand-and-contract, the release before works on the new schema. Going back more
than one release, or when release notes say a change is not backward compatible, restore the
backup taken before the upgrade instead (see [backup-restore.md](backup-restore.md)). Anything
written after that backup is lost: new targets, events, scan results and API keys.
