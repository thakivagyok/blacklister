# Back up and restore

Use this page to set up backups of a blacklister deployment, to restore one after data loss
or a failed upgrade, and to know which files besides the database you cannot lose. It covers
SQLite and Postgres in the compose deployment from [deploy.md](deploy.md).

## What to back up

| What | Where (compose) | Why |
|---|---|---|
| The database | Volume `blacklister_blacklister-data` (`/data/blacklister.db`), or the Postgres database | Targets, RBL catalog, listing state, events, scans, channels, notifications, API keys, audit log. |
| API key peppers | `deploy/secrets/pepper` and every other pepper file you configured | API keys are stored as HMACs under a pepper. Without the pepper, every key hashed with it is rejected with `401`. |
| Encryption keys | `deploy/secrets/encryption_key` and every other encryption key file | Slack webhook URLs and webhook signing secrets are stored encrypted. Without the key, deliveries to those channels fail permanently with `channel secret cannot be decrypted: ...`. |
| Configuration | `deploy/config.toml`, and your changes to `deploy/compose.yaml` or override files | Key ids, the active key ids and every other setting. |
| Other secrets | `deploy/secrets/database_url`, `postgres_password`, `smtp_password`, `spamhaus_dqs_key` | Needed to run, but you can issue them again at their source. |

Keep the peppers and encryption keys apart from the database backups. The database holds the
key hashes and the encrypted secrets; together with the keys, someone could use them.

Keep a retired pepper or encryption key as long as you keep database backups taken while it was
in use. A restored backup needs the keys that were active when it was taken. See
[rotate-secrets.md](rotate-secrets.md).

If the keys are lost anyway:

- Peppers: configure a new pepper (see
  [Rotate the API key pepper](rotate-secrets.md#rotate-the-api-key-pepper)), create a new admin
  key with `blacklister keys create`, then reissue the other keys and revoke the old ones.
- Encryption keys: configure a new key, then set the secret of every Slack and webhook channel
  again with `PATCH /api/v1/channels/{id}` (`admin`). Retry the notifications that died in the
  meantime (see [BlacklisterOutboxDead](runbooks.md#blacklisteroutboxdead)).

## Back up SQLite

`blacklister db backup <path>` writes a consistent copy of the database with SQLite
`VACUUM INTO`. It is safe while the server runs. The destination must not exist. On Postgres
the command fails and points to `pg_dump`.

The container has a read-only root file system and no shell, and `docker cp` cannot read its
`/tmp` (a tmpfs). So write the copy into the data volume, copy it out, then remove it from the
volume:

1. Write the backup:

   ```sh
   name=blacklister-$(date -u +%Y%m%dT%H%M%SZ).db
   docker compose -f deploy/compose.yaml exec blacklister blacklister db backup "/data/$name"
   ```

   It prints `backup written to /data/<name>`.
2. Copy it to the host:

   ```sh
   mkdir -p backups
   docker compose -f deploy/compose.yaml cp "blacklister:/data/$name" "backups/$name"
   ```

3. Remove it from the volume. The image has no `rm`, so use any small image with a shell:

   ```sh
   docker run --rm -v blacklister_blacklister-data:/data busybox rm "/data/$name"
   ```

4. Move the file to your backup storage, encrypted if it leaves the host.

Run these steps from cron for regular backups. Check that the volume name matches with
`docker volume ls`; compose derives it from the project name `blacklister`.

## Restore SQLite

Restoring replaces the whole database. Everything written after the backup is lost.

1. Stop the service:

   ```sh
   docker compose -f deploy/compose.yaml stop blacklister
   ```

2. Move the current database aside and put the backup in its place. `/data` belongs to uid
   65532, so give the restored file to that user:

   ```sh
   docker run --rm -v blacklister_blacklister-data:/data -v "$PWD/backups:/backups:ro" busybox \
     sh -c 'set -e; cd /data; mkdir before-restore; mv blacklister.db* before-restore/
       cp /backups/blacklister-20261212T090000Z.db blacklister.db
       chown 65532:65532 blacklister.db'
   ```

   Replace the file name with your backup. `blacklister.db*` also moves the `-wal` and `-shm`
   files, which belong to the old database.
3. Make sure the configured peppers and encryption keys include the ones that were in use when
   the backup was taken.
4. Start the service:

   ```sh
   docker compose -f deploy/compose.yaml up -d blacklister
   ```

   A backup from an older release is migrated at start (with a pre-migration copy). A backup
   from a newer release than the image does not start; see
   [Roll back](upgrade.md#roll-back).
5. Check `curl -s http://127.0.0.1:3000/readyz` and `GET /api/v1/stats`.
6. When you are satisfied, delete `/data/before-restore` with the same `busybox` approach.

After a restore, expect some repeated notifications. Notifications that were pending in the
backup are sent again even if they were delivered after the backup was taken; webhook receivers
can drop them by their `webhook-id`, which is the notification id. Listing changes since the
backup are detected again by the next scan and reported again.

## Back up Postgres

Use `pg_dump`. It takes a consistent snapshot while blacklister runs. With the bundled Postgres
(profile `postgres`):

```sh
mkdir -p backups
docker compose -f deploy/compose.yaml exec -T postgres \
  pg_dump -U blacklister -d blacklister --format=custom \
  > "backups/blacklister-$(date -u +%Y%m%dT%H%M%SZ).dump"
```

`-T` keeps compose from allocating a terminal, which would corrupt the binary output. For your
own Postgres server, use its usual backup tooling (`pg_dump`, or continuous archiving with
point-in-time recovery).

## Restore Postgres

1. Stop every blacklister replica, so nothing writes during the restore:

   ```sh
   docker compose -f deploy/compose.yaml stop blacklister
   ```

2. Restore the dump over the existing database:

   ```sh
   docker compose -f deploy/compose.yaml exec -T postgres \
     pg_restore -U blacklister -d blacklister --clean --if-exists --no-owner \
     < backups/blacklister-20261212T090000Z.dump
   ```

3. Check the peppers and encryption keys as in step 3 of
   [Restore SQLite](#restore-sqlite).
4. Start the replicas: `docker compose -f deploy/compose.yaml up -d`.
5. Check `/readyz` and `GET /api/v1/stats`.

The note about repeated notifications in [Restore SQLite](#restore-sqlite) applies here too.

## Pre-migration backups

With SQLite and `database.backup_before_migrate = true` (the default), blacklister copies the
database before it applies migrations to it, to `blacklister-pre-migration-<UTC time>.db` next
to the database file, that is `/data` in the image. After such a migration, blacklister keeps
the newest `database.keep_migration_backups` copies (3 by default) and deletes older ones; it
logs each deletion. Set it to `0` to keep every copy. Only files named exactly
`blacklister-pre-migration-<UTC time>.db` are deleted: copies you wrote with
`blacklister db backup` stay until you remove them.

- List them:

  ```sh
  docker run --rm -v blacklister_blacklister-data:/data busybox ls -l /data
  ```

- Restore one like any other backup (see [Restore SQLite](#restore-sqlite)), using the volume
  path instead of `/backups`.
- Delete one earlier than the next migration would with `busybox rm` as in
  [Back up SQLite](#back-up-sqlite).
