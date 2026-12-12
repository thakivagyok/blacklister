# Rotate secrets

Use this page when you replace key material on a schedule or after a suspected leak: the API
key pepper, the encryption key of channel secrets, a webhook signing secret, an API key, the
Spamhaus DQS key or the SMTP password. Each procedure keeps blacklister working while the old
and the new secret overlap. It assumes the compose deployment from [deploy.md](deploy.md).

## How keyrings are configured

The pepper and the encryption key are keyrings: a map from key id to secret, plus the id of the
active entry. New material uses the active entry. Older entries stay readable as long as they
are configured. The keys are in the `[security]` section (see
[`deploy/config.example.toml`](../../deploy/config.example.toml)):

| Setting | Meaning |
|---|---|
| `active_pepper` | Id of the pepper that new API keys are hashed with. |
| `[security.pepper_files]` or `[security.peppers]` | Peppers by id, as files or inline values. Base64, at least 32 bytes. |
| `active_encryption_key` | Id of the key that new channel secrets are encrypted with. |
| `[security.encryption_key_files]` or `[security.encryption_keys]` | AES-256-GCM keys by id. Base64, exactly 32 bytes. |

Key ids are 1 to 32 characters from `A-Z`, `a-z`, `0-9`, `_` and `-`. Ids are stored with the
data they protect (`api_keys.pepper_id`, and the envelope of each channel secret), so never
reuse an id for different material.

As shipped, the same entries are given twice, which is allowed because they name the same id:
`deploy/config.toml` has `p1 = "/run/secrets/pepper"` and `k1 = "/run/secrets/encryption_key"`,
and [`deploy/compose.yaml`](../../deploy/compose.yaml) sets
`BLACKLISTER_SECURITY__PEPPER_FILES__P1` and `BLACKLISTER_SECURITY__ENCRYPTION_KEY_FILES__K1`
(environment variables lowercase the id). When you retire an id, remove it from both places.

Every procedure below changes the configuration. After each change:

1. Validate:

   ```sh
   docker compose -f deploy/compose.yaml run --rm --no-deps blacklister config check
   ```

   The summary lists the configured ids and the active one, for example
   `peppers: p1, p2 (active p2)`.
2. Recreate every replica, so that all of them use the same keyrings:

   ```sh
   docker compose -f deploy/compose.yaml up -d --force-recreate blacklister
   ```

To add a key file as a compose secret, create it like the first one, then declare and mount it.
For a new pepper `p2`:

```sh
(umask 077; openssl rand -base64 32 > deploy/secrets/pepper_p2
  chmod 0444 deploy/secrets/pepper_p2)
```

```yaml
# deploy/compose.yaml
services:
  blacklister:
    secrets:
      - pepper
      - encryption_key
      - pepper_p2          # added
secrets:
  pepper_p2:               # added
    file: ./secrets/pepper_p2
```

Back up every new key file at once (see [backup-restore.md](backup-restore.md#what-to-back-up)).

## Rotate the API key pepper

Each stored API key records the id of the pepper it was hashed with. A key keeps working as
long as that pepper is configured. Removing a pepper makes every key hashed with it fail with
`401`; the log says `API key was hashed with a pepper that is not configured`. Neither the API
nor `keys list` shows a key's pepper id: keys created before you switch the active pepper use
the old one.

1. Create `deploy/secrets/pepper_p2` and mount it as shown above.
2. In `deploy/config.toml`:

   ```toml
   [security]
   active_pepper = "p2"

   [security.pepper_files]
   p1 = "/run/secrets/pepper"
   p2 = "/run/secrets/pepper_p2"
   ```

3. Validate and recreate. Note the time: every key created before it uses `p1`.
4. Reissue every active key created before the switch. For each key:
   1. Create a replacement with the same scopes (`admin`):

      ```sh
      curl -s -H "Authorization: Bearer $BLK" -H 'Content-Type: application/json' \
        -d '{"name":"ci-reader","scopes":["read"]}' http://127.0.0.1:3000/api/v1/api-keys
      ```

      or `blacklister keys create` in the container. Include your own admin key.
   2. Hand the new token to its user.
   3. Revoke the old key (see [Replace an API key](#replace-an-api-key)).

   `GET /api/v1/api-keys` (`admin`) shows `created_at` and `revoked_at` of every key.
5. When no active key is older than the switch, remove `p1`: delete it from
   `[security.pepper_files]`, delete `BLACKLISTER_SECURITY__PEPPER_FILES__P1` and the `pepper`
   secret from the `blacklister` service in `deploy/compose.yaml`, then validate and recreate.
6. Archive the old pepper file with the database backups that still contain keys hashed with
   it, or delete it if you will never restore those.

## Rotate the encryption key

Channel secrets (Slack webhook URLs and webhook signing secrets) are sealed with the active
encryption key. `blacklister secrets rotate` re-encrypts every stored secret with the active
key. Email channels store no secret.

1. Create `deploy/secrets/encryption_key_k2` and mount it as a secret, like the pepper above.
2. In `deploy/config.toml`:

   ```toml
   [security]
   active_encryption_key = "k2"

   [security.encryption_key_files]
   k1 = "/run/secrets/encryption_key"
   k2 = "/run/secrets/encryption_key_k2"
   ```

3. Validate and recreate every replica. Every replica must know `k2` before any secret is
   sealed with it, and still know `k1` to read the others.
4. See what would change:

   ```sh
   docker compose -f deploy/compose.yaml exec blacklister blacklister secrets rotate --dry-run
   ```

   ```text
   3 channel(s): would re-encrypt 2, already current 0, without secret 1
   ```

5. Re-encrypt:

   ```sh
   docker compose -f deploy/compose.yaml exec blacklister blacklister secrets rotate
   ```

   ```text
   3 channel(s): re-encrypted 2, already current 0, without secret 1
   ```

   A channel whose secret cannot be decrypted is listed as `failed <channel-id>: <reason>`,
   and the command exits `1`. Set that channel's secret again with
   `PATCH /api/v1/channels/{id}` (`admin`). Run the command again until it reports
   `re-encrypted 0`.
6. Remove `k1`: delete it from `[security.encryption_key_files]`, delete
   `BLACKLISTER_SECURITY__ENCRYPTION_KEY_FILES__K1` and the `encryption_key` secret from the
   `blacklister` service, then validate and recreate.
7. Archive the old key file with the database backups taken before step 5. Restoring one of
   them needs `k1` again.

If a channel secret cannot be decrypted at delivery time, the notification fails permanently
with `channel secret cannot be decrypted: ...` and becomes `dead`. See
[BlacklisterOutboxDead](runbooks.md#blacklisteroutboxdead).

## Rotate a webhook signing secret

Webhook channels sign each request following Standard Webhooks. A channel can hold up to 5
secrets, separated by spaces, each `whsec_` followed by 24 to 64 bytes in base64. Every request
then carries one signature per secret in `webhook-signature` (`v1,<signature>`, separated by
spaces), so the receiver can switch to the new secret at its own pace.

The API never returns a stored secret (it shows `"***"`), so take the current value from your
receiver's configuration.

1. Generate a new secret:

   ```sh
   printf 'whsec_%s\n' "$(openssl rand -base64 32)"
   ```

2. Set the new and the old secret, newest first (`admin`):

   ```sh
   curl -s -X PATCH -H "Authorization: Bearer $BLK" -H 'Content-Type: application/json' \
     -d '{"secret":"whsec_NEW... whsec_OLD..."}' \
     http://127.0.0.1:3000/api/v1/channels/<channel-id>
   ```

3. Send a test message and check that the receiver accepts it (`admin`):

   ```sh
   curl -s -X POST -H "Authorization: Bearer $BLK" \
     http://127.0.0.1:3000/api/v1/channels/<channel-id>/test
   ```

4. Switch the receiver to the new secret.
5. Remove the old secret: `PATCH` again with `{"secret":"whsec_NEW..."}`.

A Slack channel's secret is its incoming webhook URL. To rotate it, create a new webhook URL
in Slack, set it with `PATCH /api/v1/channels/{id}` and `{"url":"https://hooks.slack.com/..."}`,
send a test message, then remove the old URL in Slack.

## Replace an API key

Use this for a scheduled rotation, a leaked key or a departing user.

1. Create the new key (`admin`) with `POST /api/v1/api-keys`, a JSON body with `name`, `scopes`
   and optionally `expires_at` (RFC 3339), or with
   `blacklister keys create --name <name> --scope <scope> [--expires-in-days <days>]` in the
   container. The token is shown only once.
2. Hand it over and switch the client.
3. Check that the old key is no longer used: `last_used_at` in `GET /api/v1/api-keys/{id}`
   (approximate; uses are recorded about once a minute).
4. Revoke the old key (`admin`):

   ```sh
   curl -s -X DELETE -H "Authorization: Bearer $BLK" \
     http://127.0.0.1:3000/api/v1/api-keys/<key-record-id>
   ```

   Revoked keys fail at once. The record stays for the audit log; revoked keys cannot be
   changed.

For a leaked key, revoke first and create the replacement afterwards. If you have lost every
admin key, create one with `blacklister keys create --scope admin --name <name>` in the
container; it needs access to the database and the active pepper, not to the API.

## Rotate the Spamhaus DQS key

The DQS key is part of the zone name (`<key>.zen.dq.spamhaus.net`), so a new key is a new zone.

1. Write the new key to `deploy/secrets/spamhaus_dqs_key` (or wherever
   `dns.spamhaus_dqs_key_file` points).
2. Validate and recreate. At start, blacklister adds a catalog entry for the new zone. The entry
   of the old key stays, enabled.
3. Disable the old entry (`admin`). Built-in entries cannot be deleted.

   ```sh
   curl -s -H "Authorization: Bearer $BLK" "http://127.0.0.1:3000/api/v1/rbls?source=builtin"
   curl -s -X PATCH -H "Authorization: Bearer $BLK" -H 'Content-Type: application/json' \
     -d '{"enabled":false}' http://127.0.0.1:3000/api/v1/rbls/<id-of-the-old-zone>
   ```

4. The new zone starts without listing state, so its first scan reports every address that is
   listed there as `listing.listed`, also those already reported under the old key. To record
   the current state without notifying, run a baseline scan of the new zone first (`admin`):

   ```sh
   curl -s -H "Authorization: Bearer $BLK" -H 'Content-Type: application/json' \
     -d '{"baseline":true,"rbl_ids":["<id-of-the-new-zone>"]}' \
     http://127.0.0.1:3000/api/v1/scans
   ```

   A baseline also absorbs listings that are new, so use it only right after the switch.

## Rotate the SMTP password

blacklister reads `notify.email.password` (or `password_file`) at start only.

1. Change the password at your mail provider, or create a second credential if it supports
   that.
2. Write the new password to `deploy/secrets/smtp_password`, the file mounted for
   `BLACKLISTER_NOTIFY__EMAIL__PASSWORD_FILE`.
3. Validate and recreate.

An SMTP server that rejects the old password answers `5xx`, which makes email deliveries
`dead` until the new password is in place. Retry them afterwards (see
[BlacklisterOutboxDead](runbooks.md#blacklisteroutboxdead)).

The database password of the bundled Postgres is set only when its data directory is created.
To change it, change it in Postgres (`ALTER ROLE blacklister PASSWORD '...'`), then update
`deploy/secrets/postgres_password` and `deploy/secrets/database_url` and recreate blacklister.
