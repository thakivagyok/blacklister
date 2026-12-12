#!/usr/bin/env bash
# Regenerate (default) or verify (--check) the sqlx offline query metadata (`.sqlx/`) of each
# storage crate against a freshly migrated database of that crate's dialect.
#
# Usage:
#   scripts/sqlx-prepare.sh           # rewrite crates/storage/*/.sqlx
#   scripts/sqlx-prepare.sh --check   # fail if any .sqlx is stale (CI)
#
# Each crate's sqlx.toml renames the URL variable (SQLITE_DATABASE_URL, POSTGRES_DATABASE_URL),
# so neither crate ever sees the other's database. sqlx-cli runs inside each crate directory,
# never with --workspace: the two dialects' metadata must not mix.
#
# SQLITE_DATABASE_URL defaults to a throwaway file. POSTGRES_DATABASE_URL defaults to a
# throwaway Docker container (PG_IMAGE); CI points it at its service container instead.
# Needs sqlx-cli with the `sqlite`, `postgres` and `sqlx-toml` features (see CONTRIBUTING.md).
set -euo pipefail

case "${1:-}" in
    "") check="" ;;
    --check) check="--check" ;;
    *)
        echo "usage: $0 [--check]" >&2
        exit 2
        ;;
esac

PG_IMAGE=${PG_IMAGE:-postgres:19-alpine}
root=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
container=""
cleanup() {
    if [ -n "$container" ]; then
        docker rm --force "$container" >/dev/null 2>&1 || true
    fi
    rm -rf "$tmp"
}
trap cleanup EXIT

# The query macros only check against a live database when offline mode is off.
export SQLX_OFFLINE=false
export SQLITE_DATABASE_URL=${SQLITE_DATABASE_URL:-sqlite://$tmp/sqlx.db}

if [ -z "${POSTGRES_DATABASE_URL:-}" ]; then
    container=$(docker run --detach --rm --env POSTGRES_PASSWORD=postgres \
        --publish 127.0.0.1::5432 "$PG_IMAGE")
    port=$(docker port "$container" 5432/tcp | head -n 1 | sed 's/.*://')
    # Probe over TCP: during initdb the entrypoint's temporary server listens on the
    # socket only, so a TCP answer means the real server is up.
    ready=""
    for _ in $(seq 60); do
        if docker exec "$container" pg_isready --quiet --username postgres --host 127.0.0.1; then
            ready=1
            break
        fi
        sleep 1
    done
    [ -n "$ready" ] || { echo "postgres container did not become ready" >&2; exit 1; }
    export POSTGRES_DATABASE_URL="postgres://postgres:postgres@127.0.0.1:$port/sqlx"
fi

for crate in sqlite postgres; do
    echo "==> storage-$crate"
    (
        cd "$root/crates/storage/$crate"
        cargo sqlx --no-dotenv database create
        cargo sqlx --no-dotenv migrate run
        # shellcheck disable=SC2086 # $check is empty or one flag
        cargo sqlx --no-dotenv prepare $check -- --all-targets
    )
done
