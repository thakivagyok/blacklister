# Developer task runner. `just` lists recipes; `just ci` runs everything CI runs.
# Tool setup is described in CONTRIBUTING.md.

set shell := ["bash", "-euo", "pipefail", "-c"]
set dotenv-load := false

image := env("IMAGE", "blacklister:dev")

[private]
default:
    @just --list

# Format all Rust and TOML files.
fmt:
    cargo fmt --all
    tombi format

# Format check, clippy (-D warnings), typos and TOML format check.
lint:
    cargo fmt --all -- --check
    cargo clippy --workspace --all-targets --all-features -- -D warnings
    cargo clippy -p blacklister --all-targets --no-default-features --features sqlite -- -D warnings
    cargo clippy -p blacklister --all-targets --no-default-features --features postgres -- -D warnings
    typos
    tombi format --check

# Build the API docs; broken intra-doc links are errors.
doc:
    cargo doc --workspace --no-deps --all-features

# Run all tests on both backends (DATABASE_URL = existing Postgres, else testcontainers).
test:
    cargo nextest run --workspace --all-features
    cargo test --workspace --all-features --doc
    cargo nextest run -p blacklister --no-default-features --features sqlite
    cargo nextest run -p blacklister --no-default-features --features postgres

# Test only the SQLite backend (no Docker needed).
test-sqlite:
    cargo nextest run -p blacklister-core -p storage-sqlite -p blacklister --no-default-features --features sqlite

# Test only the Postgres backend.
test-postgres:
    cargo nextest run -p blacklister-core -p storage-postgres -p blacklister --no-default-features --features postgres

# Coverage report (lcov + terminal summary).
cov:
    cargo llvm-cov nextest --workspace --all-features --lcov --output-path lcov.info
    cargo llvm-cov report --summary-only

# Licenses, advisories, bans, sources.
deny:
    cargo deny check

# Refresh .sqlx of both storage crates (throwaway SQLite file and Postgres container).
sqlx-prepare:
    scripts/sqlx-prepare.sh

# Verify the offline query metadata is current (what CI runs).
sqlx-check:
    scripts/sqlx-prepare.sh --check

# Validate deploy/config.example.toml with `blacklister config check` (throwaway key files).
config-check:
    #!/usr/bin/env bash
    set -euo pipefail
    dir=$(mktemp -d); trap 'rm -rf "$dir"' EXIT
    head -c 32 /dev/urandom | base64 > "$dir/pepper"
    head -c 32 /dev/urandom | base64 > "$dir/encryption_key"
    BLACKLISTER_SECURITY__PEPPER_FILES__P1="$dir/pepper" \
    BLACKLISTER_SECURITY__ENCRYPTION_KEY_FILES__K1="$dir/encryption_key" \
        cargo run --quiet -p blacklister -- config check --config deploy/config.example.toml

# Check documentation links, anchors, requirement citations and alert runbooks (lychee).
docs-check:
    scripts/check-docs.sh

# Install the git hooks (pre-commit, commit-msg, pre-push) with prek.
hooks:
    prek install --install-hooks

# Reproduce the CI pipeline locally.
ci: lint doc docs-check deny sqlx-check test

# Build the container image for the host platform.
docker:
    docker buildx build -f deploy/Dockerfile -t {{ image }} --load .

# Start the compose stack (blacklister + unbound); COMPOSE_PROFILES=postgres adds Postgres.
up *args:
    docker compose -f deploy/compose.yaml up --build --detach {{ args }}

# Stop the compose stack (pass -v to also delete volumes).
down *args:
    docker compose -f deploy/compose.yaml down {{ args }}
