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
    typos
    tombi format --check

# Run all tests on both backends (DATABASE_URL = existing Postgres, else testcontainers).
test:
    cargo nextest run --workspace --all-features
    cargo test --workspace --all-features --doc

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

# Refresh sqlx offline metadata, once per storage crate (never --workspace: dialects must not mix).
sqlx-prepare:
    cd crates/storage/sqlite && cargo sqlx prepare -- --all-targets
    cd crates/storage/postgres && cargo sqlx prepare -- --all-targets

# Verify the offline query metadata is current (what CI runs).
sqlx-check:
    cd crates/storage/sqlite && cargo sqlx prepare --check -- --all-targets
    cd crates/storage/postgres && cargo sqlx prepare --check -- --all-targets

# Install the git hooks (pre-commit, commit-msg, pre-push) with prek.
hooks:
    prek install --install-hooks

# Reproduce the CI pipeline locally.
ci: lint deny sqlx-check test

# Build the container image for the host platform.
docker:
    docker buildx build -f deploy/Dockerfile -t {{ image }} --load .

# Start the compose stack (blacklister + unbound); COMPOSE_PROFILES=postgres adds Postgres.
up *args:
    docker compose -f deploy/compose.yaml up --build --detach {{ args }}

# Stop the compose stack (pass -v to also delete volumes).
down *args:
    docker compose -f deploy/compose.yaml down {{ args }}
