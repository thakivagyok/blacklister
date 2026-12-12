# Agent instructions

blacklister is a self-hosted DNSBL monitor: one Rust binary (axum API, scheduler, notifier)
over SQLite or Postgres. Read [ARCHITECTURE.md](ARCHITECTURE.md) for the layout and
[CONTRIBUTING.md](CONTRIBUTING.md) for the workflow, code standards and commit rules. Both
apply to agents as they do to people; this file only adds what an agent needs on top.

## Before you finish

- Run `just ci`. It is what CI runs: lint (fmt, clippy, typos, tombi), docs, cargo-deny, the
  sqlx offline check, every test on both backends and on each backend alone (the example
  configuration included) and the documentation check. Postgres tests need Docker.
- Builds use the committed `.sqlx/` metadata. Set `SQLX_OFFLINE=true` when no database is
  around. After changing a query, run `just sqlx-prepare` and commit the `.sqlx/` changes.
- Snapshot tests use insta. Review `.snap` changes like code; never accept them blindly.

## Commits

- Conventional Commits, as in CONTRIBUTING.md.
- Never add a `Co-authored-by` trailer, whatever your tool adds by default. The hook and CI
  reject it ([decision 0010](docs/decisions.md#0010-enforce-conventional-commits-and-forbid-co-authored-by-trailers)).
- Do not push, tag, release or open pull requests unless the owner asked for it.

## Where a piece of writing belongs

Choose by what the thing is, not by how big it is:

- A choice someone made, with options they rejected: a new entry at the end of
  [docs/decisions.md](docs/decisions.md), naming who made the call. Never edit an existing
  entry to match reality; add a new one that supersedes it, or a dated note under it.
- Something that must be true of the system: a numbered entry in
  [docs/requirements.md](docs/requirements.md), with its build state, the code that holds it,
  the test that fails if it stops holding, and the decision that settled it. A new one takes
  the next free number and goes in its area; never renumber. A shortfall goes in that file's known-limitations list. Cite requirements as `§N`.
- A question nobody in the repository can answer: [docs/clarifications.md](docs/clarifications.md),
  with the answer left blank. Do not answer it on the owner's behalf. If the blocker is effort
  rather than an answer, it is work, not a question.
- Work nobody has done yet: [docs/go-live.md](docs/go-live.md).
- How to run, upgrade, back up or troubleshoot the service: [docs/operations](docs/operations/README.md).
  A new Prometheus alert gets a `runbook_url` and a section in
  [runbooks.md](docs/operations/runbooks.md) in the same change.
- How the code fits together: [ARCHITECTURE.md](ARCHITECTURE.md). Configuration keys are
  documented in `deploy/config.example.toml`, which a test loads.

When a change alters behaviour, update the requirement it touches in the same commit.
