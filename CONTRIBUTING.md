# Contributing

Thanks for helping. The project is small enough that the whole workflow fits on a page.

## Setup

You need:

| Tool | Why | Install |
|---|---|---|
| Rust via [rustup](https://rustup.rs) | the pinned toolchain in `rust-toolchain.toml` is installed automatically on first `cargo` use | `curl https://sh.rustup.rs -sSf \| sh` |
| [just](https://just.systems) | task runner | `brew install just` / `cargo install just` |
| [prek](https://prek.j178.dev) | git hooks | `brew install prek` |
| [cocogitto](https://docs.cocogitto.io) (`cog`) | Conventional Commit check | `brew install cocogitto` |
| [typos](https://github.com/crate-ci/typos), [tombi](https://tombi-toml.github.io/tombi/) | spell and TOML format checks | `brew install typos-cli tombi` |
| [lychee](https://lychee.cli.rs) | documentation link and anchor check (`just docs-check`) | `brew install lychee` |
| [cargo-nextest](https://nexte.st), [cargo-llvm-cov](https://github.com/taiki-e/cargo-llvm-cov), [cargo-deny](https://github.com/EmbarkStudios/cargo-deny) | tests, coverage, supply chain | `cargo install --locked cargo-nextest cargo-llvm-cov cargo-deny` |
| [sqlx-cli](https://crates.io/crates/sqlx-cli) | refresh offline query metadata | `cargo install --locked sqlx-cli@0.9.1 --no-default-features --features rustls,sqlite,postgres,sqlx-toml` |
| Docker | Postgres tests (testcontainers), `just sqlx-prepare`, image build, compose | Docker Desktop, OrbStack or Engine |

Then install the hooks once:

```sh
just hooks
```

## Workflow

1. Branch from `main` (`feat/...`, `fix/...`).
2. Make the change with tests. Domain code needs unit tests; storage changes need the
   contract suite to pass on both backends; API changes need updated snapshots.
3. `just lint` and `just test` (or `just ci` for everything CI runs).
4. Open a pull request. CI must be green, including the `commits` job.

### Useful recipes

`just fmt`, `just lint`, `just doc`, `just docs-check`, `just test` (both backends),
`just test-sqlite`, `just test-postgres`, `just cov`, `just deny`, `just sqlx-prepare` /
`just sqlx-check`, `just config-check` (validates `deploy/config.example.toml`),
`just docker`, `just up` / `just down`. Run `just` for the list.

Postgres is version 19 everywhere (`postgres:19-alpine` in the tests, CI and compose). The
Postgres tests start it with testcontainers; set `DATABASE_URL=postgres://...` to reuse a
running server instead (each test creates its own database).

### Changing SQL

Queries are checked at compile time against one database per storage crate. After editing
a query or a migration:

```sh
just sqlx-prepare   # scripts/sqlx-prepare.sh: one migrated database and one prepare per crate
```

The script migrates a throwaway SQLite file and a throwaway Postgres container (or the
server in `POSTGRES_DATABASE_URL`) and runs `cargo sqlx prepare` inside each storage crate.
Each crate's `sqlx.toml` renames the URL variable (`SQLITE_DATABASE_URL`,
`POSTGRES_DATABASE_URL`), so a plain `DATABASE_URL` is ignored. Commit the changed `.sqlx/`
files; CI runs `just sqlx-check`. Never run `cargo sqlx prepare --workspace`: the two
dialects' metadata must not mix. Migrations are expand-and-contract; destructive changes
ship one release after the code stops using the old shape.

## Commit rules

- Commit messages follow [Conventional Commits](https://www.conventionalcommits.org):
  `type(scope): summary` with types `feat`, `fix`, `perf`, `refactor`, `docs`, `test`,
  `build`, `ci`, `chore`, `style`, `revert`; breaking changes use `!` or a
  `BREAKING CHANGE:` footer. Release notes are generated from them.
- **No `Co-authored-by` trailers, in any case.** The commit-msg hook, CI (every commit,
  the PR title and the PR body) and the squash-merge setting all reject or avoid them.
  This includes trailers added automatically by tools; remove them before committing.
- Pull requests are **squash merged and the commit message is the PR title only**, so
  the PR title must itself be a valid Conventional Commit. Put detail in the PR
  description, not in the title.
- Keep commits focused; fixup commits must be squashed before merge.

The same checks run locally (`prek`) and in CI, so a green hook run predicts a green PR.

## Code standards

- Stable Rust only. Clippy pedantic with `-D warnings`; `unsafe_code` is forbidden;
  `unwrap`/`expect`/`panic` are denied outside tests.
- Use `#[expect(lint, reason = "...")]`, never bare `#[allow]`.
- `blacklister-core::domain` stays pure: no `async`, no IO, no tokio imports.
- Parse at the edges into newtypes; return typed errors (`thiserror`) from libraries and
  use `anyhow` only in `main` and CLI glue.
- Long-running tasks go on the `TaskTracker` with a `CancellationToken`; no detached
  `tokio::spawn`.
- Public items in `blacklister-core` are documented.
- Documentation goes where [AGENTS.md](AGENTS.md#where-a-piece-of-writing-belongs) says:
  a design choice gets an entry in `docs/decisions.md`, a behaviour change updates
  `docs/requirements.md`, and a new alert gets a runbook section.

## Releasing

Maintainers release from GitHub: Actions → Release → Run workflow, on `main`. The workflow
picks the next calendar version (`vYYYY.M.N`, UTC; `N` counts releases within the month from
0), writes the notes from the Conventional Commits since the previous release, creates the tag
and the GitHub release, and builds, scans, signs and tags the image. The binary reports that
version (`blacklister --version`); local builds report the crate version with `-dev`. The
crate versions in `Cargo.toml` are not the release version and are not bumped.

## Reporting security issues

Please do not open public issues for vulnerabilities; see [SECURITY.md](SECURITY.md).
