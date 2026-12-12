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
| [cargo-nextest](https://nexte.st), [cargo-llvm-cov](https://github.com/taiki-e/cargo-llvm-cov), [cargo-deny](https://github.com/EmbarkStudios/cargo-deny) | tests, coverage, supply chain | `cargo install --locked cargo-nextest cargo-llvm-cov cargo-deny` |
| [sqlx-cli](https://crates.io/crates/sqlx-cli) | refresh offline query metadata | `cargo install --locked sqlx-cli --no-default-features --features rustls,sqlite,postgres,sqlx-toml` |
| Docker | Postgres tests (testcontainers), image build, compose | Docker Desktop or Engine |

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

`just fmt`, `just lint`, `just test` (both backends), `just test-sqlite`, `just cov`,
`just deny`, `just sqlx-prepare`, `just docker`, `just up` / `just down`. Run `just` for the list.

Postgres tests use testcontainers by default; set `DATABASE_URL` to reuse a running server.

### Changing SQL

Queries are checked at compile time against one database per storage crate. After editing
a query or a migration:

```sh
just sqlx-prepare   # runs inside crates/storage/sqlite and crates/storage/postgres separately
```

Commit the changed `.sqlx/` files. Never run `cargo sqlx prepare --workspace`: the two
dialects' metadata must not mix. Migrations are expand-and-contract; destructive changes
ship one release after the code stops using the old shape.

## Commit rules

- Commit messages follow [Conventional Commits](https://www.conventionalcommits.org):
  `type(scope): summary` with types `feat`, `fix`, `perf`, `refactor`, `docs`, `test`,
  `build`, `ci`, `chore`, `style`, `revert`; breaking changes use `!` or a
  `BREAKING CHANGE:` footer. Releases and the changelog are generated from them.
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
- Design changes that affect the architecture get an ADR in `docs/adr`.

## Reporting security issues

Please do not open public issues for vulnerabilities; see [SECURITY.md](SECURITY.md).
