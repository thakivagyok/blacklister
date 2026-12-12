# 0010. Enforce Conventional Commits and forbid Co-authored-by trailers

- Status: Accepted
- Date: 2026-12-12

## Context

Release notes and version bumps are generated from commit messages, so the format must be reliable. Separately, this repository wants every commit attributed to its human author only; `Co-authored-by` trailers added by tools or by GitHub's squash merge of multi-author pull requests are not wanted. No existing commit linter (commitlint, cocogitto, committed) can reject that trailer case-insensitively on its own.

## Decision

Use cocogitto for Conventional Commits (`cog verify` in the commit-msg hook, `cog check base..head` in CI) and the pull-request title check from `amannn/action-semantic-pull-request`. Add `scripts/no-coauthor.sh`, a POSIX shell script rejecting any line matching `^\s*co-authored-by\s*:` case-insensitively, run in the commit-msg hook (via prek), over every PR commit message, and over the PR title and body in CI. Configure the repository to squash-merge with the commit message set to the PR title only, so GitHub cannot inject trailers. Versioning, tags and changelog belong to release-plz; cocogitto is used for linting only, so the two do not conflict.

## Consequences

- Consistent history, automatic changelog and version bumps, and a clear contribution rule.
- Contributors must install the hooks (`just hooks`); CI is the backstop for anyone who does not.
- PR descriptions cannot be copied into the squash commit; the PR title is the commit message.
