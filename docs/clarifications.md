# Pending clarifications

Questions waiting on a person: the owner's answer, or an artifact only someone outside this
repository can produce. **1 is open.**

| The blocker is | Lives in |
|---|---|
| an **answer** nobody has given yet | this file |
| **effort** nobody has spent yet | [the go-live tracker](go-live.md) |
| nothing, it is decided | [the decision log](decisions.md) |

## Conventions

- **A blank `**Answer:**` is what makes a question open.** The count at the top is updated in
  the same edit that adds or closes a question.
- **Agents do not fill in answers.** They gather evidence and lay out options; a person
  answers.
- **New evidence is appended in place**, as a dated note under the question, never rewritten.
- **A question closes by being removed**, with a dated line in `## Current status` saying what
  the answer was. A consequential answer becomes an entry in the decision log whose context
  names the question.
- **Questions are cited by date and title**, for example *clarification [2026-12-12]
  (Plain-http webhooks to internal hosts)*.

## Current status

- 2026-12-12: *DroneBL's answer for the 127.0.0.2 test point* closed. Answer: report it as
  "not listed" on every lookup. Recorded as decision
  [0013](decisions.md#0013-dronebls-testing-class-reads-as-not-listed-on-every-lookup).
- 2026-12-12: *Plain-http webhooks to internal hosts* closed. Answer: the API accepts `http`
  with `allow_internal`; delivery keeps requiring the operator's allowlist. Decision
  [0014](decisions.md#0014-allowlisted-internal-webhook-receivers-may-use-plain-http).
- 2026-12-12: *Publishing the metrics port in compose* closed. Answer: listen on the compose
  network and publish on host loopback, port 9464. Decision
  [0015](decisions.md#0015-the-compose-stack-publishes-metrics-on-the-host-loopback-interface).
- 2026-12-12: *Spamhaus licensing for commercial monitoring* closed. Answer: keep ZEN enabled
  and document the terms. Decision
  [0016](decisions.md#0016-spamhaus-zen-stays-enabled-by-default-with-its-terms-documented).

## Open questions

### [2026-12-12] Release automation credentials

**Context:** `.github/workflows/release.yml` runs release-plz with a GitHub App token, which
needs the repository variable `RELEASE_APP_ID` and the secret `RELEASE_APP_PRIVATE_KEY`.
Decision [0010](decisions.md#0010-enforce-conventional-commits-and-forbid-co-authored-by-trailers)
also relies on the repository squash-merging with the pull request title only. Neither can be
set from inside the repository.

**Options:**

1. Create a GitHub App for this repository, install it, and set the variable and secret.
2. Use a fine-grained personal access token instead, accepting that release pull requests are
   then authored by a person and do not trigger other workflows the same way.

**Question for the owner:** Which credentials should release automation use, and is the
squash-merge setting in place?

**What answering it unblocks:** The first release pull request and the first signed image.

**Answer:**
