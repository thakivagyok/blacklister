# Pending clarifications

Questions waiting on a person: the owner's answer, or an artifact only someone outside this
repository can produce. **None is open.**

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
- 2026-12-12: *Release automation credentials* closed. Answer: a GitHub App, and squash merges
  with the PR title only. Decision
  [0017](decisions.md#0017-release-automation-authenticates-as-a-github-app); the setup is
  go-live item 3.

## Open questions

None.
