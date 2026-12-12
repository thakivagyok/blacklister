# Pending clarifications

Questions waiting on a person: the owner's answer, or an artifact only someone outside this
repository can produce. **5 are open.**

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

No question has been closed yet.

## Open questions

### [2026-12-12] Plain-http webhooks to internal hosts

**Context:** Delivery and the API disagree. At delivery, hosts listed in
`notify.allowed_internal_hosts` may be reached over plain `http://` and at non-global
addresses
([`notify/http.rs`](../crates/blacklister/src/notify/http.rs)). The channels API accepts only
`https://` URLs whatever the allowlist says
([`api/resources/channels.rs`](../crates/blacklister/src/api/resources/channels.rs)), and the
example configuration says outbound requests "must be https". So an allowlisted internal
receiver is reachable over https, never over plain http.

**Options:**

1. Keep https only. Remove the plain-http branch from delivery and say so in the example
   configuration.
2. Let the API accept `http://` for allowlisted hosts, so delivery and API agree. Traffic to
   those receivers, including the Standard Webhooks signature, is then unencrypted on the
   internal network.

**Question for the owner:** Should allowlisted internal receivers be reachable over plain
http?

**What answering it unblocks:** Aligning `validate_url` in the channels API with the delivery
guard, the example configuration text, and tests for whichever behaviour is chosen.

**Answer:**

### [2026-12-12] Publishing the metrics port in compose

**Context:** Metrics listen on `observability.metrics_listen`, `127.0.0.1:9090` inside the
container by default, and `deploy/compose.yaml` publishes nothing for them. A Prometheus
outside the container cannot scrape them without a configuration change. The metrics carry no
IP addresses, but they reveal zone health and outbox sizes.

**Options:**

1. Keep metrics private; document how to change `metrics_listen` and add a port.
2. Listen on `0.0.0.0:9090` inside the container and publish it to `127.0.0.1` on the host.
3. Add an optional compose profile with a Prometheus service on the compose network.

**Question for the owner:** How should a default compose deployment expose metrics?

**What answering it unblocks:** The compose file, the example configuration and the metrics
section of [deploy](operations/deploy.md).

**Answer:**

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

### [2026-12-12] DroneBL's answer for the 127.0.0.2 test point

**Context:** DroneBL answers `127.0.0.1` (class 1, "testing") for the RFC 5782 test address
`127.0.0.2`. The health probe accepts that answer through DroneBL's `extra_positive_codes`
override, and the catalog deliberately does not count class 1 as a listing
([`domain/catalog.rs`](../crates/core/src/domain/catalog.rs), test
`domain::catalog::tests::quirks_are_encoded`). Lookups outside the probe, such as
`blacklister check 127.0.0.2`, therefore classify the answer as an unrecognised code and
report DroneBL as an error. Monitored targets cannot be loopback addresses, so scans never
see it.

**Options:**

1. Add class 1 to DroneBL's ignored codes, so any lookup reports "not listed" for it.
2. Leave it: an error on a test address is harmless and keeps class 1 visible.

**Question for the owner:** Should `blacklister check` report DroneBL's testing class as
"not listed" or as an error?

**What answering it unblocks:** The DroneBL catalog entry and its golden test.

**Answer:**

### [2026-12-12] Spamhaus licensing for commercial monitoring

**Context:** The built-in catalog queries Spamhaus `zen` through a private resolver, or
through the DQS hostname when a DQS key is configured (decision
[0009](decisions.md#0009-ship-a-private-recursive-resolver-unbound)). The free public mirrors
are licensed for low-volume, non-commercial use; monitoring third-party addresses for a fee
may need a paid DQS subscription.

**Options:**

1. Document that commercial use needs a DQS subscription, and keep `zen` enabled by default.
2. Ship `zen` disabled unless a DQS key is configured.

**Question for the owner:** What should the README and the default catalog say about
Spamhaus licensing?

**What answering it unblocks:** The licensing note in the README and possibly the default
catalog.

**Answer:**
