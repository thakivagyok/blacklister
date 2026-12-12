# Requirements

What blacklister must do, numbered so it can be cited, and marked with whether it is actually
built.

This file is edited whenever reality changes. It is the counterpart of
[the decision log](decisions.md), which is never edited. Read together they answer two
questions: what must be true now, and why it is that and not something else.

## How to read a requirement

- Requirements are cited as `§N`. A number, once used, belongs to that requirement. A new
  requirement takes the next free number and goes in its area, so numbers are not in order
  across the file; nothing is renumbered.
- Every requirement carries a state:

  | State | Meaning |
  |---|---|
  | **Built** | Implemented and reachable in the running product. |
  | **Built, switched off** | Implemented and tested, switched off by configuration today. |
  | **Partly built** | The entry says which part does not hold. |
  | **Not built** | Required, not implemented. |
  | **Withdrawn** | No longer required; kept so the number stays put. |

- Where a decision settled a requirement, the requirement cites it. The decision is the
  reasoning; the requirement is only the obligation.

Test names are given as the module path inside their crate (`domain::...` and `engine::...`
are in `blacklister-core`, `api::...`, `config::...`, `notify::...` and `wiring::...` are in
the `blacklister` binary crate). Storage contract tests are defined once in
[`testkit/contract`](../crates/core/src/testkit/contract/mod.rs) and run against the
in-memory store, SQLite and Postgres.

---

## Lookup and classification

1. **Every (IP, RBL) lookup queries the RFC 5782 name: reversed IPv4 octets or reversed IPv6
   nibbles under the zone, with a trailing dot.** *Built*.

   Held by [`domain/query.rs`](../crates/core/src/domain/query.rs). Tests:
   `domain::query::tests::ipv4_names_round_trip`, `domain::query::tests::ipv6_names_round_trip`,
   `dns::tests::ipv6_addresses_are_queried_in_nibble_form`.

2. **A DNS result is classified first match wins: an A record outside 127/8 is a hijack
   error; an error code is a refusal error; a listed code is a listing; only ignored codes is
   not listed; only unrecognized 127/8 codes is an error; NXDOMAIN and NODATA are not
   listed; SERVFAIL, REFUSED, timeouts and transport failures are errors. An answer that is
   not a known code is never reported as not listed.** *Built* · decision
   [0004](decisions.md#0004-classify-dns-answers-strictly-and-verify-zones-with-rfc-5782-test-points).

   Held by `classify_answer` in
   [`domain/observation.rs`](../crates/core/src/domain/observation.rs). Tests:
   `domain::observation::tests::precedence_table`,
   `domain::observation::tests::every_spamhaus_code`,
   `domain::observation::tests::catch_all_zones_list_any_loopback_answer_except_errors`.

3. **Every RBL treats all of `127.255.255.0/24` as error codes, also when its definition comes
   through the API without that range; an ignored code beats a listed pattern that is
   broader or equally specific, and a more specific listed pattern beats a broader ignored
   one.** *Built*.

   Held by `default_error_codes` and `is_ignored_code` in
   [`domain/rbl.rs`](../crates/core/src/domain/rbl.rs) and the merge in
   [`api/resources/rbls.rs`](../crates/blacklister/src/api/resources/rbls.rs). Tests:
   `api::resources::rbls::tests::the_default_refusal_range_is_always_merged`,
   `domain::observation::tests::ignored_code_beats_a_broader_listed_pattern`,
   `domain::rbl::tests::ignored_codes_respect_specificity`.

4. **A not-listed result is trusted only while the zone's health is `up`; every result from
   a zone that is `down` counts as an error.** *Built* · decision
   [0004](decisions.md#0004-classify-dns-answers-strictly-and-verify-zones-with-rfc-5782-test-points).

   Held by `classify` in [`domain/observation.rs`](../crates/core/src/domain/observation.rs).
   Test: `domain::observation::tests::health_gate`.

5. **TXT records are fetched only after a positive A answer, and a failed TXT lookup never
   invalidates the listing.** *Built*.

   Held by [`engine/scan/lookup.rs`](../crates/core/src/engine/scan/lookup.rs) and
   `Observation::with_txt`. Test: `domain::observation::tests::txt_failure_never_invalidates_a_listing`.

6. **A lookup is abandoned after `dns.timeout_ms` × `dns.attempts`; only timeouts, SERVFAIL
   and transport errors are retried; truncated answers are repeated over TCP; cache
   lifetimes are capped (60 s positive, 30 s negative) so re-checks are real queries.**
   *Built*.

   Held by [`dns/config.rs`](../crates/blacklister/src/dns/config.rs) (`lookup_deadline`) and
   [`dns/resolver.rs`](../crates/blacklister/src/dns/resolver.rs). Tests:
   `dns::config::tests::defaults_and_deadline`,
   `dns::tests::silence_is_a_timeout_bounded_by_the_config`,
   `dns::tests::only_transient_failures_are_retried`,
   `dns::tests::truncated_answers_are_repeated_over_tcp`,
   `dns::tests::cache_lifetimes_are_capped`.

7. **Well-known public resolvers are rejected as `dns.resolvers` unless
   `dns.allow_public_resolvers` is set, and the shipped stack resolves through a private
   recursive resolver.** *Built* · decision
   [0009](decisions.md#0009-ship-a-private-recursive-resolver-unbound).

   Held by [`dns/public.rs`](../crates/blacklister/src/dns/public.rs),
   [`config/validate.rs`](../crates/blacklister/src/config/validate.rs),
   [`deploy/compose.yaml`](../deploy/compose.yaml) and
   [`deploy/unbound.conf`](../deploy/unbound.conf). Tests:
   `config::validate::tests::resolvers_default_to_port_53_and_reject_public_ones`,
   `config::tests::public_resolvers_can_be_allowed_explicitly`,
   `dns::public::tests::well_known_resolvers_are_detected`.

8. **A curated catalog of RBL zones with their return codes, severities and quirks is seeded
   idempotently at start; Spamhaus ZEN uses the DQS zone when `dns.spamhaus_dqs_key` is set;
   built-in zones can be disabled but not deleted.** *Built*.

   Held by [`domain/catalog.rs`](../crates/core/src/domain/catalog.rs) and
   [`wiring/bootstrap.rs`](../crates/blacklister/src/wiring/bootstrap.rs). Tests:
   `domain::catalog::tests::catalog_is_valid_and_has_unique_zones`,
   `domain::catalog::tests::a_dqs_key_selects_the_dqs_zone_without_the_key`, storage contract test
   `rbls_seed_is_idempotent`, `api::resources::rbls::tests::builtin_rbls_cannot_be_deleted`.

## RBL health

9. **Before every scan and every `scan.health_probe_interval_secs` (600 s by default), each
   enabled zone is probed with RFC 5782 test points: `127.0.0.2` must be listed,
   `127.0.0.1` must not be, and a random TEST-NET address must not be.** *Built* · decision
   [0004](decisions.md#0004-classify-dns-answers-strictly-and-verify-zones-with-rfc-5782-test-points).

   Held by [`domain/health.rs`](../crates/core/src/domain/health.rs) (`evaluate_health`) and
   [`engine/scan/prober.rs`](../crates/core/src/engine/scan/prober.rs). Tests: `domain::health::tests::healthy_zone_is_up`,
   `domain::health::tests::filtered_resolver_is_down`,
   `domain::health::tests::wildcarding_is_detected`,
   `engine::scan::tests::health_changes_are_probed_periodically_and_notified`.

10. **A wrong probe answer takes a zone down at once; probes without an answer are asked
    again within the round, and only two consecutive inconclusive rounds take the zone
    down.** *Built* · decision
    [0004](decisions.md#0004-classify-dns-answers-strictly-and-verify-zones-with-rfc-5782-test-points).

    Held by `next_health` in [`domain/health.rs`](../crates/core/src/domain/health.rs) and
    `PROBE_ATTEMPTS` in [`engine/scan/prober.rs`](../crates/core/src/engine/scan/prober.rs).
    Tests: `domain::health::tests::next_health_needs_two_inconclusive_rounds_but_one_definitive`,
    `domain::health::tests::missing_results_fail_inconclusively`,
    `engine::scan::tests::one_timed_out_probe_is_retried_and_keeps_the_rbl_in_the_scan`,
    `engine::scan::tests::persistent_probe_timeouts_take_two_rounds_to_mark_the_zone_down`.

11. **Health is gated per address family: a failing IPv6 test point does not stop IPv4
    lookups, and IPv6 test points are probed only when IPv6 addresses are in scope.**
    *Built*.

    Held by `FamilyHealth` in
    [`domain/health.rs`](../crates/core/src/domain/health.rs). Tests:
    `domain::health::tests::families_are_gated_by_their_own_probes`,
    `domain::health::tests::ipv6_test_points_are_checked`,
    `engine::scan::tests::ipv6_test_points_are_probed_only_with_ipv6_targets`.

12. **Known zone quirks are encoded so that a correctly answering zone is never reported as
    down or as an error: Spamhaus ZEN skips the TEST-NET wildcard probe (its PBL lists
    documentation space; the `127.0.0.1` negative probe is still sent), and DroneBL's
    testing-class answer `127.0.0.1` is accepted for its positive test point.**
    *Partly built*: see the DroneBL limitation below.

    Held by `health_overrides` in [`domain/catalog.rs`](../crates/core/src/domain/catalog.rs).
    Tests: `domain::health::tests::zen_policy_listings_of_documentation_space_keep_it_up`,
    `domain::health::tests::dronebl_quirk_test_point_answers_testing_class`,
    `domain::catalog::tests::quirks_are_encoded`.

13. **A zone that is not `up` is left out of the scan and all its checks count as errors;
    every health change except `unknown` to `up` emits an `rbl.health_changed` event that
    notifies, also during baseline scans; changing a zone's definition resets its health,
    other edits keep it.** *Built*.

    Held by [`engine/scan/prober.rs`](../crates/core/src/engine/scan/prober.rs) and
    [`engine/scan/runner.rs`](../crates/core/src/engine/scan/runner.rs). Tests:
    `engine::scan::tests::spamhaus_refusal_is_an_error_and_marks_zen_down`,
    `engine::scan::tests::health_changes_notify_during_baseline_scans`,
    `api::resources::rbls::tests::patch_updates_and_resets_health_only_for_definition_changes`,
    storage contract test `rbls_update_resets_health`.

## Listing state and damping

14. **Listing state is kept per (IP, RBL) as `unknown`, `listed` or `not_listed`; a lookup
    error never changes state and neither advances nor resets a pending change.** *Built* ·
    decision [0005](decisions.md#0005-track-state-per-ip-and-rbl-with-asymmetric-flap-damping).

    Held by `step` in [`domain/state.rs`](../crates/core/src/domain/state.rs). Tests:
    `domain::state::tests::errors_never_change_state`,
    `domain::state::tests::errors_neither_advance_nor_reset_a_pending_change`,
    `domain::state::tests::an_error_on_a_listed_pair_does_not_clear_or_keep_it_sticky`,
    `engine::scan::tests::errors_never_change_state`.

15. **Changes are damped asymmetrically: one observation confirms a listing and two
    consecutive clean observations confirm a clear by default, configurable per RBL; a
    pending change is re-checked after `scan.recheck_delay_secs` within the same scan,
    reset by a contradicting observation, and expires after two scan intervals.** *Built* ·
    decision [0005](decisions.md#0005-track-state-per-ip-and-rbl-with-asymmetric-flap-damping).

    Held by [`domain/state.rs`](../crates/core/src/domain/state.rs) and
    [`engine/scan/writer.rs`](../crates/core/src/engine/scan/writer.rs). Tests:
    `domain::state::tests::clearing_needs_two_consecutive_clean_observations`,
    `domain::state::tests::first_listing_honours_confirm_listed`,
    `domain::state::tests::contradicting_observation_resets_the_pending_change`,
    `domain::state::tests::pending_change_expires_after_twice_the_scan_interval`,
    `engine::scan::tests::fast_recheck_confirms_a_listing_within_the_scan`,
    `engine::scan::tests::expired_pending_change_needs_fresh_confirmation`.

16. **The first observation of a pair alerts if it is listed and is silent if it is clean;
    baseline scans (`notify = false`) record first-seen listings without notifying and need
    the `admin` scope.** *Built*.

    Held by [`domain/state.rs`](../crates/core/src/domain/state.rs),
    [`engine/scan/writer.rs`](../crates/core/src/engine/scan/writer.rs) and
    [`api/resources/scans.rs`](../crates/blacklister/src/api/resources/scans.rs). Tests:
    `domain::state::tests::first_listed_observation_transitions_and_is_an_event`,
    `domain::state::tests::first_clean_observation_transitions_without_confirmation_or_event`,
    `engine::scan::tests::first_seen_listing_alerts_in_a_normal_scan`,
    `engine::scan::tests::baseline_scan_records_first_seen_listings_silently`,
    `api::resources::scans::tests::baseline_scans_need_admin`.

17. **A pair that stays listed but whose codes or severity change emits a `listing.changed`
    event.** *Built*.

    Held by `listing_changed` in [`domain/state.rs`](../crates/core/src/domain/state.rs).
    Tests: `domain::state::tests::listing_change_detection`,
    `engine::scan::tests::worsening_listing_is_reported_as_changed_to_severity_filtered_channels`,
    storage contract test `events_listing_changed`.

18. **When one RBL would clear more than `scan.mass_clear_max_share_percent` of its listed
    addresses in one scan, the clears are held, the zone is probed again, and they are
    committed only if it is `up`; otherwise they count as errors.** *Built*.

    Held by [`domain/guard.rs`](../crates/core/src/domain/guard.rs) and
    [`engine/scan/guard.rs`](../crates/core/src/engine/scan/guard.rs). Tests:
    `domain::guard::tests::decision_table`,
    `engine::scan::tests::nxdomain_storm_is_held_by_the_mass_clear_guard`,
    `engine::scan::tests::genuine_mass_clear_is_committed_after_a_healthy_reprobe`.

19. **An RBL is skipped for the rest of a scan once more than
    `scan.circuit_breaker_max_error_percent` of its last 50 lookups failed; skipped checks
    count as errors.** *Built*.

    Held by [`engine/scan/limits.rs`](../crates/core/src/engine/scan/limits.rs). Tests:
    `engine::scan::limits::tests::breaker_opens_once_above_the_threshold_over_a_full_window`,
    `engine::scan::tests::circuit_breaker_skips_a_failing_rbl`.

## Scanning and scheduling

20. **Targets are IPv4 and IPv6 addresses and CIDR ranges, stored canonically; a scan
    coalesces them into disjoint ranges so that every address is checked once per RBL.**
    *Built*.

    Held by [`domain/cidr.rs`](../crates/core/src/domain/cidr.rs) and
    [`domain/ranges.rs`](../crates/core/src/domain/ranges.rs). Tests:
    `domain::ranges::tests::coalesced_set_equals_the_naive_union`,
    `engine::scan::tests::overlapping_cidrs_are_checked_once`,
    `api::resources::targets::tests::single_addresses_and_mapped_addresses_are_canonical`.

21. **A target may be no larger than `scan.min_ipv4_prefix_len` (/20) or
    `scan.min_ipv6_prefix_len` (/120), and a scan whose targets cover more than
    `scan.max_addresses` distinct addresses fails with a `scan.failed` alert that says how to
    fix it.** *Built*.

    Held by [`domain/cidr.rs`](../crates/core/src/domain/cidr.rs) and
    [`engine/scan/runner.rs`](../crates/core/src/engine/scan/runner.rs). Tests:
    `domain::cidr::tests::size_caps_apply_per_family`,
    `api::resources::targets::tests::size_caps_and_syntax_are_validated`,
    `engine::scan::tests::too_many_addresses_fail_the_scan_with_an_actionable_message`.

22. **Scheduled scans follow `scan.cron` in `scan.timezone`, daylight saving included; a scan
    runs when a replica first becomes leader (`scan.startup_scan`), or else a catch-up scan
    runs once when a scheduled time was missed (`scan.catch_up`).** *Built*.

    Held by [`engine/schedule.rs`](../crates/core/src/engine/schedule.rs) and
    [`engine/scan/scheduler.rs`](../crates/core/src/engine/scan/scheduler.rs). Tests:
    `engine::schedule::tests::time_zone_and_dst_are_respected`,
    `engine::scan::tests::scheduled_scan_fires_at_the_cron_time`,
    `engine::scan::tests::startup_scan_runs_when_leadership_is_first_acquired`,
    `engine::scan::tests::catch_up_scan_runs_after_downtime`,
    `engine::scan::tests::no_second_catch_up_once_the_missed_scan_ran`.

23. **Scans never overlap: a trigger during a scan is refused, a schedule tick that arrives
    during a scan runs once that scan ends, and an automatic scan that fails to start is
    retried with backoff.** *Built*.

    Held by [`engine/scan/scheduler.rs`](../crates/core/src/engine/scan/scheduler.rs) and
    the single-running-run rule of both storage backends. Tests:
    `engine::scan::tests::scans_never_overlap`,
    `engine::scan::tests::a_tick_missed_by_a_long_scan_runs_when_the_scan_ends`,
    `engine::scan::tests::a_failed_scheduled_start_is_retried_soon`,
    `api::resources::scans::tests::a_second_trigger_conflicts_and_cancel_is_accepted`,
    `concurrent_scan_starts_allow_one_running_run` in
    [`postgres/tests/storage/concurrency.rs`](../crates/storage/postgres/tests/storage/concurrency.rs).

24. **Scheduled lookups are bounded by `scan.max_concurrency` in flight overall and by each
    RBL's `max_qps` and `max_concurrency`.** *Built*.

    Held by [`engine/scan/runner.rs`](../crates/core/src/engine/scan/runner.rs) and
    [`engine/scan/limits.rs`](../crates/core/src/engine/scan/limits.rs). Tests:
    `engine::scan::limits::tests::rate_limiter_spaces_slots_evenly`,
    `engine::scan::tests::scan_lookups_never_exceed_the_global_concurrency`,
    `engine::scan::tests::scan_lookups_never_exceed_the_concurrency_of_their_rbl`,
    `engine::scan::tests::scan_lookups_are_spaced_by_the_rate_of_their_rbl`.

25. **Every run ends in exactly one finalization (completed, failed, cancelled or
    interrupted): a transient finalization failure is retried, a run whose finalization gave
    up is recovered at the next start, a panicking scan is finalized as failed and alerted,
    and these faults are counted in `blacklister_scan_faults_total`; a cancelled scan
    commits what it saw.** *Built* · decision
    [0006](decisions.md#0006-deliver-notifications-through-a-transactional-outbox-with-scan-finalization-digests).

    Held by [`engine/scan/finalize.rs`](../crates/core/src/engine/scan/finalize.rs),
    `supervise_scan` in [`engine/scan/runner.rs`](../crates/core/src/engine/scan/runner.rs) and
    [`engine/scan/metrics.rs`](../crates/core/src/engine/scan/metrics.rs). Tests:
    `engine::scan::tests::a_transient_finalization_failure_is_retried`,
    `engine::scan::tests::a_run_whose_finalization_kept_failing_is_recovered_by_the_next_start`,
    `engine::scan::tests::a_panicking_scan_is_finalized_as_failed_and_alerted`,
    `engine::scan::tests::a_failed_scan_records_and_notifies_the_failure`,
    `engine::scan::tests::cancelling_mid_scan_commits_what_was_seen_and_finalizes_with_a_digest`.

26. **On-demand checks of up to 20 addresses run on every replica with any scope, under their
    own concurrency and rate budget, never change stored state, and answer `503` with
    `Retry-After` when the budget is saturated.** *Built*.

    Held by [`engine/scan/ondemand.rs`](../crates/core/src/engine/scan/ondemand.rs) and
    [`api/resources/checks.rs`](../crates/blacklister/src/api/resources/checks.rs). Tests:
    `engine::scan::tests::check_now_never_mutates_state`,
    `engine::scan::tests::check_now_uses_its_own_budget_and_reports_saturation`,
    `api::resources::checks::tests::saturation_is_503_with_retry_after`,
    `api::resources::checks::tests::batches_are_validated`.

27. **Scan progress streams live over Server-Sent Events: progress at most twice a second,
    transitions never dropped, and the stream ends on completion or when shutdown begins.**
    *Built*.

    Held by [`api/resources/scans.rs`](../crates/blacklister/src/api/resources/scans.rs) and
    [`engine/scan/writer.rs`](../crates/core/src/engine/scan/writer.rs). Tests:
    `api::resources::scans::tests::progress_is_throttled_but_nothing_else_is_dropped`,
    `api::resources::scans::tests::a_live_stream_ends_with_completed`,
    `api::resources::scans::tests::a_live_stream_ends_when_shutdown_begins`,
    `engine::scan::tests::subscribe_streams_transitions_progress_and_completion`.

## Notifications and delivery

28. **Listing state, events and per-event outbox rows for every channel whose filter (event
    type, severity, labels) matches are committed in one transaction.** *Built* · decision
    [0006](decisions.md#0006-deliver-notifications-through-a-transactional-outbox-with-scan-finalization-digests).

    Held by `ScanRepo::apply_batch` in [`storage/repos.rs`](../crates/core/src/storage/repos.rs)
    and its backends. Tests: storage contract test `batch_notification_rules`,
    `domain::event::tests::filter_by_type_severity_and_labels`.

29. **Digest channels receive one digest per scan, built at finalization from that scan's
    committed events; no digest is sent mid-scan or for a scan without events, and a crash
    after a committed batch still produces the digest.** *Built* · decision
    [0006](decisions.md#0006-deliver-notifications-through-a-transactional-outbox-with-scan-finalization-digests).

    Held by [`engine/scan/finalize.rs`](../crates/core/src/engine/scan/finalize.rs) and
    `ScanDigest` in [`domain/event.rs`](../crates/core/src/domain/event.rs). Tests:
    `domain::event::tests::digest_groups_events_and_skips_empty_scans`,
    `engine::scan::tests::crash_after_a_committed_batch_still_produces_the_digest`,
    `engine::scan::tests::listing_changes_are_part_of_the_digest`.

30. **Delivery is at least once: retryable failures back off with full jitter, capped at
    `notify.max_backoff_secs` (6 h) and honouring `Retry-After`; permanent failures and
    rows that reach `notify.max_attempts` (12) go dead, and a dead row can be retried or
    discarded through the API.** *Built*.

    Held by [`domain/backoff.rs`](../crates/core/src/domain/backoff.rs) and
    [`engine/background/outbox.rs`](../crates/core/src/engine/background/outbox.rs). Tests:
    `domain::backoff::tests::window_doubles_until_the_cap`,
    `domain::backoff::tests::retry_decision_honours_budget_and_retry_after`,
    `engine::background::tests::retries_with_backoff_and_honours_retry_after`,
    `engine::background::tests::goes_dead_after_max_attempts_and_revive_redelivers`,
    `engine::background::tests::permanent_failures_go_dead_at_once`,
    `api::resources::notifications::tests::retry_revives_dead_notifications_only`,
    `api::resources::notifications::tests::discard_deletes_dead_notifications_only`,
    storage contract test `outbox_discard_dead`.

31. **Every outbox claim carries a claim token (`claim_seq`); a result recorded under a claim
    that is no longer current writes nothing (`MarkOutcome::Stale`) and is counted in
    `blacklister_outbox_stale_results_total`; an expired claim of a crashed dispatcher is
    reclaimed, and concurrent claims never return the same row.** *Built*.

    Held by [`storage/types.rs`](../crates/core/src/storage/types.rs),
    [`sqlite/src/outbox.rs`](../crates/storage/sqlite/src/outbox.rs),
    [`postgres/src/outbox.rs`](../crates/storage/postgres/src/outbox.rs) and
    [`engine/background/outbox.rs`](../crates/core/src/engine/background/outbox.rs). Tests:
    storage contract tests `outbox_stale_claim_cannot_overwrite`,
    `outbox_mark_requires_current_claim` and `outbox_expired_lock_reclaimed`,
    `engine::background::tests::a_late_result_does_not_overwrite_a_newer_claim`,
    `engine::background::tests::an_expired_claim_of_a_crashed_dispatcher_is_reclaimed`,
    `concurrent_claims_never_return_the_same_row` in
    [`sqlite/tests/sqlite.rs`](../crates/storage/sqlite/tests/sqlite.rs) and
    [`postgres/tests/storage/concurrency.rs`](../crates/storage/postgres/tests/storage/concurrency.rs).

32. **Notifications of a disabled channel are paused, not killed: they are not claimed, keep
    their attempts, resume when the channel is enabled again, and are counted in
    `blacklister_outbox_paused`.** *Built*.

    Held by `claim_notifications` in both backends and
    [`engine/background/outbox.rs`](../crates/core/src/engine/background/outbox.rs). Tests:
    `engine::background::tests::disabled_channels_keep_their_notifications_until_re_enabled`,
    `engine::background::tests::a_channel_disabled_after_the_claim_gets_its_row_back`,
    storage contract test `outbox_claim_skips_disabled_channels`,
    `api::resources::channels::tests::enabling_a_channel_wakes_the_outbox`,
    `api::resources::stats::tests::notifications_of_disabled_channels_are_paused`.

33. **When the dispatcher's leader session ends (shutdown or lost lease), in-flight sends are
    aborted and their claims released within the outbox shutdown budget (5 s).** *Built*.

    Held by [`engine/background/outbox.rs`](../crates/core/src/engine/background/outbox.rs).
    Tests: `engine::background::tests::shutdown_aborts_in_flight_sends_and_releases_claims`,
    `engine::background::tests::losing_leadership_releases_claims_and_pauses_dispatch`.

## Channels (email, Slack, webhook)

34. **Email channels send one `multipart/alternative` message (text and HTML) through the
    configured SMTP relay; a 2xx reply is delivered, a 4xx reply, connection failure or
    timeout is retryable, and a 5xx reply is permanent. While no SMTP relay is configured,
    email notifications wait like those of a disabled channel (not claimed, counted as
    paused) instead of failing.** *Built, switched off*: `notify.email.enabled` is `false` by
    default and in [`deploy/config.example.toml`](../deploy/config.example.toml).

    Held by [`notify/email.rs`](../crates/blacklister/src/notify/email.rs) and `PausedKinds`
    in [`storage/types.rs`](../crates/core/src/storage/types.rs). Tests:
    storage contract test `outbox_claim_skips_paused_kinds`,
    `config::tests::engine_config_follows_the_settings`,
    `notify::email::tests::delivers_multipart_text_and_html`,
    `notify::email::tests::transient_replies_are_retryable`,
    `notify::email::tests::permanent_replies_are_permanent`,
    `notify::email::tests::connection_failures_are_retryable`.

35. **Slack channels post Block Kit messages to an incoming webhook URL that is treated as a
    secret; `429` and `5xx` are retryable, other `4xx` are permanent.** *Built*.

    Held by [`notify/slack.rs`](../crates/blacklister/src/notify/slack.rs). Tests:
    `notify::slack::tests::posts_block_kit_json`, `notify::slack::tests::status_mapping`,
    `notify::templates::tests::slack_digests_list_every_rbl_within_block_limits`.

36. **Generic webhooks follow Standard Webhooks: `webhook-id` is stable across retries, every
    attempt carries a fresh `webhook-timestamp` and signature, and several signing secrets
    may be configured for rotation.** *Built* · decision
    [0008](decisions.md#0008-sign-generic-webhooks-according-to-standard-webhooks).

    Held by [`notify/webhook.rs`](../crates/blacklister/src/notify/webhook.rs). Tests:
    `notify::webhook::tests::signature_matches_the_reference_implementation`,
    `notify::webhook::tests::retries_are_resigned_with_a_fresh_timestamp_and_verify`,
    `notify::webhook::tests::secrets_parse_rotation_lists_and_reject_garbage`,
    `wiring::tests::end_to_end::a_scan_triggered_through_the_api_delivers_a_signed_webhook`.

37. **Every value a message template prints is escaped for its output context (HTML, Slack
    JSON, plain text), and rendering is bounded by fuel and a recursion limit.** *Built*.

    Held by [`notify/templates.rs`](../crates/blacklister/src/notify/templates.rs). Tests:
    `notify::templates::tests::untrusted_txt_is_escaped_in_every_context`,
    `notify::templates::tests::runaway_templates_run_out_of_fuel_or_recursion`.

## HTTP API

38. **The REST API lives under `/api/v1`, is described by an OpenAPI 3.1 document built from
    the same route registrations, and paginates lists with opaque cursors and `Link`
    headers.** *Built* · decision [0011](decisions.md#0011-the-http-api-is-generic-over-deps).

    Held by [`api/openapi.rs`](../crates/blacklister/src/api/openapi.rs),
    [`api/pagination.rs`](../crates/blacklister/src/api/pagination.rs) and
    [`storage/page.rs`](../crates/core/src/storage/page.rs). Tests:
    `api::tests::openapi::document_snapshot`,
    `api::tests::openapi::every_documented_operation_is_routed`,
    `api::tests::openapi::authenticated_operations_document_security_and_shared_errors`,
    `api::pagination::tests::next_links_keep_filters_and_replace_the_cursor`,
    `storage::page::tests::cursors_are_opaque_and_validated`.

39. **Every error is an RFC 9457 `application/problem+json` document with a stable `type`;
    validation errors point at the offending fields; internal errors and panics reveal no
    details.** *Built*.

    Held by [`api/error.rs`](../crates/blacklister/src/api/error.rs). Tests:
    `api::error::tests::problem_types_are_unique_and_stable`,
    `api::error::tests::internal_errors_do_not_leak`,
    `api::tests::problems::validation_failed_with_pointers`,
    `api::tests::problems::storage_failure_is_a_500_without_details`,
    `api::tests::stack::panics_become_500_problems_without_the_message`.

40. **Requests time out after `server.request_timeout_secs` (SSE streams excepted); bodies are
    limited to `server.body_limit_bytes` (1 MiB), the target import to
    `server.import_body_limit_bytes` (10 MiB); an import validates every entry before
    writing and only adds.** *Built*.

    Held by [`api/middleware.rs`](../crates/blacklister/src/api/middleware.rs) and
    [`api/resources/targets.rs`](../crates/blacklister/src/api/resources/targets.rs). Tests:
    `api::tests::problems::body_too_large`, `api::tests::stack::bare_timeouts_become_problems`,
    `api::resources::targets::tests::import_accepts_bodies_above_the_default_limit`,
    `api::resources::targets::tests::import_validates_everything_before_writing`, storage
    contract test `targets_import_is_merge_only`.

41. **Every response carries the security header set (`nosniff`, `DENY` framing, no
    referrer, a deny-all CSP, HSTS, same-origin COOP and CORP); `/docs` loads Scalar from an
    exact version with a Subresource Integrity hash under a CSP that allows only that script
    and no inline script, with Scalar's hosted proxy, telemetry, AI agent and hosted-client
    link turned off.** *Built*.

    Held by `security_headers` and the Scalar page in
    [`api/middleware.rs`](../crates/blacklister/src/api/middleware.rs). Tests:
    `api::tests::stack::security_headers_are_set`,
    `api::tests::stack::openapi_and_docs_are_served`.

## Authentication, authorization and rate limiting

42. **API keys have the form `blk_<key_id>_<secret>_<crc32>`; only an HMAC-SHA256 of the
    secret under a versioned pepper is stored; verification is constant time, unknown key
    ids cost the same work, and the checksum rejects typos without a database lookup; keys
    hashed under an older pepper keep working while it is configured; the API (`pepper_id`)
    and `keys list` show which pepper each key was hashed with.** *Built*.

    Held by [`crypto/apikey.rs`](../crates/blacklister/src/crypto/apikey.rs) and
    [`crypto/keyring.rs`](../crates/blacklister/src/crypto/keyring.rs). Tests:
    `crypto::apikey::tests::generated_tokens_have_the_documented_shape`,
    `crypto::apikey::tests::hash_matches_a_known_vector`,
    `crypto::apikey::tests::typos_fail_the_checksum`,
    `api::tests::auth::typos_are_rejected_without_a_database_lookup`,
    `api::tests::auth::keys_hashed_with_an_older_pepper_still_work`,
    `api::resources::keys::tests::keys_show_the_pepper_they_were_hashed_with`,
    `cli::keys::tests::create_stores_only_the_hash_and_prints_the_token_once`.

43. **Credentials are accepted only from `Authorization: Bearer`; a request without them gets
    `401` with a challenge.** *Built*.

    Held by [`api/auth.rs`](../crates/blacklister/src/api/auth.rs). Tests:
    `api::tests::auth::only_bearer_tokens_authenticate`,
    `api::auth::tests::credentials_are_taken_from_the_bearer_header`,
    `api::tests::auth::missing_credentials_are_401_with_a_challenge`.

44. **Keys carry scopes (`read`, `write`, `admin`, and `checks:run` for on-demand checks only),
    optional expiry and revocation; managing keys, channels and RBLs, reading the audit log
    and starting baseline scans need `admin`; the first admin key is created only through
    the CLI.** *Built*.

    Held by [`api/auth.rs`](../crates/blacklister/src/api/auth.rs) and the handlers in
    [`api/resources`](../crates/blacklister/src/api/resources/mod.rs). Tests:
    `api::auth::tests::scopes_imply_each_other`, `api::tests::auth::scopes_are_enforced`,
    `api::tests::auth::revoked_and_expired_keys_are_rejected`,
    `api::resources::keys::tests::requires_admin`,
    `api::resources::channels::tests::mutations_require_admin`,
    `api::resources::rbls::tests::mutations_require_admin`,
    `api::resources::audit::tests::rejects_inverted_range_and_non_admins`,
    `cli::keys::tests::create_stores_only_the_hash_and_prints_the_token_once`.

45. **Every mutation through the API (targets, RBLs, channels, keys, scan triggers and
    cancels, notification retries) is written to the audit log with the acting key.**
    *Built*.

    Held by `audit` in [`api/resources/mod.rs`](../crates/blacklister/src/api/resources/mod.rs).
    Tests: `api::resources::targets::tests::create_get_and_audit`,
    `api::resources::rbls::tests::create_get_and_audit`,
    `api::resources::scans::tests::an_admin_baseline_is_audited_as_such`,
    `api::resources::audit::tests::lists_newest_first_with_filters`.

46. **Every API request is charged to a per-client bucket before authentication and, once
    authenticated, to a per-key bucket that follows the key across addresses; responses
    carry the IETF `RateLimit` and `RateLimit-Policy` headers; health endpoints are not
    limited. Limits are per replica.** *Built*.

    Held by [`api/ratelimit.rs`](../crates/blacklister/src/api/ratelimit.rs). Tests:
    `api::tests::ratelimit::the_per_ip_bucket_limits_before_authentication`,
    `api::tests::ratelimit::the_per_key_bucket_follows_the_key_across_addresses`,
    `api::tests::ratelimit::successful_responses_carry_ietf_headers`,
    `api::tests::ratelimit::health_probes_are_not_rate_limited`.

47. **IPv6 clients are counted per `security.rate_limit_ipv6_prefix_len` prefix (`/64` by
    default), and each bucket family tracks at most `security.rate_limit_max_tracked_clients`
    clients, beyond which new clients share one overflow bucket.** *Built*.

    Held by [`api/ratelimit.rs`](../crates/blacklister/src/api/ratelimit.rs). Tests:
    `api::ratelimit::tests::ipv6_clients_are_counted_per_prefix`,
    `api::ratelimit::tests::bucket_families_have_a_size_bound`,
    `api::tests::ratelimit::ipv6_clients_share_the_bucket_of_their_64`.

48. **Failed authentications are charged to a stricter bucket: per client and key id for
    well-formed `blk_` tokens, so a valid key still works from an address shared with a
    failing client, and per client for malformed credentials; a client in the penalty box
    gets `429` without its credentials being checked.** *Built*.

    Held by [`api/auth.rs`](../crates/blacklister/src/api/auth.rs) and
    [`api/ratelimit.rs`](../crates/blacklister/src/api/ratelimit.rs). Tests:
    `api::ratelimit::tests::auth_failures_lead_to_the_penalty_box`,
    `api::tests::ratelimit::bad_keys_get_429_after_the_failure_threshold`,
    `api::tests::ratelimit::wrong_secrets_for_a_key_id_box_only_that_key_id_from_that_client`,
    `api::tests::ratelimit::successful_authentication_does_not_drain_the_failure_budget`.

49. **The client address is the socket peer unless the peer is in `security.trusted_proxies`;
    then only the header named by `security.client_ip_header` is read (`x-forwarded-for`,
    `forwarded` or `x-real-ip`), list headers are walked right to left skipping trusted hops,
    and IPv4-mapped addresses are normalized.** *Built*.

    Held by [`api/client_ip.rs`](../crates/blacklister/src/api/client_ip.rs). Tests:
    `api::client_ip::tests::forwarding_headers_are_ignored_without_trusted_proxies`,
    `api::client_ip::tests::only_the_configured_header_is_read`,
    `api::client_ip::tests::x_forwarded_for_is_walked_right_to_left`,
    `api::tests::ratelimit::a_client_supplied_forwarded_header_does_not_escape_the_bucket`,
    `config::tests::the_client_ip_header_is_one_of_three`.

## Network safety

50. **Outbound notification requests use `https` only, never follow redirects and ignore proxy
    settings from the environment.** *Partly built*: plain `http` is accepted for hosts on
    the internal allow list (see the limitation below).

    Held by `check_url` and the client in
    [`notify/http.rs`](../crates/blacklister/src/notify/http.rs). Tests:
    `notify::http::tests::https_only_unless_allowlisted`,
    `notify::http::tests::redirects_are_not_followed`,
    `notify::slack::tests::plain_http_to_public_hosts_is_refused_without_leaking_the_url`.

51. **Outbound host names resolve only through the configured `[dns]` resolvers (never the
    hosts file); an answer with any non-global address is rejected, the connection is pinned
    to the checked addresses, IP literals are checked before connecting, and internal
    receivers are reachable only through `notify.allowed_internal_hosts`.** *Built*.

    Held by [`notify/http.rs`](../crates/blacklister/src/notify/http.rs),
    [`domain/addr.rs`](../crates/core/src/domain/addr.rs) and
    [`wiring/deps.rs`](../crates/blacklister/src/wiring/deps.rs). Tests:
    `notify::http::tests::host_names_resolve_through_the_configured_resolvers_only`,
    `notify::http::tests::names_resolving_to_internal_addresses_are_rejected`,
    `notify::http::tests::ip_literals_are_checked_before_connecting`,
    `notify::http::tests::allowlist_permits_internal_receivers`,
    `domain::addr::tests::classifies_every_special_range`,
    `domain::addr::tests::ipv4_mapped_addresses_are_unmapped_before_classification`.

52. **Targets and on-demand checks in private, loopback or otherwise reserved ranges are
    rejected unless `security.allow_private_targets` is set, so internal addresses are not
    sent to public RBLs.** *Built*.

    Held by [`domain/cidr.rs`](../crates/core/src/domain/cidr.rs) and
    [`domain/addr.rs`](../crates/core/src/domain/addr.rs). Tests:
    `domain::cidr::tests::target_guard_rejects_non_global_blocks`,
    `api::resources::targets::tests::the_target_guard_rejects_non_global_space`,
    `api::resources::targets::tests::private_targets_can_be_allowed_by_configuration`,
    `api::resources::checks::tests::private_addresses_pass_when_allowed`.

## Secrets and cryptography

53. **Channel secrets are stored only as AES-256-GCM envelopes `v1:<key_id>:<nonce>:<ct>` with
    the channel id as associated data, under a keyring whose older keys stay readable;
    `blacklister secrets rotate` re-encrypts every secret under
    `security.active_encryption_key` and reports what it could not.** *Built*.

    Held by [`crypto/envelope.rs`](../crates/blacklister/src/crypto/envelope.rs) and
    [`crypto/keyring.rs`](../crates/blacklister/src/crypto/keyring.rs). Tests:
    `crypto::envelope::tests::round_trip`, `crypto::envelope::tests::nonces_are_fresh`,
    `crypto::envelope::tests::tampering_is_detected`,
    `crypto::envelope::tests::another_channel_cannot_open_the_secret`,
    `crypto::keyring::tests::rotation_reencrypts_every_old_secret_and_reports_the_rest`.

54. **The API never returns a plaintext secret: secrets are masked as `***`, a PATCH cannot
    silently clear one, and generic webhook URLs are shown with user info and query
    redacted, in responses and in the audit log.** *Built*.

    Held by [`api/secrets.rs`](../crates/blacklister/src/api/secrets.rs) and `redact_url` in
    [`api/resources/channels.rs`](../crates/blacklister/src/api/resources/channels.rs). Tests:
    `api::resources::channels::tests::webhook_secrets_are_sealed_and_masked`,
    `api::resources::channels::tests::slack_urls_are_secrets`,
    `api::resources::channels::tests::webhook_urls_are_redacted_for_display`,
    `api::resources::channels::tests::webhook_url_credentials_never_leave_the_store`,
    `api::resources::channels::tests::patch_keeps_reseals_and_refuses_to_clear_secrets`.

55. **Every secret setting has a `*_file` variant and setting both is an error; secrets and
    key material are redacted from `Debug` output and logs; peppers must be at least 32
    bytes, encryption keys exactly 32 bytes, and the active key id must exist.** *Built*.

    Held by [`config/secret.rs`](../crates/blacklister/src/config/secret.rs) and
    [`crypto/keyring.rs`](../crates/blacklister/src/crypto/keyring.rs). Tests:
    `config::tests::secrets_are_read_from_files`,
    `config::tests::a_secret_and_its_file_variant_conflict`,
    `config::secret::tests::debug_is_redacted`,
    `crypto::keyring::tests::debug_never_prints_key_material`,
    `crypto::keyring::tests::key_material_is_checked`,
    `crypto::keyring::tests::keyring_requires_its_active_key`.

76. **The Spamhaus DQS key never appears in a zone name: the DQS zone is stored as
    `zen.dq.spamhaus.net`, the DNS adapter inserts the key into each query on the wire and
    redacts it from resolver errors, a zone with the key written into it is rejected, and a
    DQS lookup without a configured key fails instead of being sent.** *Built*.

    Held by [`domain/zone.rs`](../crates/core/src/domain/zone.rs) and
    [`dns/resolver.rs`](../crates/blacklister/src/dns/resolver.rs). Tests:
    `domain::zone::tests::dqs_zones_are_written_without_the_key`,
    `dns::tests::the_dqs_key_is_added_on_the_wire_only`,
    `dns::resolver::tests::the_dqs_key_is_redacted_from_errors`.

## Storage and migrations

56. **SQLite and Postgres are both supported behind the same repository traits, chosen once
    at boot from the database URL scheme, and both pass the same storage contract suite;
    each backend's queries are checked at compile time against its own committed offline
    metadata.** *Built* · decisions
    [0002](decisions.md#0002-support-sqlite-and-postgres-through-storage-traits-and-one-crate-per-backend),
    [0003](decisions.md#0003-ports-use-native-async-fn-in-traits-with-enum-dispatch-at-the-binary-boundary).

    Held by [`storage/repos.rs`](../crates/core/src/storage/repos.rs),
    [`wiring/store.rs`](../crates/blacklister/src/wiring/store.rs),
    [`testkit/contract`](../crates/core/src/testkit/contract/mod.rs) and
    [`scripts/sqlx-prepare.sh`](../scripts/sqlx-prepare.sh), run in
    [CI](../.github/workflows/ci.yml). Tests:
    `wiring::store::tests::sqlite_urls_open_the_sqlite_backend`,
    `wiring::store::tests::postgres_urls_open_the_postgres_backend`, the suite in
    [`sqlite/tests/contract.rs`](../crates/storage/sqlite/tests/contract.rs) and
    [`postgres/tests/storage/main.rs`](../crates/storage/postgres/tests/storage/main.rs).

57. **Migrations run on start unless disabled, are idempotent and are serialized across
    replicas; on SQLite a consistent `VACUUM INTO` copy is written once before pending
    migrations are applied, and `blacklister db backup` writes one while serving.** *Built*.

    Held by [`sqlite/src/maintenance.rs`](../crates/storage/sqlite/src/maintenance.rs),
    [`postgres/src/maintenance.rs`](../crates/storage/postgres/src/maintenance.rs) and
    [`wiring/bootstrap.rs`](../crates/blacklister/src/wiring/bootstrap.rs). Tests:
    `migrations_are_idempotent` and `backup_is_a_consistent_copy` in
    [`sqlite/tests/sqlite.rs`](../crates/storage/sqlite/tests/sqlite.rs),
    `concurrent_migrations_are_serialized` in
    [`postgres/tests/storage/concurrency.rs`](../crates/storage/postgres/tests/storage/concurrency.rs),
    `maintenance::tests::pending_migrations_are_applied_after_a_backup` (SQLite crate),
    `wiring::store::tests::backup_copies_the_database_once`.

78. **On SQLite, after a migration that took a new pre-migration backup, only the newest
    `database.keep_migration_backups` (3; 0 keeps all) files named exactly
    `blacklister-pre-migration-YYYYMMDDTHHMMSSZ.db` next to the database are kept; files
    written by `blacklister db backup` and every other file are never deleted, and a failed
    pruning does not fail the migration.** *Built*.

    Held by `prune_migration_backups` in
    [`sqlite/src/maintenance.rs`](../crates/storage/sqlite/src/maintenance.rs) and
    [`wiring/store.rs`](../crates/blacklister/src/wiring/store.rs). Tests:
    `maintenance::tests::only_exact_backup_names_match` and
    `maintenance::tests::pruning_keeps_the_newest_backups_and_nothing_else` (SQLite crate).

58. **The leader's janitor applies the `[retention]` periods hourly, deletes dead
    notifications `retention.dead_notifications_days` (30) after their last attempt, and
    prunes listing rows whose address no enabled target covers; it runs only while its
    replica leads.** *Built*.

    Held by [`engine/background/janitor.rs`](../crates/core/src/engine/background/janitor.rs)
    and `MaintenanceRepo::apply_retention`. Tests:
    `engine::background::tests::janitor_deletes_expired_rows_only_while_leader`,
    `engine::background::tests::janitor_drops_dead_notifications_after_their_retention`, storage
    contract tests `retention_events_probes_audit`, `retention_notifications` and
    `retention_orphaned_states`.

## Multi-replica operation

59. **At most one replica leads, through a database lease renewed every 10 s with a 30 s
    expiry; only the leader runs the scheduler, state writer, outbox dispatcher and janitor;
    a leader whose renewals keep failing steps down before the lease can expire; every
    replica serves the API.** *Built* · decision
    [0007](decisions.md#0007-elect-a-leader-with-a-database-lease-and-fence-its-writes).

    Held by [`engine/background/lease.rs`](../crates/core/src/engine/background/lease.rs) and
    [`postgres/src/lease.rs`](../crates/storage/postgres/src/lease.rs). Tests:
    `engine::background::tests::two_replicas_elect_exactly_one_leader`,
    `engine::background::tests::follower_takes_over_after_the_leader_crashes`,
    `engine::background::tests::persistent_renewal_failure_steps_down_before_expiry`,
    `engine::background::tests::a_transient_renewal_failure_keeps_leadership`,
    `engine::background::lease::tests::derived_timings`,
    `concurrent_lease_acquisition_yields_exactly_one_leader` in
    [`postgres/tests/storage/concurrency.rs`](../crates/storage/postgres/tests/storage/concurrency.rs).

60. **Every leader write carries the lease epoch and is rejected when the epoch is stale; a
    fenced writer or dispatcher stops at once.** *Built* · decision
    [0007](decisions.md#0007-elect-a-leader-with-a-database-lease-and-fence-its-writes).

    Held by both storage backends and
    [`engine/background/outbox.rs`](../crates/core/src/engine/background/outbox.rs). Tests:
    storage contract tests `fencing_stale_epoch_scan_writes` and `fencing_stale_epoch_outbox`,
    `writes_of_a_deposed_leader_are_fenced` and
    `takeover_waits_for_an_in_flight_fenced_transaction` in
    [`postgres/tests/storage/concurrency.rs`](../crates/storage/postgres/tests/storage/concurrency.rs),
    `engine::background::tests::a_fenced_claim_sends_nothing`,
    `engine::background::tests::a_fenced_dispatcher_stops_after_a_takeover`.

61. **A new leader finalizes every orphaned `running` scan as `interrupted`, with its
    digests, before it starts scanning.** *Built* · decision
    [0007](decisions.md#0007-elect-a-leader-with-a-database-lease-and-fence-its-writes).

    Held by [`engine/scan/finalize.rs`](../crates/core/src/engine/scan/finalize.rs) and
    [`engine/scan/scheduler.rs`](../crates/core/src/engine/scan/scheduler.rs). Tests:
    `engine::scan::tests::losing_leadership_stops_scanning_and_the_next_leader_recovers_the_run`,
    storage contract test `scans_new_leader_finalizes_old_run`.

62. **A follower answers scan triggers and cancels with `503` `not-leader` and
    `Retry-After: 10`, and a live stream of a run on another replica with `409`.** *Built*.

    Held by [`api/error.rs`](../crates/blacklister/src/api/error.rs)
    (`NOT_LEADER_RETRY_AFTER`) and
    [`api/resources/scans.rs`](../crates/blacklister/src/api/resources/scans.rs). Tests:
    `api::error::tests::not_leader_tells_when_to_retry`,
    `engine::scan::tests::a_follower_rejects_scans_and_reports_no_leadership`.

## Configuration

63. **Configuration comes from a TOML file and `BLACKLISTER_*` environment variables (nested
    with `__`, environment first); every key has a default except the keyrings; unknown keys
    are rejected in every section and all problems are reported at once, also by
    `blacklister config check`; the shipped example is valid.** *Built*.

    Held by [`config/load.rs`](../crates/blacklister/src/config/load.rs) and
    [`config/raw.rs`](../crates/blacklister/src/config/raw.rs). Tests:
    `config::tests::environment_overrides_the_file`,
    `config::tests::defaults_apply_to_a_file_with_only_keyrings`,
    `config::tests::unknown_keys_are_rejected_in_every_section_at_once`,
    `config::tests::every_validation_problem_is_reported`,
    `config::tests::the_example_configuration_is_valid`.

64. **`server.shutdown_timeout_secs` is rejected when it is shorter than the HTTP drain (5 s)
    plus one DNS lookup deadline plus the state writer (10 s) plus the outbox dispatcher
    (5 s).** *Built*.

    Held by `check_shutdown_budget` in
    [`config/load.rs`](../crates/blacklister/src/config/load.rs). Test:
    `config::tests::the_shutdown_timeout_covers_every_shutdown_phase`.

## Operations

65. **`/livez` answers without touching the database; `/readyz` answers `200` only while the
    database answers, the shared leader lease is fresh and the process is not shutting
    down, and `503` from the moment graceful shutdown begins.** *Built*.

    Held by [`api/ops.rs`](../crates/blacklister/src/api/ops.rs). Tests:
    `api::tests::stack::livez_needs_no_credentials`,
    `api::tests::stack::readyz_follows_the_shared_lease`,
    `api::tests::stack::readyz_reports_an_unreachable_database`,
    `api::tests::stack::readyz_turns_unavailable_once_shutdown_begins`.

66. **On SIGTERM or SIGINT the process shuts down within `server.shutdown_timeout_secs`, in
    order: readiness off, HTTP drain, scans stop and a running scan is finalized as
    `interrupted`, the dispatcher releases its claims, the lease is released last, then the
    metrics listener and pools close. Each phase has its own budget, and the configuration
    check requires `server.shutdown_timeout_secs` to cover their sum.** *Built*.

    Held by [`wiring/serve.rs`](../crates/blacklister/src/wiring/serve.rs) and
    [`engine/background/lease.rs`](../crates/core/src/engine/background/lease.rs). Tests:
    `wiring::tests::shutdown::serve_answers_ops_endpoints_and_shuts_down_within_its_budget`,
    `engine::scan::tests::shutdown_mid_scan_finalizes_as_interrupted`,
    `engine::background::tests::shutdown_waits_for_leader_tasks_then_releases_the_lease`,
    `config::tests::the_shutdown_timeout_covers_every_shutdown_phase`,
    `api::tests::stack::maintenance_flushes_key_usage_on_shutdown`.

67. **Prometheus metrics are served on a separate listener (`observability.metrics_listen`,
    loopback by default) and can be scraped by the operator's Prometheus.** *Partly built*:
    the shipped compose stack leaves the listener on the container's loopback, so nothing
    outside the container can scrape it (see the limitation below).

    Held by [`api/ops.rs`](../crates/blacklister/src/api/ops.rs) (`metrics_router`),
    [`wiring/telemetry.rs`](../crates/blacklister/src/wiring/telemetry.rs) and the rules in
    [`deploy/prometheus/alerts.yml`](../deploy/prometheus/alerts.yml). Test:
    `api::tests::stack::metrics_are_rendered_for_prometheus`.

77. **A gauge reflects the current leader term only: the leader re-emits its gauges at every
    lease renewal and forgets them when its term ends, the recorder drops a gauge not set for
    60 seconds, the health and circuit gauges of a zone that is no longer enabled are
    forgotten at the next probe round, and a new leader reads the last successful scan and
    the listing counts from the database at the start of its term.** *Built*.

    Held by [`engine/gauges.rs`](../crates/core/src/engine/gauges.rs),
    [`engine/background/lease.rs`](../crates/core/src/engine/background/lease.rs) and
    [`wiring/telemetry.rs`](../crates/blacklister/src/wiring/telemetry.rs). Tests:
    `engine::gauges::tests::values_live_only_within_a_term`,
    `engine::gauges::tests::rbl_gauges_of_disabled_zones_are_forgotten`,
    `engine::gauges::tests::disappeared_listing_pairs_drop_to_zero`,
    `engine::background::tests::a_replica_that_loses_the_lease_stops_exporting_leader_gauges`,
    `wiring::telemetry::tests::idle_gauges_leave_the_scrape_output`.

68. **`blacklister healthcheck` probes `/readyz` of the configured listen address without a
    shell or curl, reading only `server.listen`, and the image and compose stack use it.**
    *Built*.

    Held by [`cli/healthcheck.rs`](../crates/blacklister/src/cli/healthcheck.rs),
    [`deploy/Dockerfile`](../deploy/Dockerfile) and [`deploy/compose.yaml`](../deploy/compose.yaml).
    Tests: `cli::healthcheck::tests::probes_a_live_server`,
    `cli::healthcheck::tests::closed_port_is_unhealthy`,
    `cli::healthcheck::tests::unspecified_listen_addresses_become_loopback`,
    `config::tests::healthcheck_reads_only_the_listen_address`.

69. **`blacklister check <ip>` looks an address up once without a server or a writable
    database, probing each zone's test points first, and exits 0 when the address is clean, 3
    when it is listed and 4 when nothing is listed but a lookup failed; 1 stays the generic
    error and 2 clap's usage error.** *Built*.

    Held by [`wiring/check.rs`](../crates/blacklister/src/wiring/check.rs). Tests:
    `wiring::check::tests::listed_clean_and_unhealthy_zones`,
    `cli::tests::check_parses_addresses_and_zones`.

## Build and supply chain

70. **The workspace builds with the pinned toolchain (1.100.1; `rust-version` is 1.100) into
    static musl binaries for x86_64 and aarch64.** *Built* · decision
    [0001](decisions.md#0001-write-the-service-in-rust-on-plain-axum).

    Held by [`rust-toolchain.toml`](../rust-toolchain.toml) and
    [`deploy/Dockerfile`](../deploy/Dockerfile).

71. **`unsafe` code is forbidden in every crate; `unwrap`, `expect`, `panic!`, `todo!` and
    `dbg!` are denied outside tests; every compiler and clippy warning fails the build.**
    *Built*.

    Held by `[workspace.lints]` in [`Cargo.toml`](../Cargo.toml),
    [`clippy.toml`](../clippy.toml), [`.cargo/config.toml`](../.cargo/config.toml) and the
    clippy step of [CI](../.github/workflows/ci.yml).

72. **Dependencies pass cargo-deny (advisories, licenses, bans, sources) and a three-day
    publish-age cooldown, and every GitHub Action is pinned by commit SHA.** *Built*.

    Held by [`deny.toml`](../deny.toml), [`.cargo/config.toml`](../.cargo/config.toml) and the
    workflows in [`.github/workflows`](../.github/workflows/ci.yml).

73. **Release images embed their dependency list (`cargo auditable`), run as non-root on a
    distroless static base with a read-only root filesystem, are built for amd64 and arm64
    with an SBOM and provenance, are scanned with Grype, and are signed with cosign
    (keyless) before they are tagged.** *Built*.

    Held by [`deploy/Dockerfile`](../deploy/Dockerfile),
    [`deploy/compose.yaml`](../deploy/compose.yaml) and
    [`.github/workflows/image.yml`](../.github/workflows/image.yml).

74. **Commit messages follow Conventional Commits and never contain a `Co-authored-by`
    trailer; both are enforced by local hooks and in CI, PR title and body included.**
    *Built* · decision
    [0010](decisions.md#0010-enforce-conventional-commits-and-forbid-co-authored-by-trailers).

    Held by [`scripts/no-coauthor.sh`](../scripts/no-coauthor.sh), [`cog.toml`](../cog.toml),
    [`prek.toml`](../prek.toml) and the commits job of [CI](../.github/workflows/ci.yml).

75. **Releases are cut automatically from Conventional Commits: a release PR keeps the version
    and changelog, merging it tags the release, and the tag builds the image.** *Partly
    built*: the workflow exists but cannot run until its credentials exist (see the
    limitation below).

    Held by [`.github/workflows/release.yml`](../.github/workflows/release.yml) and
    [`release-plz.toml`](../release-plz.toml).

## Current known limitations

- **DroneBL's answer for the test address is an unrecognized-code error outside health
  probes.** Falls short of §12. Health probes accept DroneBL's `127.0.0.1` answer for
  `127.0.0.2`, but a lookup of the test address itself (an on-demand check or
  `blacklister check` with private targets allowed) classifies the same answer as
  `unknown_code`, because `127.0.0.1` is not one of DroneBL's listing codes. Holding it would
  take an ignored-code entry or a test-address rule, depending on the owner's answer:
  *clarification [2026-12-12](clarifications.md) (DroneBL's answer for the 127.0.0.2 test
  point)*.
- **Spamhaus ZEN is enabled by default on the public mirrors.** May fall short of §8 for
  commercial deployments: without `dns.spamhaus_dqs_key` the catalog queries
  `zen.spamhaus.org`, whose free use is limited by Spamhaus's terms. Whether ZEN stays
  enabled by default, or needs a key, is open:
  *clarification [2026-12-12](clarifications.md) (Spamhaus licensing for commercial
  monitoring)*.
- **Plain `http` is accepted for allow-listed internal receivers.** Falls short of §50.
  `check_url` lets `http://` through for hosts and networks in
  `notify.allowed_internal_hosts`, so a payload to such a receiver travels unencrypted.
  Removing it would break plain-http receivers on trusted networks; keeping it needs the
  owner's decision: *clarification [2026-12-12](clarifications.md) (Plain-http webhooks to
  internal hosts)*.
- **The compose stack's metrics cannot be scraped.** Falls short of §67. The metrics
  listener defaults to `127.0.0.1:9090` inside the container and
  [`deploy/compose.yaml`](../deploy/compose.yaml) neither changes it nor publishes a port, so
  the shipped alert rules have no data. Fixing it means binding the listener to the
  internal network or publishing it on host loopback: *clarification
  [2026-12-12](clarifications.md) (Publishing the metrics port in compose)*.
- **Releases cannot be cut yet.** Falls short of §75. The release workflow needs a GitHub App
  (`RELEASE_APP_ID`, `RELEASE_APP_PRIVATE_KEY`) that does not exist yet, so no release PR,
  tag or published image is produced: *clarification [2026-12-12](clarifications.md)
  (Release automation credentials)*.

### Remediated (archive)

<!-- Limitations that no longer hold move here, with the date and what fixed them. -->
