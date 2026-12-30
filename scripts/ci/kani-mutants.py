#!/usr/bin/env python3
"""Show that the Kani harnesses in ak-gates notice a broken gate (#6830).

A proof that passes says nothing until it has been seen to fail (#6821, "a
check counts only once it has been seen to fail"). Each mutant below is one
deliberate break of a decision function in backend/crates/ak-gates: the text
in `find` is replaced by `replace`, the named harness is run, and the mutant
is "killed" when Kani reports VERIFICATION:- FAILED for it. A mutant that
survives, a mutant whose `find` text is not in the file exactly once (the
code moved on and the mutant is stale), and a run that fails for any other
reason (it does not compile) all fail this script.

Each mutant is applied to a private copy of the crate in a temporary
directory, never to the checked-out source, so several run at once and a
build of the real crate can go on beside them.

    kani-mutants.py                 run every mutant
    kani-mutants.py <name>...       run the named mutants
    kani-mutants.py --jobs N ...    N at a time (default: the CPU count, at most 4)
    kani-mutants.py --list          the mutants and the harness expected to kill each
"""

import concurrent.futures
import os
import queue
import re
import shutil
import subprocess
import sys
import tempfile

REPO = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
CRATE = "ak-gates"
SRC = "backend/crates/ak-gates/src"

# (name, file under SRC, find, replace, harness expected to fail)
MUTANTS = [
    (
        # The #6819 defect: a status this build does not recognise downloads.
        "unknown-status-downloads",
        "quarantine.rs",
        "QuarantineStatus::Unknown => DownloadDecision::UnknownStatus,",
        "QuarantineStatus::Unknown => DownloadDecision::Allow,",
        "unrecognised_status_blocks",
    ),
    (
        "rejected-downloads",
        "quarantine.rs",
        "QuarantineStatus::Rejected => DownloadDecision::Rejected,",
        "QuarantineStatus::Rejected => DownloadDecision::Allow,",
        "rejected_never_downloads",
    ),
    (
        # A hold with no expiry lapses.
        "permanent-hold-lapses",
        "quarantine.rs",
        "            DownloadDecision::Held\n        }",
        "            DownloadDecision::Allow\n        }",
        "permanent_hold_never_lapses",
    ),
    (
        # Off by one at the instant of expiry.
        "expiry-off-by-one",
        "quarantine.rs",
        "if now >= until {",
        "if now > until {",
        "timed_hold_blocks_until_expiry",
    ),
    (
        # The comparison the wrong way round: a hold that blocks only after
        # its window. `lapsed_hold_stays_lapsed` is the harness about time.
        "expiry-reversed",
        "quarantine.rs",
        "if now >= until {",
        "if now <= until {",
        "lapsed_hold_stays_lapsed",
    ),
    (
        # A status that carries no hold is blocked: an outage, not a leak,
        # and only the two-directional harness sees it.
        "flagged-is-held",
        "quarantine.rs",
        "        | QuarantineStatus::Unscanned\n        | QuarantineStatus::Flagged => DownloadDecision::Allow,",
        "        | QuarantineStatus::Unscanned => DownloadDecision::Allow,\n"
        "        QuarantineStatus::Flagged => DownloadDecision::Held,",
        "downloads_exactly_when_cleared_or_lapsed",
    ),
    (
        "admin-quarantine-over-a-rejection",
        "quarantine.rs",
        "QuarantineStatus::Rejected => false,",
        "QuarantineStatus::Rejected => true,",
        "admin_quarantine_refused_exactly_on_rejection",
    ),
    (
        # Quarantine-now refused on a downloadable status leaves it downloadable.
        "admin-quarantine-refused-on-clean",
        "quarantine.rs",
        "        QuarantineStatus::Rejected => false,\n        QuarantineStatus::Unscanned\n        | QuarantineStatus::Clean",
        "        QuarantineStatus::Rejected | QuarantineStatus::Clean => false,\n        QuarantineStatus::Unscanned",
        "admin_quarantine_always_blocks",
    ),
    (
        # A stored value decodes to a different status.
        "parse-crossed-values",
        "quarantine.rs",
        '"rejected" => Self::Rejected,',
        '"rejected" => Self::Released,',
        "known_statuses_round_trip",
    ),
    (
        # Decoding accepts text that is not a stored value.
        "parse-accepts-other-text",
        "quarantine.rs",
        '"clean" => Self::Clean,',
        '"clean" | "ok" => Self::Clean,',
        "parse_is_exact",
    ),
    (
        # Findings on a hold whose window has passed: the artifact downloads.
        "findings-leave-a-lapsable-hold",
        "quarantine.rs",
        "    if has_findings {\n        QuarantineStatus::Rejected",
        "    if has_findings {\n        QuarantineStatus::Quarantined",
        "scan_verdict_decides_the_download",
    ),
    (
        # #4510: an upload label on a hold with no expiry is trusted, so a
        # scan-policy hold that kept the old label answers as a quarantine.
        "stale-upload-label-trusted",
        "quarantine.rs",
        "            if timed {\n                HoldAnswer::Quarantine\n            } else {\n                HoldAnswer::AskPolicy",
        "            if timed {\n                HoldAnswer::Quarantine\n            } else {\n                HoldAnswer::Quarantine",
        "a_hold_is_answered_by_its_source",
    ),
    (
        # The duration multiplied without the clamp: overflows for a large setting.
        "hold-window-not-clamped",
        "quarantine.rs",
        "    clamp_hold_minutes(duration_minutes) * 60_000",
        "    duration_minutes * 60_000",
        "no_configured_duration_overflows",
    ),
    (
        # Wrapping arithmetic: a huge duration becomes a short or negative window.
        "hold-window-wraps",
        "quarantine.rs",
        "    clamp_hold_minutes(duration_minutes) * 60_000",
        "    duration_minutes.wrapping_mul(60_000)",
        "a_longer_duration_is_never_a_shorter_window",
    ),
    (
        # The clamp is one-sided: a huge negative duration is not held back.
        "hold-clamp-one-sided",
        "quarantine.rs",
        "    duration_minutes.clamp(-MAX_HOLD_MINUTES, MAX_HOLD_MINUTES)",
        "    duration_minutes.min(MAX_HOLD_MINUTES)",
        "no_configured_duration_overflows",
    ),
    # --- scan.rs ---------------------------------------------------------
    (
        # The #6819 shape for scan rows: a status this build does not
        # recognise reads as "the scanner does not apply".
        "unknown-row-reads-as-not-applicable",
        "scan.rs",
        "rows.iter().all(|r| r.is_not_applicable())",
        "rows.iter().all(|r| r.is_not_applicable() || r.status == ScanRowStatus::Unknown)",
        "unrecognised_row_status_is_not_vetting",
    ),
    (
        # One "does not apply" row is enough, whatever the others say.
        "one-inapplicable-row-is-enough",
        "scan.rs",
        "rows.iter().all(|r| r.is_not_applicable())",
        "rows.iter().any(|r| r.is_not_applicable())",
        "block_unscanned_passes_only_vetted_artifacts",
    ),
    (
        # An artifact with no scan rows counts as scanned.
        "no-rows-is-scanned",
        "scan.rs",
        "return ScanState::NeverScanned;",
        "return ScanState::NotApplicable;",
        "scanned_only_on_evidence",
    ),
    (
        # A scan still in flight reads as "does not apply".
        "running-scan-reads-as-not-applicable",
        "scan.rs",
        "return ScanState::InProgress;",
        "return ScanState::NotApplicable;",
        "does_not_apply_never_hides_a_crash_or_a_running_scan",
    ),
    (
        # A running row is not counted as in progress.
        "running-row-ignored",
        "scan.rs",
        ".any(|r| r.status == ScanRowStatus::Pending || r.status == ScanRowStatus::Running)",
        ".any(|r| r.status == ScanRowStatus::Pending)",
        "classification_follows_the_precedence_table",
    ),
    (
        # A crash without the marker reads as "does not apply".
        "any-failed-row-is-inapplicable",
        "scan.rs",
        "ScanRowStatus::Failed => self.does_not_apply_marker,",
        "ScanRowStatus::Failed => true,",
        "a_row_is_never_both_inapplicable_and_failed",
    ),
    (
        # No row is ever a genuine failure: block_on_fail goes quiet.
        "crashes-are-not-failures",
        "scan.rs",
        "ScanRowStatus::Failed => !self.does_not_apply_marker,",
        "ScanRowStatus::Failed => false,",
        "scanner_failure_is_exact",
    ),
    (
        # #5942: a row reopened for a retry stops counting as its failure.
        "retry-clears-the-failure",
        "scan.rs",
        ".any(|r| r.is_genuine_failure() || r.is_retrying_after_failure())",
        ".any(|r| r.is_genuine_failure())",
        "a_crash_is_never_masked",
    ),
    (
        # #1649: a crashed scan satisfies block_unscanned.
        "failed-scan-passes-block-unscanned",
        "scan.rs",
        "ScanState::InProgress\n"
        "            | ScanState::Failed\n"
        "            | ScanState::NeverScanned\n"
        "            | ScanState::Inconclusive\n"
        "            | ScanState::ArchiveUnread => true,\n"
        "            ScanState::Completed | ScanState::NotApplicable => false,",
        "ScanState::InProgress\n"
        "            | ScanState::NeverScanned\n"
        "            | ScanState::Inconclusive\n"
        "            | ScanState::ArchiveUnread => true,\n"
        "            ScanState::Completed | ScanState::Failed | ScanState::NotApplicable => false,",
        "block_unscanned_fires_exactly_on_unscanned",
    ),
    (
        # GHSA-x3mh-8r9w-7f29: an OS package no scanner could grade counts as scanned.
        "inconclusive-scan-passes-block-unscanned",
        "scan.rs",
        "ScanState::InProgress\n"
        "            | ScanState::Failed\n"
        "            | ScanState::NeverScanned\n"
        "            | ScanState::Inconclusive\n"
        "            | ScanState::ArchiveUnread => true,\n"
        "            ScanState::Completed | ScanState::NotApplicable => false,",
        "ScanState::InProgress\n"
        "            | ScanState::Failed\n"
        "            | ScanState::NeverScanned\n"
        "            | ScanState::ArchiveUnread => true,\n"
        "            ScanState::Completed | ScanState::Inconclusive | ScanState::NotApplicable => false,",
        "block_unscanned_fires_exactly_on_unscanned",
    ),
    (
        # GHSA-66xj-rrf9-ww99: an archive that was not fully read counts as scanned.
        "unread-archive-passes-block-unscanned",
        "scan.rs",
        "ScanState::InProgress\n"
        "            | ScanState::Failed\n"
        "            | ScanState::NeverScanned\n"
        "            | ScanState::Inconclusive\n"
        "            | ScanState::ArchiveUnread => true,\n"
        "            ScanState::Completed | ScanState::NotApplicable => false,",
        "ScanState::InProgress\n"
        "            | ScanState::Failed\n"
        "            | ScanState::NeverScanned\n"
        "            | ScanState::Inconclusive => true,\n"
        "            ScanState::Completed | ScanState::ArchiveUnread | ScanState::NotApplicable => false,",
        "block_unscanned_fires_exactly_on_unscanned",
    ),
    (
        # GHSA-x3mh-8r9w-7f29: the refused operating-system package is not looked at.
        "gated-ignores-inconclusive",
        "scan.rs",
        "    if latest_completed_per_scan_type\n"
        "        .iter()\n"
        "        .any(|r| r.is_inconclusive())\n"
        "    {\n"
        "        return ScanState::Inconclusive;\n"
        "    }\n",
        "",
        "a_refused_scan_is_never_vetted",
    ),
    (
        # GHSA-66xj-rrf9-ww99: the refused archive is not looked at.
        "gated-ignores-unread-archive",
        "scan.rs",
        "    if latest_completed_per_scan_type\n"
        "        .iter()\n"
        "        .any(|r| r.is_refused_archive_unread())\n"
        "    {\n"
        "        return ScanState::ArchiveUnread;\n"
        "    }\n",
        "",
        "block_unscanned_passes_only_vetted_artifacts",
    ),
    (
        # One scanner that graded the package hides the one that could not.
        "inconclusive-needs-every-scanner",
        "scan.rs",
        ".any(|r| r.is_inconclusive())",
        ".all(|r| r.is_inconclusive())",
        "a_refused_scan_is_never_vetted",
    ),
    (
        # One scanner that read the archive hides the one that could not.
        "unread-archive-needs-every-scanner",
        "scan.rs",
        ".any(|r| r.is_refused_archive_unread())",
        ".all(|r| r.is_refused_archive_unread())",
        "a_refused_scan_is_never_vetted",
    ),
    (
        # Each refusal is reported as the other.
        "gated-refusals-swapped",
        "scan.rs",
        "    if latest_completed_per_scan_type\n"
        "        .iter()\n"
        "        .any(|r| r.is_inconclusive())\n"
        "    {\n"
        "        return ScanState::Inconclusive;\n"
        "    }\n"
        "    if latest_completed_per_scan_type\n"
        "        .iter()\n"
        "        .any(|r| r.is_refused_archive_unread())\n"
        "    {\n"
        "        return ScanState::ArchiveUnread;\n"
        "    }\n",
        "    if latest_completed_per_scan_type\n"
        "        .iter()\n"
        "        .any(|r| r.is_inconclusive())\n"
        "    {\n"
        "        return ScanState::ArchiveUnread;\n"
        "    }\n"
        "    if latest_completed_per_scan_type\n"
        "        .iter()\n"
        "        .any(|r| r.is_refused_archive_unread())\n"
        "    {\n"
        "        return ScanState::Inconclusive;\n"
        "    }\n",
        "gated_classification_follows_its_table",
    ),
    (
        # A package that disagrees with the repository's release is not refused.
        "os-release-disagreement-not-refused",
        "scan.rs",
        "            CompletenessReason::OsReleaseUnknown | CompletenessReason::OsReleaseDisagrees => true,\n"
        "            CompletenessReason::OsPackageInGeneric\n",
        "            CompletenessReason::OsReleaseUnknown => true,\n"
        "            CompletenessReason::OsReleaseDisagrees\n"
        "            | CompletenessReason::OsPackageInGeneric\n",
        "a_refused_scan_is_never_vetted",
    ),
    (
        # The rows the upgrade migration marks are refused.
        "not-regraded-package-refused",
        "scan.rs",
        "            CompletenessReason::OsReleaseUnknown | CompletenessReason::OsReleaseDisagrees => true,\n"
        "            CompletenessReason::OsPackageInGeneric\n"
        "            | CompletenessReason::OsPackageNotRegraded\n",
        "            CompletenessReason::OsReleaseUnknown\n"
        "            | CompletenessReason::OsReleaseDisagrees\n"
        "            | CompletenessReason::OsPackageNotRegraded => true,\n"
        "            CompletenessReason::OsPackageInGeneric\n",
        "without_a_refusal_the_gated_state_is_the_plain_one",
    ),
    (
        # A generic repository's unread archive is refused.
        "generic-unread-archive-refused",
        "scan.rs",
        "            CompletenessReason::ArchiveUnread => true,\n"
        "            CompletenessReason::OsReleaseUnknown\n"
        "            | CompletenessReason::OsReleaseDisagrees\n"
        "            | CompletenessReason::OsPackageInGeneric\n"
        "            | CompletenessReason::OsPackageNotRegraded\n"
        "            | CompletenessReason::ArchiveUnreadInGeneric\n",
        "            CompletenessReason::ArchiveUnread | CompletenessReason::ArchiveUnreadInGeneric => true,\n"
        "            CompletenessReason::OsReleaseUnknown\n"
        "            | CompletenessReason::OsReleaseDisagrees\n"
        "            | CompletenessReason::OsPackageInGeneric\n"
        "            | CompletenessReason::OsPackageNotRegraded\n",
        "without_a_refusal_the_gated_state_is_the_plain_one",
    ),
    (
        # A row that did not complete is read for its reason.
        "unfinished-row-reason-read",
        "scan.rs",
        "            | ScanRowStatus::Unknown => CompletenessReason::Other,\n",
        "            | ScanRowStatus::Unknown => self.completeness,\n",
        "gated_classification_follows_its_table",
    ),
    (
        # A package ungraded in a generic repository keeps its security score.
        "generic-package-counts-as-graded",
        "scan.rs",
        "            | CompletenessReason::OsPackageInGeneric\n"
        "            | CompletenessReason::OsPackageNotRegraded => true,\n"
        "            CompletenessReason::ArchiveUnread\n",
        "            | CompletenessReason::OsPackageNotRegraded => true,\n"
        "            CompletenessReason::OsPackageInGeneric\n"
        "            | CompletenessReason::ArchiveUnread\n",
        "left_ungraded_is_exact",
    ),
    (
        # The gate fires with the policy switched off.
        "block-unscanned-ignores-the-policy",
        "scan.rs",
        "block_unscanned && scan_state.is_unscanned()",
        "scan_state.is_unscanned()",
        "block_unscanned_fires_exactly_on_unscanned",
    ),
    (
        "block-uncataloged-ignores-the-artifact",
        "scan.rs",
        "block_uncataloged && uncataloged",
        "block_uncataloged",
        "block_uncataloged_is_a_conjunction",
    ),
    (
        # Findings left by a scanner that died before completing are not graded.
        "findings-without-a-completed-scan-ungraded",
        "scan.rs",
        "severity_applies: has_completed_scan || has_unacknowledged_findings,",
        "severity_applies: has_completed_scan,",
        "severity_is_graded_whenever_there_is_something_to_grade",
    ),
    # --- age_gate.rs -----------------------------------------------------
    (
        # A rejected version is served once it is old enough.
        "rejection-lapses-with-age",
        "age_gate.rs",
        "if review.status == ReviewStatus::Rejected {",
        "if review.status == ReviewStatus::Rejected && !meets_threshold {",
        "a_rejection_always_blocks",
    ),
    (
        "automatic-approval-sticks",
        "age_gate.rs",
        "if !review.is_automatic && review.identity != ReviewIdentityMatch::Differs {",
        "if review.identity != ReviewIdentityMatch::Differs {",
        "an_automatic_approval_is_never_sticky",
    ),
    (
        # An approval survives a mode switch or an upstream repoint.
        "approval-carries-across-identities",
        "age_gate.rs",
        "if !review.is_automatic && review.identity != ReviewIdentityMatch::Differs {",
        "if !review.is_automatic {",
        "an_approval_under_another_identity_does_not_carry_over",
    ),
    (
        # A version awaiting review is served while still too new.
        "pending-review-is-served",
        "age_gate.rs",
        "ReviewStatus::Pending | ReviewStatus::Rejected | ReviewStatus::Other => {\n"
        "            AgeGateCheckAction::BlockAndRequestReview",
        "ReviewStatus::Pending | ReviewStatus::Rejected | ReviewStatus::Other => {\n"
        "            AgeGateCheckAction::Allow",
        "too_new_is_served_only_on_a_standing_manual_approval",
    ),
    (
        # The gate retires an approved row as if it were pending.
        "wrong-row-auto-approved",
        "age_gate.rs",
        "if existing.is_some_and(|r| r.status == ReviewStatus::Pending) {",
        "if existing.is_some_and(|r| r.status == ReviewStatus::Approved) {",
        "writes_follow_from_the_row",
    ),
    (
        # A version served on an approval is blocked once it ages.
        "ageing-blocks",
        "age_gate.rs",
        "        return AgeGateCheckAction::Allow;\n    }\n    let Some(review)",
        "        return AgeGateCheckAction::BlockAndRequestReview;\n    }\n    let Some(review)",
        "ageing_never_blocks_a_served_version",
    ),
    (
        # #4238: a repository admin overturns an instance admin's decision.
        "repository-admin-relaxes-a-locked-review",
        "age_gate.rs",
        "ActorTier::Repository => !instance_locked,",
        "ActorTier::Repository => true,",
        "only_an_instance_admin_relaxes_a_locked_review",
    ),
    (
        # A mode switch is not counted as relaxing the policy.
        "mode-switch-is-not-a-relaxation",
        "age_gate.rs",
        "next_min_age_days < previous_min_age_days || mode_changed)",
        "next_min_age_days < previous_min_age_days)",
        "policy_relaxation_is_exact",
    ),
    (
        # Saving an unchanged policy is refused as a relaxation.
        "unchanged-policy-is-a-relaxation",
        "age_gate.rs",
        "next_min_age_days < previous_min_age_days",
        "next_min_age_days <= previous_min_age_days",
        "policy_relaxation_is_exact",
    ),
    # --- policy.rs -------------------------------------------------------
    (
        # A stored value that is not a boolean falls to the default.
        "malformed-guest-setting-uses-default",
        "policy.rs",
        "        (None, StoredValue::Invalid) => (false, GuestSource::Invalid),",
        "        (None, StoredValue::Invalid) => (default_enabled, GuestSource::Invalid),",
        "a_malformed_setting_never_admits_guests",
    ),
    (
        # The stored value outranks the environment pin.
        "stored-guest-setting-outranks-pin",
        "policy.rs",
        "        (Some(pinned), _) => (pinned, GuestSource::Environment),",
        "        (Some(pinned), StoredValue::Value(db)) => (pinned || db, GuestSource::Environment),\n        (Some(pinned), _) => (pinned, GuestSource::Environment),",
        "a_malformed_setting_never_admits_guests",
    ),
    (
        # A failed read with nothing cached admits guests.
        "failed-read-admits-guests",
        "policy.rs",
        "    previous.unwrap_or(GuestAccess {\n        enabled: false,",
        "    previous.unwrap_or(GuestAccess {\n        enabled: true,",
        "a_failed_read_never_admits_guests_on_its_own",
    ),
    (
        # An enforced policy lets a request above the maximum through.
        "expiry-maximum-not-enforced",
        "policy.rs",
        "        Some(d) if d < rule.min_days || d > rule.max_days => ExpiryDecision::RejectedOutOfRange(d),",
        "        Some(d) if d < rule.min_days => ExpiryDecision::RejectedOutOfRange(d),",
        "an_enforced_policy_never_mints_outside_its_range",
    ),
    (
        # An enforced policy with no default mints a token that never expires.
        "missing-expiry-left-unconstrained",
        "policy.rs",
        "            None => ExpiryDecision::RejectedMissing,",
        "            None => ExpiryDecision::Unconstrained(None),",
        "an_enforced_policy_never_mints_outside_its_range",
    ),
    (
        # A policy covering service accounts is skipped for them.
        "service-accounts-always-exempt",
        "policy.rs",
        "    if !rule.require_expiration || (is_service_account && !rule.apply_to_service_accounts) {",
        "    if !rule.require_expiration || is_service_account {",
        "an_enforced_policy_never_mints_outside_its_range",
    ),
    (
        # The ten-year ceiling on a policy maximum is not checked.
        "expiry-ceiling-not-checked",
        "policy.rs",
        "    if rule.max_days > ABSOLUTE_MAX_EXPIRY_DAYS {",
        "    if rule.max_days > i64::MAX - 1 {",
        "a_valid_policy_is_within_the_ceiling",
    ),
    (
        # An exchanged token takes the later of the two expiries.
        "exchanged-token-outlives-credential",
        "policy.rs",
        "        Some(cap) if cap < base => cap,",
        "        Some(cap) if cap > base => cap,",
        "an_exchanged_token_never_outlives_its_credential",
    ),
    (
        # A mint that asks for no expiry gets none, whatever the presenter's.
        "no-requested-expiry-ignores-presenter",
        "policy.rs",
        "        None => presenter,",
        "        None => None,",
        "an_optional_expiry_is_capped_at_the_presenter",
    ),
    (
        # A requested expiry is kept past the presenter's.
        "requested-expiry-ignores-presenter",
        "policy.rs",
        "        Some(expiry) => Some(cap_expiry(expiry, presenter)),",
        "        Some(expiry) => Some(expiry),",
        "an_optional_expiry_is_capped_at_the_presenter",
    ),
    # --- scope.rs --------------------------------------------------------
    (
        # An empty restriction is read as no restriction.
        "empty-restriction-grants-everything",
        "scope.rs",
        "        Some(ids) => ids.contains(id),",
        "        Some(ids) => ids.is_empty() || ids.contains(id),",
        "an_empty_restriction_grants_nothing",
    ),
    (
        # An unfiltered view is left unfiltered under a restricted token (#1803).
        "restricted-token-sees-unfiltered-view",
        "scope.rs",
        "            None => Some(scope.to_vec()),",
        "            None => None,",
        "a_token_never_widens_what_is_visible",
    ),
    (
        # The token's list replaces the visible set instead of narrowing it.
        "token-list-replaces-visible-set",
        "scope.rs",
        "            Some(ids) => Some(ids.into_iter().filter(|id| scope.contains(id)).collect()),",
        "            Some(_) => Some(scope.to_vec()),",
        "a_token_never_widens_what_is_visible",
    ),
    (
        # A credential whose restriction matches nothing mints an unrestricted token.
        "empty-restriction-mints-unrestricted",
        "scope.rs",
        "        Some(0) => MintCeiling::RefusedEmpty,",
        "        Some(0) => MintCeiling::Unrestricted,",
        "a_restricted_credential_never_mints_unrestricted",
    ),
    (
        # A restricted credential may name its own restriction.
        "restricted-credential-names-restriction",
        "scope.rs",
        "        Some(_) if requests_restriction => MintCeiling::RefusedNamesRestriction,",
        "        Some(_) if requests_restriction => MintCeiling::Unrestricted,",
        "a_restricted_credential_never_mints_unrestricted",
    ),
    # --- access.rs -------------------------------------------------------
    (
        # A repository-restricted admin token keeps admin (GHSA-8jr5-m466-gr96).
        "restricted-token-keeps-admin",
        "access.rs",
        "    owner_is_admin && scope_grants_admin && !restricted_to_repos",
        "    owner_is_admin && scope_grants_admin",
        "a_restricted_credential_is_never_an_effective_admin",
    ),
    (
        # An admin-owned token without the admin scope keeps admin (GHSA-vvc3).
        "narrow-scope-keeps-admin",
        "access.rs",
        "    owner_is_admin && scope_grants_admin && !restricted_to_repos",
        "    owner_is_admin && !restricted_to_repos",
        "a_restricted_credential_is_never_an_effective_admin",
    ),
    (
        # The listing asks about admin before the repository restriction (#3901).
        "listing-admin-before-restriction",
        "access.rs",
        "    } else if restricted_to_repos {\n        ListVisibility::TokenSet\n    } else if is_admin {\n        ListVisibility::All",
        "    } else if is_admin {\n        ListVisibility::All\n    } else if restricted_to_repos {\n        ListVisibility::TokenSet",
        "only_an_effective_admin_lists_everything",
    ),
    (
        # A credential that reads nothing lists like a signed-in user.
        "unreading-credential-lists-own-grants",
        "access.rs",
        "    if !has_reading_credential {\n        ListVisibility::PublicOnly",
        "    if !has_reading_credential {\n        ListVisibility::OwnGrants",
        "only_an_effective_admin_lists_everything",
    ),
    (
        # GHSA-8jr5-m466-gr96: the admin arm ahead of the token's repository
        # restriction, on the repository read gate.
        "admin-reads-out-of-scope",
        "access.rs",
        "if !caller.in_scope {",
        "if !caller.in_scope && !caller.is_admin {",
        "a_restricted_token_reads_nothing_out_of_scope",
    ),
    (
        # The same on the tree browser: it stops agreeing with the read gate.
        "tree-admin-ahead-of-scope",
        "access.rs",
        "    if !token_allows {\n        return false;\n    }\n    if is_admin {\n        return true;\n    }",
        "    if is_admin {\n        return true;\n    }\n    if !token_allows {\n        return false;\n    }",
        "tree_read_agrees_with_the_repository_read",
    ),
    (
        # An internal repository is served to anonymous callers.
        "internal-is-anonymous",
        "access.rs",
        "Self::Public => true,\n            Self::Internal | Self::Private => false,",
        "Self::Public | Self::Internal => true,\n            Self::Private => false,",
        "internal_is_never_anonymous",
    ),
    (
        # A private repository reads without a grant.
        "private-needs-no-grant",
        "access.rs",
        "} else if visibility.allows_authenticated_read() || caller.is_admin {",
        "} else if visibility.allows_authenticated_read() || caller.is_admin || caller.reads {",
        "the_read_rule_is_exact",
    ),
    (
        # A credential that may not read is hidden from a repository the
        # anonymous caller could reach.
        "unreading-credential-worse-than-anonymous",
        "access.rs",
        "if !caller.reads {\n        // A credential whose scopes",
        "if !caller.reads && caller.in_scope {\n        // A credential whose scopes",
        "a_credential_is_never_worse_than_none",
    ),
    (
        # GHSA-8jr5-m466-gr96: the sync gate without the token's restriction.
        "sync-ignores-the-token-restriction",
        "access.rs",
        "token_allows && (repo_is_public || has_repo_grant)",
        "repo_is_public || has_repo_grant",
        "a_restricted_token_administers_nothing_out_of_scope",
    ),
    (
        # The admin arm ahead of the restriction on project administration.
        "project-admin-ahead-of-restriction",
        "access.rs",
        "token_is_unrestricted && (is_admin || has_project_admin_grant)",
        "is_admin || (token_is_unrestricted && has_project_admin_grant)",
        "the_mutation_gates_are_exact",
    ),
    (
        "coarse-gate-admits-anonymous-on-internal",
        "access.rs",
        "visibility.allows_anonymous_read() || has_auth",
        "visibility.allows_authenticated_read() || has_auth",
        "the_coarse_gate_refuses_only_anonymous_on_non_public",
    ),
    # --- net.rs ----------------------------------------------------------
    (
        # A metadata address drops off the hard-refusal list.
        "metadata-address-misspelled",
        "net.rs",
        "[100, 100, 100, 200], // Alibaba Cloud",
        "[100, 100, 100, 201], // Alibaba Cloud",
        "ipv4_classes_are_the_documented_ranges",
    ),
    (
        # 169.254.0.0/16 (AWS, GCP and Azure metadata) is open.
        "link-local-is-open",
        "net.rs",
        "v4.is_loopback() || v4.is_link_local() || v4.is_unspecified()",
        "v4.is_loopback() || v4.is_unspecified()",
        "the_allowlist_never_opens_a_refused_address",
    ),
    (
        # Carrier-grade NAT is open without the allowlist.
        "cgnat-is-open",
        "net.rs",
        "if v4.is_private() || is_cgnat_ipv4(v4) {",
        "if v4.is_private() {",
        "the_allowlist_never_opens_a_refused_address",
    ),
    (
        # An IPv4 address behind the NAT64 prefix skips the IPv4 rules.
        "nat64-skips-the-ipv4-rules",
        "net.rs",
        "        return classify_ipv4(v4);\n    }\n    // NAT64 local-use",
        "        let _ = v4;\n        return Outbound::Open;\n    }\n    // NAT64 local-use",
        "ipv4_inside_ipv6_gets_the_ipv4_answer",
    ),
    (
        # IPv4-mapped and IPv4-compatible addresses skip the IPv4 rules.
        "ipv4-in-ipv6-skips-the-ipv4-rules",
        "net.rs",
        "    if let Some(v4) = v6.to_ipv4() {\n        return classify_ipv4(v4);",
        "    if let Some(v4) = v6.to_ipv4() {\n        let _ = v4;\n        return Outbound::Open;",
        "ipv4_inside_ipv6_gets_the_ipv4_answer",
    ),
    (
        # Only fe80::/16 of the link-local /10 is refused.
        "ipv6-link-local-mask-too-narrow",
        "net.rs",
        "if segs[0] & 0xffc0 == 0xfe80 {",
        "if segs[0] == 0xfe80 {",
        "ipv6_own_ranges",
    ),
    (
        # Unique-local is open without the allowlist.
        "unique-local-is-open",
        "net.rs",
        "    if segs[0] & 0xfe00 == 0xfc00 {\n        return Outbound::Private(IpAddr::V6(v6));",
        "    if segs[0] & 0xfe00 == 0xfc00 {\n        return Outbound::Open;",
        "ipv6_own_ranges",
    ),
    (
        # A rule that holds back far more than it names: an outage.
        "nat64-local-use-rule-too-wide",
        "net.rs",
        "if segs[0] == 0x64 && segs[1] == 0xff9b && segs[2] == 1 {",
        "if segs[0] == 0x64 {",
        "ipv6_outside_the_named_ranges_is_open",
    ),
    (
        # The allowlist compares against the unmasked address.
        "cidr-address-not-masked",
        "net.rs",
        "(u32::from(net) & mask) == (u32::from(ip) & mask)",
        "(u32::from(net) & mask) == u32::from(ip)",
        "ipv4_prefix_membership_is_exact",
    ),
    (
        # The mask covers the low bits instead of the high ones.
        "cidr-mask-from-the-wrong-end",
        "net.rs",
        "let mask: u32 = u32::MAX << (32 - prefix as u32);",
        "let mask: u32 = u32::MAX >> (32 - prefix as u32);",
        "ipv4_prefix_membership_is_exact",
    ),
    (
        # The widest prefix matches nothing while narrower ones still match.
        "prefix-zero-matches-nothing",
        "net.rs",
        "    if prefix == 0 {\n        return true;\n    }\n    if prefix > 32 {",
        "    if prefix == 0 {\n        return false;\n    }\n    if prefix > 32 {",
        "a_shorter_prefix_contains_a_longer_one",
    ),
    (
        # A malformed IPv6 prefix matches every address.
        "oversized-ipv6-prefix-matches-all",
        "net.rs",
        "    if prefix > 128 {\n        return false;",
        "    if prefix > 128 {\n        return true;",
        "ipv6_prefix_membership_is_exact",
    ),
    # --- bounds.rs -------------------------------------------------------
    (
        # The score as first written: 32-bit arithmetic that overflows.
        "score-in-wrapping-32-bit",
        "bounds.rs",
        "    let penalty = i64::from(critical) * i64::from(CRITICAL_PENALTY)",
        "    let penalty = i64::from(critical.wrapping_mul(CRITICAL_PENALTY))",
        "findings_always_cost",
    ),
    (
        # No lower clamp: a negative score.
        "score-not-clamped",
        "bounds.rs",
        "let score = (100 - penalty).clamp(0, 100);",
        "let score = (100 - penalty).clamp(-100, 100);",
        "the_score_stays_in_range",
    ),
    (
        # A finding that improves the score.
        "low-findings-raise-the-score",
        "bounds.rs",
        "        + i64::from(low) * i64::from(LOW_PENALTY);",
        "        - i64::from(low) * i64::from(LOW_PENALTY);",
        "another_finding_never_raises_the_score",
    ),
    (
        # Page 0 is not lifted to page 1: `page - 1` underflows.
        "page-zero-not-clamped",
        "bounds.rs",
        "let page = page.unwrap_or(1).max(1);",
        "let page = page.unwrap_or(1);",
        "the_offset_is_never_negative",
    ),
    (
        # The A band starts five points early.
        "grade-a-band-too-wide",
        "bounds.rs",
        "        90.. => GradeBand::A,\n        75..=89 => GradeBand::B,",
        "        85.. => GradeBand::A,\n        75..=84 => GradeBand::B,",
        "a_higher_score_never_grades_lower",
    ),
    (
        # Two bands are swapped, so a better score can grade worse.
        "grade-bands-swapped",
        "bounds.rs",
        "        50..=74 => GradeBand::C,\n        25..=49 => GradeBand::D,",
        "        50..=74 => GradeBand::D,\n        25..=49 => GradeBand::C,",
        "a_higher_score_never_grades_lower",
    ),
    (
        # The A band reaches down to 75, the score of one critical finding.
        "one-critical-grades-a",
        "bounds.rs",
        "        90.. => GradeBand::A,\n        75..=89 => GradeBand::B,",
        "        75.. => GradeBand::A,\n        76..=89 => GradeBand::B,",
        "a_critical_finding_never_grades_a",
    ),
    (
        # The last byte of a range is one past the window.
        "range-end-off-by-one",
        "bounds.rs",
        "    Ok((offset, end_exclusive - 1))",
        "    Ok((offset, end_exclusive))",
        "a_read_range_covers_exactly_its_length",
    ),
    (
        # An empty read is sent as a range.
        "empty-range-not-refused",
        "bounds.rs",
        "    if length == 0 {\n        return Err(RangeError::Empty);\n    }\n",
        "",
        "a_read_range_covers_exactly_its_length",
    ),
    (
        # The last byte of a chunk wraps instead of saturating.
        "chunk-end-wraps",
        "bounds.rs",
        "        Some(start.saturating_add(len - 1))",
        "        Some(start.wrapping_add(len - 1))",
        "a_chunk_never_ends_before_it_starts",
    ),
    (
        # A known-size part is not capped at the per-part maximum.
        "part-size-cap-dropped",
        "bounds.rs",
        "            .max(min_part)\n            .min(max_part),",
        "            .max(min_part),",
        "a_part_size_stays_within_its_bounds",
    ),
    (
        # Twice the part budget is aimed for, so an upload runs out of parts.
        "target-parts-over-the-budget",
        "bounds.rs",
        "    (max_parts.saturating_mul(9) / 10).max(1)",
        "    max_parts.saturating_mul(2).max(1)",
        "a_known_size_fits_the_part_budget",
    ),
    (
        # A part budget below ten gives zero parts per tier: division by zero.
        "parts-per-tier-zero",
        "bounds.rs",
        "    u32::try_from(max_parts / 10).unwrap_or(u32::MAX).max(1)",
        "    u32::try_from(max_parts / 10).unwrap_or(u32::MAX)",
        "a_part_size_stays_within_its_bounds",
    ),
    (
        # A streamed part doubles without the saturating multiply.
        "streamed-part-wraps",
        "bounds.rs",
        "                min_part.saturating_mul(1 << tier).min(max_part)",
        "                min_part.wrapping_mul(1 << tier).min(max_part)",
        "a_part_size_stays_within_its_bounds",
    ),
    (
        # The page-size cap is dropped.
        "page-size-cap-dropped",
        "bounds.rs",
        "        .max(min_per_page)\n        .min(max_per_page);",
        "        .max(min_per_page);",
        "the_bounded_offset_is_exact",
    ),
    (
        # The floor is applied after the cap, so it can lift a size past it.
        "page-size-floor-after-cap",
        "bounds.rs",
        "        .max(min_per_page)\n        .min(max_per_page);",
        "        .min(max_per_page)\n        .max(min_per_page);",
        "the_bounded_offset_is_exact",
    ),
    (
        # The offset is multiplied in u32 and widened afterwards.
        "offset-multiplied-in-u32",
        "bounds.rs",
        "    i64::from(page.saturating_sub(1)).saturating_mul(i64::from(per_page))",
        "    i64::from(page.saturating_sub(1).wrapping_mul(per_page))",
        "the_offset_of_a_page_is_exact",
    ),
    (
        # The signed offset multiplies without saturating.
        "signed-offset-overflows",
        "bounds.rs",
        "let offset = (page - 1).saturating_mul(per_page);",
        "let offset = (page - 1).wrapping_mul(per_page);",
        "the_signed_offset_is_never_negative",
    ),
    (
        # The signed page size is not lifted to the caller's floor.
        "signed-page-size-floor-dropped",
        "bounds.rs",
        "let per_page = per_page.max(min_per_page).min(max_per_page).max(0);",
        "let per_page = per_page.min(max_per_page).max(0);",
        "the_signed_offset_is_never_negative",
    ),
    (
        # A page size of 0 is read as 1 whatever the caller's floor.
        "signed-page-size-zero-lifted",
        "bounds.rs",
        "let per_page = per_page.max(min_per_page).min(max_per_page).max(0);",
        "let per_page = per_page.max(min_per_page).min(max_per_page).max(1);",
        "the_signed_offset_is_never_negative",
    ),
    (
        # A session already past its cap is given the whole cap again.
        "session-cap-ignores-what-it-holds",
        "bounds.rs",
        "        .saturating_sub(existing_bytes)\n        .try_into()",
        "        .saturating_sub(0)\n        .try_into()",
        "a_session_never_passes_its_cap",
    ),
    (
        # A corrupt negative stored size admits an unlimited body.
        "negative-session-size-is-unlimited",
        "bounds.rs",
        "        Err(_) => return 0,",
        "        Err(_) => return usize::MAX,",
        "a_session_never_passes_its_cap",
    ),
    (
        # The part walk as first written: the end overflows near u64::MAX.
        "part-end-overflows",
        "bounds.rs",
        "let end = start.saturating_add(part_size.max(1)).min(size) - 1;",
        "let end = (start + part_size.max(1)).min(size) - 1;",
        "a_part_stays_inside_the_object",
    ),
    (
        # Parts overlap by one byte.
        "parts-one-byte-long",
        "bounds.rs",
        "let end = start.saturating_add(part_size.max(1)).min(size) - 1;",
        "let end = start.saturating_add(1).min(size) - 1;",
        "the_parts_tile_the_object",
    ),
    (
        # The 8-byte prefix is not counted: the header runs past the file.
        "header-ignores-its-prefix",
        "bounds.rs",
        "if declared > file_size.saturating_sub(8) {",
        "if declared > file_size {",
        "an_accepted_header_fits_the_file",
    ),
    (
        # The limit check is skipped for a header that fits the file.
        "header-limit-reported-as-file",
        "bounds.rs",
        "        return Err(HeaderLenError::OverLimit);",
        "        return Err(HeaderLenError::OverFile);",
        "a_refused_header_names_its_reason",
    ),
]


def workspace_edition():
    """The edition the crate inherits from the workspace manifest."""
    with open(os.path.join(REPO, "Cargo.toml"), encoding="utf-8") as f:
        match = re.search(r'^edition\s*=\s*"(\d+)"', f.read(), re.M)
    return match.group(1) if match else "2021"


def make_copy(root):
    """A standalone copy of the crate under `root`: its sources and a manifest
    with no workspace and no dependencies (Kani builds it without features)."""
    shutil.copytree(os.path.join(REPO, SRC), os.path.join(root, "src"))
    with open(os.path.join(root, "Cargo.toml"), "w", encoding="utf-8") as f:
        f.write(
            f'[package]\nname = "{CRATE}"\nversion = "0.0.0"\n'
            f'edition = "{workspace_edition()}"\npublish = false\n\n'
            "[workspace]\n\n[lints.rust]\n"
            "unexpected_cfgs = { level = \"warn\", check-cfg = ['cfg(kani)'] }\n"
        )
    return root


def run_mutant(copy, name, file, find, replace, harness):
    """Run one mutant in the crate copy at `copy`. Returns (killed, report)."""
    path = os.path.join(copy, "src", file)
    with open(os.path.join(REPO, SRC, file), encoding="utf-8") as f:
        original = f.read()
    if original.count(find) != 1:
        return False, (
            f"::error title=Kani mutants: stale mutant::{name}: the text to replace occurs "
            f"{original.count(find)} times in {SRC}/{file}, expected exactly once. "
            f"Update the mutant in scripts/ci/kani-mutants.py.")
    try:
        with open(path, "w", encoding="utf-8") as f:
            f.write(original.replace(find, replace))
        proc = subprocess.run(
            # --exact wants the full path; proofs live in `<module>::proofs`.
            ["cargo", "kani", "--harness",
             f"{os.path.splitext(file)[0]}::proofs::{harness}", "--exact",
             "--output-format=terse"],
            cwd=copy, capture_output=True, text=True)
    finally:
        with open(path, "w", encoding="utf-8") as f:
            f.write(original)
    out = proc.stdout + proc.stderr
    if proc.returncode != 0 and "VERIFICATION:- FAILED" in out:
        return True, f"killed    {name}  (by {harness})"
    if "VERIFICATION:- SUCCESSFUL" in out:
        return False, (
            f"::error title=Kani mutants: survived::{name}: {harness} still verifies with the "
            f"gate broken, so it does not check what it claims to.")
    return False, (
        f"::error title=Kani mutants: no verdict::{name}: Kani gave no verdict for "
        f"{harness} (exit {proc.returncode}); the mutant may not compile.\n{out[-3000:]}")


def main(argv):
    args = argv[1:]
    if args == ["--list"]:
        for name, _file, _find, _replace, harness in MUTANTS:
            print(f"{name}\t{harness}")
        return 0
    jobs = min(os.cpu_count() or 1, 4)
    if "--jobs" in args:
        at = args.index("--jobs")
        try:
            jobs = max(1, int(args[at + 1]))
        except (IndexError, ValueError):
            print("--jobs takes a number", file=sys.stderr)
            return 2
        del args[at:at + 2]
    wanted = set(args)
    unknown = wanted - {m[0] for m in MUTANTS}
    if unknown:
        print(f"unknown mutant(s): {', '.join(sorted(unknown))}", file=sys.stderr)
        return 2
    selected = [m for m in MUTANTS if not wanted or m[0] in wanted]
    jobs = min(jobs, len(selected)) or 1

    with tempfile.TemporaryDirectory(prefix="kani-mutants-") as tmp:
        # One crate copy per worker; a worker takes a copy, runs a mutant in
        # it and puts it back, so no two mutants share a source tree.
        copies = queue.Queue()
        for n in range(jobs):
            copies.put(make_copy(os.path.join(tmp, f"copy-{n}")))

        def one(mutant):
            copy = copies.get()
            try:
                return run_mutant(copy, *mutant)
            finally:
                copies.put(copy)

        with concurrent.futures.ThreadPoolExecutor(max_workers=jobs) as pool:
            results = []
            for killed, report in pool.map(one, selected):
                print(report, flush=True)
                results.append(killed)
    print(f"{sum(results)} of {len(results)} mutants killed")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
