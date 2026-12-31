//! Shared scan-state classification for promotion gating.
//!
//! Both promotion paths must agree on whether an artifact is "scanned" before
//! it may be promoted:
//!
//! * the **manual / policy** path ([`super::promotion_policy_service`]) enforces
//!   the `block_unscanned` gate (#1643), and
//! * the **auto-promotion / rule** path ([`super::promotion_rule_service`])
//!   evaluates `max_cve_severity` rules.
//!
//! Previously each path classified scan state on its own, and the rule path
//! failed open: a `max_cve_severity` rule with no completed scan skipped the CVE
//! check and auto-promoted the artifact. Hoisting the classifier here lets both
//! paths share one table-tested definition of "unscanned" and deny by default.
//!
//! The download gate's `block_unscanned` check reads it too. A match over an
//! enum here names every variant (#6824); production code only.
#![cfg_attr(
    not(test),
    deny(
        clippy::wildcard_enum_match_arm,
        clippy::match_wildcard_for_single_variants
    )
)]

/// Terminal status persisted (#1470) when a scanner reports
/// `is_applicable() == false` for an artifact (see
/// `scanner_service::scan_artifact_inner`). A `not_applicable` row means the
/// scanner genuinely does not apply to the artifact's format; it is NOT a
/// failure and must NOT be treated as fail-open/unscanned for promotion gating.
const NOT_APPLICABLE_STATUS: &str = "not_applicable";

/// Sentinel substring written into `scan_results.error_message` on the legacy
/// (pre-#1470) "does not apply" path, where the row was stored as
/// `status = 'failed'` with this phrase in `error_message`. We still recognize
/// it so historical rows persisted before migration 124 keep classifying as
/// "not applicable" rather than as genuine crashes.
pub(crate) const NOT_APPLICABLE_MARKER: &str = "does not apply";

/// Prefix `ScanResultService::reopen_failed_scan` puts on a `failed` row's
/// error when a retried queued job reopens it (#5942): the row reads
/// `running` while the retry runs, but the failure it recorded still stands
/// for the gates until the retry completes it or fails it again. Every
/// terminal write replaces or clears it.
pub(crate) const RETRYING_AFTER_FAILURE_PREFIX: &str = "retrying after a failed attempt: ";

/// `scan_results.scan_completeness_reason` on a scan of an operating-system
/// package whose distribution release could not be established.
///
/// The CVE engine grades a Debian, RPM or Alpine package only against a
/// release, so such a scan assessed nothing however many components it
/// cataloged. The exact string is the signal: [`ScanStateRow::is_inconclusive`]
/// compares it, so no other format's `partial` or `not_cataloged` row, each of
/// which carries its own reason, changes how it is gated. The reasons start with
/// [`OS_RELEASE_REASON_PREFIX`], which the scan-reuse query excludes.
pub(crate) const OS_RELEASE_UNKNOWN_REASON: &str = "the distribution release of this operating-system package could not be established, so it was not graded; set the repository's distribution: PUT /api/v1/repositories/{key}/security/os-release";

/// The same, for a package that names a release other than the one the
/// repository's distribution setting names: grading it as either would be a guess.
pub(crate) const OS_RELEASE_DISAGREES_REASON: &str = "the distribution release of this operating-system package disagrees with the repository's distribution, so it was not graded; correct the setting or move the package: PUT /api/v1/repositories/{key}/security/os-release";

/// What [`OS_RELEASE_UNKNOWN_REASON`] and [`OS_RELEASE_DISAGREES_REASON`] share.
#[cfg(test)]
pub(crate) const OS_RELEASE_REASON_PREFIX: &str =
    "the distribution release of this operating-system package";

/// A package named as an operating-system package in a repository with no
/// distribution (`generic` and its aliases): never graded, and never refused for
/// that, since such a repository holds any bytes under any name.
pub(crate) const OS_PACKAGE_IN_GENERIC_REASON: &str = "named as an operating-system package in a repository with no distribution release, so it was not graded";

/// What the upgrade migration marks an existing ungraded row with. Not refused,
/// so the upgrade takes nothing offline; a rescan replaces the row.
pub(crate) const OS_PACKAGE_NOT_REGRADED_REASON: &str = "scanned before operating-system packages were graded against a distribution release; rescan to grade it";

/// A scan that did not see the whole archive: it could not be unpacked, or some
/// entries were refused. Whatever it found, the rest is ungraded, so
/// `block_unscanned` refuses it like an operating-system package with no release
/// ([`ScanState::ArchiveUnread`]). The scan-reuse query excludes it by its first
/// words: a full scan volume is one cause, and a later scan may succeed.
pub(crate) const ARCHIVE_UNREAD_REASON: &str =
    "the archive could not be fully unpacked, so part of its contents was not scanned";

/// The same in a repository with no package format (`generic` and its aliases):
/// never refused for that, as for [`OS_PACKAGE_IN_GENERIC_REASON`].
pub(crate) const ARCHIVE_UNREAD_IN_GENERIC_REASON: &str = "the archive could not be fully unpacked, so part of its contents was not scanned; not refused, because this repository holds any kind of file";

/// All statuses of the artifact's scans of its current bytes, used to
/// classify scan state.
///
/// Every scan read in this module goes through `artifact_scan_results($1,
/// $2)` (migration 486): the artifact's `scan_results` rows whose
/// `checksum_sha256` is `$2`, or the checksum the artifact row holds now when
/// `$2` is NULL. Gates bind NULL; a scan deciding its own verdict binds the
/// bytes it read. A write of different bytes under the
/// same row (an overwrite, or a re-upload over a deleted path) keeps the row
/// id, and a verdict on the previous bytes must not speak for the new ones
/// (GHSA-g5cx-gp8x-3whr). Bytes nobody has scanned read as unscanned.
pub(crate) const SCAN_STATE_SQL: &str = r#"
    SELECT status, error_message, scan_completeness_reason
    FROM artifact_scan_results($1, $2)
"#;

/// The LATEST `scan_results` row per `scan_type` for an artifact (#3142).
///
/// Deliberately has NO status filter, so every status competes to be the latest
/// for its own scanner. That is what makes a later `completed` rescan by the
/// same engine supersede its earlier `failed` row, while a `failed` row from a
/// DIFFERENT engine keeps its own slot instead of being masked.
///
/// Ordering mirrors `scan_result_service::recalculate_score`'s `latest_scans`
/// window exactly: both `complete_scan` and `fail_scan` stamp
/// `completed_at = NOW()`, so terminal rows order by it, and non-terminal
/// (`pending` / `running`) rows carry a NULL `completed_at` and sort LAST. A
/// scanner that is merely re-running therefore does not erase its previous
/// terminal verdict — the fail-closed direction.
pub(crate) const LATEST_PER_SCAN_TYPE_SQL: &str = r#"
    SELECT DISTINCT ON (scan_type) status, error_message, scan_completeness_reason
    FROM artifact_scan_results($1, $2)
    ORDER BY scan_type, completed_at DESC NULLS LAST, created_at DESC
"#;

/// Whether some scanner's LATEST row for an artifact is a completed scan that
/// cataloged nothing (`scan_completeness = 'not_cataloged'`, #4036), for the
/// scan policies' `block_uncataloged` (#4994).
///
/// Same per-`scan_type` window as [`LATEST_PER_SCAN_TYPE_SQL`] and as the
/// coverage counts of `scan_result_service::recalculate_score`, so a policy
/// refuses exactly the artifacts the repository's coverage reports as
/// uncataloged (and the ones it reports as failed whose other scanner
/// cataloged nothing). A later rescan that catalogs the artifact clears it.
pub(crate) const ANY_LATEST_UNCATALOGED_SQL: &str = r#"
    SELECT EXISTS (
        SELECT 1
          FROM (SELECT DISTINCT ON (scan_type) status, scan_completeness
                  FROM artifact_scan_results($1, $2)
                 ORDER BY scan_type, completed_at DESC NULLS LAST, created_at DESC) latest
         WHERE latest.status = 'completed'
           AND latest.scan_completeness = 'not_cataloged'
    )
"#;

/// Run [`ANY_LATEST_UNCATALOGED_SQL`] for one artifact, on the scans of the
/// bytes `checksum` (`None`: the bytes the row holds now).
pub(crate) async fn any_latest_uncataloged<'e>(
    db: impl sqlx::PgExecutor<'e>,
    artifact_id: uuid::Uuid,
    checksum: Option<&str>,
) -> crate::error::Result<bool> {
    sqlx::query_scalar(ANY_LATEST_UNCATALOGED_SQL)
        .bind(artifact_id)
        .bind(checksum)
        .fetch_one(db)
        .await
        .map_err(|e| crate::error::AppError::Database(e.to_string()))
}

/// Whether ANY scanner's latest row is a genuine failure (#3142).
///
/// Input must be the rows returned by [`LATEST_PER_SCAN_TYPE_SQL`] — one row
/// per `scan_type`. Fires when at least one of them is a real crash.
///
/// "Not applicable" rows are excluded via the shared
/// [`ScanStateRow::is_not_applicable`] definition, which covers both the
/// dedicated `not_applicable` status (#1470) and the legacy `failed` +
/// "does not apply" marker. That exclusion is load-bearing, not cosmetic:
/// widening `block_on_fail` from one global row to "any scanner" would
/// otherwise start blocking every artifact in every repo where some enabled
/// engine simply does not apply to the format — turning a security gate into
/// an outage. Reusing the existing predicate keeps ONE definition of
/// "not applicable" rather than duplicating the marker match in SQL.
/// Pure / unit-testable.
pub(crate) fn any_scanner_failed(latest_per_scan_type: &[ScanStateRow]) -> bool {
    latest_per_scan_type
        .iter()
        .any(|r| (r.status == "failed" && !r.is_not_applicable()) || r.is_retrying_after_failure())
}

/// [`any_scanner_failed`] for one artifact, on the scans of the bytes
/// `checksum` (`None`: the bytes the row holds now): the failed scan
/// `block_on_fail` refuses, on download and on promotion alike (#7713).
pub(crate) async fn any_latest_scan_failed<'e>(
    db: impl sqlx::PgExecutor<'e>,
    artifact_id: uuid::Uuid,
    checksum: Option<&str>,
) -> crate::error::Result<bool> {
    let latest: Vec<ScanStateRow> = sqlx::query_as(LATEST_PER_SCAN_TYPE_SQL)
        .bind(artifact_id)
        .bind(checksum)
        .fetch_all(db)
        .await
        .map_err(|e| crate::error::AppError::Database(e.to_string()))?;
    Ok(any_scanner_failed(&latest))
}

/// The latest COMPLETED `scan_results` row per `scan_type` for an artifact: what
/// each scanner last concluded about it.
///
/// Not [`LATEST_PER_SCAN_TYPE_SQL`], where a `failed` row is the latest as soon
/// as a rescan crashes (`fail_scan` stamps `completed_at` too). A scanner that
/// could not grade an operating-system package and then crashed on the rescan
/// has still graded nothing, so its last conclusion has to outlive the crash.
/// Only a later scan by the same scanner that completes replaces it.
///
/// Over the scans of the bytes `$2` (NULL: the bytes the row holds now), like
/// every read in this module (GHSA-g5cx-gp8x-3whr).
pub(crate) const LATEST_COMPLETED_PER_SCAN_TYPE_SQL: &str = r#"
    SELECT DISTINCT ON (scan_type) status, error_message, scan_completeness_reason
    FROM artifact_scan_results($1, $2)
    WHERE status = 'completed'
    ORDER BY scan_type, completed_at DESC NULLS LAST, created_at DESC
"#;

/// Run [`LATEST_COMPLETED_PER_SCAN_TYPE_SQL`] for one artifact, on the scans
/// of the bytes `checksum` (`None`: the bytes the row holds now).
pub(crate) async fn latest_completed_per_scan_type<'e>(
    db: impl sqlx::PgExecutor<'e>,
    artifact_id: uuid::Uuid,
    checksum: Option<&str>,
) -> crate::error::Result<Vec<ScanStateRow>> {
    sqlx::query_as(LATEST_COMPLETED_PER_SCAN_TYPE_SQL)
        .bind(artifact_id)
        .bind(checksum)
        .fetch_all(db)
        .await
        .map_err(|e| crate::error::AppError::Database(e.to_string()))
}

/// Whether ANY scanner's last completed scan could not grade an
/// operating-system package for want of its release. Input must be the rows
/// returned by [`LATEST_COMPLETED_PER_SCAN_TYPE_SQL`]: a later scan that graded
/// the package clears this, and a later scan that failed does not.
pub(crate) fn any_scanner_inconclusive(latest_completed_per_scan_type: &[ScanStateRow]) -> bool {
    latest_completed_per_scan_type
        .iter()
        .any(ScanStateRow::is_inconclusive)
}

/// Whether ANY scanner's last completed scan left an operating-system package
/// ungraded, refused by `block_unscanned` or not: such a package has no security
/// score worth the name. Input must be the rows of
/// [`LATEST_COMPLETED_PER_SCAN_TYPE_SQL`].
pub(crate) fn any_scanner_left_os_package_ungraded(
    latest_completed_per_scan_type: &[ScanStateRow],
) -> bool {
    latest_completed_per_scan_type.iter().any(|row| {
        row.status == "completed"
            && matches!(
                row.scan_completeness_reason.as_deref(),
                Some(
                    OS_RELEASE_UNKNOWN_REASON
                        | OS_RELEASE_DISAGREES_REASON
                        | OS_PACKAGE_IN_GENERIC_REASON
                        | OS_PACKAGE_NOT_REGRADED_REASON
                )
            )
    })
}

/// Whether ANY scanner's last completed scan did not see the whole archive,
/// refused by `block_unscanned` or not. A security score only subtracts for
/// findings, so such an artifact has none worth the name either. Input must be
/// the rows of [`LATEST_COMPLETED_PER_SCAN_TYPE_SQL`].
pub(crate) fn any_scanner_left_archive_unread(
    latest_completed_per_scan_type: &[ScanStateRow],
) -> bool {
    latest_completed_per_scan_type.iter().any(|row| {
        row.status == "completed"
            && matches!(
                row.scan_completeness_reason.as_deref(),
                Some(ARCHIVE_UNREAD_REASON | ARCHIVE_UNREAD_IN_GENERIC_REASON)
            )
    })
}

/// [`classify_scan_state`], except that an artifact some scanner's last completed
/// scan could not grade is [`ScanState::Inconclusive`] whatever else completed
/// and whatever failed since: any-completed-wins would otherwise call it
/// scanned. Every gate that honours `block_unscanned` classifies through this.
/// The second argument is the rows of [`LATEST_COMPLETED_PER_SCAN_TYPE_SQL`].
pub(crate) fn classify_gated_scan_state(
    rows: &[ScanStateRow],
    latest_completed_per_scan_type: &[ScanStateRow],
) -> ScanState {
    if any_scanner_inconclusive(latest_completed_per_scan_type) {
        return ScanState::Inconclusive;
    }
    if latest_completed_per_scan_type.iter().any(|row| {
        row.status == "completed"
            && row.scan_completeness_reason.as_deref() == Some(ARCHIVE_UNREAD_REASON)
    }) {
        return ScanState::ArchiveUnread;
    }
    classify_scan_state(rows)
}

/// One `scan_results` row reduced to the only fields that matter for deciding
/// whether an artifact is "scanned" for gating: its status and whether the row
/// is a "not applicable" marker (a `failed` row whose `error_message` says the
/// scanner does not apply to this format).
#[derive(Debug, Clone, sqlx::FromRow)]
pub(crate) struct ScanStateRow {
    pub(crate) status: String,
    pub(crate) error_message: Option<String>,
    pub(crate) scan_completeness_reason: Option<String>,
}

impl ScanStateRow {
    /// A row reopened for a retry after a recorded failure (#5942): `running`
    /// with [`RETRYING_AFTER_FAILURE_PREFIX`] on its error. It keeps counting
    /// as that failure, so `block_on_fail` does not let the artifact through,
    /// or release its hold, while the retry runs.
    pub(crate) fn is_retrying_after_failure(&self) -> bool {
        self.status == "running"
            && self
                .error_message
                .as_deref()
                .is_some_and(|m| m.starts_with(RETRYING_AFTER_FAILURE_PREFIX))
    }

    /// A completed scan of an operating-system package with no release: see
    /// [`OS_RELEASE_UNKNOWN_REASON`].
    fn is_inconclusive(&self) -> bool {
        self.status == "completed"
            && matches!(
                self.scan_completeness_reason.as_deref(),
                Some(OS_RELEASE_UNKNOWN_REASON | OS_RELEASE_DISAGREES_REASON)
            )
    }

    /// A row is "not applicable" (the scanner does not apply to this format,
    /// rather than a genuine crash) when:
    ///
    /// * its status is the dedicated `not_applicable` terminal status (#1470,
    ///   the canonical path for rows persisted from migration 124 onward), or
    /// * (legacy) its status is `failed` and its error message carries the
    ///   [`NOT_APPLICABLE_MARKER`] sentinel — historical rows written before the
    ///   dedicated status existed.
    pub(crate) fn is_not_applicable(&self) -> bool {
        if self.status == NOT_APPLICABLE_STATUS {
            return true;
        }
        self.status == "failed"
            && self
                .error_message
                .as_deref()
                .is_some_and(|m| m.contains(NOT_APPLICABLE_MARKER))
    }
}

/// Classification of an artifact's overall scan state for promotion gating.
///
/// Derived from the full set of `scan_results` rows (not just the latest), so a
/// recent dependency scan does not mask the fact that a malware scan never
/// completed. The ordering of the checks encodes precedence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ScanState {
    /// At least one scan completed. The artifact is vetted; CVE/threshold gates
    /// (which read the latest completed scan) take over from here.
    Completed,
    /// No completed scan, but at least one scan is still pending/running. The
    /// artifact is mid-vetting and must not be promoted as if it were clean.
    InProgress,
    /// No completed scan and at least one scanner crashed/errored (a `failed`
    /// row that is NOT a "not applicable" marker).
    Failed,
    /// No `scan_results` rows at all -- the artifact was never scanned.
    NeverScanned,
    /// Scans exist but every one is a "not applicable" marker: no applicable
    /// scanner produced a result. Scanning genuinely does not apply to this
    /// artifact's format, so this is treated as scanned-OK (pass), never block.
    NotApplicable,
    /// A scan completed but could not grade the artifact: an operating-system
    /// package whose distribution release could not be established.
    Inconclusive,
    /// A scan completed without seeing the whole archive:
    /// [`ARCHIVE_UNREAD_REASON`].
    ArchiveUnread,
}

impl ScanState {
    /// True when the artifact is "genuinely unscanned" for gating purposes:
    /// no completed scan exists and the reason is not "scanning does not apply".
    /// [`ScanState::NotApplicable`] and [`ScanState::Completed`] both return
    /// false (they must never be blocked by the `block_unscanned` gate).
    pub(crate) fn is_unscanned(self) -> bool {
        matches!(
            self,
            ScanState::InProgress
                | ScanState::Failed
                | ScanState::NeverScanned
                | ScanState::Inconclusive
                | ScanState::ArchiveUnread
        )
    }

    /// A short, stable token describing the unscanned reason, for the violation
    /// detail payload and the allowed-unscanned WARN log.
    pub(crate) fn reason_token(self) -> &'static str {
        match self {
            ScanState::Completed => "completed",
            ScanState::InProgress => "scan_in_progress",
            ScanState::Failed => "scan_failed",
            ScanState::NeverScanned => "never_scanned",
            ScanState::NotApplicable => "not_applicable",
            ScanState::Inconclusive => "os_release_unknown",
            ScanState::ArchiveUnread => "archive_unread",
        }
    }
}

/// Classify an artifact's scan state from the full set of its `scan_results`
/// rows. Pure (no DB) so the precedence rules are unit-testable.
///
/// Precedence: any completed scan -> `Completed`; else any in-progress
/// (pending/running) -> `InProgress`; else any genuine failure -> `Failed`;
/// else if rows exist and they are all "not applicable" markers ->
/// `NotApplicable`; else (no rows) -> `NeverScanned`. A row with a status
/// this build does not recognise counts as a failure, never as "not
/// applicable".
pub(crate) fn classify_scan_state(rows: &[ScanStateRow]) -> ScanState {
    if rows.iter().any(|r| r.status == "completed") {
        return ScanState::Completed;
    }
    if rows
        .iter()
        .any(|r| r.status == "pending" || r.status == "running")
    {
        return ScanState::InProgress;
    }
    // Remaining rows are terminal-but-not-completed: either genuine failures or
    // "not applicable" rows (the dedicated `not_applicable` status from #1470,
    // or a legacy `failed` row carrying the does-not-apply marker). A genuine
    // failure outranks not-applicable because a crashed scanner means the
    // artifact is NOT vetted.
    let has_genuine_failure = rows
        .iter()
        .any(|r| r.status == "failed" && !r.is_not_applicable());
    if has_genuine_failure {
        return ScanState::Failed;
    }
    if rows.is_empty() {
        return ScanState::NeverScanned;
    }
    // Rows exist, none completed, none in-progress, none a genuine failure.
    // Only when every one of them is a "not applicable" marker does scanning
    // genuinely not apply. A row whose status this build does not recognise
    // (a status added by a newer release, read by an older node during a
    // rolling upgrade) proves nothing about the artifact, so it is not vetted:
    // fail closed rather than fall through to "not applicable".
    if rows.iter().all(ScanStateRow::is_not_applicable) {
        ScanState::NotApplicable
    } else {
        ScanState::Failed
    }
}

#[cfg(ak_test_shard = "services-2")]
#[cfg(test)]
mod tests {
    use super::*;

    fn row(status: &str, error_message: Option<&str>) -> ScanStateRow {
        ScanStateRow {
            status: status.to_string(),
            error_message: error_message.map(|s| s.to_string()),
            scan_completeness_reason: None,
        }
    }

    fn completed_with_reason(reason: &str) -> ScanStateRow {
        ScanStateRow {
            scan_completeness_reason: Some(reason.to_string()),
            ..row("completed", None)
        }
    }

    /// An operating-system package with no release is refused by every gate
    /// that honours `block_unscanned`, even though its scans completed.
    #[test]
    fn test_os_release_unknown_is_inconclusive_and_unscanned() {
        let unknown = completed_with_reason(OS_RELEASE_UNKNOWN_REASON);
        let state = classify_gated_scan_state(
            &[unknown.clone(), row("completed", None)],
            &[unknown, row("completed", None)],
        );
        assert_eq!(state, ScanState::Inconclusive);
        assert!(state.is_unscanned());
        assert_eq!(state.reason_token(), "os_release_unknown");
    }

    /// An archive the scan did not fully read is refused, except in a generic
    /// repository. Neither scan is reused for another upload.
    #[test]
    fn test_an_unread_archive_is_refused_except_in_generic() {
        for (reason, wanted) in [
            (ARCHIVE_UNREAD_REASON, ScanState::ArchiveUnread),
            (ARCHIVE_UNREAD_IN_GENERIC_REASON, ScanState::Completed),
        ] {
            let rows = [completed_with_reason(reason)];
            assert_eq!(classify_gated_scan_state(&rows, &rows), wanted);
            assert!(reason.starts_with("the archive could not be fully"));
        }
        assert!(crate::services::scan_result_service::FIND_REUSABLE_SCAN_SQL
            .contains("NOT LIKE 'the archive could not be fully%'"));
    }

    /// A package disagreeing with the repository's distribution is refused too;
    /// the rows the upgrade or a generic repository writes are not.
    #[test]
    fn test_which_os_reasons_are_refused() {
        let rows = [completed_with_reason(OS_RELEASE_DISAGREES_REASON)];
        assert_eq!(
            classify_gated_scan_state(&rows, &rows),
            ScanState::Inconclusive
        );
        for reason in [OS_PACKAGE_IN_GENERIC_REASON, OS_PACKAGE_NOT_REGRADED_REASON] {
            let rows = [completed_with_reason(reason)];
            assert_eq!(
                classify_gated_scan_state(&rows, &rows),
                ScanState::Completed
            );
        }
        assert!(OS_RELEASE_UNKNOWN_REASON.starts_with(OS_RELEASE_REASON_PREFIX));
        assert!(OS_RELEASE_DISAGREES_REASON.starts_with(OS_RELEASE_REASON_PREFIX));
        assert!(OS_RELEASE_UNKNOWN_REASON.contains("/security/os-release"));
        // The reuse query excludes these by this prefix, as a literal.
        assert!(crate::services::scan_result_service::FIND_REUSABLE_SCAN_SQL
            .contains(&format!("NOT LIKE '{}", &OS_RELEASE_REASON_PREFIX[..32])));
    }

    /// A later scan that graded the package supersedes the inconclusive one: the
    /// old row is still in the full set, but no longer the latest completed one.
    #[test]
    fn test_a_later_graded_scan_clears_inconclusive() {
        let history = [
            completed_with_reason(OS_RELEASE_UNKNOWN_REASON),
            row("completed", None),
        ];
        assert_eq!(
            classify_gated_scan_state(&history, &[row("completed", None)]),
            ScanState::Completed
        );
    }

    /// `classify_scan_state` is shared with the promotion paths and stays
    /// any-completed-wins, and no other format's incomplete row is inconclusive:
    /// only the exact reason counts. The strings are the ones those paths write.
    #[test]
    fn test_other_incomplete_scans_keep_their_gating() {
        let others = [
            completed_with_reason(
                "Grype cataloged no components; artifact contents were not recognized",
            ),
            completed_with_reason("no scanner cataloged this package"),
            completed_with_reason("partial rootfs extraction"),
            row("completed", None),
        ];
        for other in &others {
            let rows = [other.clone()];
            assert_eq!(
                classify_gated_scan_state(&rows, &rows),
                ScanState::Completed
            );
            assert!(!any_scanner_inconclusive(&rows));
        }
        assert_eq!(
            classify_scan_state(&[completed_with_reason(OS_RELEASE_UNKNOWN_REASON)]),
            ScanState::Completed,
            "the shared classifier itself is unchanged"
        );
        for rows in [
            vec![row("failed", Some("boom"))],
            vec![row("running", None)],
            vec![not_applicable_row()],
            vec![],
        ] {
            assert_eq!(
                classify_gated_scan_state(&rows, &rows),
                classify_scan_state(&rows)
            );
        }
    }

    fn not_applicable_row() -> ScanStateRow {
        row(
            "failed",
            Some("Scanner ImageScanner does not apply to this artifact format"),
        )
    }

    #[test]
    fn test_is_not_applicable_marker_detected() {
        assert!(not_applicable_row().is_not_applicable());
    }

    // -----------------------------------------------------------------------
    // any_scanner_failed (#3142)
    // -----------------------------------------------------------------------

    #[test]
    fn test_any_scanner_failed_sees_a_crash_masked_by_another_engines_clean_scan() {
        // The #3142 shape: trivy crashed, grype then completed clean. Keying on
        // a single global newest row read `completed` and the gate went quiet.
        // One row per scan_type means the crash keeps its own slot.
        let rows = [
            row("failed", Some("trivy: unexpected EOF")),
            row("completed", None),
        ];
        assert!(
            any_scanner_failed(&rows),
            "a clean scan by another engine must not mask a crashed scanner"
        );
    }

    #[test]
    fn test_any_scanner_failed_quiet_when_all_engines_healthy() {
        // Positive control for the inverse: without this, the test above could
        // pass by returning true unconditionally.
        for rows in [
            vec![row("completed", None)],
            vec![row("completed", None), row("completed", None)],
            vec![row("completed", None), row("pending", None)],
            vec![row("running", None)],
            vec![],
        ] {
            assert!(
                !any_scanner_failed(&rows),
                "no genuine failure -> block_on_fail must stay quiet: {rows:?}"
            );
        }
    }

    #[test]
    fn test_any_scanner_failed_counts_a_row_reopened_for_a_retry() {
        let retrying = ScanStateRow {
            status: "running".to_string(),
            error_message: Some(format!(
                "{RETRYING_AFTER_FAILURE_PREFIX}grype did not finish within \
                 SCANNER_PROCESS_TIMEOUT_SECS=30s"
            )),
            scan_completeness_reason: None,
        };
        assert!(retrying.is_retrying_after_failure());
        assert!(
            any_scanner_failed(&[row("completed", None), retrying]),
            "a recorded failure stands while its retry runs (#5942)"
        );
        assert!(
            !any_scanner_failed(&[row("running", None)]),
            "a first run is not a failure"
        );
        assert!(
            !any_scanner_failed(&[row(
                "completed",
                Some(&format!("{RETRYING_AFTER_FAILURE_PREFIX}x"))
            )]),
            "only a running row carries the retry's failure"
        );
    }

    #[test]
    fn test_any_scanner_failed_ignores_not_applicable_rows() {
        // Load-bearing over-block guard. Widening block_on_fail from one global
        // row to "any scanner" would otherwise start blocking every artifact in
        // every repo where an enabled engine simply does not apply to the
        // format — a security gate turned into an outage. Covers BOTH the
        // dedicated `not_applicable` status (#1470) and the legacy
        // `failed` + "does not apply" marker.
        assert!(
            !any_scanner_failed(&[not_applicable_row()]),
            "a legacy 'failed' + does-not-apply row is not a crash"
        );
        assert!(
            !any_scanner_failed(&[row("not_applicable", None)]),
            "the dedicated not_applicable status is not a crash"
        );
        assert!(
            !any_scanner_failed(&[row("completed", None), not_applicable_row()]),
            "a completed scan alongside a not-applicable engine must not block"
        );
        // ...but a genuine crash sitting next to a not-applicable row still fires.
        assert!(
            any_scanner_failed(&[not_applicable_row(), row("failed", Some("grype: OOM"))]),
            "a real crash must still fire even when another engine is not applicable"
        );
    }

    #[test]
    fn test_is_not_applicable_genuine_failure_is_not_marker() {
        // A failed row whose message is a real crash must NOT read as
        // not-applicable -- otherwise a crashed scanner would silently pass.
        assert!(!row("failed", Some("scanner timed out after 300s")).is_not_applicable());
        assert!(!row("failed", None).is_not_applicable());
    }

    #[test]
    fn test_is_not_applicable_requires_failed_status() {
        // Only `failed` rows carry the not-applicable marker; a completed or
        // running row is never a marker regardless of message contents.
        assert!(!row("completed", Some("does not apply")).is_not_applicable());
        assert!(!row("running", Some("does not apply")).is_not_applicable());
    }

    #[test]
    fn test_classify_never_scanned_when_no_rows() {
        assert_eq!(classify_scan_state(&[]), ScanState::NeverScanned);
    }

    #[test]
    fn test_classify_completed_wins() {
        // Any completed scan means the artifact is vetted, even alongside a
        // failed or in-progress scan of another type.
        let rows = vec![
            row("failed", Some("crashed")),
            row("completed", None),
            row("running", None),
        ];
        assert_eq!(classify_scan_state(&rows), ScanState::Completed);
    }

    #[test]
    fn test_classify_in_progress_when_no_completed() {
        assert_eq!(
            classify_scan_state(&[row("pending", None)]),
            ScanState::InProgress
        );
        assert_eq!(
            classify_scan_state(&[row("running", None)]),
            ScanState::InProgress
        );
        // In-progress outranks a genuine failure of another scan type.
        let rows = vec![row("failed", Some("crashed")), row("running", None)];
        assert_eq!(classify_scan_state(&rows), ScanState::InProgress);
    }

    #[test]
    fn test_classify_failed_genuine_crash() {
        assert_eq!(
            classify_scan_state(&[row("failed", Some("scanner crashed"))]),
            ScanState::Failed
        );
    }

    #[test]
    fn test_classify_genuine_failure_outranks_not_applicable() {
        // One scanner did not apply, another genuinely crashed: the artifact is
        // NOT vetted, so the state must be Failed (unscanned), not NotApplicable.
        let rows = vec![not_applicable_row(), row("failed", Some("OOM killed"))];
        assert_eq!(classify_scan_state(&rows), ScanState::Failed);
    }

    #[test]
    fn test_classify_not_applicable_when_all_rows_are_markers() {
        let rows = vec![not_applicable_row(), not_applicable_row()];
        assert_eq!(classify_scan_state(&rows), ScanState::NotApplicable);
    }

    /// #1470: a row carrying the dedicated `not_applicable` status (no error
    /// message text required) is recognized as not-applicable, just like the
    /// legacy `failed` + marker rows.
    #[test]
    fn test_is_not_applicable_dedicated_status() {
        assert!(row("not_applicable", None).is_not_applicable());
        assert!(row("not_applicable", Some("does not apply")).is_not_applicable());
    }

    /// #1470: an artifact whose every scan is the dedicated `not_applicable`
    /// status classifies as NotApplicable (scanned-OK), NOT Failed and NOT
    /// unscanned. This is the regression guard that such scans no longer block
    /// promotion under block_unscanned.
    #[test]
    fn test_classify_not_applicable_dedicated_status_rows() {
        let rows = vec![
            row("not_applicable", Some("Scanner Grype does not apply")),
            row(
                "not_applicable",
                Some("Scanner ImageScanner does not apply"),
            ),
        ];
        assert_eq!(classify_scan_state(&rows), ScanState::NotApplicable);
    }

    /// #1470: the dedicated status and the legacy marker can coexist (mixed
    /// historical + fresh rows) and still classify as NotApplicable.
    #[test]
    fn test_classify_mixed_dedicated_and_legacy_not_applicable() {
        let rows = vec![row("not_applicable", None), not_applicable_row()];
        assert_eq!(classify_scan_state(&rows), ScanState::NotApplicable);
    }

    /// #1470: a genuine crash still outranks a dedicated `not_applicable` row,
    /// so a half-vetted artifact is never silently passed.
    #[test]
    fn test_classify_genuine_failure_outranks_dedicated_not_applicable() {
        let rows = vec![
            row("not_applicable", None),
            row("failed", Some("OOM killed")),
        ];
        assert_eq!(classify_scan_state(&rows), ScanState::Failed);
    }

    #[test]
    fn test_is_unscanned_matrix() {
        // The gate must fire for these three states...
        assert!(ScanState::NeverScanned.is_unscanned());
        assert!(ScanState::InProgress.is_unscanned());
        assert!(ScanState::Failed.is_unscanned());
        // ...and must NOT fire for these two (they pass).
        assert!(!ScanState::Completed.is_unscanned());
        assert!(!ScanState::NotApplicable.is_unscanned());
    }

    #[test]
    fn test_reason_token_stable_values() {
        assert_eq!(ScanState::Completed.reason_token(), "completed");
        assert_eq!(ScanState::InProgress.reason_token(), "scan_in_progress");
        assert_eq!(ScanState::Failed.reason_token(), "scan_failed");
        assert_eq!(ScanState::NeverScanned.reason_token(), "never_scanned");
        assert_eq!(ScanState::NotApplicable.reason_token(), "not_applicable");
    }

    #[test]
    fn test_marker_constant_matches_scanner_phrase() {
        // Guards the coupling to scanner_service's "does not apply to this
        // artifact format" message. If that phrasing changes, this and the
        // not-applicable detection must change together.
        assert_eq!(NOT_APPLICABLE_MARKER, "does not apply");
        assert!(not_applicable_row()
            .error_message
            .unwrap()
            .contains(NOT_APPLICABLE_MARKER));
    }

    // -- property tests --------------------------------------------------------

    use proptest::prelude::*;

    fn any_row() -> impl Strategy<Value = ScanStateRow> {
        let status = prop_oneof![
            Just("completed"),
            Just("pending"),
            Just("running"),
            Just("failed"),
            Just(NOT_APPLICABLE_STATUS),
            Just("some_future_status"),
        ];
        let message = prop_oneof![
            Just(None),
            Just(Some("scanner crashed".to_string())),
            Just(Some(format!(
                "trivy {NOT_APPLICABLE_MARKER} to this format"
            ))),
        ];
        (status, message).prop_map(|(status, error_message)| ScanStateRow {
            status: status.to_string(),
            error_message,
            scan_completeness_reason: None,
        })
    }

    fn genuine_failure(r: &ScanStateRow) -> bool {
        (r.status == "failed" && !r.is_not_applicable()) || r.is_retrying_after_failure()
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(4000))]

        /// Row order comes from SQL and must not change the verdict.
        #[test]
        fn classification_ignores_row_order(
            rows in proptest::collection::vec(any_row(), 0..6).prop_shuffle(),
            seed in any::<u64>(),
        ) {
            let mut rotated = rows.clone();
            if !rotated.is_empty() {
                let k = (seed as usize) % rotated.len();
                rotated.rotate_left(k);
            }
            rotated.reverse();
            prop_assert_eq!(classify_scan_state(&rows), classify_scan_state(&rotated));
            prop_assert_eq!(any_scanner_failed(&rows), any_scanner_failed(&rotated));
        }

        /// Fail closed: with no completed scan, anything still in flight or
        /// genuinely crashed keeps the artifact unscanned.
        #[test]
        fn no_completed_scan_and_unfinished_work_is_unscanned(
            rows in proptest::collection::vec(any_row(), 0..6),
        ) {
            let completed = rows.iter().any(|r| r.status == "completed");
            let unfinished = rows
                .iter()
                .any(|r| r.status == "pending" || r.status == "running" || genuine_failure(r));
            if !completed && (unfinished || rows.is_empty()) {
                prop_assert!(classify_scan_state(&rows).is_unscanned(), "{:?}", rows);
            }
        }

        /// The only ways to pass the unscanned gate: a completed scan, or
        /// at least one row and every row a "not applicable" marker.
        #[test]
        fn passing_the_gate_needs_a_completed_scan_or_all_not_applicable(
            rows in proptest::collection::vec(any_row(), 0..6),
        ) {
            if !classify_scan_state(&rows).is_unscanned() {
                let completed = rows.iter().any(|r| r.status == "completed");
                let all_na = !rows.is_empty() && rows.iter().all(|r| r.is_not_applicable());
                prop_assert!(completed || all_na, "{:?}", rows);
            }
        }

        /// `Failed` and `any_scanner_failed` share one definition of a crash.
        #[test]
        fn failed_state_implies_any_scanner_failed(
            rows in proptest::collection::vec(any_row(), 0..6),
        ) {
            let known = ["completed", "pending", "running", "failed", NOT_APPLICABLE_STATUS];
            let unrecognised = rows.iter().any(|r| !known.contains(&r.status.as_str()));
            if classify_scan_state(&rows) == ScanState::Failed {
                prop_assert!(any_scanner_failed(&rows) || unrecognised);
            }
            prop_assert_eq!(any_scanner_failed(&rows), rows.iter().any(genuine_failure));
        }
    }

    /// A status this build does not know must not read as "not applicable".
    #[test]
    fn an_unrecognised_status_is_unscanned_not_not_applicable() {
        let rows = [row("some_future_status", None)];
        assert_eq!(classify_scan_state(&rows), ScanState::Failed);
        assert!(classify_scan_state(&rows).is_unscanned());

        let rows = [
            row(NOT_APPLICABLE_STATUS, None),
            row("some_future_status", None),
        ];
        assert!(classify_scan_state(&rows).is_unscanned());
    }
}
