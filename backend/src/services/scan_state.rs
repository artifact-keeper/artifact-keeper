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

/// `scan_results.scan_completeness_reason` on a scan of an operating-system
/// package whose distribution release could not be established.
///
/// The CVE engine grades a Debian, RPM or Alpine package only against a
/// release, so such a scan assessed nothing however many components it
/// cataloged. The exact string is the signal: [`ScanStateRow::is_inconclusive`]
/// compares it, so no other format's `partial` or `not_cataloged` row, each of
/// which carries its own reason, changes how it is gated.
///
/// The text is the one 1.12 writes, endpoint included, although this line has
/// no distribution setting: a database upgraded from here keeps refusing these
/// rows, and there the setting it names exists.
pub(crate) const OS_RELEASE_UNKNOWN_REASON: &str = "the distribution release of this operating-system package could not be established, so it was not graded; set the repository's distribution: PUT /api/v1/repositories/{key}/security/os-release";

/// What the reasons `block_unscanned` refuses start with. The scan-reuse query
/// excludes rows by it.
#[cfg(test)]
pub(crate) const OS_RELEASE_REASON_PREFIX: &str =
    "the distribution release of this operating-system package";

/// A file named as an operating-system package in a repository of a format with
/// no distribution (`generic` and every format but Debian, RPM and Alpine):
/// never graded, and never refused for that, since such a repository holds any
/// bytes under any name.
pub(crate) const OS_PACKAGE_IN_GENERIC_REASON: &str = "named as an operating-system package in a repository with no distribution release, so it was not graded";

/// What the upgrade migration marks an existing ungraded row with. Not refused,
/// so the upgrade takes nothing offline.
pub(crate) const OS_PACKAGE_NOT_REGRADED_REASON: &str = "scanned before operating-system packages were graded against a distribution release; rescan to grade it";

/// The reason a NEW scan of a hosted Debian, RPM or Alpine package is recorded
/// with. This line cannot grade such a package at all, so every one of them
/// gets it. The one place that decides whether those scans are refused:
/// [`OS_RELEASE_UNKNOWN_REASON`] is refused by `block_unscanned`,
/// [`OS_PACKAGE_NOT_REGRADED_REASON`] is not.
pub(crate) const HOSTED_OS_PACKAGE_UNGRADED_REASON: &str = OS_RELEASE_UNKNOWN_REASON;

/// All `scan_results` statuses for an artifact, used to classify scan state.
pub(crate) const SCAN_STATE_SQL: &str = r#"
    SELECT status, error_message, scan_completeness_reason
    FROM scan_results
    WHERE artifact_id = $1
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
    FROM scan_results
    WHERE artifact_id = $1
    ORDER BY scan_type, completed_at DESC NULLS LAST, created_at DESC
"#;

/// The latest COMPLETED `scan_results` row per `scan_type` for an artifact: what
/// each scanner last concluded about it.
///
/// Not [`LATEST_PER_SCAN_TYPE_SQL`], where a `failed` row is the latest as soon
/// as a rescan crashes (`fail_scan` stamps `completed_at` too). A scanner that
/// could not grade an operating-system package and then crashed on the rescan
/// has still graded nothing, so its last conclusion has to outlive the crash.
/// Only a later scan by the same scanner that completes replaces it.
pub(crate) const LATEST_COMPLETED_PER_SCAN_TYPE_SQL: &str = r#"
    SELECT DISTINCT ON (scan_type) status, error_message, scan_completeness_reason
    FROM scan_results
    WHERE artifact_id = $1 AND status = 'completed'
    ORDER BY scan_type, completed_at DESC NULLS LAST, created_at DESC
"#;

/// Run [`LATEST_COMPLETED_PER_SCAN_TYPE_SQL`] for one artifact.
pub(crate) async fn latest_completed_per_scan_type(
    db: &sqlx::PgPool,
    artifact_id: uuid::Uuid,
) -> crate::error::Result<Vec<ScanStateRow>> {
    sqlx::query_as(LATEST_COMPLETED_PER_SCAN_TYPE_SQL)
        .bind(artifact_id)
        .fetch_all(db)
        .await
        .map_err(|e| crate::error::AppError::Database(e.to_string()))
}

/// Whether ANY scanner's last completed scan could not grade an
/// operating-system package. Input must be the rows returned by
/// [`LATEST_COMPLETED_PER_SCAN_TYPE_SQL`]: a later scan that failed does not
/// clear this.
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
                        | OS_PACKAGE_IN_GENERIC_REASON
                        | OS_PACKAGE_NOT_REGRADED_REASON
                )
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
    classify_scan_state(rows)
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
        .any(|r| r.status == "failed" && !r.is_not_applicable())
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
    /// A completed scan of an operating-system package that graded nothing:
    /// see [`OS_RELEASE_UNKNOWN_REASON`].
    fn is_inconclusive(&self) -> bool {
        self.status == "completed"
            && self.scan_completeness_reason.as_deref() == Some(OS_RELEASE_UNKNOWN_REASON)
    }

    /// A row is "not applicable" (the scanner does not apply to this format,
    /// rather than a genuine crash) when:
    ///
    /// * its status is the dedicated `not_applicable` terminal status (#1470,
    ///   the canonical path for rows persisted from migration 124 onward), or
    /// * (legacy) its status is `failed` and its error message carries the
    ///   [`NOT_APPLICABLE_MARKER`] sentinel — historical rows written before the
    ///   dedicated status existed.
    fn is_not_applicable(&self) -> bool {
        if self.status == NOT_APPLICABLE_STATUS {
            return true;
        }
        self.status == "failed"
            && self
                .error_message
                .as_deref()
                .map(|m| m.contains(NOT_APPLICABLE_MARKER))
                .unwrap_or(false)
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
    /// package, which is graded only against a distribution release.
    Inconclusive,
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
        }
    }
}

/// Classify an artifact's scan state from the full set of its `scan_results`
/// rows. Pure (no DB) so the precedence rules are unit-testable.
///
/// Precedence: any completed scan -> `Completed`; else any in-progress
/// (pending/running) -> `InProgress`; else any genuine failure -> `Failed`;
/// else if rows exist and they are all "not applicable" markers ->
/// `NotApplicable`; else (no rows) -> `NeverScanned`.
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
    // Rows exist, none completed, none in-progress, none a genuine failure ->
    // every row is "not applicable".
    ScanState::NotApplicable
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

    /// An operating-system package no scan graded is refused by every gate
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

    /// The rows the upgrade or a repository with no distribution writes are
    /// not refused. A new scan of a hosted package is, through the one
    /// constant that decides it.
    #[test]
    fn test_which_os_reasons_are_refused() {
        for reason in [OS_PACKAGE_IN_GENERIC_REASON, OS_PACKAGE_NOT_REGRADED_REASON] {
            let rows = [completed_with_reason(reason)];
            assert_eq!(
                classify_gated_scan_state(&rows, &rows),
                ScanState::Completed
            );
            assert!(any_scanner_left_os_package_ungraded(&rows));
        }
        let hosted = [completed_with_reason(HOSTED_OS_PACKAGE_UNGRADED_REASON)];
        assert_eq!(
            classify_gated_scan_state(&hosted, &hosted),
            ScanState::Inconclusive
        );
        assert!(any_scanner_left_os_package_ungraded(&hosted));
        assert!(OS_RELEASE_UNKNOWN_REASON.starts_with(OS_RELEASE_REASON_PREFIX));
        // The reuse query excludes these by this prefix, as a literal.
        assert!(crate::services::scan_result_service::FIND_REUSABLE_SCAN_SQL
            .contains(&format!("NOT LIKE '{}", &OS_RELEASE_REASON_PREFIX[..32])));
    }

    /// A rescan that fails is not the scanner's last conclusion: the rows of
    /// the latest-completed query still hold the ungraded scan.
    #[test]
    fn test_a_failed_rescan_is_not_a_conclusion() {
        let ungraded = completed_with_reason(OS_RELEASE_UNKNOWN_REASON);
        let history = [ungraded.clone(), row("failed", Some("boom"))];
        assert_eq!(
            classify_gated_scan_state(&history, &[ungraded]),
            ScanState::Inconclusive
        );
        // The any-status read would hand the failed row in, and any completed
        // row would then make the artifact a scanned one.
        assert_eq!(
            classify_gated_scan_state(&history, &[row("failed", Some("boom"))]),
            ScanState::Completed
        );
    }

    /// `classify_scan_state` stays any-completed-wins, and no other format's
    /// incomplete row is inconclusive: only the exact reason counts.
    #[test]
    fn test_other_incomplete_scans_keep_their_gating() {
        let others = [
            completed_with_reason(
                "Grype cataloged no components; artifact contents were not recognized",
            ),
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
            assert!(!any_scanner_left_os_package_ungraded(&rows));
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
}
