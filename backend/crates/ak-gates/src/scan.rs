//! The scan half of the gates: what an artifact's `scan_results` rows say
//! about whether it has been vetted, and the policy gates that read that.
//!
//! The backend reduces each row to a [`ScanRow`] (its status, two facts read
//! out of its error text, and its completeness reason) and asks the questions
//! here. The text matching
//! stays in the backend; every decision taken on the result is in this file.

/// The value of `scan_results.status`, plus [`ScanRowStatus::Unknown`] for a
/// value this build does not recognise (one a newer node writes during a
/// rolling upgrade). An unknown status never counts as vetted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub enum ScanRowStatus {
    /// The scan finished and its findings are on record.
    Completed,
    /// Queued, not yet started.
    Pending,
    /// A scanner is working on it.
    Running,
    /// The scanner crashed or errored.
    Failed,
    /// The scanner does not apply to this artifact's format (#1470).
    NotApplicable,
    /// A value this build does not recognise.
    Unknown,
}

impl ScanRowStatus {
    /// The values this build writes.
    pub const KNOWN: [Self; 5] = [
        Self::Completed,
        Self::Pending,
        Self::Running,
        Self::Failed,
        Self::NotApplicable,
    ];

    /// Decode a stored value. Exact match only.
    pub fn parse(raw: &str) -> Self {
        match raw {
            "completed" => Self::Completed,
            "pending" => Self::Pending,
            "running" => Self::Running,
            "failed" => Self::Failed,
            "not_applicable" => Self::NotApplicable,
            _ => Self::Unknown,
        }
    }

    /// The stored value, or `None` for [`ScanRowStatus::Unknown`].
    pub fn as_str(self) -> Option<&'static str> {
        match self {
            Self::Completed => Some("completed"),
            Self::Pending => Some("pending"),
            Self::Running => Some("running"),
            Self::Failed => Some("failed"),
            Self::NotApplicable => Some("not_applicable"),
            Self::Unknown => None,
        }
    }
}

/// What `scan_results.scan_completeness_reason` says the scan could not grade.
/// The backend maps each exact string it writes to one of these.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub enum CompletenessReason {
    /// The distribution release of an operating-system package could not be
    /// established.
    OsReleaseUnknown,
    /// The package names another release than the repository's setting.
    OsReleaseDisagrees,
    /// An operating-system package in a repository with no distribution. Not
    /// refused.
    OsPackageInGeneric,
    /// Scanned before packages were graded against a release. Not refused.
    OsPackageNotRegraded,
    /// The scan did not see the whole archive.
    ArchiveUnread,
    /// The same in a repository that holds any kind of file. Not refused.
    ArchiveUnreadInGeneric,
    /// No reason, or one that does not change how the row is gated.
    Other,
}

/// One `scan_results` row, reduced to what the gates read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub struct ScanRow {
    pub status: ScanRowStatus,
    /// The row's error text carries the legacy (pre-#1470) "does not apply"
    /// marker. Only meaningful on a `Failed` row.
    pub does_not_apply_marker: bool,
    /// The row's error text carries the "retrying after a failed attempt"
    /// prefix (#5942). Only meaningful on a `Running` row.
    pub retry_marker: bool,
    /// What the scan could not grade. Only meaningful on a `Completed` row.
    pub completeness: CompletenessReason,
}

impl ScanRow {
    /// The scanner does not apply to this format (rather than having
    /// crashed): the dedicated status, or a legacy `Failed` row carrying the
    /// marker.
    pub fn is_not_applicable(self) -> bool {
        match self.status {
            ScanRowStatus::NotApplicable => true,
            ScanRowStatus::Failed => self.does_not_apply_marker,
            ScanRowStatus::Completed
            | ScanRowStatus::Pending
            | ScanRowStatus::Running
            | ScanRowStatus::Unknown => false,
        }
    }

    /// A row reopened for a retry after a recorded failure (#5942). It keeps
    /// counting as that failure while the retry runs.
    pub fn is_retrying_after_failure(self) -> bool {
        match self.status {
            ScanRowStatus::Running => self.retry_marker,
            ScanRowStatus::Completed
            | ScanRowStatus::Pending
            | ScanRowStatus::Failed
            | ScanRowStatus::NotApplicable
            | ScanRowStatus::Unknown => false,
        }
    }

    /// A scanner crash: `Failed`, and not a "does not apply" row.
    pub fn is_genuine_failure(self) -> bool {
        match self.status {
            ScanRowStatus::Failed => !self.does_not_apply_marker,
            ScanRowStatus::Completed
            | ScanRowStatus::Pending
            | ScanRowStatus::Running
            | ScanRowStatus::NotApplicable
            | ScanRowStatus::Unknown => false,
        }
    }

    /// The completeness reason of a completed scan; `Other` on any other row.
    fn completed_reason(self) -> CompletenessReason {
        match self.status {
            ScanRowStatus::Completed => self.completeness,
            ScanRowStatus::Pending
            | ScanRowStatus::Running
            | ScanRowStatus::Failed
            | ScanRowStatus::NotApplicable
            | ScanRowStatus::Unknown => CompletenessReason::Other,
        }
    }

    /// A completed scan that could not grade an operating-system package for
    /// want of its release, where that is refused.
    pub fn is_inconclusive(self) -> bool {
        match self.completed_reason() {
            CompletenessReason::OsReleaseUnknown | CompletenessReason::OsReleaseDisagrees => true,
            CompletenessReason::OsPackageInGeneric
            | CompletenessReason::OsPackageNotRegraded
            | CompletenessReason::ArchiveUnread
            | CompletenessReason::ArchiveUnreadInGeneric
            | CompletenessReason::Other => false,
        }
    }

    /// A completed scan that did not see the whole archive, where that is
    /// refused.
    pub fn is_refused_archive_unread(self) -> bool {
        match self.completed_reason() {
            CompletenessReason::ArchiveUnread => true,
            CompletenessReason::OsReleaseUnknown
            | CompletenessReason::OsReleaseDisagrees
            | CompletenessReason::OsPackageInGeneric
            | CompletenessReason::OsPackageNotRegraded
            | CompletenessReason::ArchiveUnreadInGeneric
            | CompletenessReason::Other => false,
        }
    }

    /// A completed scan that left an operating-system package ungraded,
    /// refused or not.
    pub fn left_os_package_ungraded(self) -> bool {
        match self.completed_reason() {
            CompletenessReason::OsReleaseUnknown
            | CompletenessReason::OsReleaseDisagrees
            | CompletenessReason::OsPackageInGeneric
            | CompletenessReason::OsPackageNotRegraded => true,
            CompletenessReason::ArchiveUnread
            | CompletenessReason::ArchiveUnreadInGeneric
            | CompletenessReason::Other => false,
        }
    }

    /// A completed scan that did not see the whole archive, refused or not.
    pub fn left_archive_unread(self) -> bool {
        match self.completed_reason() {
            CompletenessReason::ArchiveUnread | CompletenessReason::ArchiveUnreadInGeneric => true,
            CompletenessReason::OsReleaseUnknown
            | CompletenessReason::OsReleaseDisagrees
            | CompletenessReason::OsPackageInGeneric
            | CompletenessReason::OsPackageNotRegraded
            | CompletenessReason::Other => false,
        }
    }
}

/// An artifact's overall scan state, from all of its `scan_results` rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub enum ScanState {
    /// At least one scan completed. The severity gates take over from here.
    Completed,
    /// No completed scan, but at least one is pending or running.
    InProgress,
    /// No completed scan, none in progress, and a row that proves nothing
    /// about the artifact: a crash, or a status this build does not
    /// recognise.
    Failed,
    /// No rows at all.
    NeverScanned,
    /// Rows exist and every one says the scanner does not apply. Treated as
    /// scanned: there is nothing a scanner could have said.
    NotApplicable,
    /// Some scanner's last completed scan could not grade an operating-system
    /// package: its distribution release is unknown, or disagrees with the
    /// repository's (GHSA-x3mh-8r9w-7f29). Holds whatever another scanner
    /// completed. Decided by [`classify_gated_scan_state`], never by
    /// [`classify_scan_state`].
    Inconclusive,
    /// Some scanner's last completed scan did not see the whole archive, in a
    /// repository where that is refused (GHSA-66xj-rrf9-ww99). Decided like
    /// [`ScanState::Inconclusive`], which wins when both hold.
    ArchiveUnread,
}

impl ScanState {
    /// The artifact counts as unscanned: no scan completed and the reason is
    /// not "scanning does not apply", or some scanner's last completed scan is
    /// one the gates refuse ([`ScanState::Inconclusive`],
    /// [`ScanState::ArchiveUnread`]). The `block_unscanned` gate and the CVE
    /// rule fire on exactly these states.
    pub fn is_unscanned(self) -> bool {
        match self {
            ScanState::InProgress
            | ScanState::Failed
            | ScanState::NeverScanned
            | ScanState::Inconclusive
            | ScanState::ArchiveUnread => true,
            ScanState::Completed | ScanState::NotApplicable => false,
        }
    }

    /// A short, stable token for violation details and logs.
    pub fn reason_token(self) -> &'static str {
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

/// Classify an artifact's scan state from all of its rows.
///
/// Precedence: any completed scan is `Completed`; else any pending or
/// running row is `InProgress`; else any genuine failure is `Failed`; else no
/// rows is `NeverScanned`; else `NotApplicable` only when every row says the
/// scanner does not apply, and `Failed` otherwise (a row with a status this
/// build does not recognise proves nothing, so it fails closed).
pub fn classify_scan_state(rows: &[ScanRow]) -> ScanState {
    if rows.iter().any(|r| r.status == ScanRowStatus::Completed) {
        return ScanState::Completed;
    }
    if rows
        .iter()
        .any(|r| r.status == ScanRowStatus::Pending || r.status == ScanRowStatus::Running)
    {
        return ScanState::InProgress;
    }
    if rows.iter().any(|r| r.is_genuine_failure()) {
        return ScanState::Failed;
    }
    if rows.is_empty() {
        return ScanState::NeverScanned;
    }
    if rows.iter().all(|r| r.is_not_applicable()) {
        ScanState::NotApplicable
    } else {
        ScanState::Failed
    }
}

/// The scan state every gate that honours `block_unscanned` reads.
///
/// [`classify_scan_state`] over all the artifact's rows, unless some
/// scanner's last completed scan is refused for what it could not grade: an
/// ungraded operating-system package is `Inconclusive`, else an unread
/// archive is `ArchiveUnread`, whatever else completed and whatever failed
/// since. The second argument is one row per scanner: its latest completed.
pub fn classify_gated_scan_state(
    rows: &[ScanRow],
    latest_completed_per_scan_type: &[ScanRow],
) -> ScanState {
    if latest_completed_per_scan_type
        .iter()
        .any(|r| r.is_inconclusive())
    {
        return ScanState::Inconclusive;
    }
    if latest_completed_per_scan_type
        .iter()
        .any(|r| r.is_refused_archive_unread())
    {
        return ScanState::ArchiveUnread;
    }
    classify_scan_state(rows)
}

/// Whether any scanner's last completed scan left an operating-system package
/// ungraded, refused or not. The input is one row per scanner: its latest
/// completed.
pub fn any_scanner_left_os_package_ungraded(latest_completed_per_scan_type: &[ScanRow]) -> bool {
    latest_completed_per_scan_type
        .iter()
        .any(|r| r.left_os_package_ungraded())
}

/// Whether any scanner's last completed scan did not see the whole archive,
/// refused or not. The input is one row per scanner: its latest completed.
pub fn any_scanner_left_archive_unread(latest_completed_per_scan_type: &[ScanRow]) -> bool {
    latest_completed_per_scan_type
        .iter()
        .any(|r| r.left_archive_unread())
}

/// Whether any scanner's latest row is a failure (#3142). The input is one
/// row per scanner: its latest. A "does not apply" row is not a failure; a
/// row reopened for a retry after a failure still is.
pub fn any_scanner_failed(latest_per_scan_type: &[ScanRow]) -> bool {
    latest_per_scan_type
        .iter()
        .any(|r| r.is_genuine_failure() || r.is_retrying_after_failure())
}

/// Whether the `block_unscanned` gate fires (#1649): the policy sets it and
/// the artifact is unscanned per [`ScanState::is_unscanned`].
pub fn block_unscanned_violated(block_unscanned: bool, scan_state: ScanState) -> bool {
    block_unscanned && scan_state.is_unscanned()
}

/// Whether the `block_uncataloged` gate fires (#4994): the policy sets it and
/// some scanner's latest completed scan cataloged nothing.
pub fn block_uncataloged_violated(block_uncataloged: bool, uncataloged: bool) -> bool {
    block_uncataloged && uncataloged
}

/// Whether a rule with a CVE severity limit refuses auto-promotion on the
/// scan state alone: such a rule needs a scan to read, so it refuses an
/// unscanned artifact.
pub fn cve_rule_blocks_on_scan_state(state: ScanState) -> bool {
    state.is_unscanned()
}

/// Which post-scan gates apply to an artifact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PostScanGates {
    /// Some scanner's latest row is a failure, so `block_on_fail` may fire
    /// (#3142).
    pub block_on_fail_applies: bool,
    /// There is something on record to grade, so the `max_severity`
    /// threshold check must run.
    pub severity_applies: bool,
}

/// Decide which post-scan gates apply.
///
/// The severity check runs whenever there is anything to grade: a completed
/// scan, or unacknowledged findings left by a scanner that died before
/// marking its row completed. It does not depend on whether a scanner
/// failed.
pub fn post_scan_gates(
    any_scanner_failed: bool,
    has_completed_scan: bool,
    has_unacknowledged_findings: bool,
) -> PostScanGates {
    PostScanGates {
        block_on_fail_applies: any_scanner_failed,
        severity_applies: has_completed_scan || has_unacknowledged_findings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_statuses_round_trip() {
        for status in ScanRowStatus::KNOWN {
            let text = status.as_str().expect("a known status has stored text");
            assert_eq!(ScanRowStatus::parse(text), status);
        }
        assert_eq!(ScanRowStatus::Unknown.as_str(), None);
    }

    #[test]
    fn other_text_is_unknown() {
        for raw in ["", "COMPLETED", "completed ", "done", "not applicable"] {
            assert_eq!(ScanRowStatus::parse(raw), ScanRowStatus::Unknown, "{raw:?}");
        }
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// The most rows a harness considers. Every decision here is a fold of
    /// per-row facts with no counting, so four rows reach every combination
    /// of "some row is X" the precedence rules distinguish.
    const MAX_ROWS: usize = 4;

    /// Any slice of up to [`MAX_ROWS`] arbitrary rows.
    fn any_rows(storage: &[ScanRow; MAX_ROWS]) -> &[ScanRow] {
        let len: usize = kani::any();
        // The slice is a prefix of the storage array.
        kani::assume(len <= MAX_ROWS);
        &storage[..len]
    }

    /// The facts the precedence rules read, computed with a plain loop
    /// rather than the iterator adapters the function under proof uses.
    struct Facts {
        completed: bool,
        in_progress: bool,
        genuine_failure: bool,
        all_not_applicable: bool,
        unknown: bool,
    }

    fn facts(rows: &[ScanRow]) -> Facts {
        let mut f = Facts {
            completed: false,
            in_progress: false,
            genuine_failure: false,
            all_not_applicable: true,
            unknown: false,
        };
        let mut i = 0;
        while i < rows.len() {
            let r = rows[i];
            let not_applicable = r.status == ScanRowStatus::NotApplicable
                || (r.status == ScanRowStatus::Failed && r.does_not_apply_marker);
            f.completed |= r.status == ScanRowStatus::Completed;
            f.in_progress |=
                r.status == ScanRowStatus::Pending || r.status == ScanRowStatus::Running;
            f.genuine_failure |= r.status == ScanRowStatus::Failed && !r.does_not_apply_marker;
            f.all_not_applicable &= not_applicable;
            f.unknown |= r.status == ScanRowStatus::Unknown;
            i += 1;
        }
        f
    }

    /// The refusals the gated classifier reads from the latest completed
    /// rows, by the same kind of plain loop.
    struct Refusals {
        os_release: bool,
        archive: bool,
    }

    fn refusals(rows: &[ScanRow]) -> Refusals {
        let mut f = Refusals {
            os_release: false,
            archive: false,
        };
        let mut i = 0;
        while i < rows.len() {
            let r = rows[i];
            if r.status == ScanRowStatus::Completed {
                f.os_release |= r.completeness == CompletenessReason::OsReleaseUnknown
                    || r.completeness == CompletenessReason::OsReleaseDisagrees;
                f.archive |= r.completeness == CompletenessReason::ArchiveUnread;
            }
            i += 1;
        }
        f
    }

    /// The whole precedence table, both directions, over every set of up to
    /// four rows.
    #[kani::proof]
    #[kani::unwind(6)]
    fn classification_follows_the_precedence_table() {
        let storage: [ScanRow; MAX_ROWS] = kani::any();
        let rows = any_rows(&storage);
        let f = facts(rows);
        let expected = if f.completed {
            ScanState::Completed
        } else if f.in_progress {
            ScanState::InProgress
        } else if f.genuine_failure {
            ScanState::Failed
        } else if rows.is_empty() {
            ScanState::NeverScanned
        } else if f.all_not_applicable {
            ScanState::NotApplicable
        } else {
            ScanState::Failed
        };
        assert_eq!(classify_scan_state(rows), expected);
        kani::cover!(expected == ScanState::Completed && f.genuine_failure);
        kani::cover!(expected == ScanState::InProgress && f.genuine_failure);
        kani::cover!(expected == ScanState::Failed && f.genuine_failure);
        kani::cover!(expected == ScanState::Failed && !f.genuine_failure);
        kani::cover!(expected == ScanState::NeverScanned);
        kani::cover!(expected == ScanState::NotApplicable && rows.len() == MAX_ROWS);
    }

    /// An artifact counts as scanned only on evidence: a completed row, or
    /// rows that all say the scanner does not apply. No rows, a crash, a scan
    /// still running, or a status this build does not recognise never do.
    #[kani::proof]
    #[kani::unwind(6)]
    fn scanned_only_on_evidence() {
        let storage: [ScanRow; MAX_ROWS] = kani::any();
        let rows = any_rows(&storage);
        let f = facts(rows);
        let state = classify_scan_state(rows);
        if !state.is_unscanned() {
            assert!(f.completed || (!rows.is_empty() && f.all_not_applicable));
        }
        if rows.is_empty() {
            assert!(state.is_unscanned());
        }
        kani::cover!(!state.is_unscanned() && !f.completed, "does not apply");
        kani::cover!(state.is_unscanned() && rows.len() == MAX_ROWS);
    }

    /// A row with a status this build does not recognise never makes an
    /// artifact scanned: without a completed row beside it, the artifact is
    /// unscanned.
    #[kani::proof]
    #[kani::unwind(6)]
    fn unrecognised_row_status_is_not_vetting() {
        let storage: [ScanRow; MAX_ROWS] = kani::any();
        let rows = any_rows(&storage);
        let f = facts(rows);
        let state = classify_scan_state(rows);
        if f.unknown && !f.completed {
            assert!(state.is_unscanned());
            assert!(state != ScanState::NotApplicable);
        }
        kani::cover!(
            f.unknown && !f.completed && !f.in_progress && !f.genuine_failure,
            "only unknown and does-not-apply rows"
        );
        kani::cover!(f.unknown && f.completed, "unknown beside a completed row");
    }

    /// A scan still running or a scanner crash is never hidden by "does not
    /// apply" rows from other scanners.
    #[kani::proof]
    #[kani::unwind(6)]
    fn does_not_apply_never_hides_a_crash_or_a_running_scan() {
        let storage: [ScanRow; MAX_ROWS] = kani::any();
        let rows = any_rows(&storage);
        let f = facts(rows);
        let state = classify_scan_state(rows);
        if f.in_progress || f.genuine_failure {
            assert!(state != ScanState::NotApplicable);
            assert!(state != ScanState::NeverScanned);
        }
        kani::cover!(
            f.genuine_failure && !f.completed && rows.len() > 1,
            "a crash beside other rows"
        );
    }

    /// The gated table, both directions: a refused operating-system package,
    /// then a refused archive, then the ungated precedence. The two slices are
    /// independent, which covers more than the rows the backend reads.
    #[kani::proof]
    #[kani::unwind(6)]
    fn gated_classification_follows_its_table() {
        let storage: [ScanRow; MAX_ROWS] = kani::any();
        let rows = any_rows(&storage);
        let latest_storage: [ScanRow; MAX_ROWS] = kani::any();
        let latest = any_rows(&latest_storage);
        let f = facts(rows);
        let refused = refusals(latest);
        let expected = if refused.os_release {
            ScanState::Inconclusive
        } else if refused.archive {
            ScanState::ArchiveUnread
        } else if f.completed {
            ScanState::Completed
        } else if f.in_progress {
            ScanState::InProgress
        } else if f.genuine_failure {
            ScanState::Failed
        } else if rows.is_empty() {
            ScanState::NeverScanned
        } else if f.all_not_applicable {
            ScanState::NotApplicable
        } else {
            ScanState::Failed
        };
        let state = classify_gated_scan_state(rows, latest);
        assert_eq!(state, expected);
        kani::cover!(state == ScanState::Completed);
        kani::cover!(state == ScanState::InProgress);
        kani::cover!(state == ScanState::Failed);
        kani::cover!(state == ScanState::NeverScanned);
        kani::cover!(state == ScanState::NotApplicable);
        kani::cover!(state == ScanState::Inconclusive);
        kani::cover!(state == ScanState::ArchiveUnread);
        kani::cover!(
            state == ScanState::Inconclusive && refused.os_release && refused.archive,
            "both refusals present"
        );
    }

    /// One refused latest-completed row leaves the artifact unscanned,
    /// whatever the other rows of either set hold.
    #[kani::proof]
    #[kani::unwind(6)]
    fn a_refused_scan_is_never_vetted() {
        let storage: [ScanRow; MAX_ROWS] = kani::any();
        let rows = any_rows(&storage);
        let latest_storage: [ScanRow; MAX_ROWS] = kani::any();
        let latest = any_rows(&latest_storage);
        let at: usize = kani::any();
        // `at` indexes a row of the slice.
        kani::assume(at < latest.len());
        let row = latest[at];
        let refused = row.status == ScanRowStatus::Completed
            && (row.completeness == CompletenessReason::OsReleaseUnknown
                || row.completeness == CompletenessReason::OsReleaseDisagrees
                || row.completeness == CompletenessReason::ArchiveUnread);
        if refused {
            assert!(classify_gated_scan_state(rows, latest).is_unscanned());
        }
        kani::cover!(
            refused && facts(rows).completed && latest.len() == MAX_ROWS,
            "refused beside a completed scan"
        );
        kani::cover!(refused && rows.is_empty());
    }

    /// With no refused row the gated classifier is the ungated one: a reason
    /// that is not refused changes nothing.
    #[kani::proof]
    #[kani::unwind(6)]
    fn without_a_refusal_the_gated_state_is_the_plain_one() {
        let storage: [ScanRow; MAX_ROWS] = kani::any();
        let rows = any_rows(&storage);
        let latest_storage: [ScanRow; MAX_ROWS] = kani::any();
        let latest = any_rows(&latest_storage);
        let refused = refusals(latest);
        if !refused.os_release && !refused.archive {
            assert_eq!(
                classify_gated_scan_state(rows, latest),
                classify_scan_state(rows)
            );
        }
        kani::cover!(
            !refused.os_release
                && !refused.archive
                && any_scanner_left_os_package_ungraded(latest)
                && any_scanner_left_archive_unread(latest),
            "both kinds of reason that are not refused"
        );
        kani::cover!(!refused.os_release && !refused.archive && latest.is_empty());
    }

    /// The two "left ungraded" readings are exact over completed rows, and
    /// every refused row is one of them.
    #[kani::proof]
    #[kani::unwind(6)]
    fn left_ungraded_is_exact() {
        let storage: [ScanRow; MAX_ROWS] = kani::any();
        let latest = any_rows(&storage);
        let mut os_package = false;
        let mut archive = false;
        let mut i = 0;
        while i < latest.len() {
            let r = latest[i];
            if r.status == ScanRowStatus::Completed {
                os_package |= r.completeness == CompletenessReason::OsReleaseUnknown
                    || r.completeness == CompletenessReason::OsReleaseDisagrees
                    || r.completeness == CompletenessReason::OsPackageInGeneric
                    || r.completeness == CompletenessReason::OsPackageNotRegraded;
                archive |= r.completeness == CompletenessReason::ArchiveUnread
                    || r.completeness == CompletenessReason::ArchiveUnreadInGeneric;
            }
            i += 1;
        }
        assert_eq!(any_scanner_left_os_package_ungraded(latest), os_package);
        assert_eq!(any_scanner_left_archive_unread(latest), archive);
        let refused = refusals(latest);
        assert!(!refused.os_release || os_package);
        assert!(!refused.archive || archive);
        kani::cover!(os_package && !refused.os_release);
        kani::cover!(archive && !refused.archive);
        kani::cover!(!os_package && !archive && latest.len() == MAX_ROWS);
    }

    /// `any_scanner_failed` is exactly: some row is a genuine failure, or a
    /// running row reopened after one. A "does not apply" row never counts.
    #[kani::proof]
    #[kani::unwind(6)]
    fn scanner_failure_is_exact() {
        let storage: [ScanRow; MAX_ROWS] = kani::any();
        let rows = any_rows(&storage);
        let mut expected = false;
        let mut i = 0;
        while i < rows.len() {
            let r = rows[i];
            expected |= (r.status == ScanRowStatus::Failed && !r.does_not_apply_marker)
                || (r.status == ScanRowStatus::Running && r.retry_marker);
            i += 1;
        }
        assert_eq!(any_scanner_failed(rows), expected);
        kani::cover!(expected && rows.len() == MAX_ROWS);
        kani::cover!(!expected && rows.len() == MAX_ROWS);
    }

    /// A completed row from one scanner does not mask another scanner's
    /// crash (#3142), and neither does anything else in the set.
    #[kani::proof]
    #[kani::unwind(6)]
    fn a_crash_is_never_masked() {
        let storage: [ScanRow; MAX_ROWS] = kani::any();
        let rows = any_rows(&storage);
        let at: usize = kani::any();
        // `at` indexes a row of the slice.
        kani::assume(at < rows.len());
        if rows[at].is_genuine_failure() || rows[at].is_retrying_after_failure() {
            assert!(any_scanner_failed(rows));
        }
        kani::cover!(
            rows[at].is_genuine_failure() && facts(rows).completed,
            "a crash beside a completed scan"
        );
        kani::cover!(rows[at].is_retrying_after_failure(), "a retry in flight");
    }

    /// The three per-row readings never overlap in a way the gates rely on
    /// not happening: a row is never both "does not apply" and a failure.
    #[kani::proof]
    #[kani::unwind(1)]
    fn a_row_is_never_both_inapplicable_and_failed() {
        let row: ScanRow = kani::any();
        assert!(!(row.is_not_applicable() && row.is_genuine_failure()));
        assert!(!(row.is_not_applicable() && row.is_retrying_after_failure()));
        if row.status == ScanRowStatus::Failed {
            assert!(row.is_not_applicable() != row.is_genuine_failure());
        }
        kani::cover!(row.is_not_applicable() && row.status == ScanRowStatus::Failed);
        kani::cover!(row.is_genuine_failure());
        kani::cover!(row.is_retrying_after_failure());
    }

    /// `block_unscanned` fires on exactly the unscanned states when it is
    /// set, and never when it is not.
    #[kani::proof]
    #[kani::unwind(1)]
    fn block_unscanned_fires_exactly_on_unscanned() {
        let enabled: bool = kani::any();
        let state: ScanState = kani::any();
        let unscanned = state == ScanState::InProgress
            || state == ScanState::Failed
            || state == ScanState::NeverScanned
            || state == ScanState::Inconclusive
            || state == ScanState::ArchiveUnread;
        assert_eq!(
            block_unscanned_violated(enabled, state),
            enabled && unscanned
        );
        assert_eq!(cve_rule_blocks_on_scan_state(state), unscanned);
        kani::cover!(enabled && unscanned);
        kani::cover!(enabled && state == ScanState::NotApplicable);
        kani::cover!(!enabled && unscanned);
        kani::cover!(enabled && state == ScanState::Inconclusive);
        kani::cover!(enabled && state == ScanState::ArchiveUnread);
    }

    /// Over rows, through the classifier the gates call: with
    /// `block_unscanned` set, an artifact gets past the gate exactly when no
    /// scanner's last completed scan is refused and either a scan completed or
    /// every row says the scanner does not apply.
    #[kani::proof]
    #[kani::unwind(6)]
    fn block_unscanned_passes_only_vetted_artifacts() {
        let storage: [ScanRow; MAX_ROWS] = kani::any();
        let rows = any_rows(&storage);
        let latest_storage: [ScanRow; MAX_ROWS] = kani::any();
        let latest = any_rows(&latest_storage);
        let f = facts(rows);
        let refused = refusals(latest);
        let violated = block_unscanned_violated(true, classify_gated_scan_state(rows, latest));
        assert_eq!(
            !violated,
            !refused.os_release
                && !refused.archive
                && (f.completed || (!rows.is_empty() && f.all_not_applicable))
        );
        kani::cover!(violated && rows.len() == MAX_ROWS);
        kani::cover!(!violated && !f.completed);
        kani::cover!(violated && f.completed, "refused despite a completed scan");
    }

    /// `block_uncataloged` fires exactly when it is set and the artifact is
    /// uncataloged.
    #[kani::proof]
    #[kani::unwind(1)]
    fn block_uncataloged_is_a_conjunction() {
        let enabled: bool = kani::any();
        let uncataloged: bool = kani::any();
        let fires = block_uncataloged_violated(enabled, uncataloged);
        if fires {
            assert!(enabled && uncataloged);
        }
        if enabled && uncataloged {
            assert!(fires);
        }
        kani::cover!(fires);
        kani::cover!(enabled && !uncataloged);
    }

    /// The severity check runs whenever there is something to grade, and a
    /// failed scanner never switches it off; `block_on_fail` applies exactly
    /// when a scanner failed.
    #[kani::proof]
    #[kani::unwind(1)]
    fn severity_is_graded_whenever_there_is_something_to_grade() {
        let failed: bool = kani::any();
        let completed: bool = kani::any();
        let findings: bool = kani::any();
        let gates = post_scan_gates(failed, completed, findings);
        if completed || findings {
            assert!(gates.severity_applies);
        }
        if !completed && !findings {
            assert!(!gates.severity_applies);
        }
        assert_eq!(gates.block_on_fail_applies, failed);
        assert_eq!(
            gates.severity_applies,
            post_scan_gates(!failed, completed, findings).severity_applies
        );
        kani::cover!(failed && findings && !completed, "findings left by a crash");
        kani::cover!(!gates.severity_applies);
    }
}
