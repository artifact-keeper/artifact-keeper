//! Names and small types shared by everything that runs, stores or reads a
//! scan.

/// The scan_type stored for the Grype CVE scanner in `proxy_scan_results`.
pub(crate) const PROXY_SCAN_TYPE: &str = "grype";

/// The one `scan_type` every out-of-tree scanner writes under.
///
/// Generic, never per-vendor: `scan_results_scan_type_check` has been dropped
/// and fully re-stated four times already, and the vendor is carried by
/// `scan_findings.source` / `scan_results.scanner_version`, both of which are
/// already on the wire. See `220_external_scan_type.sql`.
pub(crate) const EXTERNAL_SCAN_TYPE: &str = "external";

/// Per-severity counts for the `scan_results` projection, in the order
/// `complete_scan`-style writers bind them.
///
/// Pulled out so the fold is unit-testable without a database: the counts are
/// what every gate and the repository score read, so an off-by-one here is a
/// silent mis-grade.
pub(crate) fn tally_severities(findings: &[crate::models::security::RawFinding]) -> [i32; 5] {
    use crate::models::security::Severity;
    let mut counts = [0i32; 5];
    for f in findings {
        let slot = match f.severity {
            Severity::Critical => 0,
            Severity::High => 1,
            Severity::Medium => 2,
            Severity::Low => 3,
            Severity::Info => 4,
        };
        counts[slot] += 1;
    }
    counts
}

/// Why [`crate::api::handlers::proxy_helpers::proxy_scan_and_record`] could not produce a verdict (#3455).
///
/// Five things make a scan inconclusive (`RequestPinned` only on a rescan,
/// `Superseded` never on one), and they collapse to this one discriminated result instead of `Option`'s single
/// `None` so a caller that cares WHICH one fired -- the rescan endpoint
/// (#3396) -- can say so. The inline download gate's two call sites map every
/// arm back onto the SAME fail-open/fail-closed handling they had before this
/// change (`.ok()`-shaped), because that posture is #2954's and is explicitly
/// out of scope here. The fail-closed one only marks the `BudgetExceeded`
/// refusal as one a retry resolves (#5273, `ScanPendingRetryable`).
#[derive(Debug, Clone, Copy)]
pub(crate) enum ProxyScanInconclusive {
    /// No scanner is configured for this instance.
    NoScanner,
    /// The scan ran and returned an error. This also covers an OCI
    /// blob-staging failure (#3003 PR-2): staging surfaces as an `Err` from
    /// the scan future, not as a distinct arm -- there is no separate
    /// "staging failed" case to discriminate.
    ScanFailed,
    /// The scan did not finish inside its budget. For a request waiting on a
    /// file scan (#5231) this also covers a scan that did not get a permit
    /// inside the queue wait, or that there was no room to start.
    BudgetExceeded,
    /// Rescan only (#5628): the stored verdict blocks and was graded as a
    /// request-pinned coordinate (an OS package of a release, a Go, Composer
    /// or Conan coordinate), and the unpinned rescan did not find it at least
    /// as severe. A rescan cannot name that coordinate, so retrying cannot
    /// help; a pull through the proxy re-grades it.
    RequestPinned,
    /// Another scan recorded a verdict for the same bytes while this one ran,
    /// and this one would serve more than it, or did not read the whole archive
    /// and found nothing more severe (`concurrent_verdict`). That
    /// verdict stands, so the work is done: a caller must not scan again,
    /// since the next scan would replace it like any older row.
    Superseded,
}
