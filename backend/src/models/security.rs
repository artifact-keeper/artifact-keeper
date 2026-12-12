//! Security scanning models: configs, results, findings, scores, and policies.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use uuid::Uuid;

// ---------------------------------------------------------------------------
// Enums
// ---------------------------------------------------------------------------

/// Type of scan performed on an artifact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, sqlx::Type)]
#[sqlx(type_name = "VARCHAR", rename_all = "lowercase")]
#[serde(rename_all = "lowercase")]
pub enum ScanType {
    Dependency,
    Image,
    License,
    Malware,
}

/// Current status of a scan execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, sqlx::Type)]
#[sqlx(type_name = "VARCHAR", rename_all = "snake_case")]
#[serde(rename_all = "snake_case")]
pub enum ScanStatus {
    Pending,
    Running,
    Completed,
    Failed,
    /// Terminal status for "this scanner does not apply to the artifact's
    /// format" (#1470). Distinct from `Failed`, which is reserved for a scanner
    /// that started running and crashed / timed out / errored. A
    /// `NotApplicable` scan is a benign terminal state: neither a
    /// pass-with-findings nor a failure, and it must never be treated as an
    /// error when statuses are interpreted (promotion gating, findings display,
    /// "did the scan fail" predicates).
    NotApplicable,
}

/// Severity of a finding. Ordered from most severe to least.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, sqlx::Type,
)]
#[sqlx(type_name = "VARCHAR", rename_all = "lowercase")]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Critical = 0,
    High = 1,
    Medium = 2,
    Low = 3,
    Info = 4,
}

impl Severity {
    /// Penalty weight used in security score calculation.
    pub fn penalty_weight(self) -> i32 {
        match self {
            Severity::Critical => 25,
            Severity::High => 10,
            Severity::Medium => 3,
            Severity::Low => 1,
            Severity::Info => 0,
        }
    }

    /// Parse from string (case-insensitive).
    ///
    /// Strict: returns `None` for anything it does not recognise. This is the
    /// right parser for an *operator-configured* value (a policy threshold),
    /// where the caller must decide for itself what an unparseable
    /// configuration means. It is NOT the right parser for a severity token
    /// coming off a scanner — use [`Severity::from_scanner_token`] for that,
    /// so the "unrecognised" decision is made in exactly one place (#3243).
    pub fn from_str_loose(s: &str) -> Option<Self> {
        match s.to_lowercase().as_str() {
            "critical" => Some(Severity::Critical),
            "high" => Some(Severity::High),
            "medium" | "moderate" => Some(Severity::Medium),
            "low" => Some(Severity::Low),
            "info" | "informational" | "none" => Some(Severity::Info),
            _ => None,
        }
    }

    /// The bucket an **unrecognised** scanner severity token lands in.
    ///
    /// `High` — the minimal bucket that fails SAFE (#3306). A vulnerability
    /// whose severity a scanner could not classify is an *ungraded*
    /// vulnerability, not a harmless one. Before #3306 this constant sat at
    /// `Info`, the floor every adapter's private fallback used pre-#3294, and
    /// that was a fail-open: `'info'` is in NO `scan_policies.max_severity`
    /// block set at any threshold (`policy_service`), the promotion gate reads
    /// only `critical/high/medium/low` counts, and `Info.penalty_weight() == 0`
    /// — so precisely the findings nobody had triaged yet were invisible to
    /// every severity-aware gate.
    ///
    /// Why `High` and not `Medium`: a `max_severity = 'high'` policy — the
    /// default posture (`scan_configs.severity_threshold DEFAULT 'high'`) —
    /// blocks only `{critical, high}`. A `Medium`-bucketed ungraded finding
    /// would still be served under it, leaving the fail-open intact. `High` is
    /// blocked by `high`/`medium`/`low` policies while staying below
    /// `Critical`, so ungraded findings do not masquerade as known-critical.
    ///
    /// `High` needs no schema change: `'high'` satisfies the CHECK constraints
    /// on `scan_findings.severity`, `scan_configs.severity_threshold`, and
    /// `scan_policies.max_severity` (`migrations/022_security_scanning.sql`),
    /// and the `SeverityThreshold` unions in the web and CLI clients are
    /// untouched — see #3306 for why a distinct `Unknown` variant was
    /// rejected.
    ///
    /// **This constant governs the three scanner ADAPTERS only, and is not the
    /// only unrecognised-severity fallback in the crate.** The OSV/GitHub
    /// advisory ingestion path in `scanner_service::scan_dependencies` has its
    /// own, independent, and *different* one:
    /// `from_str_loose(&advisory_match.severity).unwrap_or(Severity::Medium)`.
    /// The #3306 decision, made explicitly: the advisory fallback stays
    /// independent at `Medium`. Advisory feeds (OSV/GHSA) are a different
    /// producer with a graded vocabulary that rarely emits a truly ungraded
    /// severity, so a neutral guess is defensible there; this constant answers
    /// the different question of what an ungraded SCANNER finding must do at a
    /// configured gate, which is fail closed.
    pub const UNRECOGNIZED_SCANNER_SEVERITY: Severity = Severity::High;

    /// Bucket a severity token **as emitted by a vulnerability scanner**.
    ///
    /// This is the single classification point for every scanner adapter
    /// (Trivy, Grype, OpenSCAP, and everything that funnels through
    /// `convert_trivy_findings`). Before #3294 each adapter carried its own
    /// `unwrap_or(Severity::Info)` / `_ => Severity::Info` fallback, and the
    /// three drifted apart: the OpenSCAP one had no `critical` arm at all, so
    /// a wrapper emitting `critical` had its most severe result downgraded to
    /// `info`, and nothing anywhere recognised Grype's `Negligible` — it
    /// reached the lowest bucket by falling off the end of a match, so nothing
    /// recorded that it was a decision rather than a parse miss.
    ///
    /// Vocabulary handled here on top of [`Severity::from_str_loose`]:
    ///   * `negligible` — Grype's Debian/Ubuntu OVAL feeds (and Harbor) emit
    ///     this for CVEs the distro has triaged as not worth fixing. It is a
    ///     RECOGNISED token that maps to the lowest bucket **on purpose**, not
    ///     a parse miss. Matches Harbor, which documents `negligible` as never
    ///     blocking a pull.
    ///   * anything else, including Trivy's `UNKNOWN` and XCCDF's `unknown`
    ///     (the OpenSCAP default when a rule declares no severity) — bucketed
    ///     at [`Severity::UNRECOGNIZED_SCANNER_SEVERITY`], which is `High` as
    ///     of #3306 so that ungraded findings fail closed at severity gates.
    ///
    /// The token is lowercased but **not trimmed**, matching
    /// `from_str_loose` and therefore every adapter's pre-#3294 behaviour: a
    /// whitespace-padded token classifies as unrecognised and therefore now
    /// fails safe at `High` rather than being quietly graded.
    ///
    /// Total, not `Option`: an ingestion path has no sensible "no answer".
    pub fn from_scanner_token(token: &str) -> Self {
        match token.to_lowercase().as_str() {
            "negligible" => Severity::Info,
            other => Severity::from_str_loose(other).unwrap_or(Self::UNRECOGNIZED_SCANNER_SEVERITY),
        }
    }

    /// Canonical lowercase form, matching the `scan_configs_severity_threshold_check`
    /// database CHECK constraint (`critical|high|medium|low|info`). Use this when
    /// persisting a severity so a normalized value (e.g. "High" -> "high",
    /// "moderate" -> "medium") is what reaches Postgres.
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Critical => "critical",
            Severity::High => "high",
            Severity::Medium => "medium",
            Severity::Low => "low",
            Severity::Info => "info",
        }
    }

    /// Returns true if this severity is at or above the given threshold.
    pub fn meets_threshold(self, threshold: Severity) -> bool {
        self <= threshold
    }
}

/// The value of `artifacts.quarantine_status` (#6824): the six values the
/// column's CHECK constraint allows, plus [`QuarantineStatus::Unknown`] for
/// anything else. A NULL column is `None` of an `Option<QuarantineStatus>`.
///
/// Decoding never fails: a value this build does not recognise (one a newer
/// node writes during a rolling upgrade, wrong case, or anything written with
/// the constraint dropped) decodes to `Unknown`, so a new status cannot turn
/// an upgrade into an outage. Every decision denies on `Unknown`: the download
/// gate refuses it (`quarantine_service::download_gate`, #6819).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum QuarantineStatus {
    /// Proxy content not yet scanned. Downloads.
    Unscanned,
    /// Scanned, no findings. Downloads.
    Clean,
    /// A scan failed or flagged the artifact for attention. Downloads.
    Flagged,
    /// Held: blocks until `quarantine_until`, or until released when that is
    /// NULL.
    Quarantined,
    /// Released from a hold. Downloads.
    Released,
    /// Rejected during security review. Never downloads.
    Rejected,
    /// A value this build does not recognise. Never downloads.
    Unknown,
}

impl QuarantineStatus {
    /// The values the column's CHECK constraint allows.
    pub const KNOWN: [Self; 6] = [
        Self::Unscanned,
        Self::Clean,
        Self::Flagged,
        Self::Quarantined,
        Self::Released,
        Self::Rejected,
    ];

    /// Decode a stored value. Exact match only: `CLEAN` or `''` is `Unknown`.
    pub fn parse(raw: &str) -> Self {
        match raw {
            "unscanned" => Self::Unscanned,
            "clean" => Self::Clean,
            "flagged" => Self::Flagged,
            "quarantined" => Self::Quarantined,
            "released" => Self::Released,
            "rejected" => Self::Rejected,
            _ => Self::Unknown,
        }
    }

    /// Decode a nullable column value.
    pub fn from_column(raw: Option<&str>) -> Option<Self> {
        raw.map(Self::parse)
    }

    /// The stored value. `Unknown` has none of its own: `"unknown"` is not a
    /// value the CHECK constraint accepts, so a write of it fails, and read
    /// back it decodes to `Unknown` again.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unscanned => "unscanned",
            Self::Clean => "clean",
            Self::Flagged => "flagged",
            Self::Quarantined => "quarantined",
            Self::Released => "released",
            Self::Rejected => "rejected",
            Self::Unknown => "unknown",
        }
    }
}

impl sqlx::Type<sqlx::Postgres> for QuarantineStatus {
    fn type_info() -> sqlx::postgres::PgTypeInfo {
        <&str as sqlx::Type<sqlx::Postgres>>::type_info()
    }

    fn compatible(ty: &sqlx::postgres::PgTypeInfo) -> bool {
        <&str as sqlx::Type<sqlx::Postgres>>::compatible(ty)
    }
}

/// Decodes to [`QuarantineStatus::Unknown`] rather than an error, whatever the
/// stored text is.
impl<'r> sqlx::Decode<'r, sqlx::Postgres> for QuarantineStatus {
    fn decode(
        value: sqlx::postgres::PgValueRef<'r>,
    ) -> std::result::Result<Self, sqlx::error::BoxDynError> {
        Ok(
            <&str as sqlx::Decode<sqlx::Postgres>>::decode(value)
                .map_or(Self::Unknown, Self::parse),
        )
    }
}

/// Security grade derived from numeric score.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Grade {
    A,
    B,
    C,
    D,
    F,
}

impl Grade {
    pub fn from_score(score: i32) -> Self {
        match score {
            90.. => Grade::A,
            75..=89 => Grade::B,
            50..=74 => Grade::C,
            25..=49 => Grade::D,
            _ => Grade::F,
        }
    }

    pub fn as_char(self) -> char {
        match self {
            Grade::A => 'A',
            Grade::B => 'B',
            Grade::C => 'C',
            Grade::D => 'D',
            Grade::F => 'F',
        }
    }
}

/// Whether a grade describes what was assessed (#4336).
///
/// Replaces the F floors of #2167, #4091 and #4154: a failed scan or an
/// archive no scanner could catalog no longer turns a grade letter into an F.
/// The letter is computed over what was assessed, and this status says how
/// much that was:
///
/// * `rated`: everything scanned was fully assessed (at least one artifact).
/// * `incomplete`: something was assessed, and something was not, or only
///   in part: a failed scan, an uncataloged archive, or a `partial` scan.
/// * `unrated`: nothing was assessed. A repository with no scans, or whose
///   every scan failed or cataloged nothing, has no grade letter at all. A
///   repository with findings is never `unrated`
///   (`scan_result_service::repository_grade_status`).
///
/// The same three values describe one scan row
/// ([`scan_grade_status`]). A scanner that could only read part of an
/// artifact (for example an image whose root filesystem could not be fully
/// extracted) records `scan_completeness = 'partial'` with a
/// `scan_completeness_reason`, which maps to `incomplete` with that reason;
/// one that could read nothing records `not_cataloged`, which maps to
/// `unrated`. No new `inventory_status` value is needed for either:
/// `inventory_status` says whether the SBOM rows were persisted, not what the
/// scan assessed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GradeStatus {
    Rated,
    Incomplete,
    Unrated,
}

impl GradeStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            GradeStatus::Rated => "rated",
            GradeStatus::Incomplete => "incomplete",
            GradeStatus::Unrated => "unrated",
        }
    }

    /// Parse the stored value. `None` for anything else, including the NULL
    /// a row last written by a 1.11 replica carries.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "rated" => Some(GradeStatus::Rated),
            "incomplete" => Some(GradeStatus::Incomplete),
            "unrated" => Some(GradeStatus::Unrated),
            _ => None,
        }
    }
}

/// The weakest repository [`GradeStatus`] a quality gate's score thresholds or
/// a promotion rule's `min_health_score` accept (#4994).
///
/// A repository whose scans failed or cataloged nothing keeps a numeric score
/// of 100, so a threshold on the score alone passes it. The gate and the rule
/// therefore also read the repository's grade status and fail closed on
/// `incomplete` and `unrated` unless they were relaxed:
///
/// * `rated` (the default): only a fully assessed repository passes.
/// * `incomplete`: a `rated` or `incomplete` repository passes; an `unrated`
///   one (nothing assessed, including no scans at all) does not.
/// * `any`: the status is not checked and the score alone decides, as before
///   1.12.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AcceptedGradeStatus {
    #[default]
    Rated,
    Incomplete,
    Any,
}

impl AcceptedGradeStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            AcceptedGradeStatus::Rated => "rated",
            AcceptedGradeStatus::Incomplete => "incomplete",
            AcceptedGradeStatus::Any => "any",
        }
    }

    /// Read the stored value. Anything unexpected reads as the strict
    /// default, so a bad value can only make a gate stricter.
    pub fn from_db(value: &str) -> Self {
        match value {
            "incomplete" => AcceptedGradeStatus::Incomplete,
            "any" => AcceptedGradeStatus::Any,
            _ => AcceptedGradeStatus::Rated,
        }
    }

    /// Whether a repository in `status` passes.
    pub fn accepts(self, status: GradeStatus) -> bool {
        match self {
            AcceptedGradeStatus::Rated => status == GradeStatus::Rated,
            AcceptedGradeStatus::Incomplete => status != GradeStatus::Unrated,
            AcceptedGradeStatus::Any => true,
        }
    }

    /// The statuses that pass, for violation messages.
    pub fn expected(self) -> &'static str {
        match self {
            AcceptedGradeStatus::Rated => "rated",
            AcceptedGradeStatus::Incomplete => "rated or incomplete",
            AcceptedGradeStatus::Any => "any",
        }
    }
}

/// A repository's grade status and coverage, as the gates read them (#4994).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RepoGradeState {
    pub status: GradeStatus,
    /// `None` when the repository has no score yet or a 1.11 replica wrote it.
    pub coverage: Option<ScoreCoverage>,
}

impl RepoGradeState {
    /// The state of a repository from its score row; no row is `unrated`
    /// (nothing was ever assessed).
    pub fn of(score: Option<&RepoSecurityScore>) -> Self {
        match score {
            Some(s) => Self {
                status: s.status(),
                coverage: s.coverage(),
            },
            None => Self {
                status: GradeStatus::Unrated,
                coverage: None,
            },
        }
    }

    /// Why the status falls short of `accepted`, or `None` when it passes.
    pub fn violation(&self, accepted: AcceptedGradeStatus) -> Option<String> {
        if accepted.accepts(self.status) {
            return None;
        }
        let detail = match self.coverage {
            Some(c) => format!(
                " ({} of {} scanned artifacts assessed: {} failed, {} could not be cataloged, \
                 {} assessed only in part)",
                c.cataloged, c.scanned, c.failed, c.uncataloged, c.partial
            ),
            None if self.status == GradeStatus::Unrated => {
                " (nothing in the repository has been assessed)".to_string()
            }
            None => String::new(),
        };
        Some(format!(
            "Repository grade status is {}{detail}; this check accepts {}. \
             GET /api/v1/repositories/{{key}}/security/coverage/artifacts lists the artifacts",
            self.status.as_str(),
            accepted.expected()
        ))
    }
}

/// What a repository does with an artifact no scanner could catalog (#4994),
/// `repositories.uncataloged_policy`.
///
/// * `fail` (the default, the behaviour since #4036): the artifact counts
///   against the grade status (`incomplete`, or `unrated` when nothing else
///   was assessed).
/// * `warn`: it is still reported (`coverage.uncataloged`,
///   `has_uncataloged_scan`, the coverage listing) but counts as assessed for
///   the grade status, so a generic repository of plain archives can be
///   `rated`. There is deliberately no `ignore`: an uncataloged artifact is
///   never silently clean (#4036).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum UncatalogedPolicy {
    #[default]
    Fail,
    Warn,
}

impl UncatalogedPolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            UncatalogedPolicy::Fail => "fail",
            UncatalogedPolicy::Warn => "warn",
        }
    }

    /// Read the stored value; anything unexpected reads as `fail`.
    pub fn from_db(value: &str) -> Self {
        match value {
            "warn" => UncatalogedPolicy::Warn,
            _ => UncatalogedPolicy::Fail,
        }
    }
}

/// How many of a repository's artifacts were assessed (#4336), by the
/// latest scan of each scanner for each live artifact.
///
/// `scanned = cataloged + failed + uncataloged`: an artifact counts once, as
/// failed if any latest scan failed, else as uncataloged if any latest
/// completed scan cataloged nothing, else as cataloged. `partial` is the part
/// of `cataloged` with a `partial` latest scan. Artifacts with no finished
/// scan (none yet, pending, running, or every scanner not applicable) are in
/// `artifacts` but not in `scanned`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScoreCoverage {
    pub artifacts: i64,
    pub scanned: i64,
    pub cataloged: i64,
    pub partial: i64,
    pub failed: i64,
    pub uncataloged: i64,
}

impl ScoreCoverage {
    /// The repository status these counts give.
    pub fn grade_status(&self) -> GradeStatus {
        if self.cataloged == 0 {
            GradeStatus::Unrated
        } else if self.failed > 0 || self.uncataloged > 0 || self.partial > 0 {
            GradeStatus::Incomplete
        } else {
            GradeStatus::Rated
        }
    }

    /// The status under a repository's [`UncatalogedPolicy`] (#4994): under
    /// `warn` an uncataloged artifact counts as assessed. The counts
    /// themselves are unchanged, so the coverage still reports it.
    pub fn grade_status_under(&self, policy: UncatalogedPolicy) -> GradeStatus {
        match policy {
            UncatalogedPolicy::Fail => self.grade_status(),
            UncatalogedPolicy::Warn => ScoreCoverage {
                cataloged: self.cataloged + self.uncataloged,
                uncataloged: 0,
                ..*self
            }
            .grade_status(),
        }
    }

    /// Fully assessed share of the scanned artifacts, in whole percent
    /// (rounded down, so 99.9 % never reads as 100). `None` when nothing was
    /// scanned.
    pub fn coverage_pct(&self) -> Option<i32> {
        if self.scanned <= 0 {
            return None;
        }
        let full = (self.cataloged - self.partial).max(0);
        Some(((full * 100) / self.scanned) as i32)
    }
}

/// The grade status of one scan row (#4336): what the row assessed, from its
/// `status` and `scan_completeness`, with the reason when it is not `rated`.
pub fn scan_grade_status(
    status: &str,
    completeness: &str,
    completeness_reason: Option<&str>,
) -> (GradeStatus, Option<String>) {
    match status {
        "completed" => match completeness {
            "not_cataloged" => (
                GradeStatus::Unrated,
                Some(
                    completeness_reason
                        .unwrap_or("the scanner cataloged no components")
                        .to_string(),
                ),
            ),
            "partial" => (
                GradeStatus::Incomplete,
                Some(
                    completeness_reason
                        .unwrap_or("the scanner assessed part of the artifact")
                        .to_string(),
                ),
            ),
            _ => (GradeStatus::Rated, None),
        },
        "failed" => (
            GradeStatus::Unrated,
            Some("the scan failed; see error_message".to_string()),
        ),
        "not_applicable" => (
            GradeStatus::Unrated,
            Some("the scanner does not apply to this artifact".to_string()),
        ),
        _ => (
            GradeStatus::Unrated,
            Some("the scan has not finished".to_string()),
        ),
    }
}

// ---------------------------------------------------------------------------
// Database row structs
// ---------------------------------------------------------------------------

/// Per-repository scan configuration.
#[derive(Debug, Clone, FromRow, Serialize, Deserialize)]
pub struct ScanConfig {
    pub id: Uuid,
    pub repository_id: Uuid,
    pub scan_enabled: bool,
    pub scan_on_upload: bool,
    pub scan_on_proxy: bool,
    /// The explicit per-repo opt-in that makes `severity_threshold` enforced
    /// on the proxy/OCI inline scan gate (#3243 stage 3 / #3246, resolving the
    /// #3144 disposition question by WIRING it). Default `false`: the gate
    /// keeps its historical block-on-any-finding posture. When `true`, a
    /// `vulnerable` verdict blocks only at-or-above `severity_threshold` —
    /// see `ProxySeverityGate`. Hosted-artifact enforcement remains the
    /// separate `scan_policies` table (`PolicyService::evaluate_artifact`).
    pub block_on_policy_violation: bool,
    /// The severity floor the inline proxy scan gate blocks at, LIVE only when
    /// `block_on_policy_violation` is set (#3243 stage 3 / #3246); inert on
    /// the default-`false` opt-out, so the column default (`'high'`) cannot
    /// silently weaken a gate nobody configured.
    pub severity_threshold: String,
    /// #2954: fail-open (default) vs fail-closed action for the inline proxy
    /// scan-on-fetch. `'fail_open'` | `'fail_closed'`.
    pub proxy_scan_action: String,
    /// Numeric CVSS floor for the inline proxy scan gate (#5263), LIVE only
    /// when `block_on_policy_violation` is set, like `severity_threshold`.
    /// `None` (the default) keeps the gate on severity categories. When set,
    /// a finding that carries a CVSS base score blocks at or above this
    /// number whatever its severity label, and a finding with no score is
    /// still graded by `severity_threshold`. See `ProxySeverityGate::Cvss`.
    #[serde(default)]
    pub cvss_threshold: Option<f64>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl ScanConfig {
    /// Parse the severity_threshold field into a Severity enum.
    pub fn threshold(&self) -> Severity {
        Severity::from_str_loose(&self.severity_threshold).unwrap_or(Severity::High)
    }
}

/// A single scan execution record.
#[derive(Debug, Clone, FromRow, Serialize, Deserialize)]
pub struct ScanResult {
    pub id: Uuid,
    pub artifact_id: Uuid,
    pub repository_id: Uuid,
    pub scan_type: String,
    pub status: String,
    pub findings_count: i32,
    pub critical_count: i32,
    pub high_count: i32,
    pub medium_count: i32,
    pub low_count: i32,
    pub info_count: i32,
    pub scanner_version: Option<String>,
    pub error_message: Option<String>,
    pub started_at: Option<DateTime<Utc>>,
    pub completed_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    /// True when this row was synthesized by `copy_scan_results` because
    /// `find_reusable_scan` matched a prior scan with the same checksum.
    /// No scanner was actually invoked; counts and findings were copied.
    pub is_reused: bool,
    /// When `is_reused` is true, the id of the source scan whose results
    /// were copied. None for original (non-reused) scans.
    pub source_scan_id: Option<Uuid>,
    /// `complete`, `partial` or `not_cataloged` (#1153, #3604, #4036). A
    /// `not_cataloged` row graded nothing and floors the repository to F.
    #[serde(default)]
    pub scan_completeness: String,
    /// Why the scan is not `complete`, when that is known (#4154).
    #[serde(default)]
    pub scan_completeness_reason: Option<String>,
    /// Identity of the vulnerability database the scan ran against (#3014),
    /// e.g. `trivy-db-v2`, `grype-db-v6.0.2`, `live:osv`. `None` for scan
    /// types without one and for rows written before migration 259.
    #[serde(default)]
    pub vuln_db_version: Option<String>,
    /// When that database was built / last updated, or the query time for a
    /// live-API scanner (#3014). `None` means unknown, never fresh.
    #[serde(default)]
    pub vuln_db_published_at: Option<DateTime<Utc>>,
}

/// An individual vulnerability finding within a scan.
///
/// Read from `scan_findings_effective`: the acknowledged fields come from the
/// decision covering the finding (#5153), not from the row itself.
#[derive(Debug, Clone, FromRow, Serialize, Deserialize)]
pub struct ScanFinding {
    pub id: Uuid,
    pub scan_result_id: Uuid,
    pub artifact_id: Uuid,
    pub severity: String,
    pub title: String,
    pub description: Option<String>,
    pub cve_id: Option<String>,
    pub affected_component: Option<String>,
    pub affected_version: Option<String>,
    pub fixed_version: Option<String>,
    pub source: Option<String>,
    pub source_url: Option<String>,
    pub is_acknowledged: bool,
    pub acknowledged_by: Option<Uuid>,
    pub acknowledged_reason: Option<String>,
    pub acknowledged_at: Option<DateTime<Utc>>,
    /// The decision covering this finding (#5153), when one does.
    #[serde(default)]
    pub acknowledgement_id: Option<Uuid>,
    /// When that decision stops applying; `None` means until revoked.
    #[serde(default)]
    pub acknowledgement_expires_at: Option<DateTime<Utc>>,
    /// After a revoke: how many copies of the decision stay effective in
    /// repositories the caller has no authority over. `None` on any other read.
    #[serde(default)]
    #[sqlx(default)]
    pub acknowledgements_left_effective: Option<i64>,
    pub created_at: DateTime<Utc>,
    /// `vulnerability`, `malicious` or `policy` (#3013). See [`FindingClass`].
    pub finding_class: String,
}

/// Materialized security score for a repository.
#[derive(Debug, Clone, FromRow, Serialize, Deserialize)]
pub struct RepoSecurityScore {
    pub id: Uuid,
    pub repository_id: Uuid,
    pub score: i32,
    pub grade: String,
    pub total_findings: i32,
    pub critical_count: i32,
    pub high_count: i32,
    pub medium_count: i32,
    pub low_count: i32,
    pub acknowledged_count: i32,
    pub last_scan_at: Option<DateTime<Utc>>,
    pub calculated_at: DateTime<Utc>,
    /// True when the LATEST applicable scan for some artifact in this repo is
    /// `status='failed'` (a scanner errored) and no newer `completed` scan
    /// supersedes it (#2167). While set, the repo fails closed: the persisted
    /// `grade` is floored to `F` so a scan error can never present as clean.
    /// A repo with zero scan rows is NOT flagged (absence of scans is not a
    /// failure).
    pub has_failed_scan: bool,
    /// True when the LATEST completed scan for some artifact in this repo is
    /// `scan_completeness='not_cataloged'` (#4036): a catalog-reporting
    /// scanner ran over a package-archive artifact whose format expects a
    /// catalog and cataloged NO components, so its zero-finding result means
    /// "nothing was assessed", not "clean". The persisted `grade` letter is
    /// floored to `F` (display-only; `score` is unchanged) when the artifact
    /// is a package -- see `scanner_service::uncataloged_floors_grade`; a
    /// plain generic archive sets only this flag. Cleared automatically once
    /// a newer completed scan supersedes the not-cataloged row.
    pub has_uncataloged_scan: bool,
    /// `rated`, `incomplete` or `unrated` (#4336, migration 303). `None` on a
    /// row last written by a 1.11 replica; read it through
    /// [`RepoSecurityScore::status`].
    #[sqlx(default)]
    pub grade_status: Option<String>,
    /// The grade letter over the assessed artifacts, never floored; `None`
    /// when `unrated` and on a row a 1.11 replica wrote (#4336).
    #[sqlx(default)]
    pub rated_grade: Option<String>,
    /// Coverage counts (#4336); `None` on a row a 1.11 replica wrote. See
    /// [`ScoreCoverage`].
    #[sqlx(default)]
    pub artifact_count: Option<i32>,
    #[sqlx(default)]
    pub scanned_count: Option<i32>,
    #[sqlx(default)]
    pub cataloged_count: Option<i32>,
    #[sqlx(default)]
    pub partial_count: Option<i32>,
    #[sqlx(default)]
    pub failed_count: Option<i32>,
    #[sqlx(default)]
    pub uncataloged_count: Option<i32>,
    /// The `calculated_at` the status and coverage above were computed with
    /// (#4336). A 1.11 replica's recalculation moves `calculated_at` without
    /// touching them, so a mismatch means they are stale.
    #[sqlx(default)]
    pub status_calculated_at: Option<DateTime<Utc>>,
}

impl RepoSecurityScore {
    /// Whether the status and coverage columns were computed with this row's
    /// current `calculated_at` (not left stale by a 1.11 replica).
    fn status_is_current(&self) -> bool {
        self.status_calculated_at == Some(self.calculated_at)
    }

    /// The grade status, read from the row or, for a row last written by a
    /// 1.11 replica (no status stored, or a stale one), derived from what
    /// that replica recorded: a floored letter (the stored `grade` differs
    /// from the score's own letter) or either fail-closed flag means
    /// `incomplete`.
    pub fn status(&self) -> GradeStatus {
        if self.status_is_current() {
            if let Some(status) = self.grade_status.as_deref().and_then(GradeStatus::parse) {
                return status;
            }
        }
        let floored = self.grade != Grade::from_score(self.score).as_char().to_string();
        if floored || self.has_failed_scan || self.has_uncataloged_scan {
            GradeStatus::Incomplete
        } else {
            GradeStatus::Rated
        }
    }

    /// The grade letter to show: computed over what was assessed, never an F
    /// floor; `None` when nothing was assessed (#4336). A 1.11-written row
    /// gives the score's own letter.
    pub fn display_grade(&self) -> Option<String> {
        match self.status() {
            GradeStatus::Unrated => None,
            _ => Some(
                self.rated_grade
                    .clone()
                    .filter(|_| self.status_is_current())
                    .unwrap_or_else(|| Grade::from_score(self.score).as_char().to_string()),
            ),
        }
    }

    /// The stored coverage, `None` on a row a 1.11 replica wrote.
    pub fn coverage(&self) -> Option<ScoreCoverage> {
        if !self.status_is_current() {
            return None;
        }
        Some(ScoreCoverage {
            artifacts: i64::from(self.artifact_count?),
            scanned: i64::from(self.scanned_count?),
            cataloged: i64::from(self.cataloged_count?),
            partial: i64::from(self.partial_count?),
            failed: i64::from(self.failed_count?),
            uncataloged: i64::from(self.uncataloged_count?),
        })
    }
}

/// A scan policy that can block downloads based on findings.
#[derive(Debug, Clone, FromRow, Serialize, Deserialize)]
pub struct ScanPolicy {
    pub id: Uuid,
    pub name: String,
    pub repository_id: Option<Uuid>,
    pub max_severity: String,
    pub block_unscanned: bool,
    pub block_on_fail: bool,
    /// Refuse an artifact whose latest completed scan of some scanner
    /// cataloged nothing (`scan_completeness = 'not_cataloged'`, #4036): its
    /// zero findings mean nothing was assessed (#4994, migration 361).
    pub block_uncataloged: bool,
    pub is_enabled: bool,
    pub min_staging_hours: Option<i32>,
    pub max_artifact_age_days: Option<i32>,
    pub require_signature: bool,
    /// Format-specific predicate config (#4058), stored as JSONB. `{}` means
    /// "no predicates" — parse with [`PolicyPredicates`]; never hand this raw
    /// value to evaluation.
    pub predicates: serde_json::Value,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Conda-specific policy predicates over the facts the #4033 content epic
/// persists (#4058).
///
/// Every field is optional in effect: empty lists and unset options mean the
/// predicate is not enforced. Lists are the organisation's own allow/deny
/// values — the product ships the mechanism, never a seeded list.
///
/// Fact sources:
///
/// * `allowed_channels` / `denied_channels` — the channel of origin recorded
///   in the artifact's conda identity purl at ingest (a remote repo's upstream
///   URL, or the owning repository's key for a hosted upload). There is
///   no fallback: when no channel was recorded the origin is unknown, and a
///   non-empty `allowed_channels` fails closed (the artifact is refused) while
///   `denied_channels` cannot match it.
/// * `denied_licenses` / `denied_license_families` — the `license` /
///   `license_family` keys `build_conda_metadata` persists from `about.json`.
/// * `block_install_scripts` / `max_install_script_severity` — the
///   `package_install_scripts` rows and their `findings` JSON (migration 222).
/// * `min_attestation_state` — the CEP-27 verification record on
///   `curation_packages.attestation_state` (`absent` = no record,
///   `present` = a record that is unverified or failed, `verified`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(default)]
pub struct CondaPolicyPredicates {
    /// Non-empty: the artifact's channel of origin must be in this set. An
    /// artifact whose origin is unknown fails closed (the predicate exists to
    /// prove origin, and an unknown origin proves nothing).
    pub allowed_channels: Vec<String>,
    /// The artifact's channel of origin must not be in this set. An unknown
    /// origin matches no entry; restrict origin with `allowed_channels`.
    pub denied_channels: Vec<String>,
    /// SPDX-style license tokens that must not appear as the artifact's
    /// declared `license`. Matching is case-insensitive. An undeclared license
    /// is not a denied license.
    pub denied_licenses: Vec<String>,
    /// License families (the conda `license_family` coarse grouping, e.g.
    /// `GPL`, `MIT`, `BSD`, `Apache`) that must not appear. Case-insensitive.
    pub denied_license_families: Vec<String>,
    /// Block any package that carries install-time scripts (post-link /
    /// pre-link / pre-unlink), regardless of what analysis found in them.
    pub block_install_scripts: bool,
    /// Block when any install-script analysis finding is at or above this
    /// severity (`info` / `low` / `medium` / `high`, matching the
    /// `ScriptSeverity` the analyzer persists). Scripts the rule engine could
    /// not examine (`findings IS NULL`) are not graded by this gate — the
    /// presence predicate above covers them; grading them would conflate
    /// "unexamined" with "clean".
    pub max_install_script_severity: Option<String>,
    /// `present`: a publish attestation must exist for this package (any
    /// verification state). `verified`: the attestation must additionally
    /// have passed verification. Unset: attestation is not required.
    pub min_attestation_state: Option<String>,
}

impl CondaPolicyPredicates {
    /// True when no conda predicate is configured, i.e. evaluation is a no-op.
    pub fn is_inert(&self) -> bool {
        self.allowed_channels.is_empty()
            && self.denied_channels.is_empty()
            && self.denied_licenses.is_empty()
            && self.denied_license_families.is_empty()
            && !self.block_install_scripts
            && self.max_install_script_severity.is_none()
            && self.min_attestation_state.is_none()
    }
}

/// Cross-format policy predicates over the artifact's recorded origin
/// (`artifacts.origin`, #4050).
///
/// Unlike the format-scoped `conda` block, origin is a fact every artifact
/// carries regardless of format — where the bytes came from matters as
/// much for a Maven jar as for a conda package — so this block sits at the
/// top level of the predicates document next to `conda`, not inside it.
///
/// Every field is optional in effect: empty lists mean the predicate is
/// not enforced. Lists are the organisation's own allow/deny values — the
/// product ships the mechanism, never a seeded list.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(default)]
pub struct OriginPolicyPredicates {
    /// Non-empty: the artifact's normalized upstream URL must be in this
    /// set. An artifact with no recorded upstream (a hosted upload, or an
    /// origin recorded before the upstream was known) fails closed — the
    /// predicate exists to prove which upstream supplied the bytes, and
    /// an unknown upstream proves nothing. Case-insensitive.
    pub allowed_upstreams: Vec<String>,
    /// The artifact's normalized upstream URL must not be in this set.
    /// Case-insensitive.
    pub denied_upstreams: Vec<String>,
    /// Non-empty: the key of the repository the artifact was uploaded to,
    /// fetched through, or imported into must be in this set.
    pub allowed_repositories: Vec<String>,
    /// The artifact's recording repository key must not be in this set —
    /// the defence against a lower-trust repository shadowing content
    /// that should only come from a higher-trust one.
    pub denied_repositories: Vec<String>,
    /// Non-empty: the artifact's ingest kind (`hosted`, `proxy`,
    /// `virtual`, `migration`) must be in this set — e.g. `["hosted"]`
    /// refuses anything that arrived through a proxy or migration.
    pub allowed_kinds: Vec<String>,
}

impl OriginPolicyPredicates {
    /// True when no origin predicate is configured, i.e. evaluation is a
    /// no-op.
    pub fn is_inert(&self) -> bool {
        self.allowed_upstreams.is_empty()
            && self.denied_upstreams.is_empty()
            && self.allowed_repositories.is_empty()
            && self.denied_repositories.is_empty()
            && self.allowed_kinds.is_empty()
    }
}

/// The `scan_policies.predicates` document (#4058). Room for other formats'
/// predicate blocks next to `conda` as their facts land. The cross-format
/// `origin` block (#4050) sits at the top level because origin is a fact
/// every artifact carries, not a format's fact.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(default)]
pub struct PolicyPredicates {
    pub conda: CondaPolicyPredicates,
    pub origin: OriginPolicyPredicates,
}

impl PolicyPredicates {
    /// True when no predicate of any format is configured.
    pub fn is_inert(&self) -> bool {
        self.conda.is_inert() && self.origin.is_inert()
    }
}

// ---------------------------------------------------------------------------
// Non-persisted types used by the scanner service
// ---------------------------------------------------------------------------

/// What kind of thing a finding reports (#3013), persisted as
/// `scan_findings.finding_class` (migration 260).
///
/// "This dependency has a known weakness" and "this package is hostile" are
/// categorically different facts, and a policy that must treat hostile content
/// differently (no acknowledgement, no promotion override) needs to be able to
/// tell them apart.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FindingClass {
    /// A known weakness (CVE, GHSA, ...). The default: every scanner finding
    /// before #3013 was one of these.
    #[default]
    Vulnerability,
    /// The package itself is known to be malicious, e.g. an OSV `MAL-*`
    /// advisory sourced from ossf/malicious-packages.
    Malicious,
    /// A configuration / compliance rule violation (OpenSCAP).
    Policy,
}

/// Prefix of the advisory ids OSV assigns to known-malicious packages
/// (the ossf/malicious-packages feed, e.g. `MAL-2024-1234`).
pub const MALICIOUS_ADVISORY_PREFIX: &str = "MAL-";

impl FindingClass {
    /// Every value the `scan_findings.finding_class` CHECK accepts.
    pub const ALL: [FindingClass; 3] = [
        FindingClass::Vulnerability,
        FindingClass::Malicious,
        FindingClass::Policy,
    ];

    /// The persisted / wire token.
    pub fn as_str(self) -> &'static str {
        match self {
            FindingClass::Vulnerability => "vulnerability",
            FindingClass::Malicious => "malicious",
            FindingClass::Policy => "policy",
        }
    }

    /// Parse a persisted / query token (exact, lowercase).
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|c| c.as_str() == s)
    }

    /// Classify an advisory by its identifiers: `malicious` when the id or
    /// any alias is an OSV malicious-package id (`MAL-*`), otherwise
    /// `vulnerability`. Aliases matter because OSV can surface a malicious
    /// package under a GHSA id that aliases the `MAL-` record.
    pub fn from_advisory_ids<'a>(ids: impl IntoIterator<Item = &'a str>) -> Self {
        if ids
            .into_iter()
            .any(|id| id.trim().starts_with(MALICIOUS_ADVISORY_PREFIX))
        {
            FindingClass::Malicious
        } else {
            FindingClass::Vulnerability
        }
    }

    /// The severity a finding of this class is recorded at (#3013).
    ///
    /// A known-malicious package is graded `Critical` whatever its advisory
    /// says. OSV `MAL-*` records usually carry no severity at all, which the
    /// advisory path would otherwise default to `Medium`, letting a
    /// `max_severity = high` promotion or quarantine gate pass a package that
    /// is known to be hostile. Until a class-aware (non-overridable) gate
    /// exists, the severity is what every existing gate reads, so it fails
    /// closed here. Other classes keep the scanner's grade.
    pub fn graded_severity(self, severity: Severity) -> Severity {
        match self {
            FindingClass::Malicious => Severity::Critical,
            FindingClass::Vulnerability | FindingClass::Policy => severity,
        }
    }

    /// The class that wins when two findings describing the same thing are
    /// merged: hostile beats policy beats weakness, so a merge can never
    /// launder a malicious finding into an ordinary one.
    pub fn most_severe(self, other: Self) -> Self {
        fn rank(c: FindingClass) -> u8 {
            match c {
                FindingClass::Malicious => 2,
                FindingClass::Policy => 1,
                FindingClass::Vulnerability => 0,
            }
        }
        if rank(other) > rank(self) {
            other
        } else {
            self
        }
    }
}

/// Which vulnerability database a scan ran against (#3014), persisted as
/// `scan_results.vuln_db_version` / `vuln_db_published_at` (migration 259).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VulnDbProvenance {
    /// Database identity, e.g. `trivy-db-v2`, `grype-db-v6.0.2`, `live:osv`.
    pub version: String,
    /// When the database was built / last updated (the query time for a
    /// live-API scanner). `None` when the scanner did not report it.
    pub published_at: Option<DateTime<Utc>>,
}

impl VulnDbProvenance {
    /// Build a provenance record, returning `None` for an empty identity.
    ///
    /// The identity is stored whole. `vuln_db_version` is `TEXT` since #5564,
    /// so an unexpectedly long scanner string can neither fail the
    /// `complete_scan` write nor be silently truncated into a different
    /// database identity.
    pub fn new(version: impl Into<String>, published_at: Option<DateTime<Utc>>) -> Option<Self> {
        let version: String = version.into().trim().to_string();
        if version.is_empty() {
            return None;
        }
        Some(Self {
            version,
            published_at,
        })
    }
}

/// A CVSS base score, held as tenths so it is exact, ordered and `Eq`
/// (#5263): `7.5` is `CvssScore(75)`. Only values in `0.0..=10.0` exist.
///
/// On the wire and in the database it is the plain number (`7.5`); the tenths
/// are an implementation detail of comparing a score to a threshold without
/// floating-point equality.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CvssScore(u8);

impl CvssScore {
    /// The highest score the scale has, `10.0`. Also what an unreadable
    /// stored score is read as, so that it can only fail closed.
    pub const MAX: CvssScore = CvssScore(100);

    /// The lowest score the scale has, `0.0`. As a threshold it blocks every
    /// scored finding, which is what an unreadable stored threshold is read
    /// as.
    pub const MIN: CvssScore = CvssScore(0);

    /// A score from the number a scanner or an operator gave, rounded to one
    /// decimal as CVSS itself is. `None` for a value that is not a number or
    /// lies outside `0.0..=10.0`.
    pub fn from_f64(score: f64) -> Option<Self> {
        if !score.is_finite() || !(0.0..=10.0).contains(&score) {
            return None;
        }
        Some(Self((score * 10.0).round() as u8))
    }

    /// The score as the number CVSS states it, e.g. `7.5`.
    pub fn as_f64(self) -> f64 {
        f64::from(self.0) / 10.0
    }
}

impl std::fmt::Display for CvssScore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}", self.0 / 10, self.0 % 10)
    }
}

impl Serialize for CvssScore {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_f64(self.as_f64())
    }
}

impl<'de> Deserialize<'de> for CvssScore {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = f64::deserialize(deserializer)?;
        Self::from_f64(raw).ok_or_else(|| {
            serde::de::Error::custom(format!(
                "invalid CVSS score {raw}: expected a number between 0.0 and 10.0"
            ))
        })
    }
}

/// The CVSS assessment a finding is graded by (#5263): the base score, and
/// where it came from, so an operator can see why a numeric threshold did or
/// did not block.
///
/// An advisory often carries several assessments (NVD and the CNA, CVSS 3.1
/// and 4.0). A scanner adapter picks ONE by the precedence documented on
/// [`CvssAssessment::prefer`]; this is that one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct CvssAssessment {
    /// Base score, `0.0..=10.0`.
    #[schema(value_type = f64)]
    pub score: CvssScore,
    /// CVSS version the score was computed under, e.g. `3.1`.
    pub version: Option<String>,
    /// The vector string, e.g. `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`.
    pub vector: Option<String>,
    /// Who made the assessment, as the scanner reports it, e.g.
    /// `nvd@nist.gov`.
    pub source: Option<String>,
}

impl CvssAssessment {
    /// `(major, minor)` of [`version`](Self::version), `(0, 0)` when absent
    /// or unreadable, so an unversioned assessment ranks below every
    /// versioned one.
    fn version_rank(&self) -> (u32, u32) {
        let Some(version) = self.version.as_deref() else {
            return (0, 0);
        };
        let mut parts = version.trim().split('.');
        let major = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
        let minor = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
        (major, minor)
    }

    /// `2` for an assessment marked primary, `0` for one marked secondary,
    /// `1` for one the scanner did not mark either way.
    fn type_rank(primary: Option<bool>) -> u8 {
        match primary {
            Some(true) => 2,
            None => 1,
            Some(false) => 0,
        }
    }

    /// The assessment a finding is graded by when one advisory record carries
    /// several (#5263). Each candidate comes with the scanner's own mark for
    /// it: `Some(true)` primary, `Some(false)` secondary, `None` unmarked.
    /// In order:
    ///
    /// 1. **Primary before secondary.** The primary assessment is the
    ///    advisory database's own analysis; a secondary one is the vendor's
    ///    or CNA's. An unmarked assessment ranks between the two.
    /// 2. **Newest CVSS version** (4.0, then 3.1, 3.0, 2.0). An assessment
    ///    with no readable version ranks last.
    /// 3. **Highest score**, so two assessments that tie on both counts
    ///    cannot grade a finding lower than either states.
    ///
    /// Assessments that tie on all three keep scanner order (the first wins).
    /// `None` for an empty list.
    pub fn prefer(
        candidates: impl IntoIterator<Item = (Option<bool>, CvssAssessment)>,
    ) -> Option<CvssAssessment> {
        let mut best: Option<(Option<bool>, CvssAssessment)> = None;
        for (primary, candidate) in candidates {
            let rank = (
                Self::type_rank(primary),
                candidate.version_rank(),
                candidate.score,
            );
            let better = match &best {
                None => true,
                Some((best_primary, current)) => {
                    rank > (
                        Self::type_rank(*best_primary),
                        current.version_rank(),
                        current.score,
                    )
                }
            };
            if better {
                best = Some((primary, candidate));
            }
        }
        best.map(|(_, assessment)| assessment)
    }

    /// The highest-scored of several findings' assessments, for a merge of
    /// findings that are one vulnerability in one component: the merged
    /// finding must not grade lower than any finding it stands for. The
    /// first wins a tie; `None` when no finding carries a score.
    pub fn highest<'a>(
        candidates: impl IntoIterator<Item = Option<&'a CvssAssessment>>,
    ) -> Option<CvssAssessment> {
        let mut best: Option<&CvssAssessment> = None;
        for candidate in candidates.into_iter().flatten() {
            if best.is_none_or(|current| candidate.score > current.score) {
                best = Some(candidate);
            }
        }
        best.cloned()
    }
}

/// A raw finding produced by a scanner before it is persisted.
#[derive(Debug, Clone, Serialize)]
pub struct RawFinding {
    pub severity: Severity,
    pub title: String,
    pub description: Option<String>,
    pub cve_id: Option<String>,
    pub affected_component: Option<String>,
    pub affected_version: Option<String>,
    pub fixed_version: Option<String>,
    pub source: Option<String>,
    pub source_url: Option<String>,
    /// What kind of finding this is (#3013).
    pub finding_class: FindingClass,
    /// The CVSS assessment the finding is graded by, when the scanner
    /// reported one (#5263). `None` is an UNSCORED finding, which a numeric
    /// CVSS threshold grades by its severity instead.
    pub cvss: Option<CvssAssessment>,
}

/// A CVE-identified finding retained from an inline proxy scan so it can be
/// persisted into `proxy_scan_findings` and answered back to an operator
/// asking "which CVE blocked my build?" (#3395).
///
/// Deliberately narrower than [`RawFinding`]: only the columns the digest-keyed
/// table stores. `description`, `source` and `source_url` are dropped because
/// they are scanner prose that would bloat a row written on every proxied
/// download, and because none of them identify the vulnerability.
///
/// `cve_id` is non-optional here while it is optional on [`RawFinding`]: a
/// finding a scanner could not attach a CVE id to has nothing to look up, and
/// the table's identity key is the CVE. Such findings are dropped on the way
/// in — they still count toward `findings_count` on the verdict, which is
/// computed from the raw list before this projection runs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct ProxyFinding {
    /// Canonical vulnerability id, e.g. `CVE-2021-44228` or `GHSA-...`.
    pub cve_id: String,
    /// Lowercase severity token (`critical`/`high`/`medium`/`low`/`info`),
    /// matching the tokens stored on `proxy_scan_results.max_severity`.
    pub severity: String,
    /// Component the vulnerability was matched against.
    pub package_name: Option<String>,
    pub package_version: Option<String>,
    /// Version that resolves it, when the scanner reported one — the single
    /// most actionable field for an operator whose build was just blocked.
    pub fixed_version: Option<String>,
    pub title: Option<String>,
    /// The CVSS assessment the finding was graded by (#5263): score, version,
    /// vector and source. `null` for a finding the scanner reported no score
    /// for, and for findings recorded before scores were kept.
    #[serde(default)]
    pub cvss: Option<CvssAssessment>,
}

/// A package observed by a scanner during inventory enumeration, regardless
/// of whether it has any active CVEs. Persisted into `scan_packages` and
/// consumed by SBOM generation so an artifact's component list reflects
/// the full dependency tree, not just the CVE-bearing subset (#903).
///
/// `name` is the bare package identifier (e.g. `"body-parser"`); the
/// scanner-internal context where it was discovered lives in `source_target`
/// (e.g. `"package-lock.json"`, `"requirements.txt"`, `"Java"`).
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct RawPackage {
    pub name: String,
    pub version: Option<String>,
    pub purl: Option<String>,
    pub license: Option<String>,
    pub source_target: Option<String>,
}

/// Result of a policy evaluation for an artifact download.
#[derive(Debug, Clone, Serialize)]
pub struct PolicyResult {
    pub allowed: bool,
    pub violations: Vec<String>,
}

/// Summary statistics for the security dashboard.
#[derive(Debug, Clone, Serialize)]
pub struct DashboardSummary {
    pub repos_with_scanning: i64,
    pub total_scans: i64,
    pub total_findings: i64,
    pub critical_findings: i64,
    pub high_findings: i64,
    pub policy_violations_blocked: i64,
    /// Distinct proxied digests a repository's proxy scan gate refuses right
    /// now (#4777): the proxy half of `policy_violations_blocked`, on its own.
    pub proxy_blocked: i64,
    /// Distinct proxied digests a repository's proxy scan gate would refuse if
    /// it enforced (#5232): `proxy_blocked` plus what `record_only` serves.
    pub proxy_would_block: i64,
    pub repos_grade_a: i64,
    pub repos_grade_f: i64,
    /// Repositories by grade status (#4336). Rows a 1.11 replica wrote count
    /// by [`RepoSecurityScore::status`]'s fallback.
    pub repos_rated: i64,
    pub repos_incomplete: i64,
    pub repos_unrated: i64,
}

#[cfg(ak_test_shard = "services-2")]
#[cfg(test)]
mod tests {
    use super::*;

    // -----------------------------------------------------------------------
    // Severity
    // -----------------------------------------------------------------------

    // -----------------------------------------------------------------------
    // ScanStatus (#1470)
    // -----------------------------------------------------------------------

    #[test]
    fn test_scan_status_not_applicable_serializes_snake_case() {
        // The DB CHECK constraint (migration 124) and every status-string
        // consumer use the literal `not_applicable`; the serde wire form must
        // match so API responses round-trip cleanly.
        let json = serde_json::to_string(&ScanStatus::NotApplicable).expect("serialize");
        assert_eq!(json, "\"not_applicable\"");
    }

    #[test]
    fn test_scan_status_not_applicable_round_trips() {
        for status in [
            ScanStatus::Pending,
            ScanStatus::Running,
            ScanStatus::Completed,
            ScanStatus::Failed,
            ScanStatus::NotApplicable,
        ] {
            let json = serde_json::to_string(&status).expect("serialize");
            let back: ScanStatus = serde_json::from_str(&json).expect("deserialize");
            assert_eq!(status, back);
        }
    }

    #[test]
    fn test_scan_status_not_applicable_is_distinct_from_failed() {
        assert_ne!(ScanStatus::NotApplicable, ScanStatus::Failed);
        assert_ne!(ScanStatus::NotApplicable, ScanStatus::Completed);
    }

    #[test]
    fn test_severity_penalty_weights() {
        assert_eq!(Severity::Critical.penalty_weight(), 25);
        assert_eq!(Severity::High.penalty_weight(), 10);
        assert_eq!(Severity::Medium.penalty_weight(), 3);
        assert_eq!(Severity::Low.penalty_weight(), 1);
        assert_eq!(Severity::Info.penalty_weight(), 0);
    }

    #[test]
    fn test_severity_from_str_loose_standard() {
        assert_eq!(
            Severity::from_str_loose("critical"),
            Some(Severity::Critical)
        );
        assert_eq!(Severity::from_str_loose("high"), Some(Severity::High));
        assert_eq!(Severity::from_str_loose("medium"), Some(Severity::Medium));
        assert_eq!(Severity::from_str_loose("low"), Some(Severity::Low));
        assert_eq!(Severity::from_str_loose("info"), Some(Severity::Info));
    }

    #[test]
    fn test_severity_from_str_loose_aliases() {
        assert_eq!(Severity::from_str_loose("moderate"), Some(Severity::Medium));
        assert_eq!(
            Severity::from_str_loose("informational"),
            Some(Severity::Info)
        );
        assert_eq!(Severity::from_str_loose("none"), Some(Severity::Info));
    }

    #[test]
    fn test_severity_from_str_loose_case_insensitive() {
        assert_eq!(
            Severity::from_str_loose("CRITICAL"),
            Some(Severity::Critical)
        );
        assert_eq!(Severity::from_str_loose("High"), Some(Severity::High));
        assert_eq!(Severity::from_str_loose("MEDIUM"), Some(Severity::Medium));
    }

    #[test]
    fn test_severity_from_str_loose_unknown() {
        assert_eq!(Severity::from_str_loose("unknown"), None);
        assert_eq!(Severity::from_str_loose(""), None);
        assert_eq!(Severity::from_str_loose("very-high"), None);
    }

    // -----------------------------------------------------------------------
    // #3294: scanner-token classification.
    //
    // These assert the *classifier*. The test that gates the behaviour change
    // is the adapter-level one (`openscap_scanner`), because the missing
    // `critical` arm lived in that adapter's own private match, not in this
    // function. Expected values are written out literally rather than derived
    // from `from_str_loose` + the constant, so the assertions cannot agree
    // with the implementation by construction.
    //
    // Scope note: #3294 consolidated three per-adapter fallbacks onto this
    // one classifier without moving where an unrecognised token lands; #3306
    // then moved that bucket to `High` so ungraded findings fail closed. The
    // `..._fail_closed_at_high` test below is the deliberate rewrite of the
    // stage-1a pinning test (`..._still_classify_at_the_floor`) that guarded
    // the un-moved behaviour.
    // -----------------------------------------------------------------------

    /// Positive control: every token the strict parser already recognised must
    /// classify to exactly the same bucket it does today, in both cases.
    #[test]
    fn test_from_scanner_token_preserves_every_recognized_token() {
        for (token, expected) in [
            ("critical", Severity::Critical),
            ("CRITICAL", Severity::Critical),
            ("Critical", Severity::Critical),
            ("high", Severity::High),
            ("HIGH", Severity::High),
            ("medium", Severity::Medium),
            ("MEDIUM", Severity::Medium),
            ("moderate", Severity::Medium),
            ("low", Severity::Low),
            ("LOW", Severity::Low),
            ("info", Severity::Info),
            ("informational", Severity::Info),
            ("none", Severity::Info),
        ] {
            assert_eq!(
                Severity::from_scanner_token(token),
                expected,
                "recognized token {token:?} must classify unchanged"
            );
        }
    }

    /// `Negligible` is a token the classifier KNOWS, not one it fails to
    /// parse. Behaviourally it lands where it always did (Info) — it is
    /// Grype's/Harbor's explicit "distro says not worth fixing" grade, not a
    /// parse miss, so it must NOT be swept up to `High` with the genuinely
    /// unrecognised tokens.
    ///
    /// As of #3306 this arm is load-bearing and revert-proved: with
    /// `UNRECOGNIZED_SCANNER_SEVERITY == Severity::High`, deleting
    /// `"negligible" => Severity::Info` would send it to `High` and turn this
    /// test red.
    #[test]
    fn test_negligible_is_recognized_and_maps_to_the_lowest_bucket() {
        for token in ["negligible", "Negligible", "NEGLIGIBLE"] {
            assert_eq!(
                Severity::from_scanner_token(token),
                Severity::Info,
                "{token:?} is Grype's/Harbor's explicit 'not worth fixing' \
                 grade and belongs in the lowest bucket"
            );
        }
    }

    /// #3306: an unrecognised scanner severity token is an UNGRADED finding
    /// and must fail closed at `High` — the minimal bucket a `'high'`
    /// max_severity policy (the default posture) actually blocks. This is the
    /// deliberate rewrite of the stage-1a (#3294) pinning test
    /// `test_unrecognized_tokens_still_classify_at_the_floor`, which pinned
    /// the pre-fix fail-open at `Info` so it could only move on purpose.
    #[test]
    fn test_unrecognized_tokens_fail_closed_at_high() {
        for token in [
            "unknown",
            "UNKNOWN",
            "Unknown",
            "",
            "   ",
            " high ",
            "very-high",
            "sev:9",
            "important",
        ] {
            assert_eq!(
                Severity::from_scanner_token(token),
                Severity::High,
                "unrecognised token {token:?} must fail closed at High — at \
                 Info it is invisible to every severity-aware gate (#3306)"
            );
        }

        // The one-line proof the bucket now blocks a HIGH-threshold gate:
        // true at High, false at Info (Info(4) <= High(1) does not hold).
        assert!(
            Severity::UNRECOGNIZED_SCANNER_SEVERITY.meets_threshold(Severity::High),
            "the unrecognised bucket must meet a `high` threshold, or a \
             HIGH-configured gate still serves ungraded findings"
        );

        // Positive controls in the SAME test. Without these the assertions
        // above are satisfied in full by `from_scanner_token` rewritten as
        // `|_| Severity::High`, which is the exact failure mode this test is
        // supposed to detect. Every graded token must still reach its own
        // bucket — `info` included, so the floor is still reachable by an
        // explicit grade.
        for (token, expected) in [
            ("critical", Severity::Critical),
            ("high", Severity::High),
            ("medium", Severity::Medium),
            ("low", Severity::Low),
            ("info", Severity::Info),
        ] {
            assert_eq!(
                Severity::from_scanner_token(token),
                expected,
                "graded token {token:?} must still classify as {expected:?} — \
                 the fail-closed assertions above are only meaningful if the \
                 classifier still discriminates"
            );
        }
    }

    #[test]
    fn test_severity_as_str_canonical_lowercase() {
        // as_str() must match the scan_configs_severity_threshold_check set so a
        // normalized value can be persisted safely (#2953).
        assert_eq!(Severity::Critical.as_str(), "critical");
        assert_eq!(Severity::High.as_str(), "high");
        assert_eq!(Severity::Medium.as_str(), "medium");
        assert_eq!(Severity::Low.as_str(), "low");
        assert_eq!(Severity::Info.as_str(), "info");
    }

    #[test]
    fn test_severity_as_str_roundtrips_through_from_str_loose() {
        for s in [
            Severity::Critical,
            Severity::High,
            Severity::Medium,
            Severity::Low,
            Severity::Info,
        ] {
            assert_eq!(Severity::from_str_loose(s.as_str()), Some(s));
        }
    }

    #[test]
    fn test_severity_meets_threshold() {
        // Critical meets all thresholds
        assert!(Severity::Critical.meets_threshold(Severity::Critical));
        assert!(Severity::Critical.meets_threshold(Severity::High));
        assert!(Severity::Critical.meets_threshold(Severity::Info));

        // High meets High and below but not Critical
        assert!(!Severity::High.meets_threshold(Severity::Critical));
        assert!(Severity::High.meets_threshold(Severity::High));
        assert!(Severity::High.meets_threshold(Severity::Info));

        // Info only meets Info
        assert!(!Severity::Info.meets_threshold(Severity::Critical));
        assert!(!Severity::Info.meets_threshold(Severity::Low));
        assert!(Severity::Info.meets_threshold(Severity::Info));
    }

    #[test]
    fn test_severity_ordering() {
        // Critical < High < Medium < Low < Info (by discriminant values)
        assert!(Severity::Critical < Severity::High);
        assert!(Severity::High < Severity::Medium);
        assert!(Severity::Medium < Severity::Low);
        assert!(Severity::Low < Severity::Info);
    }

    // -----------------------------------------------------------------------
    // Grade
    // -----------------------------------------------------------------------

    #[test]
    fn test_grade_from_score_boundaries() {
        assert_eq!(Grade::from_score(100), Grade::A);
        assert_eq!(Grade::from_score(90), Grade::A);
        assert_eq!(Grade::from_score(89), Grade::B);
        assert_eq!(Grade::from_score(75), Grade::B);
        assert_eq!(Grade::from_score(74), Grade::C);
        assert_eq!(Grade::from_score(50), Grade::C);
        assert_eq!(Grade::from_score(49), Grade::D);
        assert_eq!(Grade::from_score(25), Grade::D);
        assert_eq!(Grade::from_score(24), Grade::F);
        assert_eq!(Grade::from_score(0), Grade::F);
    }

    #[test]
    fn test_grade_from_score_negative() {
        assert_eq!(Grade::from_score(-1), Grade::F);
        assert_eq!(Grade::from_score(-100), Grade::F);
    }

    #[test]
    fn test_grade_from_score_above_100() {
        // Scores > 100 clamp to A via the unbounded 90.. range
        assert_eq!(Grade::from_score(101), Grade::A);
        assert_eq!(Grade::from_score(200), Grade::A);
    }

    #[test]
    fn test_grade_as_char() {
        assert_eq!(Grade::A.as_char(), 'A');
        assert_eq!(Grade::B.as_char(), 'B');
        assert_eq!(Grade::C.as_char(), 'C');
        assert_eq!(Grade::D.as_char(), 'D');
        assert_eq!(Grade::F.as_char(), 'F');
    }

    // -----------------------------------------------------------------------
    // ScanConfig::threshold
    // -----------------------------------------------------------------------

    #[test]
    fn test_scan_config_threshold_known() {
        let config = ScanConfig {
            id: uuid::Uuid::new_v4(),
            repository_id: uuid::Uuid::new_v4(),
            scan_enabled: true,
            scan_on_upload: true,
            scan_on_proxy: false,
            block_on_policy_violation: true,
            severity_threshold: "critical".to_string(),
            proxy_scan_action: "fail_open".to_string(),
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
            cvss_threshold: None,
        };
        assert_eq!(config.threshold(), Severity::Critical);
    }

    #[test]
    fn test_scan_config_threshold_unknown_defaults_to_high() {
        let config = ScanConfig {
            id: uuid::Uuid::new_v4(),
            repository_id: uuid::Uuid::new_v4(),
            scan_enabled: true,
            scan_on_upload: false,
            scan_on_proxy: false,
            block_on_policy_violation: false,
            severity_threshold: "garbage".to_string(),
            proxy_scan_action: "fail_open".to_string(),
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
            cvss_threshold: None,
        };
        assert_eq!(config.threshold(), Severity::High);
    }

    // -----------------------------------------------------------------------
    // FindingClass / VulnDbProvenance (#3013, #3014)
    // -----------------------------------------------------------------------

    #[test]
    fn finding_class_tokens_round_trip_and_match_the_db_check() {
        for class in FindingClass::ALL {
            assert_eq!(FindingClass::parse(class.as_str()), Some(class));
            let json = serde_json::to_string(&class).unwrap();
            assert_eq!(json, format!("\"{}\"", class.as_str()));
        }
        assert_eq!(
            FindingClass::ALL.map(FindingClass::as_str),
            ["vulnerability", "malicious", "policy"]
        );
        assert_eq!(FindingClass::parse("Malicious"), None);
        assert_eq!(FindingClass::parse(""), None);
        assert_eq!(FindingClass::default(), FindingClass::Vulnerability);
    }

    #[test]
    fn mal_advisory_ids_classify_malicious() {
        assert_eq!(
            FindingClass::from_advisory_ids(["MAL-2024-1234"]),
            FindingClass::Malicious
        );
        // An alias is enough: OSV can report a GHSA that aliases the MAL id.
        assert_eq!(
            FindingClass::from_advisory_ids(["GHSA-xxxx-yyyy-zzzz", " MAL-2025-1"]),
            FindingClass::Malicious
        );
        assert_eq!(
            FindingClass::from_advisory_ids(["CVE-2023-4863", "GHSA-j7hp-h8jx-5ppr"]),
            FindingClass::Vulnerability
        );
        assert_eq!(
            FindingClass::from_advisory_ids(Vec::<&str>::new()),
            FindingClass::Vulnerability
        );
        // Case-sensitive like the OSV namespace: `mal-` is not a MAL id.
        assert_eq!(
            FindingClass::from_advisory_ids(["mal-2024-1"]),
            FindingClass::Vulnerability
        );
    }

    #[test]
    fn malicious_findings_are_graded_critical() {
        for sev in [
            Severity::Critical,
            Severity::High,
            Severity::Medium,
            Severity::Low,
            Severity::Info,
        ] {
            assert_eq!(
                FindingClass::Malicious.graded_severity(sev),
                Severity::Critical
            );
            assert_eq!(FindingClass::Vulnerability.graded_severity(sev), sev);
            assert_eq!(FindingClass::Policy.graded_severity(sev), sev);
        }
    }

    #[test]
    fn most_severe_class_never_launders_malicious() {
        use FindingClass::*;
        assert_eq!(Vulnerability.most_severe(Malicious), Malicious);
        assert_eq!(Malicious.most_severe(Vulnerability), Malicious);
        assert_eq!(Malicious.most_severe(Policy), Malicious);
        assert_eq!(Policy.most_severe(Vulnerability), Policy);
        assert_eq!(Vulnerability.most_severe(Policy), Policy);
        assert_eq!(Vulnerability.most_severe(Vulnerability), Vulnerability);
    }

    #[test]
    fn vuln_db_provenance_rejects_empty_and_keeps_the_whole_identity() {
        assert_eq!(VulnDbProvenance::new("   ", None), None);
        let p = VulnDbProvenance::new(" trivy-db-v2 ", None).unwrap();
        assert_eq!(p.version, "trivy-db-v2");

        // #5564: the column is TEXT, so a long scanner-supplied identity is
        // stored whole rather than truncated into a different database name.
        let long = format!("grype-db-v6.1.10+{}", "x".repeat(300));
        let p = VulnDbProvenance::new(long.clone(), None).unwrap();
        assert_eq!(p.version, long);
    }

    // -----------------------------------------------------------------------
    // Grade status and coverage (#4336)
    // -----------------------------------------------------------------------

    fn coverage(cataloged: i64, partial: i64, failed: i64, uncataloged: i64) -> ScoreCoverage {
        ScoreCoverage {
            artifacts: cataloged + failed + uncataloged + 1,
            scanned: cataloged + failed + uncataloged,
            cataloged,
            partial,
            failed,
            uncataloged,
        }
    }

    #[test]
    fn coverage_gives_the_status() {
        assert_eq!(coverage(3, 0, 0, 0).grade_status(), GradeStatus::Rated);
        assert_eq!(coverage(1, 0, 0, 1).grade_status(), GradeStatus::Incomplete);
        assert_eq!(coverage(1, 0, 1, 0).grade_status(), GradeStatus::Incomplete);
        assert_eq!(coverage(2, 1, 0, 0).grade_status(), GradeStatus::Incomplete);
        // Nothing assessed: no scans, only failures, only uncataloged.
        assert_eq!(coverage(0, 0, 0, 0).grade_status(), GradeStatus::Unrated);
        assert_eq!(coverage(0, 0, 2, 0).grade_status(), GradeStatus::Unrated);
        assert_eq!(coverage(0, 0, 0, 1).grade_status(), GradeStatus::Unrated);
    }

    #[test]
    fn coverage_pct_counts_fully_assessed_of_scanned() {
        assert_eq!(coverage(1, 0, 0, 1).coverage_pct(), Some(50));
        assert_eq!(coverage(3, 1, 0, 0).coverage_pct(), Some(66));
        assert_eq!(coverage(4, 0, 0, 0).coverage_pct(), Some(100));
        assert_eq!(coverage(0, 0, 0, 0).coverage_pct(), None);
    }

    #[test]
    fn scan_rows_map_onto_the_same_status_vocabulary() {
        assert_eq!(
            scan_grade_status("completed", "complete", None),
            (GradeStatus::Rated, None)
        );
        // An extraction that read part of an artifact (W3-D's ISO case) is
        // recorded `partial` with a reason: incomplete, with that reason.
        assert_eq!(
            scan_grade_status("completed", "partial", Some("iso: rootfs partly extracted")),
            (
                GradeStatus::Incomplete,
                Some("iso: rootfs partly extracted".to_string())
            )
        );
        let (status, reason) = scan_grade_status("completed", "not_cataloged", Some("grype: 0"));
        assert_eq!(status, GradeStatus::Unrated);
        assert_eq!(reason.as_deref(), Some("grype: 0"));
        for s in ["failed", "not_applicable", "pending", "running"] {
            let (status, reason) = scan_grade_status(s, "complete", None);
            assert_eq!(status, GradeStatus::Unrated, "{s}");
            assert!(reason.is_some(), "{s}");
        }
    }

    #[test]
    fn accepted_grade_status_accepts_4994() {
        use AcceptedGradeStatus::*;
        use GradeStatus::{Incomplete as I, Rated as R, Unrated as U};
        let table = [
            (Rated, [true, false, false]),
            (Incomplete, [true, true, false]),
            (Any, [true, true, true]),
        ];
        for (accepted, expect) in table {
            assert_eq!(
                [R, I, U].map(|s| accepted.accepts(s)),
                expect,
                "{accepted:?}"
            );
            assert_eq!(AcceptedGradeStatus::from_db(accepted.as_str()), accepted);
        }
        assert_eq!(
            AcceptedGradeStatus::default(),
            Rated,
            "fail closed by default"
        );
        assert_eq!(AcceptedGradeStatus::from_db("bogus"), Rated);
        assert_eq!(
            serde_json::to_value(Incomplete).unwrap(),
            serde_json::json!("incomplete")
        );
        assert!(
            serde_json::from_value::<AcceptedGradeStatus>(serde_json::json!("ignore")).is_err()
        );
    }

    #[test]
    fn repo_grade_state_violation_names_the_counts_4994() {
        let state = RepoGradeState {
            status: GradeStatus::Incomplete,
            coverage: Some(coverage(3, 1, 2, 1)),
        };
        let msg = state
            .violation(AcceptedGradeStatus::Rated)
            .expect("refused");
        assert!(msg.contains("grade status is incomplete"), "{msg}");
        assert!(
            msg.contains("2 failed, 1 could not be cataloged, 1 assessed only in part"),
            "{msg}"
        );
        assert!(msg.contains("accepts rated"), "{msg}");
        assert!(state.violation(AcceptedGradeStatus::Incomplete).is_none());

        let none = RepoGradeState::of(None);
        assert_eq!(none.status, GradeStatus::Unrated);
        let msg = none
            .violation(AcceptedGradeStatus::Incomplete)
            .expect("refused");
        assert!(
            msg.contains("nothing in the repository has been assessed"),
            "{msg}"
        );
        assert!(none.violation(AcceptedGradeStatus::Any).is_none());
    }

    #[test]
    fn uncataloged_warn_counts_as_assessed_4994() {
        let only_archives = coverage(0, 0, 0, 2);
        assert_eq!(
            only_archives.grade_status_under(UncatalogedPolicy::Fail),
            GradeStatus::Unrated
        );
        assert_eq!(
            only_archives.grade_status_under(UncatalogedPolicy::Warn),
            GradeStatus::Rated
        );
        let mixed = coverage(1, 0, 0, 1);
        assert_eq!(
            mixed.grade_status_under(UncatalogedPolicy::Fail),
            GradeStatus::Incomplete
        );
        assert_eq!(
            mixed.grade_status_under(UncatalogedPolicy::Warn),
            GradeStatus::Rated
        );
        // warn relaxes only the uncataloged artifacts.
        assert_eq!(
            coverage(1, 0, 1, 1).grade_status_under(UncatalogedPolicy::Warn),
            GradeStatus::Incomplete
        );
        assert_eq!(
            coverage(2, 1, 0, 1).grade_status_under(UncatalogedPolicy::Warn),
            GradeStatus::Incomplete
        );
        assert_eq!(UncatalogedPolicy::default(), UncatalogedPolicy::Fail);
        assert_eq!(UncatalogedPolicy::from_db("warn"), UncatalogedPolicy::Warn);
        assert_eq!(
            UncatalogedPolicy::from_db("ignore"),
            UncatalogedPolicy::Fail
        );
        assert!(serde_json::from_value::<UncatalogedPolicy>(serde_json::json!("ignore")).is_err());
    }

    #[test]
    fn grade_status_round_trips() {
        for s in [
            GradeStatus::Rated,
            GradeStatus::Incomplete,
            GradeStatus::Unrated,
        ] {
            assert_eq!(GradeStatus::parse(s.as_str()), Some(s));
            assert_eq!(
                serde_json::to_value(s).unwrap(),
                serde_json::Value::String(s.as_str().to_string())
            );
        }
        assert_eq!(GradeStatus::parse("F"), None);
    }

    fn score_row(score: i32, grade: &str) -> RepoSecurityScore {
        let now = Utc::now();
        RepoSecurityScore {
            id: Uuid::nil(),
            repository_id: Uuid::nil(),
            score,
            grade: grade.to_string(),
            total_findings: 0,
            critical_count: 0,
            high_count: 0,
            medium_count: 0,
            low_count: 0,
            acknowledged_count: 0,
            last_scan_at: None,
            calculated_at: now,
            has_failed_scan: false,
            has_uncataloged_scan: false,
            grade_status: None,
            rated_grade: None,
            artifact_count: None,
            scanned_count: None,
            cataloged_count: None,
            partial_count: None,
            failed_count: None,
            uncataloged_count: None,
            status_calculated_at: None,
        }
    }

    #[test]
    fn a_current_row_reads_its_stored_status_and_letter() {
        let mut row = score_row(80, "F");
        row.has_failed_scan = true;
        row.grade_status = Some("incomplete".to_string());
        row.rated_grade = Some("B".to_string());
        row.artifact_count = Some(2);
        row.scanned_count = Some(2);
        row.cataloged_count = Some(1);
        row.partial_count = Some(0);
        row.failed_count = Some(1);
        row.uncataloged_count = Some(0);
        row.status_calculated_at = Some(row.calculated_at);
        assert_eq!(row.status(), GradeStatus::Incomplete);
        // The legacy column still carries the floor for 1.11; the shown letter
        // does not.
        assert_eq!(row.grade, "F");
        assert_eq!(row.display_grade().as_deref(), Some("B"));
        assert_eq!(row.coverage().unwrap().failed, 1);

        row.grade_status = Some("unrated".to_string());
        row.rated_grade = None;
        assert_eq!(row.display_grade(), None);
    }

    #[test]
    fn a_row_a_1_11_replica_wrote_is_derived_from_its_flags() {
        // Inserted by 1.11: no status at all.
        let clean = score_row(95, "A");
        assert_eq!(clean.status(), GradeStatus::Rated);
        assert_eq!(clean.display_grade().as_deref(), Some("A"));
        assert!(clean.coverage().is_none());

        let mut floored = score_row(80, "F");
        floored.has_failed_scan = true;
        assert_eq!(floored.status(), GradeStatus::Incomplete);
        assert_eq!(floored.display_grade().as_deref(), Some("B"));

        // Recalculated by 1.11 after 1.12 wrote a status: `calculated_at`
        // moved, the stored status is stale and ignored.
        let mut stale = score_row(80, "F");
        stale.has_uncataloged_scan = true;
        stale.grade_status = Some("rated".to_string());
        stale.rated_grade = Some("B".to_string());
        stale.artifact_count = Some(1);
        stale.scanned_count = Some(1);
        stale.cataloged_count = Some(1);
        stale.partial_count = Some(0);
        stale.failed_count = Some(0);
        stale.uncataloged_count = Some(0);
        stale.status_calculated_at = Some(stale.calculated_at - chrono::Duration::seconds(5));
        assert_eq!(stale.status(), GradeStatus::Incomplete);
        assert!(stale.coverage().is_none());
        assert_eq!(stale.display_grade().as_deref(), Some("B"));
    }

    // -----------------------------------------------------------------------
    // CvssScore / CvssAssessment (#5263)
    // -----------------------------------------------------------------------

    #[test]
    fn test_cvss_score_accepts_only_the_scale_and_rounds_to_one_decimal() {
        assert_eq!(CvssScore::from_f64(0.0), Some(CvssScore::MIN));
        assert_eq!(CvssScore::from_f64(10.0), Some(CvssScore::MAX));
        assert_eq!(CvssScore::from_f64(7.5).unwrap().as_f64(), 7.5);
        assert_eq!(CvssScore::from_f64(9.8).unwrap().to_string(), "9.8");
        assert_eq!(CvssScore::from_f64(8.0).unwrap().to_string(), "8.0");
        // Rounded as CVSS states scores, so 8.04 and 8.0 are one threshold.
        assert_eq!(CvssScore::from_f64(8.04), CvssScore::from_f64(8.0));
        assert_eq!(CvssScore::from_f64(7.96), CvssScore::from_f64(8.0));
        for bad in [-0.1, 10.01, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert_eq!(CvssScore::from_f64(bad), None, "{bad}");
        }
        assert!(CvssScore::from_f64(7.9).unwrap() < CvssScore::from_f64(8.0).unwrap());
    }

    #[test]
    fn test_cvss_score_is_a_plain_number_on_the_wire() {
        let score = CvssScore::from_f64(9.8).unwrap();
        assert_eq!(serde_json::to_value(score).unwrap(), serde_json::json!(9.8));
        assert_eq!(
            serde_json::from_value::<CvssScore>(serde_json::json!(9.8)).unwrap(),
            score
        );
        assert_eq!(
            serde_json::from_value::<CvssScore>(serde_json::json!(8)).unwrap(),
            CvssScore::from_f64(8.0).unwrap()
        );
        assert!(serde_json::from_value::<CvssScore>(serde_json::json!(10.5)).is_err());
        assert!(serde_json::from_value::<CvssScore>(serde_json::json!("9.8")).is_err());
    }

    fn assessment(score: f64, version: Option<&str>) -> CvssAssessment {
        CvssAssessment {
            score: CvssScore::from_f64(score).unwrap(),
            version: version.map(str::to_string),
            vector: None,
            source: None,
        }
    }

    #[test]
    fn test_cvss_prefer_orders_by_type_then_version_then_score() {
        let score_of = |candidates: Vec<(Option<bool>, CvssAssessment)>| {
            CvssAssessment::prefer(candidates).map(|c| c.score.as_f64())
        };
        assert_eq!(score_of(vec![]), None);
        // Primary beats a newer, higher secondary; unmarked sits between.
        assert_eq!(
            score_of(vec![
                (Some(false), assessment(9.9, Some("4.0"))),
                (None, assessment(9.0, Some("4.0"))),
                (Some(true), assessment(5.0, Some("2.0"))),
            ]),
            Some(5.0)
        );
        assert_eq!(
            score_of(vec![
                (Some(false), assessment(9.9, Some("4.0"))),
                (None, assessment(6.0, Some("3.1"))),
            ]),
            Some(6.0)
        );
        // Then the newest version; an unreadable version ranks last.
        assert_eq!(
            score_of(vec![
                (None, assessment(9.0, None)),
                (None, assessment(8.0, Some("three"))),
                (None, assessment(7.0, Some("3.0"))),
                (None, assessment(6.0, Some("3.1"))),
                (None, assessment(5.0, Some("4.0"))),
            ]),
            Some(5.0)
        );
        // Then the highest score; a full tie keeps the first.
        let tie = CvssAssessment::prefer(vec![
            (
                None,
                CvssAssessment {
                    source: Some("first".to_string()),
                    ..assessment(7.0, Some("3.1"))
                },
            ),
            (None, assessment(8.5, Some("3.1"))),
            (
                None,
                CvssAssessment {
                    source: Some("later".to_string()),
                    ..assessment(8.5, Some("3.1"))
                },
            ),
        ])
        .unwrap();
        assert_eq!((tie.score.as_f64(), tie.source), (8.5, None));
    }

    #[test]
    fn test_cvss_highest_keeps_the_top_score_of_merged_findings() {
        let low = assessment(4.0, Some("3.1"));
        let high = assessment(9.1, Some("3.1"));
        assert_eq!(CvssAssessment::highest([None, None]), None);
        assert_eq!(
            CvssAssessment::highest([Some(&low), None, Some(&high)]),
            Some(high.clone())
        );
        assert_eq!(
            CvssAssessment::highest([Some(&high), Some(&low)]),
            Some(high)
        );
    }

    /// A finding stored before scores were kept has no `cvss` key at all.
    #[test]
    fn test_proxy_finding_without_cvss_still_deserializes() {
        let finding: ProxyFinding = serde_json::from_value(serde_json::json!({
            "cve_id": "CVE-2024-0001",
            "severity": "high",
            "package_name": null,
            "package_version": null,
            "fixed_version": null,
            "title": null
        }))
        .unwrap();
        assert_eq!(finding.cvss, None);
    }
}
