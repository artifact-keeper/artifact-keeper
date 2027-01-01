//! Migration models for Artifactory to Artifact Keeper migration.

use crate::util::glob::glob_match;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use std::collections::BTreeMap;
use utoipa::ToSchema;
use uuid::Uuid;

/// Source connection authentication type
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthType {
    ApiToken,
    BasicAuth,
}

impl std::fmt::Display for AuthType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AuthType::ApiToken => write!(f, "api_token"),
            AuthType::BasicAuth => write!(f, "basic_auth"),
        }
    }
}

/// Source connection for an Artifactory instance
#[derive(Debug, Clone, FromRow, Serialize)]
pub struct SourceConnection {
    pub id: Uuid,
    pub name: String,
    pub url: String,
    pub auth_type: String,
    #[serde(skip_serializing)]
    pub credentials_enc: Vec<u8>,
    pub created_at: DateTime<Utc>,
    pub created_by: Option<Uuid>,
    pub verified_at: Option<DateTime<Utc>>,
}

/// Migration job status
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MigrationJobStatus {
    Pending,
    Assessing,
    Ready,
    Running,
    Paused,
    Completed,
    /// Reached a terminal state, but at least one item failed to transfer while
    /// others succeeded. Distinguishes a partial migration from a clean
    /// `Completed` so a hollow/partial import is not surfaced as success
    /// (#2457): the per-item counters and report carry the detail.
    CompletedWithErrors,
    Failed,
    Cancelled,
}

impl std::fmt::Display for MigrationJobStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MigrationJobStatus::Pending => write!(f, "pending"),
            MigrationJobStatus::Assessing => write!(f, "assessing"),
            MigrationJobStatus::Ready => write!(f, "ready"),
            MigrationJobStatus::Running => write!(f, "running"),
            MigrationJobStatus::Paused => write!(f, "paused"),
            MigrationJobStatus::Completed => write!(f, "completed"),
            MigrationJobStatus::CompletedWithErrors => write!(f, "completed_with_errors"),
            MigrationJobStatus::Failed => write!(f, "failed"),
            MigrationJobStatus::Cancelled => write!(f, "cancelled"),
        }
    }
}

impl std::str::FromStr for MigrationJobStatus {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "pending" => Ok(MigrationJobStatus::Pending),
            "assessing" => Ok(MigrationJobStatus::Assessing),
            "ready" => Ok(MigrationJobStatus::Ready),
            "running" => Ok(MigrationJobStatus::Running),
            "paused" => Ok(MigrationJobStatus::Paused),
            "completed" => Ok(MigrationJobStatus::Completed),
            "completed_with_errors" => Ok(MigrationJobStatus::CompletedWithErrors),
            "failed" => Ok(MigrationJobStatus::Failed),
            "cancelled" => Ok(MigrationJobStatus::Cancelled),
            _ => Err(format!("Unknown migration job status: {}", s)),
        }
    }
}

/// Migration job type
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MigrationJobType {
    Full,
    Incremental,
    Assessment,
}

impl std::fmt::Display for MigrationJobType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MigrationJobType::Full => write!(f, "full"),
            MigrationJobType::Incremental => write!(f, "incremental"),
            MigrationJobType::Assessment => write!(f, "assessment"),
        }
    }
}

/// Migration job configuration
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct MigrationConfig {
    #[serde(default)]
    pub include_repos: Vec<String>,
    /// Source repositories to leave out, by their key in the source. Wins over
    /// `include_repos`. `*` matches any characters and `?` exactly one.
    #[serde(default)]
    pub exclude_repos: Vec<String>,
    /// Paths to leave out, relative to their source repository, such as
    /// `tmp/**` or `**/snapshots/**`. `*` and `**` both match any characters,
    /// `/` included, and `?` matches exactly one.
    #[serde(default)]
    pub exclude_paths: Vec<String>,
    /// Rename repos as they migrate: source key -> target key
    /// (e.g. network-team-python -> network-pypi). Empty keeps source names.
    /// Targets are validated like a hand-created repository key, and two
    /// sources may not map onto one target.
    #[serde(default)]
    pub repo_mappings: std::collections::HashMap<String, String>,
    /// Assess source users. The server currently supports assessment only.
    #[serde(default)]
    pub include_users: bool,
    /// Assess source groups. The server currently supports assessment only.
    #[serde(default)]
    pub include_groups: bool,
    /// Assess source permission targets. The server currently supports assessment only.
    #[serde(default)]
    pub include_permissions: bool,
    /// Whether the files cached in the source's remote (Nexus `proxy`)
    /// repositories are transferred. With `false` such a repository is only
    /// created on the target. Defaults to `true` when left out, which is what
    /// every job did before the field was read (#7687).
    #[serde(default = "default_true")]
    pub include_cached_remote: bool,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default = "default_conflict_resolution")]
    pub conflict_resolution: String,
    #[serde(default = "default_concurrent_transfers")]
    pub concurrent_transfers: i32,
    #[serde(default = "default_throttle_delay")]
    pub throttle_delay_ms: i32,
    /// Whether to verify that locally computed checksums match the digests
    /// advertised by the source registry. Defaults to `true`. Set to
    /// `false` to disable verification when the source registry is known
    /// to return inaccurate digests (issue #856).
    #[serde(default = "default_true")]
    pub verify_checksums: bool,
    /// Keep the source's creation and last-download dates instead of the
    /// import time (#6519). Off by default: old, never-downloaded artifacts
    /// become eligible for `max_age` and `no_downloads_days` lifecycle
    /// policies straight away. See `docs/migration-source-timestamps.md`.
    #[serde(default)]
    pub import_source_timestamps: bool,
    /// Migrate only artifacts modified strictly after this instant. The bound
    /// is exclusive on both Artifactory (AQL `$gt`) and Nexus sources: an
    /// artifact modified exactly at `date_from` is not listed. When chaining
    /// incremental runs, start the next window a little before the previous
    /// run's `date_to` rather than exactly at it; with
    /// `conflict_resolution: skip` the overlap costs only a duplicate check
    /// (#6260). See `docs/migration-date-window.md`.
    pub date_from: Option<DateTime<Utc>>,
    /// Migrate only artifacts modified strictly before this instant. Exclusive,
    /// like `date_from` (AQL `$lt`): an artifact modified exactly at `date_to`
    /// is left for the next window, so overlap consecutive windows (#6260).
    pub date_to: Option<DateTime<Utc>>,
}

impl MigrationConfig {
    /// Whether `exclude_repos` leaves out this source repository (#7614).
    pub fn excludes_repo(&self, source_key: &str) -> bool {
        self.exclude_repos
            .iter()
            .any(|pattern| glob_match(pattern, source_key))
    }

    pub fn requests_identity_phase(&self, phase: MigrationIdentityPhase) -> bool {
        match phase {
            MigrationIdentityPhase::Users => self.include_users,
            MigrationIdentityPhase::Groups => self.include_groups,
            MigrationIdentityPhase::Permissions => self.include_permissions,
        }
    }

    pub fn identity_import_limitation(&self) -> Option<String> {
        let requested: Vec<_> = MigrationIdentityPhase::ALL
            .into_iter()
            .filter(|&phase| self.requests_identity_phase(phase))
            .map(MigrationIdentityPhase::key)
            .collect();
        if requested.is_empty() {
            None
        } else {
            Some(format!(
                "The migration server does not import {}. Review the identity phases in the migration report.",
                requested.join(", ")
            ))
        }
    }
}

/// Identity phases named by the server migration configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MigrationIdentityPhase {
    Users,
    Groups,
    Permissions,
}

impl MigrationIdentityPhase {
    pub const ALL: [Self; 3] = [Self::Users, Self::Groups, Self::Permissions];

    pub fn key(self) -> &'static str {
        match self {
            Self::Users => "users",
            Self::Groups => "groups",
            Self::Permissions => "permissions",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum MigrationIdentityAssessmentStatus {
    Disabled,
    Unassessed,
    Unsupported,
    Failed,
    Completed,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct MigrationIdentityAssessment {
    pub status: MigrationIdentityAssessmentStatus,
    /// Exact count from a successful source listing. Null means no verified count.
    pub source_count: Option<i64>,
}

impl MigrationIdentityAssessment {
    pub fn initial(requested: bool) -> Self {
        Self {
            status: if requested {
                MigrationIdentityAssessmentStatus::Unassessed
            } else {
                MigrationIdentityAssessmentStatus::Disabled
            },
            source_count: None,
        }
    }
}

pub type MigrationIdentityAssessments =
    BTreeMap<MigrationIdentityPhase, MigrationIdentityAssessment>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum MigrationIdentityExecutionStatus {
    Disabled,
    NotRun,
    Unsupported,
    Skipped,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct MigrationIdentityReport {
    pub assessment: MigrationIdentityAssessment,
    pub execution: MigrationIdentityExecutionStatus,
}

/// Whether one of `patterns` (`MigrationConfig::exclude_paths`) leaves out
/// `path`, which is relative to its source repository (#7614).
///
/// A pattern may start with `/`, and `**/name/**` also covers a `name` at the
/// top of the repository, so each one is tried with and without the slash.
pub fn path_is_excluded(patterns: &[String], path: &str) -> bool {
    if patterns.is_empty() {
        return false;
    }
    let relative = path.trim_start_matches('/');
    let rooted = format!("/{relative}");
    patterns
        .iter()
        .any(|pattern| glob_match(pattern, relative) || glob_match(pattern, &rooted))
}

fn default_true() -> bool {
    true
}

fn default_conflict_resolution() -> String {
    "skip".to_string()
}

fn default_concurrent_transfers() -> i32 {
    4
}

fn default_throttle_delay() -> i32 {
    100
}

/// Migration job entity
#[derive(Debug, Clone, FromRow, Serialize)]
pub struct MigrationJob {
    pub id: Uuid,
    pub source_connection_id: Uuid,
    pub status: String,
    pub job_type: String,
    pub config: serde_json::Value,
    /// Items the run has enumerated *so far*, not a count obtained up front.
    /// Neither Artifactory's AQL nor Nexus's component API reports a
    /// result-set size, so the worker republishes this per listing page and it
    /// is only exact once enumeration ends — see [`reported_progress_percent`]
    /// for what that means for the percentage a client should show.
    pub total_items: i32,
    pub completed_items: i32,
    pub failed_items: i32,
    pub skipped_items: i32,
    pub total_bytes: i64,
    pub transferred_bytes: i64,
    pub started_at: Option<DateTime<Utc>>,
    pub finished_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub created_by: Option<Uuid>,
    pub error_summary: Option<String>,
}

/// Share of a job's items that have reached a terminal per-item outcome.
///
/// `total` is what the worker has enumerated so far, not a count obtained up
/// front: a paged source like Nexus never reports how many artifacts a
/// repository holds, so the denominator grows page by page and the percentage
/// can fall back when the next page lands (#3378). A job that has not
/// enumerated anything yet reports 0 rather than dividing by zero. The result
/// is clamped to 100 because repository-level failures — a source repo missing
/// from the listing, a destination conflict — land in `failed` without ever
/// having been enumerated as items.
pub fn progress_percent(total: i32, completed: i32, failed: i32, skipped: i32) -> f64 {
    if total <= 0 {
        return 0.0;
    }
    let done = completed + failed + skipped;
    (done as f64 / total as f64 * 100.0).min(100.0)
}

/// Highest share a job that has not finished enumerating is allowed to report.
///
/// See [`reported_progress_percent`].
pub const RUNNING_PROGRESS_CEILING: f64 = 99.9;

/// Whether the worker has stopped touching a job's counters.
///
/// Mirrors the terminal set the progress stream breaks on, so the point at
/// which a client stops polling is the same point at which the figures stop
/// moving.
pub fn is_terminal_status(status: &str) -> bool {
    matches!(
        status,
        "completed" | "completed_with_errors" | "failed" | "cancelled"
    )
}

/// Share to report to a client for a job in `status`.
///
/// [`progress_percent`] alone is misleading while a job is still running,
/// because the denominator is a running total published one page ahead of the
/// items in that page: a job that has just drained page one of two reads
/// `1000/1000` and sits at exactly 100.0 for as long as the next listing takes,
/// then drops back to 50 (#3378). A client keying on `progress_percent >= 100`
/// would call such a job finished several pages early, and a progress bar would
/// fill and empty repeatedly. Only a job whose totals can no longer grow — one
/// that has reached a terminal status — may report a full 100; anything else is
/// held just below at [`RUNNING_PROGRESS_CEILING`]. `status` remains the
/// authoritative completion signal either way.
pub fn reported_progress_percent(
    status: &str,
    total: i32,
    completed: i32,
    failed: i32,
    skipped: i32,
) -> f64 {
    let percent = progress_percent(total, completed, failed, skipped);
    if percent >= 100.0 && !is_terminal_status(status) {
        RUNNING_PROGRESS_CEILING
    } else {
        percent
    }
}

impl MigrationJob {
    /// Calculate progress percentage
    ///
    /// Raw arithmetic over this row's counters. Reader-facing code wants
    /// [`reported_progress_percent`], which additionally keeps a job that is
    /// still enumerating from advertising a full 100.
    pub fn progress_percent(&self) -> f64 {
        progress_percent(
            self.total_items,
            self.completed_items,
            self.failed_items,
            self.skipped_items,
        )
    }

    /// Estimate remaining time in seconds
    pub fn estimated_time_remaining(&self) -> Option<i64> {
        if let Some(started_at) = self.started_at {
            let elapsed = Utc::now().signed_duration_since(started_at);
            let processed = self.completed_items + self.failed_items + self.skipped_items;
            if processed > 0 {
                let remaining = self.total_items - processed;
                let rate = processed as f64 / elapsed.num_seconds() as f64;
                if rate > 0.0 {
                    return Some((remaining as f64 / rate) as i64);
                }
            }
        }
        None
    }
}

/// Migration item type
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MigrationItemType {
    Repository,
    Artifact,
    User,
    Group,
    Permission,
    Property,
}

impl std::fmt::Display for MigrationItemType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MigrationItemType::Repository => write!(f, "repository"),
            MigrationItemType::Artifact => write!(f, "artifact"),
            MigrationItemType::User => write!(f, "user"),
            MigrationItemType::Group => write!(f, "group"),
            MigrationItemType::Permission => write!(f, "permission"),
            MigrationItemType::Property => write!(f, "property"),
        }
    }
}

/// Migration item status
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MigrationItemStatus {
    Pending,
    InProgress,
    Completed,
    Failed,
    Skipped,
}

impl std::fmt::Display for MigrationItemStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MigrationItemStatus::Pending => write!(f, "pending"),
            MigrationItemStatus::InProgress => write!(f, "in_progress"),
            MigrationItemStatus::Completed => write!(f, "completed"),
            MigrationItemStatus::Failed => write!(f, "failed"),
            MigrationItemStatus::Skipped => write!(f, "skipped"),
        }
    }
}

/// Migration item entity
#[derive(Debug, Clone, FromRow, Serialize)]
pub struct MigrationItem {
    pub id: Uuid,
    pub job_id: Uuid,
    pub item_type: String,
    pub source_path: String,
    pub target_path: Option<String>,
    pub status: String,
    pub size_bytes: i64,
    pub checksum_source: Option<String>,
    pub checksum_target: Option<String>,
    pub metadata: Option<serde_json::Value>,
    pub error_message: Option<String>,
    pub retry_count: i32,
    pub started_at: Option<DateTime<Utc>>,
    pub completed_at: Option<DateTime<Utc>>,
}

/// Migration report entity
#[derive(Debug, Clone, FromRow, Serialize)]
pub struct MigrationReport {
    pub id: Uuid,
    pub job_id: Uuid,
    pub generated_at: DateTime<Utc>,
    pub summary: serde_json::Value,
    pub warnings: serde_json::Value,
    pub errors: serde_json::Value,
    pub recommendations: serde_json::Value,
}

#[cfg(ak_test_shard = "services-2")]
#[cfg(test)]
mod tests {
    use super::*;

    // -----------------------------------------------------------------------
    // AuthType Display
    // -----------------------------------------------------------------------

    #[test]
    fn test_auth_type_display() {
        assert_eq!(AuthType::ApiToken.to_string(), "api_token");
        assert_eq!(AuthType::BasicAuth.to_string(), "basic_auth");
    }

    // -----------------------------------------------------------------------
    // MigrationJobStatus Display + FromStr
    // -----------------------------------------------------------------------

    #[test]
    fn test_migration_job_status_display() {
        assert_eq!(MigrationJobStatus::Pending.to_string(), "pending");
        assert_eq!(MigrationJobStatus::Assessing.to_string(), "assessing");
        assert_eq!(MigrationJobStatus::Ready.to_string(), "ready");
        assert_eq!(MigrationJobStatus::Running.to_string(), "running");
        assert_eq!(MigrationJobStatus::Paused.to_string(), "paused");
        assert_eq!(MigrationJobStatus::Completed.to_string(), "completed");
        assert_eq!(MigrationJobStatus::Failed.to_string(), "failed");
        assert_eq!(MigrationJobStatus::Cancelled.to_string(), "cancelled");
    }

    #[test]
    fn test_migration_job_status_from_str_valid() {
        assert_eq!(
            "pending".parse::<MigrationJobStatus>().unwrap(),
            MigrationJobStatus::Pending
        );
        assert_eq!(
            "running".parse::<MigrationJobStatus>().unwrap(),
            MigrationJobStatus::Running
        );
        assert_eq!(
            "completed".parse::<MigrationJobStatus>().unwrap(),
            MigrationJobStatus::Completed
        );
        assert_eq!(
            "failed".parse::<MigrationJobStatus>().unwrap(),
            MigrationJobStatus::Failed
        );
        assert_eq!(
            "cancelled".parse::<MigrationJobStatus>().unwrap(),
            MigrationJobStatus::Cancelled
        );
        assert_eq!(
            "assessing".parse::<MigrationJobStatus>().unwrap(),
            MigrationJobStatus::Assessing
        );
        assert_eq!(
            "ready".parse::<MigrationJobStatus>().unwrap(),
            MigrationJobStatus::Ready
        );
        assert_eq!(
            "paused".parse::<MigrationJobStatus>().unwrap(),
            MigrationJobStatus::Paused
        );
    }

    #[test]
    fn test_migration_job_status_from_str_invalid() {
        let result = "invalid".parse::<MigrationJobStatus>();
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("Unknown migration job status"));
    }

    #[test]
    fn test_migration_job_status_roundtrip() {
        let statuses = vec![
            MigrationJobStatus::Pending,
            MigrationJobStatus::Assessing,
            MigrationJobStatus::Ready,
            MigrationJobStatus::Running,
            MigrationJobStatus::Paused,
            MigrationJobStatus::Completed,
            MigrationJobStatus::CompletedWithErrors,
            MigrationJobStatus::Failed,
            MigrationJobStatus::Cancelled,
        ];
        for status in statuses {
            let s = status.to_string();
            let parsed: MigrationJobStatus = s.parse().unwrap();
            assert_eq!(parsed, status);
        }
        // The partial-failure status serializes to a distinct snake_case token.
        assert_eq!(
            MigrationJobStatus::CompletedWithErrors.to_string(),
            "completed_with_errors"
        );
    }

    // -----------------------------------------------------------------------
    // MigrationJobType Display
    // -----------------------------------------------------------------------

    #[test]
    fn test_migration_job_type_display() {
        assert_eq!(MigrationJobType::Full.to_string(), "full");
        assert_eq!(MigrationJobType::Incremental.to_string(), "incremental");
        assert_eq!(MigrationJobType::Assessment.to_string(), "assessment");
    }

    // -----------------------------------------------------------------------
    // MigrationItemType Display
    // -----------------------------------------------------------------------

    #[test]
    fn test_migration_item_type_display() {
        assert_eq!(MigrationItemType::Repository.to_string(), "repository");
        assert_eq!(MigrationItemType::Artifact.to_string(), "artifact");
        assert_eq!(MigrationItemType::User.to_string(), "user");
        assert_eq!(MigrationItemType::Group.to_string(), "group");
        assert_eq!(MigrationItemType::Permission.to_string(), "permission");
        assert_eq!(MigrationItemType::Property.to_string(), "property");
    }

    // -----------------------------------------------------------------------
    // MigrationItemStatus Display
    // -----------------------------------------------------------------------

    #[test]
    fn test_migration_item_status_display() {
        assert_eq!(MigrationItemStatus::Pending.to_string(), "pending");
        assert_eq!(MigrationItemStatus::InProgress.to_string(), "in_progress");
        assert_eq!(MigrationItemStatus::Completed.to_string(), "completed");
        assert_eq!(MigrationItemStatus::Failed.to_string(), "failed");
        assert_eq!(MigrationItemStatus::Skipped.to_string(), "skipped");
    }

    // -----------------------------------------------------------------------
    // MigrationJob::progress_percent
    // -----------------------------------------------------------------------

    fn make_test_job(total: i32, completed: i32, failed: i32, skipped: i32) -> MigrationJob {
        MigrationJob {
            id: Uuid::new_v4(),
            source_connection_id: Uuid::new_v4(),
            status: "running".to_string(),
            job_type: "full".to_string(),
            config: serde_json::json!({}),
            total_items: total,
            completed_items: completed,
            failed_items: failed,
            skipped_items: skipped,
            total_bytes: 0,
            transferred_bytes: 0,
            started_at: Some(Utc::now()),
            finished_at: None,
            created_at: Utc::now(),
            created_by: None,
            error_summary: None,
        }
    }

    #[test]
    fn test_progress_percent_zero_total() {
        let job = make_test_job(0, 0, 0, 0);
        assert_eq!(job.progress_percent(), 0.0);
    }

    #[test]
    fn test_progress_percent_all_completed() {
        let job = make_test_job(100, 100, 0, 0);
        assert!((job.progress_percent() - 100.0).abs() < f64::EPSILON);
    }

    #[test]
    fn test_progress_percent_partial() {
        let job = make_test_job(200, 50, 10, 20);
        // (50 + 10 + 20) / 200 * 100 = 40.0
        assert!((job.progress_percent() - 40.0).abs() < f64::EPSILON);
    }

    #[test]
    fn test_progress_percent_mixed_outcomes() {
        let job = make_test_job(10, 5, 3, 2);
        // (5 + 3 + 2) / 10 * 100 = 100.0
        assert!((job.progress_percent() - 100.0).abs() < f64::EPSILON);
    }

    #[test]
    fn test_progress_percent_follows_the_running_total() {
        // Issue #3378: the worker publishes what it has enumerated so far, so
        // the denominator grows page by page. Finishing a page of 1000 reads
        // as done until the next page lands and the same work reads as half.
        assert!((progress_percent(1000, 1000, 0, 0) - 100.0).abs() < f64::EPSILON);
        assert!((progress_percent(2000, 1000, 0, 0) - 50.0).abs() < f64::EPSILON);
    }

    #[test]
    fn test_progress_percent_nothing_enumerated_yet() {
        // A job row starts at total_items = 0 and stays there until the
        // first source page lands, so the divide-by-zero window is real and
        // reports 0 rather than a NaN the UI would render as "NaN%".
        assert_eq!(progress_percent(0, 0, 0, 0), 0.0);
        assert_eq!(progress_percent(0, 7, 1, 2), 0.0);
    }

    #[test]
    fn test_progress_percent_does_not_exceed_full() {
        // Repository-level failures (a source repo missing from the listing, a
        // destination conflict) land in failed_items without ever having been
        // enumerated as items, so the processed count can outrun the total.
        assert!((progress_percent(100, 99, 3, 0) - 100.0).abs() < f64::EPSILON);
    }

    // -----------------------------------------------------------------------
    // reported_progress_percent — the running-job ceiling (#3378)
    // -----------------------------------------------------------------------

    #[test]
    fn test_reported_progress_percent_running_job_never_reads_complete() {
        // The denominator is published one page ahead of the items in it, so
        // a job that has drained page one of two genuinely reads 1000/1000
        // and would otherwise sit at a hard 100.0 while the next listing is
        // in flight — then fall back to 50. A client keying on 100 would call
        // it done several pages early.
        assert!((progress_percent(1000, 1000, 0, 0) - 100.0).abs() < f64::EPSILON);
        assert_eq!(
            reported_progress_percent("running", 1000, 1000, 0, 0),
            RUNNING_PROGRESS_CEILING
        );
        // The clamped over-full case is held back the same way.
        assert_eq!(
            reported_progress_percent("running", 100, 99, 3, 0),
            RUNNING_PROGRESS_CEILING
        );
        // A paused job can still be resumed into more pages.
        assert_eq!(
            reported_progress_percent("paused", 1000, 1000, 0, 0),
            RUNNING_PROGRESS_CEILING
        );
    }

    #[test]
    fn test_reported_progress_percent_terminal_job_reports_full() {
        // Once the totals can no longer grow, 100 means 100.
        for status in ["completed", "completed_with_errors", "failed", "cancelled"] {
            assert!(
                (reported_progress_percent(status, 1000, 1000, 0, 0) - 100.0).abs() < f64::EPSILON,
                "{status} is terminal and must be allowed to report a full 100"
            );
        }
    }

    #[test]
    fn test_reported_progress_percent_passes_partial_shares_through() {
        // The ceiling only touches a full reading; everything below it is the
        // plain arithmetic, whatever the status.
        for status in ["running", "paused", "completed", "pending"] {
            assert!(
                (reported_progress_percent(status, 2000, 1000, 0, 0) - 50.0).abs() < f64::EPSILON,
                "{status} must report the plain share below full"
            );
            assert_eq!(reported_progress_percent(status, 0, 7, 1, 2), 0.0);
        }
    }

    #[test]
    fn test_is_terminal_status_matches_the_streams_stop_condition() {
        // The progress stream breaks on exactly this set; if the two drift, a
        // client either stops polling on a moving job or polls a dead one.
        for status in ["completed", "completed_with_errors", "failed", "cancelled"] {
            assert!(is_terminal_status(status), "{status} must be terminal");
        }
        for status in ["pending", "assessing", "ready", "running", "paused"] {
            assert!(!is_terminal_status(status), "{status} must not be terminal");
        }
    }

    // -----------------------------------------------------------------------
    // MigrationJob::estimated_time_remaining
    // -----------------------------------------------------------------------

    /// #7614: the forms the web UI suggests, and the ways people write a path.
    #[test]
    fn test_path_is_excluded_7614() {
        let hit = |pattern: &str, path: &str| path_is_excluded(&[pattern.to_string()], path);
        assert!(hit("tmp/**", "tmp/a/b.bin"));
        assert!(hit("/tmp/*", "tmp/a.bin"));
        assert!(hit("tmp/**", "/tmp/a.bin"));
        assert!(!hit("tmp/**", "lib/tmp/a.bin"));
        assert!(!hit("tmp/**", "tmpfile"));
        assert!(hit("**/snapshots/**", "a/snapshots/b.jar"));
        assert!(hit("**/snapshots/**", "snapshots/b.jar"));
        assert!(!hit("**/snapshots/**", "a/my-snapshots/b.jar"));
        assert!(hit("*-SNAPSHOT*", "com/x/1.0-SNAPSHOT/x.jar"));
        // `_` and `%` are plain characters.
        assert!(!hit("a_b/*", "axb/c"));
        assert!(!hit("", "a"));
        assert!(!path_is_excluded(&[], "a"));
    }

    #[test]
    fn test_estimated_time_remaining_no_start() {
        let mut job = make_test_job(100, 50, 0, 0);
        job.started_at = None;
        assert!(job.estimated_time_remaining().is_none());
    }

    #[test]
    fn test_estimated_time_remaining_zero_processed() {
        let job = make_test_job(100, 0, 0, 0);
        assert!(job.estimated_time_remaining().is_none());
    }

    // -----------------------------------------------------------------------
    // MigrationConfig defaults
    // -----------------------------------------------------------------------

    #[test]
    fn test_migration_config_default() {
        let config = MigrationConfig::default();
        assert!(config.include_repos.is_empty());
        assert!(config.exclude_repos.is_empty());
        assert!(config.exclude_paths.is_empty());
        assert!(!config.excludes_repo("any"));
        assert!(!config.include_users); // Default trait default is false
        assert!(!config.include_groups);
        assert!(!config.include_permissions);
        assert!(!config.include_cached_remote);
        assert!(!config.dry_run);
    }

    #[test]
    fn test_migration_config_deserialize_with_defaults() {
        let json = r#"{"conflict_resolution": "overwrite"}"#;
        let config: MigrationConfig = serde_json::from_str(json).unwrap();
        assert_eq!(config.conflict_resolution, "overwrite");
        assert!(!config.dry_run);
    }

    /// #7687: a client that leaves the field out keeps the transfer of cached
    /// files it always had; one that sends `false` turns it off.
    #[test]
    fn test_include_cached_remote_is_on_unless_turned_off_7687() {
        let config: MigrationConfig = serde_json::from_str("{}").unwrap();
        assert!(config.include_cached_remote);
        let config: MigrationConfig =
            serde_json::from_str(r#"{"include_cached_remote": false}"#).unwrap();
        assert!(!config.include_cached_remote);
    }

    #[test]
    fn test_migration_config_verify_checksums_serde_default_true() {
        // Issue #856: when `verify_checksums` is absent from the API
        // payload, the serde default must be `true` so existing migrations
        // continue to validate digests after upgrade. (Note: Rust's
        // `Default::default()` for this struct returns the all-zero value
        // because it is derived, not the serde default. API ingress always
        // goes through deserialization, so the serde default is what
        // matters on the wire.)
        let json = r#"{}"#;
        let config: MigrationConfig = serde_json::from_str(json).unwrap();
        assert!(config.verify_checksums);
    }

    #[test]
    fn test_migration_config_verify_checksums_can_be_disabled() {
        // Issue #856: setting the field to false through the API must
        // actually disable verification end to end. This test guards the
        // deserialization half of that contract; the worker half is
        // covered by test_worker_config_verify_checksums_can_be_disabled.
        let json = r#"{"verify_checksums": false}"#;
        let config: MigrationConfig = serde_json::from_str(json).unwrap();
        assert!(!config.verify_checksums);
    }
}

/// What this migration can establish about pre-cutover history.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum MigrationHistoryStatus {
    NotImported,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct MigrationHistoryCoverage {
    pub source_type: String,
    /// Full download events, independent of last-download date markers.
    pub download_events: MigrationHistoryStatus,
    /// Prior findings and decisions, including Xray exceptions.
    pub security_history: MigrationHistoryStatus,
    /// Null when the beginning of reliable coverage is unknown.
    pub earliest_reliable_at: Option<DateTime<Utc>>,
    /// Nexus job option only. Null for other sources.
    pub nexus_last_download_marker_requested: Option<bool>,
}

/// Report summary structure
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ReportSummary {
    pub duration_seconds: i64,
    pub repositories: Option<ItemSummary>,
    pub artifacts: Option<ItemSummary>,
    pub users: Option<ItemSummary>,
    pub groups: Option<ItemSummary>,
    pub permissions: Option<ItemSummary>,
    pub total_bytes_transferred: i64,
    pub failed_items_omitted: i64,
    pub identity_phases: BTreeMap<String, MigrationIdentityReport>,
    /// Absent on older reports. Missing history coverage is unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub history_coverage: Option<MigrationHistoryCoverage>,
}

/// Item summary for reports
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ItemSummary {
    pub total: i64,
    pub migrated: i64,
    pub failed: i64,
    pub skipped: i64,
}

/// Warning entry in report
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportWarning {
    pub code: String,
    pub message: String,
    pub item_path: Option<String>,
}

/// Error entry in report
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportError {
    pub code: String,
    pub message: String,
    pub item_path: Option<String>,
    pub stack_trace: Option<String>,
}
