//! Age-based quality gate for supported remote proxy registries.
//!
//! npm, PyPI and Maven (#4702, see [`crate::services::age_gate_maven`])
//! support upstream publish time and first-seen policy; Go also supports
//! both modes when backed by the public module proxy. Direct Remote repositories are evaluated
//! directly. Virtual repositories apply the policy of the Remote member that
//! supplied metadata or content, while Local members remain ungated.

use std::borrow::Cow;
use std::cmp::Ordering;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use serde::Serialize;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use uuid::Uuid;

use crate::error::{AppError, Result};
use crate::models::repository::{RepositoryFormat, RepositoryType};
use crate::services::event_bus::EventBus;
use crate::services::metrics_service;
use crate::services::npm_packument_cache::NpmPackumentCache;
use crate::services::quarantine_service;
use crate::services::upstream_metadata::{
    pep440_identity, PypiReleaseTimes, UpstreamMetadataCache,
};
use crate::services::version_order::{
    compare_natural_segment, compare_semver_prerelease_identifier,
};

pub const AUTO_APPROVE_REASON: &str = "auto-approved: crossed age threshold";

/// Debounce window (seconds) for re-bumping a review's `request_count` /
/// `last_requested_at` on the metadata listing path. Within this window, repeat
/// listings of the same package skip the per-version write
const REQUEST_COUNT_DEBOUNCE_SECS: i64 = 3600;

/// Where a repository's cooldown clock starts (#2264 / #1558 follow-up).
///
/// The mode is part of the gate's policy identity: a basis measured under one
/// mode (or against one upstream) never satisfies a policy configured with the
/// other — see [`review_identity_match`]. Keeping the two sources distinct
/// means a repository configured for `first_seen` never quietly reverts to
/// publish time because an upstream timestamp happens to be available, and a
/// repository configured for `upstream_publish_time` blocks (rather than
/// substituting a local observation) when that timestamp is missing. Go uses a local observation
/// as a conservative fallback while the public index catches up.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AgeGateMode {
    /// The upstream registry's reported publish timestamp (the #2066 model).
    /// Only as trustworthy as the registry serving it.
    #[default]
    UpstreamPublishTime,
    /// The first time this server observed the version for this repository.
    /// Needs no upstream metadata and cannot be backdated by a publisher, at
    /// the cost of measuring local freshness rather than true package age:
    /// every version of a package is "new" the first time the repository
    /// sees it, including versions that are objectively ancient.
    FirstSeen,
}

impl AgeGateMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::UpstreamPublishTime => "upstream_publish_time",
            Self::FirstSeen => "first_seen",
        }
    }

    /// Parse the DB/API representation. Unknown values are a client error,
    /// never a silent fall back to the default mode.
    pub fn parse(value: &str) -> Result<Self> {
        match value {
            "upstream_publish_time" => Ok(Self::UpstreamPublishTime),
            "first_seen" => Ok(Self::FirstSeen),
            other => Err(AppError::Validation(format!(
                "Unknown age gate mode '{other}': expected 'upstream_publish_time' or 'first_seen'"
            ))),
        }
    }
}

/// Minimal repository view for age-gate decisions (avoids handler ↔ service coupling).
#[derive(Debug, Clone)]
pub struct AgeGateRepoParams {
    pub id: Uuid,
    /// Repository key, used as the bounded `repository` label on age-gate metrics.
    pub key: String,
    pub repo_type: RepositoryType,
    pub format: RepositoryFormat,
    pub age_gate_enabled: bool,
    pub age_gate_min_age_days: i32,
    pub age_gate_mode: AgeGateMode,
    /// The upstream this repository proxies. Identifies which registry a
    /// `first_seen` observation was made against (see [`upstream_fingerprint`]).
    pub upstream_url: Option<String>,
}

impl AgeGateRepoParams {
    #[allow(clippy::too_many_arguments)]
    pub fn from_parts(
        id: Uuid,
        key: impl Into<String>,
        repo_type: RepositoryType,
        format: RepositoryFormat,
        age_gate_enabled: bool,
        age_gate_min_age_days: i32,
        age_gate_mode: AgeGateMode,
        upstream_url: Option<String>,
    ) -> Self {
        Self {
            id,
            key: key.into(),
            repo_type,
            format,
            age_gate_enabled,
            age_gate_min_age_days,
            age_gate_mode,
            upstream_url,
        }
    }
}

/// Resolve a repository's age-gate policy inputs from the database, by id.
///
/// For callers holding a `Repository` model rather than a resolved `RepoInfo`
/// row (e.g. the npm virtual-member metadata loop): the model deliberately
/// does NOT carry `age_gate_mode`, so policy inputs are re-read from the
/// source of truth instead of being derived from whatever struct is in hand.
/// A missing row or a failed read is an error: a repository whose
/// configuration cannot be read must fail the request, never impersonate
/// `enabled = false`.
pub async fn resolve_repo_params(db: &PgPool, repository_id: Uuid) -> Result<AgeGateRepoParams> {
    use sqlx::Row as _;

    let row = sqlx::query(
        "SELECT key, repo_type, format, \
         age_gate_enabled, age_gate_min_age_days, age_gate_mode, upstream_url \
         FROM repositories WHERE id = $1",
    )
    .bind(repository_id)
    .fetch_optional(db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?
    .ok_or_else(|| {
        AppError::NotFound(format!(
            "Repository {repository_id} not found for age-gate resolution"
        ))
    })?;

    let column = |e: sqlx::Error| AppError::Database(e.to_string());

    Ok(AgeGateRepoParams::from_parts(
        repository_id,
        row.try_get::<String, _>("key").map_err(column)?,
        row.try_get::<RepositoryType, _>("repo_type")
            .map_err(column)?,
        AgeGateService::normalize_format(
            row.try_get::<RepositoryFormat, _>("format")
                .map_err(column)?,
        ),
        row.try_get::<bool, _>("age_gate_enabled").map_err(column)?,
        row.try_get::<i32, _>("age_gate_min_age_days")
            .map_err(column)?,
        AgeGateMode::parse(&row.try_get::<String, _>("age_gate_mode").map_err(column)?)?,
        row.try_get::<Option<String>, _>("upstream_url")
            .map_err(column)?,
    ))
}

/// Identify the upstream a `first_seen` observation was made against.
///
/// Part of the observation's primary key: an observation says "this server
/// first saw version V of package P *from this upstream* at time T", and that
/// statement is void if the repository is later repointed at a different
/// registry. Binding the identity to the upstream means a repoint starts a
/// fresh clock by construction, instead of requiring every repository-update
/// path to remember to invalidate observations.
///
/// Userinfo is not part of the identity (#4467): rotating credentials embedded
/// in the URL names the same registry, so it must not restart every version's
/// clock or void manual approvals. Host and path still are.
pub fn upstream_fingerprint(upstream_url: Option<&str>) -> String {
    let raw = upstream_url.unwrap_or_default().trim();
    let (stripped, _) = crate::services::proxy_service::strip_url_userinfo(raw);
    hex::encode(Sha256::digest(normalize_upstream_url(&stripped).as_bytes()))
}

/// The fingerprint releases before #4467 computed for `upstream_url` (userinfo
/// included), when it differs from [`upstream_fingerprint`]; `None` for a URL
/// without userinfo, whose fingerprint did not change.
pub(crate) fn legacy_upstream_fingerprint(upstream_url: Option<&str>) -> Option<String> {
    let legacy = hex::encode(Sha256::digest(
        normalize_upstream_url(upstream_url.unwrap_or_default()).as_bytes(),
    ));
    (legacy != upstream_fingerprint(upstream_url)).then_some(legacy)
}

/// Move one repository's age-gate state recorded under the legacy
/// (userinfo-bearing) fingerprint of `upstream_url` to the current one (#4467):
/// first-seen observations keep their EARLIEST time and review rows keep their
/// decisions, so the fingerprint change neither restarts clocks nor voids
/// approvals. Idempotent; a no-op for a URL without userinfo. Returns the
/// number of rows moved.
pub async fn rekey_legacy_fingerprint(
    db: &PgPool,
    repo_id: Uuid,
    upstream_url: Option<&str>,
) -> Result<u64> {
    let Some(legacy) = legacy_upstream_fingerprint(upstream_url) else {
        return Ok(0);
    };
    let current = upstream_fingerprint(upstream_url);
    let mut tx = db.begin().await?;
    let moved = sqlx::query(
        "INSERT INTO age_gate_version_observations
             (repository_id, upstream_fingerprint, package_name, package_version, first_seen_at)
         SELECT repository_id, $3, package_name, package_version, first_seen_at
         FROM age_gate_version_observations
         WHERE repository_id = $1 AND upstream_fingerprint = $2
         ON CONFLICT (repository_id, upstream_fingerprint, package_name, package_version)
         DO UPDATE SET first_seen_at =
             LEAST(age_gate_version_observations.first_seen_at, EXCLUDED.first_seen_at)",
    )
    .bind(repo_id)
    .bind(&legacy)
    .bind(&current)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    sqlx::query(
        "DELETE FROM age_gate_version_observations
         WHERE repository_id = $1 AND upstream_fingerprint = $2",
    )
    .bind(repo_id)
    .bind(&legacy)
    .execute(&mut *tx)
    .await?;
    let reviews = sqlx::query(
        "UPDATE age_gate_reviews SET basis_upstream_fingerprint = $3
         WHERE repository_id = $1 AND basis_upstream_fingerprint = $2",
    )
    .bind(repo_id)
    .bind(&legacy)
    .bind(&current)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    tx.commit().await?;
    Ok(moved + reviews)
}

/// Startup pass: [`rekey_legacy_fingerprint`] for every repository whose
/// upstream URL carries userinfo. Best-effort and idempotent, so every replica
/// may run it; rows an older replica writes during a rolling upgrade are
/// picked up by the next start or by the PATCH that rotates the URL.
pub async fn rekey_all_legacy_fingerprints(db: &PgPool) -> Result<u64> {
    let repos: Vec<(Uuid, Option<String>)> =
        sqlx::query_as("SELECT id, upstream_url FROM repositories WHERE upstream_url LIKE '%@%'")
            .fetch_all(db)
            .await?;
    let mut moved = 0;
    for (id, url) in repos {
        moved += rekey_legacy_fingerprint(db, id, url.as_deref()).await?;
    }
    Ok(moved)
}

/// Normalize an upstream URL so that cosmetically different spellings of the
/// same registry (trailing slash, upper-case host, explicit default port)
/// share one fingerprint. Paths keep their case: most registries are
/// case-sensitive there. An unparseable value is fingerprinted as-is rather
/// than being coerced into a shared bucket.
pub(crate) fn normalize_upstream_url(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('/');
    match url::Url::parse(trimmed) {
        // `Url` lower-cases the scheme and host and drops a default port; its
        // serialization re-adds the root path, which we trim back off.
        Ok(parsed) => parsed.to_string().trim_end_matches('/').to_string(),
        Err(_) => trimmed.to_string(),
    }
}

/// Review queue status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgeGateReviewStatus {
    Pending,
    Approved,
    Rejected,
}

impl AgeGateReviewStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Rejected => "rejected",
        }
    }
}

/// How an existing review row's recorded basis identity relates to the
/// repository's current policy (`Matches`, `Differs`, or a pre-identity
/// `Legacy` row), and the gate's possible outcomes. Defined in
/// `ak_gates::age_gate`, next to the proofs of the state machine.
pub(crate) use ak_gates::age_gate::{AgeGateCheckAction, ReviewIdentityMatch};

/// Policy-relevant view of an existing review row, decoupled from the row
/// shape so [`decide_age_gate_check`] stays a pure function.
#[derive(Debug, Clone)]
pub(crate) struct ReviewPolicyView {
    pub status: String,
    /// `reviewed_by IS NULL`: approved by the automatic threshold machinery
    /// (request path or background sweep), not an administrator. Also true
    /// for a manual approval that predates the file being decided on
    /// ([`approval_predates_file`]). Such approvals are never sticky — they
    /// are re-derived from the current basis, threshold, and upstream on
    /// every decision.
    pub is_automatic: bool,
    pub identity: ReviewIdentityMatch,
}

/// Compare a review row's recorded basis identity against the current policy.
pub(crate) fn review_identity_match(
    basis_mode: Option<&str>,
    basis_fingerprint: Option<&str>,
    current_mode: AgeGateMode,
    current_fingerprint: &str,
) -> ReviewIdentityMatch {
    match (basis_mode, basis_fingerprint) {
        (None, None) => ReviewIdentityMatch::Legacy,
        (Some(mode), Some(fp)) if mode == current_mode.as_str() && fp == current_fingerprint => {
            ReviewIdentityMatch::Matches
        }
        _ => ReviewIdentityMatch::Differs,
    }
}

/// Pure state machine for [`AgeGateService::check`]: maps the existing review
/// row (if any) and whether the version meets the age threshold *on the
/// current clock* to the action the impure wrapper should take (DB writes,
/// metrics, LKG lookup).
///
/// The rules, in order:
///
/// * a rejection blocks coordinate-wide — deliberately conservative: an
///   administrator said "not this version", and a mode switch or repoint
///   should not quietly unblock it (since #2968, `reopen` is the sanctioned
///   unblock path);
/// * a version that meets the threshold on the current basis is allowed —
///   the basis passed in was resolved under the current policy, so this is
///   the authoritative recomputation that makes automatic approvals inert as
///   status (a pending row may be retired to `approved` on the way through,
///   see [`pending_review_may_auto_approve`]);
/// * below the threshold, only a *manual* approval whose identity matches the
///   current policy (or a pre-identity legacy manual approval) still allows;
/// * a manual approval under a different identity, or any automatic
///   approval that no longer holds (raised threshold, switched mode,
///   repointed upstream, legacy row), is voided back to pending and blocks;
///   a manual approval that only predates the file blocks without being
///   voided ([`AgeGateService::record_files_newer_than_approval`]);
/// * anything else blocks and records/bumps the pending review.
pub(crate) fn decide_age_gate_check(
    existing: Option<&ReviewPolicyView>,
    meets_threshold: bool,
) -> AgeGateCheckAction {
    // The rules are `ak_gates::age_gate::decide_age_gate_check`, where they
    // are proved; this reduces the row to what they read.
    let review = existing.map(|r| ak_gates::age_gate::Review {
        status: ak_gates::age_gate::ReviewStatus::parse(&r.status),
        is_automatic: r.is_automatic,
        identity: r.identity,
    });
    ak_gates::age_gate::decide_age_gate_check(review, meets_threshold)
}

/// What a gated Remote's upstream says about one version on the download path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UpstreamVersionEvidence {
    /// The upstream lists the version, with its publish time when it gives one.
    Listed(Option<DateTime<Utc>>),
    /// The upstream answered and does not have the version: a 404 or 410, or a
    /// readable package document that does not list it.
    NotHosted,
    /// No answer about the version: an outage, a refusal, a document that is
    /// not package metadata, or no read attempted. Never a reason to skip the
    /// gate, because a member that cannot be read may host the version.
    Unknown,
}

impl UpstreamVersionEvidence {
    pub(crate) fn published_at(self) -> Option<DateTime<Utc>> {
        match self {
            Self::Listed(published_at) => published_at,
            Self::NotHosted | Self::Unknown => None,
        }
    }

    /// Positive evidence that may start a `first_seen` clock.
    pub(crate) fn is_listed(self) -> bool {
        matches!(self, Self::Listed(_))
    }
}

/// Read one version's evidence out of an npm packument body.
///
/// `versions` is what the registry serves and `time` what it dates. A version
/// in either is hosted (a `time` entry without a manifest keeps the gate
/// deciding rather than reading as a miss), and a body with neither map is not
/// a packument at all, so it says nothing.
pub(crate) fn npm_packument_version_evidence(
    body: &[u8],
    version: &str,
) -> UpstreamVersionEvidence {
    let Ok(doc) = serde_json::from_slice::<serde_json::Value>(body) else {
        return UpstreamVersionEvidence::Unknown;
    };
    let versions = doc.get("versions").and_then(|v| v.as_object());
    let time = doc.get("time").and_then(|t| t.as_object());
    if versions.is_none() && time.is_none() {
        return UpstreamVersionEvidence::Unknown;
    }
    if versions.is_some_and(|v| v.contains_key(version))
        || time.is_some_and(|t| t.contains_key(version))
    {
        let published_at = UpstreamMetadataCache::parse_npm_publish_times(&doc)
            .get(version)
            .copied();
        return UpstreamVersionEvidence::Listed(published_at);
    }
    UpstreamVersionEvidence::NotHosted
}

/// Whether a pending row can be cleared because the file being served is old
/// enough. Where a version has one time, that answers for the row. On a format
/// whose files can differ, the row may be waiting on another file of this version,
/// so its own recorded time, the youngest it has seen, must meet the threshold too,
/// and a row with no recorded time stays pending, since it may be waiting on a file
/// nothing dates.
fn pending_review_may_auto_approve(
    repo: &AgeGateRepoParams,
    recorded: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
) -> bool {
    !has_pep440_versions(&repo.format)
        || AgeGateService::meets_age_threshold(recorded, repo.age_gate_min_age_days, now)
}

/// Whether a manual approval does not cover the file being decided on, because the
/// file was published after `approved_through`, the newest publish time the approval
/// was based on. A review is keyed by version, but files can be added to a release
/// later, so an approval does not speak for a file nobody saw. That file
/// is withheld until it is old enough or the version is approved again, and the
/// approval keeps covering the files it was made for: see
/// [`AgeGateService::record_files_newer_than_approval`]. With no known publish
/// time, or under `first_seen` whose clock is per version, there is nothing to
/// compare, and the approval stands.
///
/// The database keeps microseconds and an upstream may give more, so both sides are
/// compared as stored. Otherwise a file could stay newer than its own approval.
fn approval_predates_file(
    repo: &AgeGateRepoParams,
    approved_through: Option<DateTime<Utc>>,
    published_at: Option<DateTime<Utc>>,
) -> bool {
    has_pep440_versions(&repo.format)
        && repo.age_gate_mode == AgeGateMode::UpstreamPublishTime
        && approved_through
            .zip(published_at)
            .is_some_and(|(through, at)| at.timestamp_micros() > through.timestamp_micros())
}

/// SQL form of "a file newer than this version's manual approval is waiting for a
/// decision", over `age_gate_reviews r` and its `repositories repo`. The recorded
/// publish time is the youngest file seen, so a time after `approved_through` is a file
/// the approval does not cover ([`approval_predates_file`]). It stops waiting once
/// it is old enough. The formats are those of [`has_pep440_versions`].
macro_rules! newer_file_waiting_sql {
    () => {
        "COALESCE(r.status = 'approved' AND r.reviewed_by IS NOT NULL
                  AND r.upstream_published_at > COALESCE(r.approved_through, r.reviewed_at)
                  AND repo.age_gate_enabled
                  AND repo.age_gate_mode = 'upstream_publish_time'
                  AND repo.format::text IN ('pypi', 'poetry', 'jupyter')
                  AND NOW() - r.upstream_published_at
                      < make_interval(days => repo.age_gate_min_age_days), false)"
    };
}
pub(crate) use newer_file_waiting_sql;

/// Whether a format's versions follow PEP 440, so that several spellings can
/// name one version.
fn has_pep440_versions(format: &RepositoryFormat) -> bool {
    AgeGateService::normalize_format(format.clone()) == RepositoryFormat::Pypi
}

/// Point review requests at the row each version already has, and ask once per
/// version, so that a listing cannot add a row under another spelling. Such a row
/// would outrank an approval of the version, or a client could plant one.
fn requests_onto_review_rows(
    reviews: &std::collections::HashMap<String, PackageReviewRow>,
    versions: Vec<String>,
    times: Vec<Option<DateTime<Utc>>>,
) -> (Vec<String>, Vec<Option<DateTime<Utc>>>) {
    let mut existing: std::collections::BTreeMap<_, (u8, &String)> = Default::default();
    for (spelling, row) in reviews {
        let rank = review_restrictiveness(&row.status, row.is_automatic);
        let entry = existing
            .entry(pep440_identity(spelling))
            .or_insert((rank, spelling));
        if (rank, spelling) < (entry.0, entry.1) {
            *entry = (rank, spelling);
        }
    }
    let mut requests: std::collections::BTreeMap<_, (String, Option<DateTime<Utc>>)> =
        Default::default();
    for (version, time) in versions.into_iter().zip(times) {
        let identity = pep440_identity(&version);
        let spelling = existing
            .get(&identity)
            .map_or(version, |(_, spelling)| (*spelling).clone());
        let entry = requests.entry(identity).or_insert((spelling, time));
        entry.1 = entry.1.max(time);
    }
    requests.into_values().unzip()
}

/// Order review rows of one version, most restrictive first. An automatic
/// approval is re-derived from the current basis on every decision, so a manual
/// approval is the only one that can admit a version below the threshold, and it
/// only decides when nothing else is on record.
fn review_restrictiveness(status: &str, is_automatic: bool) -> u8 {
    if status == AgeGateReviewStatus::Approved.as_str() {
        if is_automatic {
            2
        } else {
            3
        }
    } else if status == AgeGateReviewStatus::Pending.as_str() {
        1
    } else {
        0
    }
}

/// Key the deciding review of each listed version under that version's own
/// spelling, so the listing applies [`AgeGateService::get_deciding_review`]'s rule.
fn spread_reviews_over_pep440_spellings(
    reviews: &mut std::collections::HashMap<String, PackageReviewRow>,
    versions: &[(String, Option<DateTime<Utc>>)],
) {
    if reviews.is_empty() {
        return;
    }
    let mut by_version: std::collections::BTreeMap<_, Vec<(&String, &PackageReviewRow)>> =
        Default::default();
    for (spelling, row) in reviews.iter() {
        by_version
            .entry(pep440_identity(spelling))
            .or_default()
            .push((spelling, row));
    }
    let listed: std::collections::HashSet<&String> =
        versions.iter().map(|(version, _)| version).collect();
    let deciding: Vec<(String, PackageReviewRow)> = listed
        .into_iter()
        .filter_map(|version| {
            let rows = by_version.get(&pep440_identity(version))?;
            let (_, row) = rows.iter().min_by_key(|(spelling, row)| {
                (
                    review_restrictiveness(&row.status, row.is_automatic),
                    *spelling != version,
                )
            })?;
            Some((version.clone(), (*row).clone()))
        })
        .collect();
    reviews.extend(deciding);
}

/// Per-version classification output for metadata listing (npm packument / PyPI simple index).
#[derive(Debug, Clone, Default)]
pub(crate) struct MetadataListingClassification {
    pub blocked: std::collections::HashSet<String>,
    pub request_versions: Vec<String>,
    pub request_times: Vec<Option<DateTime<Utc>>>,
    /// The first instant a withheld version reaches the threshold, so a
    /// listing computed now is the same document until then unless a review
    /// decision or the policy changes (#7400). `None` when nothing withheld
    /// is released by time alone (rejected, or no known time).
    pub next_release: Option<DateTime<Utc>>,
}

/// A version's manual approval, under the spelling it was made for.
#[derive(sqlx::FromRow)]
struct ManualApproval {
    id: Uuid,
    package_version: String,
    approved_through: Option<DateTime<Utc>>,
}

/// One existing review row as loaded for a whole-package batch evaluation.
#[derive(Debug, Clone)]
pub(crate) struct PackageReviewRow {
    pub status: String,
    /// `reviewed_by IS NULL` — see [`ReviewPolicyView::is_automatic`].
    pub is_automatic: bool,
    pub basis_mode: Option<String>,
    pub basis_upstream_fingerprint: Option<String>,
}

/// Classify every version in a metadata document without I/O. Used by
/// [`AgeGateService::evaluate_versions_batch`].
///
/// Applies the same rules as [`decide_age_gate_check`], so a version withheld
/// from a listing is refused on direct download and vice versa: rejections
/// block coordinate-wide; the current-clock threshold decides; below the
/// threshold only an identity-bound (or legacy) *manual* approval still
/// lists. A stale approval — automatic, or manual under a different identity
/// — is withheld and re-requested; the batch upsert voids it back to pending.
pub(crate) fn classify_versions_for_metadata_listing(
    versions: &[(String, Option<DateTime<Utc>>)],
    existing_reviews: &std::collections::HashMap<String, PackageReviewRow>,
    min_age_days: i32,
    current_mode: AgeGateMode,
    current_fingerprint: &str,
    now: DateTime<Utc>,
) -> MetadataListingClassification {
    let mut out = MetadataListingClassification::default();
    for (version, published_at) in versions {
        let existing_review = existing_reviews.get(version);

        if let Some(review) = existing_review {
            if review.status == AgeGateReviewStatus::Rejected.as_str() {
                out.blocked.insert(version.clone());
                continue;
            }
        }

        if AgeGateService::meets_age_threshold(*published_at, min_age_days, now) {
            continue;
        }

        if let Some(review) = existing_review {
            if review.status == AgeGateReviewStatus::Approved.as_str()
                && !review.is_automatic
                && review_identity_match(
                    review.basis_mode.as_deref(),
                    review.basis_upstream_fingerprint.as_deref(),
                    current_mode,
                    current_fingerprint,
                ) != ReviewIdentityMatch::Differs
            {
                continue;
            }
        }

        if let Some(release) = published_at
            .and_then(|at| at.checked_add_signed(chrono::Duration::days(min_age_days.into())))
        {
            out.next_release = Some(out.next_release.map_or(release, |next| next.min(release)));
        }
        out.blocked.insert(version.clone());
        out.request_versions.push(version.clone());
        out.request_times.push(*published_at);
    }
    out
}

/// Validate `min_age_days` is within the allowed range (mirrors DB CHECK).
pub fn validate_min_age_days(min_age_days: i32) -> Result<()> {
    // 0 is the trusted-remote setting from #1558: no age delay, but explicit
    // rejections still block and the review queue stays under admin control —
    // which `age_gate_enabled = false` does NOT provide (a disabled gate also
    // stops honoring rejections).
    if !(0..=3650).contains(&min_age_days) {
        return Err(AppError::Validation(
            "min_age_days must be between 0 and 3650".to_string(),
        ));
    }
    Ok(())
}

/// Guard a review state transition. Errors when the review is already in the
/// requested target state (a no-op transition), otherwise allows the change.
///
/// Reviews are no longer terminal: an admin can approve, reject, or reopen a
/// review from ANY current state (e.g. re-block a previously-approved package
/// by rejecting it, or re-approve a previously-rejected one). The only refused
/// transition is one that would not change anything.
pub(crate) fn require_distinct_status(current: &str, target: AgeGateReviewStatus) -> Result<()> {
    if current == target.as_str() {
        return Err(AppError::Validation(format!(
            "Review is already {}",
            target.as_str()
        )));
    }
    Ok(())
}

/// Outcome of an age-gate check for a single package version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgeGateDecision {
    Allow,
    Block {
        review_id: Uuid,
        /// The review's state after the check: `Rejected` when a reviewer
        /// refused the version, otherwise `Pending`.
        status: AgeGateReviewStatus,
        last_known_good: Option<LastKnownGood>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LastKnownGood {
    pub version: String,
    pub artifact_path: String,
}

#[derive(Debug, Clone, sqlx::FromRow, Serialize)]
pub struct AgeGateReview {
    pub id: Uuid,
    pub repository_id: Uuid,
    pub package_name: String,
    pub package_version: String,
    pub upstream_published_at: Option<DateTime<Utc>>,
    pub status: String,
    pub requested_at: DateTime<Utc>,
    pub reviewed_by: Option<Uuid>,
    pub reviewed_at: Option<DateTime<Utc>>,
    /// The newest publish time an administrator's approval was based on, or when the
    /// review was requested if it recorded none (migration 506). NULL on one made before that column: see [`Self::covers_through`].
    pub approved_through: Option<DateTime<Utc>>,
    pub review_reason: Option<String>,
    pub request_count: i32,
    pub last_requested_at: DateTime<Utc>,
    /// The (mode, upstream) identity the recorded basis was resolved under
    /// (migration 191). NULL on pre-identity rows; see [`ReviewIdentityMatch`].
    #[sqlx(default)]
    pub basis_mode: Option<String>,
    #[sqlx(default)]
    pub basis_upstream_fingerprint: Option<String>,
    #[sqlx(default)]
    pub repository_key: Option<String>,
    /// Display name of the principal that recorded the current decision, and
    /// whether that principal is a machine identity (#4238).
    ///
    /// Hydrated by the two API-facing reads (`list_reviews`, `get_review_by_id`)
    /// from a `LEFT JOIN users`, the same way `promotion_history` hydrates
    /// `promoted_by_username`. `#[sqlx(default)]` so the internal reads on the
    /// download path, which have no reason to pay for the join, keep their
    /// existing projection and leave these `None`.
    #[sqlx(default)]
    pub reviewed_by_username: Option<String>,
    #[sqlx(default)]
    pub reviewed_by_is_service_account: Option<bool>,
    /// An instance administrator has decided this review (migration 290): a
    /// repository administrator may still reject it, but not approve or reopen
    /// it. See [`require_may_relax_review`].
    #[sqlx(default)]
    pub instance_locked: bool,
    /// The version is approved, and a file uploaded after that approval is
    /// withheld until the version is approved again or the file is old enough.
    #[sqlx(default)]
    pub newer_file_waiting: bool,
}

impl AgeGateReview {
    /// The publish time up to which an administrator's approval covers the version's
    /// files, `None` when no administrator approved it. An approval from before
    /// migration 506 covers what was published before it was made.
    pub fn covers_through(&self) -> Option<DateTime<Utc>> {
        if self.status != AgeGateReviewStatus::Approved.as_str() || self.reviewed_by.is_none() {
            return None;
        }
        self.approved_through.or(self.reviewed_at)
    }
}

/// Which tier of administrator is acting on the age gate (#4238): `Instance`
/// or `Repository`, from the caller's effective instance-admin bit
/// (`ActorTier::of`).
///
/// Since #4238 a repository's own admins operate its gate alongside instance
/// admins. The tier decides whether an action may RELAX something an instance
/// admin decided: only an instance admin may.
pub use ak_gates::age_gate::ActorTier;

/// Refuse a repository-tier approve or reopen of a review an instance admin
/// has decided (#4238). Rejecting stays allowed: it can only tighten.
///
/// Approving relaxes a rejection, and reopening does too — a reopened review
/// is pending, and a pending review is honoured once the package ages past
/// the threshold — so an instance admin's decision could otherwise be
/// overturned by any administrator of the repository.
pub fn require_may_relax_review(tier: ActorTier, instance_locked: bool) -> Result<()> {
    if !ak_gates::age_gate::may_relax_review(tier, instance_locked) {
        return Err(AppError::Authorization(
            "This review was decided by an instance administrator. A repository \
             administrator can reject it, but only an instance administrator can \
             approve or reopen it."
                .to_string(),
        ));
    }
    Ok(())
}

/// A repository's age-gate policy (#4238).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgeGatePolicy {
    pub enabled: bool,
    pub min_age_days: i32,
    pub mode: AgeGateMode,
}

/// What [`AgeGateService::update_repo_config_as`] replaced, and how the
/// policy lock moved (#4238).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PolicyWrite {
    pub previous: AgeGatePolicy,
    pub was_locked: bool,
    pub now_locked: bool,
}

/// Whether an instance administrator's lock currently holds a repository's
/// age-gate policy (#4238). Read on the policy GET so a client can explain a
/// refused write before attempting it.
pub async fn repo_policy_locked(db: &PgPool, repository_id: Uuid) -> Result<bool> {
    sqlx::query_scalar("SELECT age_gate_instance_locked FROM repositories WHERE id = $1")
        .bind(repository_id)
        .fetch_optional(db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?
        .ok_or_else(|| AppError::NotFound(format!("Repository {repository_id} not found")))
}

impl AgeGatePolicy {
    /// Whether replacing `self` with `next` makes the gate LESS strict:
    /// disabling it, lowering the minimum age, or switching the age source.
    ///
    /// A mode switch counts because neither mode dominates the other — each
    /// admits versions the other would hold back — so it cannot be treated as
    /// a tightening. A disabled gate cannot be weakened further, so any change
    /// from one is allowed.
    pub fn is_relaxed_by(self, next: AgeGatePolicy) -> bool {
        ak_gates::age_gate::policy_is_relaxed(
            self.enabled,
            self.min_age_days,
            next.enabled,
            next.min_age_days,
            next.mode != self.mode,
        )
    }
}

/// Drop every process-local memo of a decision this repository's age-gate
/// state feeds.
///
/// Serve paths are allowed to memoise an ALLOW outcome for a short TTL so a
/// single client page does not re-ask an upstream once per asset (#3255). Every
/// write below that can change such an outcome — a policy update and each
/// review decision — calls this, so the memo stays a fan-out collapse rather
/// than a policy cache. The memos live beside their readers; the writes that
/// invalidate them live here, so this is the one seam that has to know about
/// both.
///
/// The Virtual Maven metadata merges of every Virtual reaching the repository
/// are dropped too (#6345), and the same invalidation is published to the
/// other replicas, which apply it through [`forget_decision_memos`].
///
/// Callers run this right after the commit and before their next `.await`.
/// Everything that must not be lost happens here, synchronously: the
/// repository's own memos are dropped, the merge epoch moves (so no merge in
/// flight keeps a pre-decision document), and the task that lists the
/// Virtuals, drops their merges and notifies the other replicas is spawned.
/// A request future dropped after this point (client disconnect) cannot
/// cancel any of it. [`DecisionInvalidation::settle`] then waits, bounded,
/// for that task, so a response normally follows the merge drop.
pub(crate) fn invalidate_decision_memos(db: &PgPool, repository_id: Uuid) -> DecisionInvalidation {
    invalidate_decision(db, repository_id, None)
}

/// [`invalidate_decision_memos`] for a review decision on `package`, which
/// also drops the computed npm packuments of `package` in the repository and
/// in every Virtual reaching it (#7400), alongside the Maven merges and from
/// the same list of Virtuals.
fn invalidate_decision(
    db: &PgPool,
    repository_id: Uuid,
    npm_packument: Option<(Arc<NpmPackumentCache>, String)>,
) -> DecisionInvalidation {
    forget_repository_memos(Some(repository_id));
    crate::api::handlers::maven::begin_virtual_metadata_invalidation();
    let db = db.clone();
    DecisionInvalidation(tokio::spawn(async move {
        let virtual_ids = virtuals_reaching(&db, repository_id).await;
        crate::api::handlers::maven::forget_virtual_metadata_merges(virtual_ids.as_deref());
        let npm = async {
            if let Some((cache, package)) = &npm_packument {
                crate::services::npm_packument_cache::invalidate_gate_decision(
                    &db,
                    cache,
                    repository_id,
                    virtual_ids.as_deref(),
                    package,
                )
                .await;
            }
        };
        let broadcast = crate::services::cache_invalidation::notify_age_gate_decision_changed(
            &db,
            repository_id,
            virtual_ids.clone(),
        );
        tokio::join!(npm, broadcast);
    }))
}

/// How long a decision's response waits for its Virtual merge drop and
/// broadcast. Past it (a starved pool), the response goes out and the spawned
/// task finishes on its own.
const DECISION_INVALIDATION_WAIT: std::time::Duration = std::time::Duration::from_secs(2);

/// The spawned part of [`invalidate_decision_memos`].
#[must_use = "settle it after emitting the decision's event"]
pub(crate) struct DecisionInvalidation(tokio::task::JoinHandle<()>);

impl DecisionInvalidation {
    /// Wait up to [`DECISION_INVALIDATION_WAIT`] for the Virtual merge drop
    /// and the broadcast. Dropping this future, or the timeout, leaves the
    /// task running.
    pub(crate) async fn settle(self) {
        if tokio::time::timeout(DECISION_INVALIDATION_WAIT, self.0)
            .await
            .is_err()
        {
            tracing::warn!(
                "age gate: Virtual metadata invalidation still running after {:?}; \
                 responding without waiting for it",
                DECISION_INVALIDATION_WAIT
            );
        }
    }
}

/// Counts the invalidations of this process's decision memos.
static DECISION_EPOCH: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// The epoch a serve path notes before it reads the gate state, to store its
/// memo only if no decision was invalidated meanwhile. Without it, an ALLOW
/// read before a rejection could be stored after the rejection cleared the
/// memos, and hold for the memo lifetime.
pub(crate) fn decision_epoch() -> u64 {
    DECISION_EPOCH.load(std::sync::atomic::Ordering::SeqCst)
}

/// Drop the gallery and listing memos of `repository_id`, or of every
/// repository when `None`. The epoch moves first: a memo stored after this
/// point sees the new epoch, one stored before it is dropped here.
fn forget_repository_memos(repository_id: Option<Uuid>) {
    DECISION_EPOCH.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    crate::api::handlers::vscode::invalidate_gallery_age_gate_memo(repository_id);
    match repository_id {
        Some(id) => crate::services::age_gate_maven::forget_listings_for_repo(id),
        None => crate::services::age_gate_maven::forget_all_listings(),
    }
}

/// Drop this process's memos of `repository_id`'s age-gate decisions (every
/// repository's when `None`), and the Virtual Maven metadata merges of
/// `virtual_ids` (all of them when `None`). Runs from the cache-invalidation
/// listener, on every other replica than the one that took the write, and
/// for its conservative flush.
pub fn forget_decision_memos(repository_id: Option<Uuid>, virtual_ids: Option<&[Uuid]>) {
    forget_repository_memos(repository_id);
    crate::api::handlers::maven::forget_virtual_metadata_merges(virtual_ids);
}

/// Every Virtual that has `repository_id` as a member, directly or through
/// nested Virtuals (#3840), the reverse of the walk in
/// `proxy_helpers::virtual_has_age_gated_member`. `None` when the lookup
/// fails, which callers read as "every Virtual".
pub(crate) async fn virtuals_reaching(db: &PgPool, repository_id: Uuid) -> Option<Vec<Uuid>> {
    sqlx::query_scalar::<_, Uuid>(
        "WITH RECURSIVE up(repo_id) AS ( \
            SELECT vrm.virtual_repo_id FROM virtual_repo_members vrm \
             WHERE vrm.member_repo_id = $1 \
            UNION \
            SELECT vrm.virtual_repo_id FROM up \
              JOIN virtual_repo_members vrm ON vrm.member_repo_id = up.repo_id \
         ) \
         SELECT repo_id FROM up",
    )
    .bind(repository_id)
    .fetch_all(db)
    .await
    .map_err(|e| {
        tracing::warn!(
            error = %e,
            %repository_id,
            "age gate: could not list the Virtuals over a repository; \
             dropping every Virtual Maven metadata merge"
        );
    })
    .ok()
}

pub struct AgeGateService {
    db: PgPool,
    event_bus: Arc<EventBus>,
    metadata_cache: UpstreamMetadataCache,
    /// The computed-packument cache a review decision invalidates (#7400).
    npm_packument_cache: std::sync::OnceLock<Arc<NpmPackumentCache>>,
}

/// How many stored files the search for a last-known-good substitute checks
/// against an enabled scan policy before it gives up.
const LKG_SCAN_POLICY_CHECKS: usize = 20;

/// What a (version, path) candidate is served as. npm builds the substitute from
/// the version alone, PyPI (`by_file`) from the file name, so rows that agree on
/// that are one download however their paths differ.
fn substitute_key((version, path): &(String, String), by_file: bool) -> String {
    if by_file {
        path.rsplit('/').next().unwrap_or(path).to_lowercase()
    } else {
        version.clone()
    }
}

/// The stored row of a last-known-good candidate.
#[derive(sqlx::FromRow)]
struct CandidateRow {
    id: Uuid,
    path: String,
    quarantine_status: Option<String>,
    quarantine_until: Option<DateTime<Utc>>,
    format: RepositoryFormat,
}

impl AgeGateService {
    pub fn new(db: PgPool, event_bus: Arc<EventBus>) -> Self {
        Self {
            db,
            event_bus,
            metadata_cache: UpstreamMetadataCache::new(),
            npm_packument_cache: std::sync::OnceLock::new(),
        }
    }

    pub fn metadata_cache(&self) -> &UpstreamMetadataCache {
        &self.metadata_cache
    }

    /// Have review decisions drop the packuments `cache` computed through the
    /// gate. The first cache attached is the one kept.
    pub fn attach_npm_packument_cache(&self, cache: Arc<NpmPackumentCache>) {
        let _ = self.npm_packument_cache.set(cache);
    }

    /// Whether review decisions invalidate `cache`. A packument the gate
    /// filtered may only be cached where they do.
    pub fn invalidates_npm_packument_cache(&self, cache: &Arc<NpmPackumentCache>) -> bool {
        self.npm_packument_cache
            .get()
            .is_some_and(|attached| Arc::ptr_eq(attached, cache))
    }

    /// [`invalidate_decision_memos`] for a decision on `review`.
    fn invalidate_review_decision(&self, review: &AgeGateReview) -> DecisionInvalidation {
        invalidate_decision(
            &self.db,
            review.repository_id,
            self.npm_packument_cache
                .get()
                .map(|cache| (cache.clone(), review.package_name.clone())),
        )
    }

    /// Whether an operator has asked for gating on this repository at
    /// all: a Remote repository with the gate enabled.
    ///
    /// Deliberately separate from [`Self::supports_format_mode`]. Supported
    /// handlers use [`Self::require_enforceable`] after this check so an
    /// invalid mode cannot silently bypass policy. Formats outside the
    /// capability matrix have no age-gate handler hook, and the config
    /// endpoint rejects attempts to enable them.
    pub fn gating_requested(repo: &AgeGateRepoParams) -> bool {
        repo.repo_type == RepositoryType::Remote && repo.age_gate_enabled
    }

    /// Fail closed when a repository's enabled gate cannot actually be
    /// enforced for its (format, mode) pair. Callers check
    /// [`Self::gating_requested`] first; a repository that never asked for
    /// gating is simply not applicable.
    pub fn require_enforceable(repo: &AgeGateRepoParams) -> Result<()> {
        if Self::supports_upstream(
            &repo.format,
            repo.age_gate_mode,
            repo.upstream_url.as_deref(),
        ) {
            return Ok(());
        }
        Err(AppError::Internal(format!(
            "age gate is enabled for repository '{}' but cannot be enforced for \
             format {:?} in '{}' mode; failing closed",
            repo.key,
            repo.format,
            repo.age_gate_mode.as_str()
        )))
    }

    /// Whether the age gate applies to this repository (requested AND
    /// enforceable). Read-only helpers use this; enforcement paths must use
    /// [`Self::gating_requested`] + [`Self::require_enforceable`] so an
    /// enabled-but-unenforceable configuration errors instead of passing.
    pub fn is_applicable(repo: &AgeGateRepoParams) -> bool {
        Self::gating_requested(repo)
            && Self::supports_upstream(
                &repo.format,
                repo.age_gate_mode,
                repo.upstream_url.as_deref(),
            )
    }

    pub fn supports_upstream(
        format: &RepositoryFormat,
        mode: AgeGateMode,
        url: Option<&str>,
    ) -> bool {
        Self::supports_format_mode(format, mode)
            && (*format != RepositoryFormat::Go
                || mode != AgeGateMode::UpstreamPublishTime
                || super::age_gate_go::supports_upstream(url))
    }

    /// The enforceable (format, mode) matrix, derived from the single
    /// per-format capability registry ([`crate::formats::age_gate_spec`]):
    ///
    /// - `first_seen` requires immutable upstream coordinates — an
    ///   observation binds elapsed time to a (package, version) name, which
    ///   only means something when the upstream cannot substitute new content
    ///   under that name;
    /// - `upstream_publish_time` requires a publish-time resolver for the
    ///   format.
    ///
    /// A format with no registry entry supports nothing. The config endpoint
    /// and the enforcement seam both derive from this one function, so they
    /// cannot drift.
    pub fn supports_format_mode(format: &RepositoryFormat, mode: AgeGateMode) -> bool {
        match crate::formats::age_gate_spec(format) {
            Some(spec) => match mode {
                AgeGateMode::FirstSeen => spec.immutable_coordinates,
                AgeGateMode::UpstreamPublishTime => spec.publish_time_resolver,
            },
            None => false,
        }
    }

    /// Collapse protocol aliases onto the format whose age-gate policy
    /// governs them (Yarn/pnpm speak the npm registry protocol, Poetry the
    /// PyPI one), via the capability registry.
    pub fn normalize_format(format: RepositoryFormat) -> RepositoryFormat {
        match crate::formats::age_gate_spec(&format) {
            Some(spec) => spec.canonical.clone(),
            None => format,
        }
    }

    /// Compute package age in whole days from upstream publish time.
    pub fn package_age_days(published_at: DateTime<Utc>, now: DateTime<Utc>) -> i64 {
        let delta = now.signed_duration_since(published_at);
        delta.num_days().max(0)
    }

    /// Whether a version meets the minimum age threshold.
    ///
    /// A threshold of 0 asks for no age, so it is met whatever is known about
    /// the version (#5151). Above 0 an unknown time does not meet it: the gate
    /// cannot show the version is old enough, so it fails closed, and an
    /// upstream that publishes no times is what `first_seen` mode is for.
    pub fn meets_age_threshold(
        published_at: Option<DateTime<Utc>>,
        min_age_days: i32,
        now: DateTime<Utc>,
    ) -> bool {
        if min_age_days <= 0 {
            return true;
        }
        match published_at {
            Some(ts) => Self::package_age_days(ts, now) >= i64::from(min_age_days),
            None => false,
        }
    }

    /// Core decision for a single package version.
    ///
    /// `published_at` is the basis resolved under the repository's *current*
    /// policy (publish time or first-seen observation — see
    /// [`Self::download_basis`]), so the threshold comparison here is the
    /// authoritative recomputation: an `approved` row written by the
    /// automatic machinery grants nothing by status alone. Existing review
    /// rows are interpreted through their recorded basis identity
    /// ([`review_identity_match`]); a decision recorded under a different
    /// mode or upstream is voided back to pending rather than honored.
    pub async fn check(
        &self,
        repo: &AgeGateRepoParams,
        package_name: &str,
        version: &str,
        published_at: Option<DateTime<Utc>>,
    ) -> Result<AgeGateDecision> {
        if !Self::gating_requested(repo) {
            return Ok(AgeGateDecision::Allow);
        }
        Self::require_enforceable(repo)?;

        let now = Utc::now();
        let current_fingerprint = upstream_fingerprint(repo.upstream_url.as_deref());
        let existing = self
            .get_deciding_review(repo, package_name, version)
            .await?;
        let view = existing.as_ref().map(|r| ReviewPolicyView {
            status: r.status.clone(),
            is_automatic: r.reviewed_by.is_none()
                || approval_predates_file(repo, r.covers_through(), published_at),
            identity: review_identity_match(
                r.basis_mode.as_deref(),
                r.basis_upstream_fingerprint.as_deref(),
                repo.age_gate_mode,
                &current_fingerprint,
            ),
        });
        let meets_threshold =
            Self::meets_age_threshold(published_at, repo.age_gate_min_age_days, now);
        // The approval stands for the files it was made for; only this one waits.
        let newer_than_approval = existing
            .as_ref()
            .is_some_and(|r| approval_predates_file(repo, r.covers_through(), published_at))
            && view
                .as_ref()
                .is_some_and(|v| v.identity != ReviewIdentityMatch::Differs);

        let block = |review_id: Uuid, status: AgeGateReviewStatus, lkg: Option<LastKnownGood>| {
            metrics_service::record_age_gate_blocked_request(&repo.key, format_label(&repo.format));
            Ok(AgeGateDecision::Block {
                review_id,
                status,
                last_known_good: lkg,
            })
        };

        match decide_age_gate_check(view.as_ref(), meets_threshold) {
            AgeGateCheckAction::Allow => Ok(AgeGateDecision::Allow),
            AgeGateCheckAction::AllowAlreadyApproved => Ok(AgeGateDecision::Allow),
            AgeGateCheckAction::AllowAndAutoApprovePending => {
                let review = existing.as_ref().expect("pending implies existing review");
                // The row may speak for a younger file of this version than the
                // one being served, and clearing it would hide that file's
                // review from the queue while the file stays held.
                if pending_review_may_auto_approve(repo, review.upstream_published_at, now) {
                    self.auto_approve(review.id, repo.id, repo.age_gate_mode, &current_fingerprint)
                        .await?;
                }
                Ok(AgeGateDecision::Allow)
            }
            AgeGateCheckAction::BlockRejected => {
                let review = existing.as_ref().expect("rejected implies existing review");
                let lkg = self
                    .find_last_known_good_for(repo, package_name, version)
                    .await?;
                block(review.id, AgeGateReviewStatus::Rejected, lkg)
            }
            AgeGateCheckAction::BlockAndResetReview => {
                let review = existing.as_ref().expect("reset implies existing review");
                let review_id = match published_at.filter(|_| newer_than_approval) {
                    Some(at) => {
                        self.record_files_newer_than_approval(repo.id, &[review.id], &[at])
                            .await?;
                        review.id
                    }
                    None => {
                        self.reset_review_to_pending(
                            review.id,
                            repo.id,
                            published_at,
                            repo.age_gate_mode,
                            &current_fingerprint,
                        )
                        .await?
                    }
                };
                let lkg = self
                    .find_last_known_good_for(repo, package_name, version)
                    .await?;
                block(review_id, AgeGateReviewStatus::Pending, lkg)
            }
            AgeGateCheckAction::BlockAndRequestReview => {
                // A version has one review: another spelling joins the row it has.
                let (review_id, status) = self
                    .request_review(
                        repo,
                        package_name,
                        existing.as_ref().map_or(version, |r| &r.package_version),
                        published_at,
                        existing.is_none(),
                        &current_fingerprint,
                    )
                    .await?;
                let lkg = self
                    .find_last_known_good_for(repo, package_name, version)
                    .await?;
                block(review_id, status, lkg)
            }
        }
    }

    /// Record first-sight observations for a batch of versions and return
    /// each version's (possibly pre-existing) first-seen time.
    ///
    /// Callers own the evidence contract: only versions that verifiably exist
    /// may be observed (the listing filters observe versions parsed out of an
    /// upstream-served document; the download path proves existence via the
    /// same upstream metadata it already fetches — see
    /// [`Self::download_basis`]). Deciding from an existing observation never
    /// starts a clock; only positive existence evidence may do that.
    ///
    /// Insert-once (`ON CONFLICT DO NOTHING`): concurrent requests and replicas
    /// race benignly because whoever inserts first fixes the timestamp and
    /// every later observation reads that same value back. Repeated listings of
    /// a package can therefore never push a version's clock forward, which is
    /// what makes the elapsed time a usable age.
    ///
    /// Observations are keyed by the repository's *current* upstream
    /// ([`upstream_fingerprint`]), so a repointed remote starts a fresh clock
    /// instead of inheriting the previous registry's elapsed age.
    pub async fn observe_versions_first_seen(
        &self,
        repo: &AgeGateRepoParams,
        package_name: &str,
        versions: &[String],
    ) -> Result<std::collections::HashMap<String, DateTime<Utc>>> {
        if versions.is_empty() {
            return Ok(std::collections::HashMap::new());
        }
        let fingerprint = upstream_fingerprint(repo.upstream_url.as_deref());

        sqlx::query(
            "INSERT INTO age_gate_version_observations (
                 repository_id, upstream_fingerprint, package_name, package_version
             )
             SELECT $1, $2, $3, v FROM UNNEST($4::text[]) AS t(v)
             ON CONFLICT (repository_id, upstream_fingerprint, package_name, package_version)
             DO NOTHING",
        )
        .bind(repo.id)
        .bind(&fingerprint)
        .bind(package_name)
        .bind(versions)
        .execute(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        let rows: Vec<(String, DateTime<Utc>)> = sqlx::query_as(
            "SELECT package_version, first_seen_at
             FROM age_gate_version_observations
             WHERE repository_id = $1 AND upstream_fingerprint = $2 AND package_name = $3
               AND package_version = ANY($4::text[])",
        )
        .bind(repo.id)
        .bind(&fingerprint)
        .bind(package_name)
        .bind(versions)
        .fetch_all(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        Ok(rows.into_iter().collect())
    }

    /// Read back one version's first-seen time WITHOUT recording anything.
    pub async fn lookup_first_seen(
        &self,
        repo: &AgeGateRepoParams,
        package_name: &str,
        version: &str,
    ) -> Result<Option<DateTime<Utc>>> {
        let fingerprint = upstream_fingerprint(repo.upstream_url.as_deref());
        sqlx::query_scalar(
            "SELECT first_seen_at FROM age_gate_version_observations
             WHERE repository_id = $1 AND upstream_fingerprint = $2
               AND package_name = $3 AND package_version = $4",
        )
        .bind(repo.id)
        .bind(&fingerprint)
        .bind(package_name)
        .bind(version)
        .fetch_optional(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))
    }

    /// Observe (or read back) one version's first-seen time. Same evidence
    /// contract as [`Self::observe_versions_first_seen`].
    pub async fn observe_first_seen(
        &self,
        repo: &AgeGateRepoParams,
        package_name: &str,
        version: &str,
    ) -> Result<Option<DateTime<Utc>>> {
        let observed = self
            .observe_versions_first_seen(repo, package_name, &[version.to_string()])
            .await?;
        Ok(observed.get(version).copied())
    }

    async fn resolve_go_index(
        &self,
        repo_id: Uuid,
        fingerprint: &str,
        days: i32,
        requested: Option<(&str, &[String])>,
    ) -> Result<(std::collections::HashMap<String, DateTime<Utc>>, u64)> {
        let (resolved, approved) =
            super::age_gate_go::resolve(&self.db, repo_id, fingerprint, days, requested).await?;
        for id in &approved {
            self.event_bus
                .emit_for_repo("age_gate.approved", *id, repo_id, None);
        }
        Ok((resolved, approved.len() as u64))
    }

    /// Resolve the download-path age basis for one version under the
    /// repository's configured mode — the single place the download seam
    /// consults the mode, so it always agrees with the listing filters
    /// (which share the same clock via [`Self::observe_versions_first_seen`]).
    ///
    /// * `upstream_publish_time`: the caller's resolved publish timestamp,
    ///   verbatim except for Go, which uses its own public index resolver.
    /// * `first_seen`: an existing observation wins; otherwise a new
    ///   observation is recorded ONLY when the caller holds positive
    ///   existence evidence for the version (`version_exists_upstream` —
    ///   e.g. the version appears in the upstream metadata document the
    ///   handler already fetched). Without evidence no clock starts and the
    ///   version blocks, so an attacker cannot pre-age a version name by
    ///   requesting it before it is published.
    pub async fn download_basis(
        &self,
        repo: &AgeGateRepoParams,
        package_name: &str,
        version: &str,
        upstream_published_at: Option<DateTime<Utc>>,
        version_exists_upstream: bool,
    ) -> Result<Option<DateTime<Utc>>> {
        if repo.age_gate_mode == AgeGateMode::UpstreamPublishTime {
            if repo.format != RepositoryFormat::Go {
                return Ok(upstream_published_at);
            }
            Self::require_enforceable(repo)?;
            // An exact hit is existence evidence on a cold download. Only
            // fall back to .info when neither local nor index evidence exists.
            if version_exists_upstream {
                self.observe_first_seen(repo, package_name, version).await?;
            }
            let (mut times, _) = self
                .resolve_go_index(
                    repo.id,
                    &upstream_fingerprint(repo.upstream_url.as_deref()),
                    repo.age_gate_min_age_days,
                    Some((package_name, &[version.to_owned()])),
                )
                .await?;
            return Ok(times.remove(version));
        }
        match self.lookup_first_seen(repo, package_name, version).await? {
            None if version_exists_upstream => {
                self.observe_first_seen(repo, package_name, version).await
            }
            observed => Ok(observed),
        }
    }

    /// Whether a Virtual member whose upstream does not host this version may
    /// stay out of the request (#5150).
    ///
    /// The upstream's answer covers what it serves now, not what this server
    /// has on record. A rejection is an administrator's decision about the
    /// version on this member, and a `first_seen` observation shows the member
    /// did carry it, so either keeps the ordinary decision in charge.
    pub async fn member_may_step_aside(
        &self,
        repo: &AgeGateRepoParams,
        package_name: &str,
        version: &str,
    ) -> Result<bool> {
        if let Some(review) = self
            .get_deciding_review(repo, package_name, version)
            .await?
        {
            if review.status == AgeGateReviewStatus::Rejected.as_str() {
                return Ok(false);
            }
        }
        if repo.age_gate_mode == AgeGateMode::FirstSeen
            && self
                .lookup_first_seen(repo, package_name, version)
                .await?
                .is_some()
        {
            return Ok(false);
        }
        Ok(true)
    }

    /// Resolve the age basis of every version in a metadata listing according
    /// to the repository's configured mode.
    ///
    /// Publish-time mode borrows the timestamps the caller already parsed out
    /// of the document; `first_seen` mode ignores them (they are the
    /// upstream's claim, which is precisely what this mode declines to trust)
    /// and substitutes this server's own observations.
    async fn listing_basis_times<'a>(
        &self,
        repo: &AgeGateRepoParams,
        package_name: &str,
        versions: &'a [(String, Option<DateTime<Utc>>)],
    ) -> Result<Cow<'a, [(String, Option<DateTime<Utc>>)]>> {
        match repo.age_gate_mode {
            AgeGateMode::UpstreamPublishTime if repo.format != RepositoryFormat::Go => {
                Ok(Cow::Borrowed(versions))
            }
            _ => {
                let names: Vec<String> = versions.iter().map(|(v, _)| v.clone()).collect();
                let mut observed = self
                    .observe_versions_first_seen(repo, package_name, &names)
                    .await?;
                if repo.age_gate_mode == AgeGateMode::UpstreamPublishTime {
                    observed = self
                        .resolve_go_index(
                            repo.id,
                            &upstream_fingerprint(repo.upstream_url.as_deref()),
                            repo.age_gate_min_age_days,
                            Some((package_name, &names)),
                        )
                        .await?
                        .0;
                }
                Ok(Cow::Owned(
                    names
                        .into_iter()
                        .map(|v| {
                            let seen = observed.get(&v).copied();
                            (v, seen)
                        })
                        .collect(),
                ))
            }
        }
    }

    /// Filter npm packument JSON, removing versions blocked by the age gate.
    /// Returns the first instant a withheld version reaches the threshold
    /// ([`MetadataListingClassification::next_release`]).
    pub async fn filter_npm_packument(
        &self,
        repo: &AgeGateRepoParams,
        package_name: &str,
        packument: &mut serde_json::Value,
    ) -> Result<Option<DateTime<Utc>>> {
        if !Self::gating_requested(repo) {
            return Ok(None);
        }
        Self::require_enforceable(repo)?;

        let publish_times = UpstreamMetadataCache::parse_npm_publish_times(packument);
        let versions = collect_npm_packument_versions(packument, &publish_times);

        if versions.is_empty() {
            return Ok(None);
        }

        let (blocked, next_release) = self
            .evaluate_listing(
                repo,
                package_name,
                &versions,
                &std::collections::HashSet::new(),
            )
            .await?;

        if !blocked.is_empty() {
            metrics_service::record_age_gate_filtered_metadata(
                &repo.key,
                format_label(&repo.format),
            );
        }

        apply_npm_packument_blocks(packument, &blocked);

        Ok(next_release)
    }

    /// Filter PyPI simple index HTML, removing links for blocked versions.
    pub async fn filter_pypi_simple_index(
        &self,
        repo: &AgeGateRepoParams,
        project: &str,
        publish_times: impl Into<PypiReleaseTimes>,
        html: &str,
    ) -> Result<String> {
        if !Self::gating_requested(repo) {
            return Ok(html.to_string());
        }
        Self::require_enforceable(repo)?;

        let publish_times = publish_times.into();
        let (spans, _) = parse_pypi_simple_index_anchors(html);
        let files: Vec<PypiListedFile> = spans
            .iter()
            .filter_map(|span| {
                let filename = span.filename.as_deref()?;
                let version = pypi_distribution_version(filename, project)?;
                Some(PypiListedFile {
                    filename: filename.to_string(),
                    version: version.clone(),
                    // The younger when both date it, and the anchor beats a
                    // version-level time, which is its release's earliest file.
                    published_at: pypi_file_time(&publish_times, filename, &version)
                        .max(span.upload_time),
                })
            })
            .collect();

        let blocked = self.evaluate_pypi_files(repo, project, &files).await?;

        if !blocked.is_empty() {
            metrics_service::record_age_gate_filtered_metadata(
                &repo.key,
                format_label(&repo.format),
            );
        }

        Ok(rebuild_pypi_simple_index_html(html, &spans, &blocked))
    }

    /// Filter a proxied PEP 691 JSON simple index, removing `files` entries
    /// and PEP 700 `versions` entries for versions blocked by the age gate.
    ///
    /// This is the JSON twin of [`Self::filter_pypi_simple_index`]: the proxy
    /// path negotiates `application/vnd.pypi.simple.v1+json` (#1944) and
    /// modern pip prefers it, so an HTML-only filter would withhold a young
    /// version from the HTML index while serving it to every JSON client.
    /// Publish times come from the document's own PEP 700 `upload-time`
    /// fields where present (a version is as old as its earliest file); only
    /// versions with no `upload-time` fall back to the upstream JSON metadata
    /// fetch the HTML path always pays. A fallback fetch failure leaves those
    /// versions timeless, and [`Self::meets_age_threshold`] treats a missing
    /// publish time as not meeting the threshold, so they are withheld rather
    /// than leaked.
    pub async fn filter_pypi_simple_json(
        &self,
        repo: &AgeGateRepoParams,
        project: &str,
        upstream_url: &str,
        index: &mut serde_json::Value,
    ) -> Result<()> {
        if !Self::gating_requested(repo) {
            return Ok(());
        }
        Self::require_enforceable(repo)?;

        let mut files = collect_pypi_simple_json_files(index, project);
        if files.is_empty() {
            return Ok(());
        }

        // `first_seen` substitutes this server's own observations for the
        // document's timestamps in `listing_basis_times`, so the fallback
        // fetch would be both wasted and contrary to the mode's premise.
        if repo.age_gate_mode == AgeGateMode::UpstreamPublishTime
            && files.iter().any(|file| file.published_at.is_none())
        {
            if let Ok(client) = crate::services::upstream_metadata::metadata_http_client() {
                if let Ok(times) = self
                    .metadata_cache
                    .fetch_pypi_release_times(&client, repo.id, upstream_url, project)
                    .await
                {
                    for file in files.iter_mut().filter(|f| f.published_at.is_none()) {
                        file.published_at = pypi_file_time(&times, &file.filename, &file.version);
                    }
                }
            }
        }

        let blocked = self.evaluate_pypi_files(repo, project, &files).await?;

        if !blocked.is_empty() {
            metrics_service::record_age_gate_filtered_metadata(
                &repo.key,
                format_label(&repo.format),
            );
        }

        apply_pypi_simple_json_blocks(index, &blocked);
        Ok(())
    }

    /// Age-gate evaluation for the files of a PyPI listing: each file is decided
    /// on its own time, by the rules of [`classify_versions_for_metadata_listing`]
    /// and [`approval_predates_file`], so the listing offers what the download
    /// would serve. Returns the filenames to withhold, plus each version with no
    /// file left. `first_seen` observes (package, version) names, so there a
    /// version's files share one decision.
    async fn evaluate_pypi_files(
        &self,
        repo: &AgeGateRepoParams,
        package_name: &str,
        files: &[PypiListedFile],
    ) -> Result<std::collections::HashSet<String>> {
        use std::collections::{HashMap, HashSet};

        if repo.age_gate_mode != AgeGateMode::UpstreamPublishTime {
            let mut seen = HashSet::new();
            let versions: Vec<_> = files
                .iter()
                .filter(|file| seen.insert(file.version.clone()))
                .map(|file| (file.version.clone(), None))
                .collect();
            return self
                .evaluate_versions_batch(repo, package_name, &versions)
                .await;
        }
        if !Self::gating_requested(repo) || files.is_empty() {
            return Ok(HashSet::new());
        }
        Self::require_enforceable(repo)?;

        let now = Utc::now();
        let current_fingerprint = upstream_fingerprint(repo.upstream_url.as_deref());
        let mut reviews = self.get_reviews_for_package(repo.id, package_name).await?;
        let stored_reviews = reviews.clone();
        let mut seen = HashSet::new();
        let versions: Vec<_> = files
            .iter()
            .filter(|file| seen.insert(file.version.as_str()))
            .map(|file| (file.version.clone(), None))
            .collect();
        spread_reviews_over_pep440_spellings(&mut reviews, &versions);
        let mut approvals: std::collections::BTreeMap<_, Vec<ManualApproval>> = Default::default();
        for approval in self.manual_approvals(repo.id, package_name).await? {
            approvals
                .entry(pep440_identity(&approval.package_version))
                .or_default()
                .push(approval);
        }
        // Approval -> its youngest withheld file.
        let mut newer_files: std::collections::BTreeMap<Uuid, DateTime<Utc>> = Default::default();

        let mut blocked = HashSet::new();
        // Version -> (any file left to list, youngest withheld file, needs a review).
        let mut by_version: HashMap<&str, (bool, Option<DateTime<Utc>>, bool)> = HashMap::new();
        for file in files {
            let mut review = reviews.get(&file.version).cloned();
            let outdated: Vec<Uuid> = approvals
                .get(&pep440_identity(&file.version))
                .into_iter()
                .flatten()
                .filter(|a| approval_predates_file(repo, a.approved_through, file.published_at))
                .map(|a| a.id)
                .collect();
            let mut newer_than_approval = false;
            if !outdated.is_empty() {
                if let Some(review) = review.as_mut() {
                    newer_than_approval = review.status == AgeGateReviewStatus::Approved.as_str()
                        && !review.is_automatic
                        && review_identity_match(
                            review.basis_mode.as_deref(),
                            review.basis_upstream_fingerprint.as_deref(),
                            repo.age_gate_mode,
                            &current_fingerprint,
                        ) != ReviewIdentityMatch::Differs;
                    review.is_automatic = true;
                }
            }
            let decided = classify_versions_for_metadata_listing(
                &[(file.version.clone(), file.published_at)],
                &review
                    .map(|review| HashMap::from([(file.version.clone(), review)]))
                    .unwrap_or_default(),
                repo.age_gate_min_age_days,
                repo.age_gate_mode,
                &current_fingerprint,
                now,
            );
            let entry = by_version
                .entry(file.version.as_str())
                .or_insert((false, None, false));
            if decided.blocked.is_empty() {
                entry.0 = true;
                continue;
            }
            blocked.insert(file.filename.clone());
            if let Some(at) = file.published_at.filter(|_| newer_than_approval) {
                for id in outdated {
                    let youngest = newer_files.entry(id).or_insert(at);
                    *youngest = at.max(*youngest);
                }
                continue;
            }
            entry.1 = entry.1.max(file.published_at);
            entry.2 |= !decided.request_versions.is_empty();
        }

        if !newer_files.is_empty() {
            let (ids, times): (Vec<_>, Vec<_>) = newer_files.into_iter().unzip();
            self.record_files_newer_than_approval(repo.id, &ids, &times)
                .await?;
        }

        let mut request_versions = Vec::new();
        let mut request_times = Vec::new();
        for (version, (any_left, youngest, needs_review)) in by_version {
            if !any_left {
                blocked.insert(version.to_string());
            }
            if needs_review {
                request_versions.push(version.to_string());
                request_times.push(youngest);
            }
        }
        if !request_versions.is_empty() {
            let (request_versions, request_times) =
                requests_onto_review_rows(&stored_reviews, request_versions, request_times);
            self.request_reviews_batch(
                repo,
                package_name,
                &request_versions,
                &request_times,
                &current_fingerprint,
            )
            .await?;
        }
        Ok(blocked)
    }

    /// Manual approvals of a package.
    async fn manual_approvals(
        &self,
        repository_id: Uuid,
        package_name: &str,
    ) -> Result<Vec<ManualApproval>> {
        sqlx::query_as(
            "SELECT id, package_version, \
                    COALESCE(approved_through, reviewed_at) AS approved_through \
             FROM age_gate_reviews \
             WHERE repository_id = $1 AND package_name = $2 \
               AND status = 'approved' AND reviewed_by IS NOT NULL",
        )
        .bind(repository_id)
        .bind(package_name)
        .fetch_all(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))
    }

    /// Batch age-gate evaluation for every version in a package metadata document.
    /// Returns the set of versions to withhold from clients.
    ///
    /// This is the metadata *listing* path (npm packument / PyPI simple index),
    /// where the client fetches the whole version list rather than asking for a
    /// specific version. It is deliberately near read-only: a single
    /// existing-review read, then at most one debounced review-request upsert for
    /// versions that are newly withheld. Go reconciles pending reviews when
    /// index evidence changes. Other formats leave approval to the sweep
    /// [`Self::auto_approve_aged_reviews`]. A version that has crossed the
    /// threshold is served immediately (decided from its timestamp here) even
    /// before its review row is flipped to `approved`.
    pub(crate) async fn evaluate_versions_batch(
        &self,
        repo: &AgeGateRepoParams,
        package_name: &str,
        versions: &[(String, Option<DateTime<Utc>>)],
    ) -> Result<std::collections::HashSet<String>> {
        self.evaluate_versions_batch_except(
            repo,
            package_name,
            versions,
            &std::collections::HashSet::new(),
        )
        .await
    }

    /// [`Self::evaluate_versions_batch`] that records no review request for
    /// the versions in `unreviewed` (#6786). They are classified (and withheld)
    /// exactly as before; only the pending review is left out. For a listing
    /// that left versions undated only because it did not try to read their
    /// dates (past the Maven POM probe budget, or a checksum request): such a
    /// review would say nothing an admin could act on, and a download of the
    /// version still dates it and records its own review when it is too young.
    pub(crate) async fn evaluate_versions_batch_except(
        &self,
        repo: &AgeGateRepoParams,
        package_name: &str,
        versions: &[(String, Option<DateTime<Utc>>)],
        unreviewed: &std::collections::HashSet<String>,
    ) -> Result<std::collections::HashSet<String>> {
        self.evaluate_listing(repo, package_name, versions, unreviewed)
            .await
            .map(|(blocked, _)| blocked)
    }

    /// [`Self::evaluate_versions_batch_except`] that also returns
    /// [`MetadataListingClassification::next_release`].
    async fn evaluate_listing(
        &self,
        repo: &AgeGateRepoParams,
        package_name: &str,
        versions: &[(String, Option<DateTime<Utc>>)],
        unreviewed: &std::collections::HashSet<String>,
    ) -> Result<(std::collections::HashSet<String>, Option<DateTime<Utc>>)> {
        if !Self::gating_requested(repo) || versions.is_empty() {
            return Ok(Default::default());
        }
        Self::require_enforceable(repo)?;

        let now = Utc::now();
        let current_fingerprint = upstream_fingerprint(repo.upstream_url.as_deref());
        let stored_reviews = self.get_reviews_for_package(repo.id, package_name).await?;
        let mut existing = stored_reviews.clone();
        if has_pep440_versions(&repo.format) {
            spread_reviews_over_pep440_spellings(&mut existing, versions);
        }
        let versions = self
            .listing_basis_times(repo, package_name, versions)
            .await?;

        let mut classification = classify_versions_for_metadata_listing(
            &versions,
            &existing,
            repo.age_gate_min_age_days,
            repo.age_gate_mode,
            &current_fingerprint,
            now,
        );
        if !unreviewed.is_empty() {
            let (request_versions, request_times) = classification
                .request_versions
                .into_iter()
                .zip(classification.request_times)
                .filter(|(version, _)| !unreviewed.contains(version))
                .unzip();
            classification.request_versions = request_versions;
            classification.request_times = request_times;
        }

        if !classification.request_versions.is_empty() {
            let (request_versions, request_times) = if has_pep440_versions(&repo.format) {
                requests_onto_review_rows(
                    &stored_reviews,
                    classification.request_versions,
                    classification.request_times,
                )
            } else {
                (
                    classification.request_versions,
                    classification.request_times,
                )
            };
            self.request_reviews_batch(
                repo,
                package_name,
                &request_versions,
                &request_times,
                &current_fingerprint,
            )
            .await?;
        }

        Ok((classification.blocked, classification.next_release))
    }

    pub async fn list_reviews(
        &self,
        repository_key: Option<&str>,
        statuses: Option<&[String]>,
        offset: i64,
        limit: i64,
    ) -> Result<(Vec<AgeGateReview>, i64)> {
        // An approved version with a newer file waiting is listed with the pending
        // ones as well: it needs a decision.
        let total: i64 = sqlx::query_scalar(concat!(
            "SELECT COUNT(*)::bigint
            FROM age_gate_reviews r
            INNER JOIN repositories repo ON repo.id = r.repository_id
            WHERE ($1::text IS NULL OR repo.key = $1)
              AND ($2::text[] IS NULL OR r.status = ANY($2)
                   OR ('pending' = ANY($2) AND ",
            newer_file_waiting_sql!(),
            "))"
        ))
        .bind(repository_key)
        .bind(statuses)
        .fetch_one(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        // Non-macro sqlx (like every query touching the migration-185 columns)
        // so the change needs no `.sqlx` offline-metadata regeneration.
        let rows = sqlx::query_as::<_, AgeGateReview>(concat!(
            "SELECT
                r.id, r.repository_id, r.package_name, r.package_version,
                r.upstream_published_at, r.status, r.requested_at,
                r.reviewed_by, r.reviewed_at, r.approved_through, r.review_reason,
                r.request_count, r.last_requested_at,
                r.basis_mode, r.basis_upstream_fingerprint,
                repo.key as repository_key,
                reviewer.username as reviewed_by_username,
                reviewer.is_service_account as reviewed_by_is_service_account,
                r.instance_locked, ",
            newer_file_waiting_sql!(),
            " AS newer_file_waiting
            FROM age_gate_reviews r
            INNER JOIN repositories repo ON repo.id = r.repository_id
            LEFT JOIN users reviewer ON reviewer.id = r.reviewed_by
            WHERE ($1::text IS NULL OR repo.key = $1)
              AND ($2::text[] IS NULL OR r.status = ANY($2)
                   OR ('pending' = ANY($2) AND ",
            newer_file_waiting_sql!(),
            "))
            ORDER BY r.last_requested_at DESC
            OFFSET $3 LIMIT $4"
        ))
        .bind(repository_key)
        .bind(statuses)
        .bind(offset)
        .bind(limit)
        .fetch_all(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        Ok((rows, total))
    }

    pub async fn get_review_by_id(&self, id: Uuid) -> Result<AgeGateReview> {
        sqlx::query_as::<_, AgeGateReview>(concat!(
            "SELECT
                r.id, r.repository_id, r.package_name, r.package_version,
                r.upstream_published_at, r.status, r.requested_at,
                r.reviewed_by, r.reviewed_at, r.approved_through, r.review_reason,
                r.request_count, r.last_requested_at,
                r.basis_mode, r.basis_upstream_fingerprint,
                repo.key as repository_key,
                reviewer.username as reviewed_by_username,
                reviewer.is_service_account as reviewed_by_is_service_account,
                r.instance_locked, ",
            newer_file_waiting_sql!(),
            " AS newer_file_waiting
            FROM age_gate_reviews r
            INNER JOIN repositories repo ON repo.id = r.repository_id
            LEFT JOIN users reviewer ON reviewer.id = r.reviewed_by
            WHERE r.id = $1"
        ))
        .bind(id)
        .fetch_optional(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?
        .ok_or_else(|| AppError::NotFound("Age gate review not found".to_string()))
    }

    /// Approve as an instance administrator — the only tier that could decide
    /// a review before #4238.
    pub async fn approve(
        &self,
        id: Uuid,
        reviewer_id: Uuid,
        reason: Option<&str>,
    ) -> Result<AgeGateReview> {
        self.approve_as(id, reviewer_id, ActorTier::Instance, reason, None)
            .await
    }

    /// Approve as `tier` (#4238). A repository-tier approval of an
    /// instance-locked review is refused; the lock is ALSO a predicate of the
    /// compare-and-set below, so an instance admin's decision that lands
    /// between the read and the write turns this into a retryable conflict
    /// instead of being overwritten.
    ///
    /// The approval covers the files published up to the time recorded on the row, so
    /// a file nobody has asked for yet is not covered. `shown` is that time as the
    /// administrator saw it (`Some(None)` when the row showed none). When the row has
    /// moved on since, nothing is approved. Without `shown` it is the time read here.
    /// With no time recorded, the approval covers what was published until the review
    /// was requested.
    pub async fn approve_as(
        &self,
        id: Uuid,
        reviewer_id: Uuid,
        tier: ActorTier,
        reason: Option<&str>,
        shown: Option<Option<DateTime<Utc>>>,
    ) -> Result<AgeGateReview> {
        let review = self.get_review_by_id(id).await?;
        require_may_relax_review(tier, review.instance_locked)?;
        let micros = |at: Option<DateTime<Utc>>| at.map(|at| at.timestamp_micros());
        if shown.is_some_and(|shown| micros(shown) != micros(review.upstream_published_at)) {
            return Err(AppError::CodedConflict {
                code: "AGE_GATE_REVIEW_MOVED_ON",
                message: "The newest file recorded for this version has changed since it \
                          was shown. Load the review again and decide on it as it is now."
                    .to_string(),
            });
        }
        // Approving again extends the approval to the newer file.
        if !review.newer_file_waiting {
            require_distinct_status(&review.status, AgeGateReviewStatus::Approved)?;
        }
        let expected_status = review.status.clone();

        let params = resolve_repo_params(&self.db, review.repository_id).await?;
        let fingerprint = upstream_fingerprint(params.upstream_url.as_deref());
        let res = sqlx::query(
            "UPDATE age_gate_reviews
             SET status = 'approved', reviewed_by = $2, reviewed_at = NOW(),
                 approved_through = COALESCE(upstream_published_at, requested_at),
                 review_reason = $3, basis_mode = $4,
                 basis_upstream_fingerprint = $5,
                 instance_locked = instance_locked OR $7
             WHERE id = $1 AND status = $6 AND ($7 OR NOT instance_locked)
               AND upstream_published_at IS NOT DISTINCT FROM $8",
        )
        .bind(id)
        .bind(reviewer_id)
        .bind(reason)
        .bind(params.age_gate_mode.as_str())
        .bind(&fingerprint)
        .bind(&expected_status)
        .bind(tier.is_instance())
        .bind(review.upstream_published_at)
        .execute(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        if res.rows_affected() != 1 {
            return Err(AppError::Conflict(
                "Age gate review changed concurrently; retry".to_string(),
            ));
        }
        // Before the next await (#6345): see `invalidate_decision_memos`.
        let invalidation = self.invalidate_review_decision(&review);
        self.event_bus.emit_for_repo(
            "age_gate.approved",
            id,
            review.repository_id,
            Some(reviewer_id.to_string()),
        );
        invalidation.settle().await;

        self.get_review_by_id(id).await
    }

    /// Reject as an instance administrator — the only tier that could decide
    /// a review before #4238.
    pub async fn reject(
        &self,
        id: Uuid,
        reviewer_id: Uuid,
        reason: Option<&str>,
    ) -> Result<AgeGateReview> {
        self.reject_as(id, reviewer_id, ActorTier::Instance, reason)
            .await
    }

    /// Reject as `tier` (#4238). Always allowed — a rejection only tightens —
    /// and it never clears an instance lock: an instance admin's approval that
    /// a repository admin rejects stays instance-locked, so the repository
    /// admin cannot then re-approve it past the instance admin.
    pub async fn reject_as(
        &self,
        id: Uuid,
        reviewer_id: Uuid,
        tier: ActorTier,
        reason: Option<&str>,
    ) -> Result<AgeGateReview> {
        let review = self.get_review_by_id(id).await?;
        require_distinct_status(&review.status, AgeGateReviewStatus::Rejected)?;
        let expected_status = review.status.clone();

        let params = resolve_repo_params(&self.db, review.repository_id).await?;
        let fingerprint = upstream_fingerprint(params.upstream_url.as_deref());
        let res = sqlx::query(
            "UPDATE age_gate_reviews
             SET status = 'rejected', reviewed_by = $2, reviewed_at = NOW(),
                 approved_through = NULL, review_reason = $3, basis_mode = $4,
                 basis_upstream_fingerprint = $5,
                 instance_locked = instance_locked OR $7
             WHERE id = $1 AND status = $6",
        )
        .bind(id)
        .bind(reviewer_id)
        .bind(reason)
        .bind(params.age_gate_mode.as_str())
        .bind(&fingerprint)
        .bind(&expected_status)
        .bind(tier.is_instance())
        .execute(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        if res.rows_affected() != 1 {
            return Err(AppError::Conflict(
                "Age gate review changed concurrently; retry".to_string(),
            ));
        }
        // Before the next await (#6345): see `invalidate_decision_memos`.
        let invalidation = self.invalidate_review_decision(&review);
        self.event_bus.emit_for_repo(
            "age_gate.rejected",
            id,
            review.repository_id,
            Some(reviewer_id.to_string()),
        );
        invalidation.settle().await;

        self.get_review_by_id(id).await
    }

    /// Reopen a decided review, moving it back to `pending` so the age gate can
    /// be revisited. Allowed from any non-`pending` state; a review that is
    /// already pending is refused as a no-op. The download path re-reads the
    /// review status on every request, so reopening a young package's review
    /// re-blocks subsequent pulls until it is decided again (or ages out).
    ///
    /// Returns `(previous_status, updated_review)` so callers can record the
    /// prior state in the audit trail.
    pub async fn reopen(
        &self,
        id: Uuid,
        reviewer_id: Uuid,
        reason: Option<&str>,
    ) -> Result<(String, AgeGateReview)> {
        self.reopen_as(id, reviewer_id, ActorTier::Instance, reason)
            .await
    }

    /// Reopen as `tier` (#4238). Refused for a repository-tier actor on an
    /// instance-locked review, with the lock also a compare-and-set
    /// predicate — see [`Self::approve_as`].
    ///
    /// An instance administrator's reopen RELEASES the lock: a reopened review
    /// is undecided, so it is no longer an instance decision, and the
    /// repository's admins may decide it. A repository-tier reopen never
    /// changes the lock (it can only reach an unlocked review).
    pub async fn reopen_as(
        &self,
        id: Uuid,
        reviewer_id: Uuid,
        tier: ActorTier,
        reason: Option<&str>,
    ) -> Result<(String, AgeGateReview)> {
        let review = self.get_review_by_id(id).await?;
        require_may_relax_review(tier, review.instance_locked)?;
        require_distinct_status(&review.status, AgeGateReviewStatus::Pending)?;
        let previous_status = review.status.clone();

        let res = sqlx::query(
            "UPDATE age_gate_reviews
             SET status = 'pending', reviewed_by = $2, reviewed_at = NOW(),
                 approved_through = NULL, review_reason = $3,
                 instance_locked = instance_locked AND NOT $5
             WHERE id = $1 AND status = $4 AND ($5 OR NOT instance_locked)",
        )
        .bind(id)
        .bind(reviewer_id)
        .bind(reason)
        .bind(&previous_status)
        .bind(tier.is_instance())
        .execute(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        if res.rows_affected() != 1 {
            return Err(AppError::Conflict(
                "Age gate review changed concurrently; retry".to_string(),
            ));
        }
        // Before the next await (#6345): see `invalidate_decision_memos`.
        let invalidation = self.invalidate_review_decision(&review);
        self.event_bus.emit_for_repo(
            "age_gate.reopened",
            id,
            review.repository_id,
            Some(reviewer_id.to_string()),
        );
        invalidation.settle().await;

        let updated = self.get_review_by_id(id).await?;
        Ok((previous_status, updated))
    }

    /// Set a repository's policy as an instance administrator — the only tier
    /// that could before #4238.
    pub async fn update_repo_config(
        &self,
        repo_id: Uuid,
        enabled: bool,
        min_age_days: i32,
        mode: AgeGateMode,
    ) -> Result<()> {
        let next = AgeGatePolicy {
            enabled,
            min_age_days,
            mode,
        };
        self.update_repo_config_as(repo_id, next, ActorTier::Instance, None)
            .await
            .map(|_write| ())
    }

    /// Set a repository's policy as `tier` and report what it replaced and
    /// how the lock moved, so the audit trail can show both (#4238).
    ///
    /// A repository-tier actor may not RELAX a policy an instance admin set
    /// ([`AgeGatePolicy::is_relaxed_by`]); it may still tighten it. The check
    /// runs under the `FOR UPDATE` row lock that already serialises policy
    /// writes, so it cannot race an instance admin's change.
    ///
    /// `lock` is the instance administrator's explicit choice for the policy
    /// lock: `Some(false)` hands the policy back to the repository's admins,
    /// `Some(true)` or `None` locks it (an instance write is an instance
    /// decision unless it says otherwise). A repository-tier write may not
    /// touch the lock at all, so `Some(_)` from that tier is refused, and its
    /// write leaves the lock exactly as it was.
    pub async fn update_repo_config_as(
        &self,
        repo_id: Uuid,
        next: AgeGatePolicy,
        tier: ActorTier,
        lock: Option<bool>,
    ) -> Result<PolicyWrite> {
        if tier == ActorTier::Repository && lock.is_some() {
            return Err(AppError::Authorization(
                "Only an instance administrator can lock an age-gate policy or hand it \
                 back to the repository's administrators."
                    .to_string(),
            ));
        }
        validate_min_age_days(next.min_age_days)?;
        let AgeGatePolicy {
            enabled,
            min_age_days,
            mode,
        } = next;

        let mut tx = self
            .db
            .begin()
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

        type LockedPolicy = (bool, i32, String, bool, bool, Option<String>);
        let row: Option<LockedPolicy> = sqlx::query_as(
            "SELECT age_gate_enabled, age_gate_min_age_days, age_gate_mode, \
                    age_gate_instance_locked, format = 'go', upstream_url \
             FROM repositories WHERE id = $1 FOR UPDATE",
        )
        .bind(repo_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        let (current_enabled, current_min_age_days, current_mode, locked, is_go, upstream) =
            row.ok_or_else(|| AppError::NotFound(format!("Repository {repo_id} not found")))?;
        // The upstream may have changed since the handler authorized the request.
        if enabled
            && is_go
            && !Self::supports_upstream(&RepositoryFormat::Go, mode, upstream.as_deref())
        {
            return Err(AppError::Validation(
                "Go upstream_publish_time requires https://proxy.golang.org".into(),
            ));
        }
        let current = AgeGatePolicy {
            enabled: current_enabled,
            min_age_days: current_min_age_days,
            mode: AgeGateMode::parse(&current_mode)?,
        };
        let now_locked = match tier {
            ActorTier::Instance => lock.unwrap_or(true),
            ActorTier::Repository => locked,
        };
        if locked && tier == ActorTier::Repository && current.is_relaxed_by(next) {
            return Err(AppError::Authorization(
                "This repository's age gate was set by an instance administrator. A \
                 repository administrator can tighten it, but only an instance \
                 administrator can disable it, lower its minimum age, or change its mode."
                    .to_string(),
            ));
        }

        sqlx::query(
            "UPDATE repositories
             SET age_gate_enabled = $2, age_gate_min_age_days = $3,
                 age_gate_mode = $4, updated_at = NOW(),
                 age_gate_instance_locked = $5
             WHERE id = $1",
        )
        .bind(repo_id)
        .bind(enabled)
        .bind(min_age_days)
        .bind(mode.as_str())
        .bind(now_locked)
        .execute(&mut *tx)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        if current.mode != mode {
            sqlx::query(
                "UPDATE age_gate_reviews
                 SET upstream_published_at = NULL, basis_mode = NULL,
                     basis_upstream_fingerprint = NULL
                 WHERE repository_id = $1 AND status = 'pending'",
            )
            .bind(repo_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;
        }

        tx.commit()
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

        invalidate_decision_memos(&self.db, repo_id).settle().await;
        Ok(PolicyWrite {
            previous: current,
            was_locked: locked,
            now_locked,
        })
    }

    /// The newest version a withheld one can be answered with: stored here, not
    /// refused in review, and free of a hold, a rejection or a scan-policy
    /// refusal on its own row.
    pub async fn find_last_known_good(
        &self,
        repository_id: Uuid,
        package_name: &str,
        exclude_version: &str,
    ) -> Result<Option<LastKnownGood>> {
        let candidates = self
            .last_known_good_candidates(repository_id, package_name, exclude_version)
            .await?;
        self.newest_downloadable(repository_id, candidates).await
    }

    /// [`Self::find_last_known_good`] for a repository whose versions may have
    /// several spellings: no stored spelling of the excluded version stands in
    /// for it, and a review of any spelling keeps the same rule as the query's
    /// own (no review, or an approval).
    async fn find_last_known_good_for(
        &self,
        repo: &AgeGateRepoParams,
        package_name: &str,
        exclude_version: &str,
    ) -> Result<Option<LastKnownGood>> {
        if !has_pep440_versions(&repo.format) {
            return self
                .find_last_known_good(repo.id, package_name, exclude_version)
                .await;
        }
        let mut candidates = self
            .last_known_good_candidates(repo.id, package_name, exclude_version)
            .await?;
        if candidates.is_empty() {
            return Ok(None);
        }
        let reviews = self.get_reviews_for_package(repo.id, package_name).await?;
        let excluded = pep440_identity(exclude_version);
        let refused: std::collections::BTreeSet<_> = reviews
            .iter()
            .filter(|(_, review)| review.status != AgeGateReviewStatus::Approved.as_str())
            .map(|(spelling, _)| pep440_identity(spelling))
            .collect();
        candidates.retain(|(version, _)| {
            let identity = pep440_identity(version);
            identity != excluded && !refused.contains(&identity)
        });
        self.newest_downloadable(repo.id, candidates).await
    }

    async fn last_known_good_candidates(
        &self,
        repository_id: Uuid,
        package_name: &str,
        exclude_version: &str,
    ) -> Result<Vec<(String, String)>> {
        let rows = sqlx::query!(
            r#"
            SELECT a.version, a.path
            FROM artifacts a
            LEFT JOIN age_gate_reviews r
              ON r.repository_id = a.repository_id
             AND r.package_name = $2
             AND r.package_version = a.version
            WHERE a.repository_id = $1
              AND a.is_deleted = false
              AND a.version IS NOT NULL
              AND a.version <> $3
              AND LOWER(a.name) = LOWER($2)
              AND (r.status IS NULL OR r.status = 'approved')
            "#,
            repository_id,
            package_name,
            exclude_version
        )
        .fetch_all(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        Ok(rows
            .into_iter()
            .filter_map(|row| Some((row.version?, row.path)))
            .collect())
    }

    /// The review row that decides `version`. For a format with PEP 440 versions
    /// that is any row for an equal spelling (`1.0` and `1.0.0` are one version;
    /// `1.0+cpu` and `1.0.post1` are not), and the most restrictive when several
    /// spellings have a row, so one spelling's approval cannot outvote another's
    /// rejection or pending review.
    async fn get_deciding_review(
        &self,
        repo: &AgeGateRepoParams,
        package_name: &str,
        version: &str,
    ) -> Result<Option<AgeGateReview>> {
        if !has_pep440_versions(&repo.format) {
            return self.get_review(repo.id, package_name, version).await;
        }
        let rows = sqlx::query_as::<_, AgeGateReview>(
            r#"
            SELECT
                id, repository_id, package_name, package_version,
                upstream_published_at, status, requested_at,
                reviewed_by, reviewed_at, approved_through, review_reason,
                request_count, last_requested_at,
                basis_mode, basis_upstream_fingerprint,
                NULL::text as repository_key
            FROM age_gate_reviews
            WHERE repository_id = $1 AND package_name = $2
            "#,
        )
        .bind(repo.id)
        .bind(package_name)
        .fetch_all(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;
        let wanted = pep440_identity(version);
        Ok(rows
            .into_iter()
            .filter(|row| pep440_identity(&row.package_version) == wanted)
            .min_by_key(|row| {
                (
                    review_restrictiveness(&row.status, row.reviewed_by.is_none()),
                    row.package_version != version,
                )
            }))
    }

    /// The newest of `candidates` (version, path) whose stored row may be
    /// downloaded. A substitute is a download like any other, so its row passes
    /// the gate the same file asked for by name passes; one that does not is
    /// skipped for the next older version, with every other row that would
    /// be served as the same download ([`substitute_key`]).
    ///
    /// Any reader can ask for a withheld version, so the work is bounded: one
    /// query reads the holds of every candidate, and an enabled scan policy is
    /// evaluated for the newest [`LKG_SCAN_POLICY_CHECKS`] at most. When it
    /// refuses all of those there is no substitute. `Err` is a gate that could
    /// not decide, never a refusal.
    async fn newest_downloadable(
        &self,
        repository_id: Uuid,
        mut candidates: Vec<(String, String)>,
    ) -> Result<Option<LastKnownGood>> {
        if candidates.is_empty() {
            return Ok(None);
        }
        let paths: Vec<String> = candidates.iter().map(|(_, path)| path.clone()).collect();
        let rows: Vec<CandidateRow> = sqlx::query_as(
            "SELECT a.id, a.path, a.quarantine_status, a.quarantine_until, r.format \
             FROM artifacts a INNER JOIN repositories r ON r.id = a.repository_id \
             WHERE a.repository_id = $1 AND a.path = ANY($2) AND a.is_deleted = false",
        )
        .bind(repository_id)
        .bind(&paths)
        .fetch_all(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;
        let now = Utc::now();
        let mut held = std::collections::HashSet::new();
        let mut ids: std::collections::HashMap<&str, Vec<Uuid>> = Default::default();
        for row in &rows {
            let status = row.quarantine_status.as_deref();
            if quarantine_service::check_download_allowed(status, row.quarantine_until, now)
                .is_err()
            {
                held.insert(row.path.as_str());
            }
            ids.entry(row.path.as_str()).or_default().push(row.id);
        }
        let by_file = rows.first().is_some_and(|row| {
            Self::normalize_format(row.format.clone()) == RepositoryFormat::Pypi
        });
        let refused: std::collections::HashSet<_> = candidates
            .iter()
            .filter(|(_, path)| held.contains(path.as_str()))
            .map(|candidate| substitute_key(candidate, by_file))
            .collect();
        candidates.retain(|candidate| !refused.contains(&substitute_key(candidate, by_file)));
        if !quarantine_service::scan_policy_applies(&self.db, repository_id).await? {
            return Ok(select_newest_approved_artifact(&candidates));
        }
        for _ in 0..LKG_SCAN_POLICY_CHECKS {
            let Some(newest) = select_newest_approved_artifact(&candidates) else {
                break;
            };
            let mut allowed = true;
            for id in ids.get(newest.artifact_path.as_str()).into_iter().flatten() {
                match quarantine_service::enforce_scan_policy_gate(&self.db, *id, repository_id)
                    .await
                {
                    Ok(()) => {}
                    Err(AppError::Conflict(_) | AppError::Authorization(_)) => allowed = false,
                    Err(e) => return Err(e),
                }
            }
            if allowed {
                return Ok(Some(newest));
            }
            let refused = substitute_key(&(newest.version, newest.artifact_path), by_file);
            candidates.retain(|candidate| substitute_key(candidate, by_file) != refused);
        }
        Ok(None)
    }

    pub(crate) async fn get_review(
        &self,
        repository_id: Uuid,
        package_name: &str,
        version: &str,
    ) -> Result<Option<AgeGateReview>> {
        sqlx::query_as::<_, AgeGateReview>(
            r#"
            SELECT
                id, repository_id, package_name, package_version,
                upstream_published_at, status, requested_at,
                reviewed_by, reviewed_at, approved_through, review_reason,
                request_count, last_requested_at,
                basis_mode, basis_upstream_fingerprint,
                NULL::text as repository_key
            FROM age_gate_reviews
            WHERE repository_id = $1 AND package_name = $2 AND package_version = $3
            "#,
        )
        .bind(repository_id)
        .bind(package_name)
        .bind(version)
        .fetch_optional(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))
    }

    /// Upsert a pending review for one version, stamped with the current
    /// policy identity.
    ///
    /// When the existing row's identity differs from the current policy, its
    /// recorded basis answers a different question, so the basis is
    /// OVERWRITTEN (not COALESCEd) and the identity re-stamped. This also
    /// bounds the in-flight-write race: a request resolved under the old
    /// policy that lands after a mode switch re-populates the row *with the
    /// old identity*, which the background sweep then refuses to honor.
    /// A stale automatic approval racing in here is likewise demoted back to
    /// pending rather than left standing.
    async fn request_review(
        &self,
        repo: &AgeGateRepoParams,
        package_name: &str,
        version: &str,
        published_at: Option<DateTime<Utc>>,
        is_new: bool,
        fingerprint: &str,
    ) -> Result<(Uuid, AgeGateReviewStatus)> {
        let (id, status): (Uuid, String) = sqlx::query_as(
            r#"
            INSERT INTO age_gate_reviews (
                repository_id, package_name, package_version,
                upstream_published_at, status, basis_mode, basis_upstream_fingerprint
            )
            VALUES ($1, $2, $3, $4, 'pending', $5, $6)
            ON CONFLICT (repository_id, package_name, package_version)
            DO UPDATE SET
                request_count = age_gate_reviews.request_count + 1,
                last_requested_at = NOW(),
                upstream_published_at = CASE
                    WHEN age_gate_reviews.basis_mode IS DISTINCT FROM EXCLUDED.basis_mode
                      OR age_gate_reviews.basis_upstream_fingerprint IS DISTINCT FROM EXCLUDED.basis_upstream_fingerprint
                    THEN EXCLUDED.upstream_published_at
                    ELSE GREATEST(EXCLUDED.upstream_published_at, age_gate_reviews.upstream_published_at)
                END,
                status = CASE
                    WHEN age_gate_reviews.status = 'rejected' THEN age_gate_reviews.status
                    WHEN age_gate_reviews.basis_mode IS DISTINCT FROM EXCLUDED.basis_mode
                      OR age_gate_reviews.basis_upstream_fingerprint IS DISTINCT FROM EXCLUDED.basis_upstream_fingerprint
                      OR (age_gate_reviews.reviewed_by IS NULL AND age_gate_reviews.status = 'approved')
                    THEN 'pending'
                    ELSE age_gate_reviews.status
                END,
                reviewed_by = CASE
                    WHEN age_gate_reviews.status = 'rejected' THEN age_gate_reviews.reviewed_by
                    WHEN age_gate_reviews.basis_mode IS DISTINCT FROM EXCLUDED.basis_mode
                      OR age_gate_reviews.basis_upstream_fingerprint IS DISTINCT FROM EXCLUDED.basis_upstream_fingerprint
                      OR (age_gate_reviews.reviewed_by IS NULL AND age_gate_reviews.status = 'approved')
                    THEN NULL
                    ELSE age_gate_reviews.reviewed_by
                END,
                -- Only an approval has one, and a new approval sets its own.
                approved_through = CASE
                    WHEN age_gate_reviews.basis_mode IS DISTINCT FROM EXCLUDED.basis_mode
                      OR age_gate_reviews.basis_upstream_fingerprint IS DISTINCT FROM EXCLUDED.basis_upstream_fingerprint
                    THEN NULL
                    ELSE age_gate_reviews.approved_through
                END,
                basis_mode = EXCLUDED.basis_mode,
                basis_upstream_fingerprint = EXCLUDED.basis_upstream_fingerprint
            RETURNING id, status
            "#,
        )
        .bind(repo.id)
        .bind(package_name)
        .bind(version)
        .bind(published_at)
        .bind(repo.age_gate_mode.as_str())
        .bind(fingerprint)
        .fetch_one(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        if is_new {
            self.event_bus
                .emit_for_repo("age_gate.queued", id, repo.id, None);
        }

        // A rejection that lands between the read and this upsert is kept.
        let status = if status == AgeGateReviewStatus::Rejected.as_str() {
            AgeGateReviewStatus::Rejected
        } else {
            AgeGateReviewStatus::Pending
        };
        Ok((id, status))
    }

    /// Record files uploaded after their version's manual approval. The approval
    /// is untouched, so the files it covers keep being served; the later publish
    /// time marks the row as waiting for a decision on the newer file
    /// (`newer_file_waiting_sql!`). `published` pairs with `approvals` by index.
    /// Repeated requests are debounced as in [`Self::request_reviews_batch`].
    async fn record_files_newer_than_approval(
        &self,
        repository_id: Uuid,
        approvals: &[Uuid],
        published: &[DateTime<Utc>],
    ) -> Result<()> {
        let stale_before = Utc::now() - chrono::Duration::seconds(REQUEST_COUNT_DEBOUNCE_SECS);
        let rows: Vec<(Uuid, bool)> = sqlx::query_as(
            "UPDATE age_gate_reviews r
             SET upstream_published_at = GREATEST(r.upstream_published_at, f.published_at),
                 request_count = r.request_count + 1, last_requested_at = NOW()
             FROM (
                 SELECT o.id, o.upstream_published_at AS recorded, n.published_at
                 FROM age_gate_reviews o
                 INNER JOIN UNNEST($1::uuid[], $2::timestamptz[]) AS n(id, published_at)
                    ON n.id = o.id
                 -- One lock order, so two listings cannot wait on each other.
                 ORDER BY o.id
                 FOR UPDATE OF o
             ) f
             WHERE r.id = f.id AND r.status = 'approved' AND r.reviewed_by IS NOT NULL
               AND (r.upstream_published_at IS NULL
                    OR r.upstream_published_at < f.published_at
                    OR r.last_requested_at < $3)
             RETURNING r.id, COALESCE(f.recorded < f.published_at, true)",
        )
        .bind(approvals)
        .bind(published)
        .bind(stale_before)
        .fetch_all(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        for (id, is_newer_file) in rows {
            if is_newer_file {
                self.event_bus
                    .emit_for_repo("age_gate.queued", id, repository_id, None);
            }
        }
        Ok(())
    }

    /// Void a review decision the current policy must not honor (an automatic
    /// approval whose eligibility no longer holds, or a manual approval bound
    /// to a different identity): back to pending under the current basis and
    /// identity. The old decision is not preserved — it answered a different
    /// question — and the version re-enters the review queue.
    async fn reset_review_to_pending(
        &self,
        review_id: Uuid,
        repository_id: Uuid,
        published_at: Option<DateTime<Utc>>,
        mode: AgeGateMode,
        fingerprint: &str,
    ) -> Result<Uuid> {
        sqlx::query(
            r#"
            UPDATE age_gate_reviews
            SET status = 'pending', reviewed_by = NULL, reviewed_at = NULL,
                approved_through = NULL, review_reason = NULL,
                upstream_published_at = CASE
                    WHEN basis_mode IS DISTINCT FROM $3
                      OR basis_upstream_fingerprint IS DISTINCT FROM $4
                    THEN $2
                    ELSE GREATEST($2, upstream_published_at)
                END,
                basis_mode = $3, basis_upstream_fingerprint = $4,
                request_count = request_count + 1, last_requested_at = NOW()
            WHERE id = $1
            "#,
        )
        .bind(review_id)
        .bind(published_at)
        .bind(mode.as_str())
        .bind(fingerprint)
        .execute(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        self.event_bus
            .emit_for_repo("age_gate.queued", review_id, repository_id, None);

        Ok(review_id)
    }

    /// Retire a pending review whose version now meets the threshold on the
    /// current clock. The row is stamped with the identity the eligibility
    /// was computed under; the resulting `approved` status is bookkeeping,
    /// not authority — [`decide_age_gate_check`] recomputes automatic
    /// eligibility from the live basis on every decision.
    async fn auto_approve(
        &self,
        review_id: Uuid,
        repository_id: Uuid,
        mode: AgeGateMode,
        fingerprint: &str,
    ) -> Result<()> {
        let res = sqlx::query(
            r#"
            UPDATE age_gate_reviews
            SET status = 'approved', reviewed_by = NULL, reviewed_at = NOW(),
                approved_through = NULL, review_reason = $2, basis_mode = $3,
                basis_upstream_fingerprint = $4
            WHERE id = $1 AND status = 'pending'
            "#,
        )
        .bind(review_id)
        .bind(AUTO_APPROVE_REASON)
        .bind(mode.as_str())
        .bind(fingerprint)
        .execute(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        if res.rows_affected() == 1 {
            self.event_bus
                .emit_for_repo("age_gate.approved", review_id, repository_id, None);
        }
        Ok(())
    }

    /// Load all existing reviews for a package keyed by version, so a batch
    /// evaluation can classify every version with a single read.
    async fn get_reviews_for_package(
        &self,
        repository_id: Uuid,
        package_name: &str,
    ) -> Result<std::collections::HashMap<String, PackageReviewRow>> {
        use sqlx::Row as _;
        let rows = sqlx::query(
            r#"
            SELECT package_version, status, (reviewed_by IS NULL) AS is_automatic,
                   basis_mode, basis_upstream_fingerprint
            FROM age_gate_reviews
            WHERE repository_id = $1 AND package_name = $2
            "#,
        )
        .bind(repository_id)
        .bind(package_name)
        .fetch_all(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        rows.into_iter()
            .map(|r| {
                let column = |e: sqlx::Error| AppError::Database(e.to_string());
                Ok((
                    r.try_get::<String, _>("package_version").map_err(column)?,
                    PackageReviewRow {
                        status: r.try_get("status").map_err(column)?,
                        is_automatic: r.try_get("is_automatic").map_err(column)?,
                        basis_mode: r.try_get("basis_mode").map_err(column)?,
                        basis_upstream_fingerprint: r
                            .try_get("basis_upstream_fingerprint")
                            .map_err(column)?,
                    },
                ))
            })
            .collect()
    }

    /// Upsert pending review requests for many versions in a single statement.
    ///
    /// The per-version `request_count` / `last_requested_at` bump is *debounced*:
    /// an existing row is only re-bumped when its last request predates the
    /// [`REQUEST_COUNT_DEBOUNCE_SECS`] cutoff. This turns "write on every metadata
    /// fetch" into "write at most once per version per window" — the bulk of the
    /// age-gate write traffic, since popular packages are re-listed constantly —
    /// while still keeping an approximate demand signal for reviewers. Rows whose
    /// bump is debounced away are simply not returned by `RETURNING`.
    ///
    /// A freshly inserted row keeps the default `request_count = 1` (its INSERT is
    /// never gated by the debounce `WHERE`, which only applies to the UPDATE
    /// action); a bumped row is >= 2. So `request_count = 1` among the returned
    /// rows reliably marks brand-new reviews for `age_gate.queued` emission.
    /// The debounce NEVER defers a policy correction: a row whose recorded
    /// identity differs from the current policy, or a stale automatic
    /// approval, is rewritten immediately (basis overwritten, status demoted
    /// back to pending) even inside the debounce window — otherwise a
    /// recently touched row could carry its old basis through a mode switch
    /// or repoint and be auto-approved by the sweep under the new policy.
    async fn request_reviews_batch(
        &self,
        repo: &AgeGateRepoParams,
        package_name: &str,
        versions: &[String],
        published_ats: &[Option<DateTime<Utc>>],
        fingerprint: &str,
    ) -> Result<()> {
        use sqlx::Row as _;
        let stale_before = Utc::now() - chrono::Duration::seconds(REQUEST_COUNT_DEBOUNCE_SECS);
        let rows = sqlx::query(
            r#"
            INSERT INTO age_gate_reviews (
                repository_id, package_name, package_version,
                upstream_published_at, status, basis_mode, basis_upstream_fingerprint
            )
            SELECT $1, $2, v, p, 'pending', $6, $7
            FROM UNNEST($3::text[], $4::timestamptz[]) AS t(v, p)
            ON CONFLICT (repository_id, package_name, package_version)
            DO UPDATE SET
                request_count = age_gate_reviews.request_count + 1,
                last_requested_at = NOW(),
                upstream_published_at = CASE
                    WHEN age_gate_reviews.basis_mode IS DISTINCT FROM EXCLUDED.basis_mode
                      OR age_gate_reviews.basis_upstream_fingerprint IS DISTINCT FROM EXCLUDED.basis_upstream_fingerprint
                    THEN EXCLUDED.upstream_published_at
                    ELSE GREATEST(EXCLUDED.upstream_published_at, age_gate_reviews.upstream_published_at)
                END,
                status = CASE
                    WHEN age_gate_reviews.status = 'rejected' THEN age_gate_reviews.status
                    WHEN age_gate_reviews.basis_mode IS DISTINCT FROM EXCLUDED.basis_mode
                      OR age_gate_reviews.basis_upstream_fingerprint IS DISTINCT FROM EXCLUDED.basis_upstream_fingerprint
                      OR (age_gate_reviews.reviewed_by IS NULL AND age_gate_reviews.status = 'approved')
                    THEN 'pending'
                    ELSE age_gate_reviews.status
                END,
                reviewed_by = CASE
                    WHEN age_gate_reviews.status = 'rejected' THEN age_gate_reviews.reviewed_by
                    WHEN age_gate_reviews.basis_mode IS DISTINCT FROM EXCLUDED.basis_mode
                      OR age_gate_reviews.basis_upstream_fingerprint IS DISTINCT FROM EXCLUDED.basis_upstream_fingerprint
                      OR (age_gate_reviews.reviewed_by IS NULL AND age_gate_reviews.status = 'approved')
                    THEN NULL
                    ELSE age_gate_reviews.reviewed_by
                END,
                -- Only an approval has one, and a new approval sets its own.
                approved_through = CASE
                    WHEN age_gate_reviews.basis_mode IS DISTINCT FROM EXCLUDED.basis_mode
                      OR age_gate_reviews.basis_upstream_fingerprint IS DISTINCT FROM EXCLUDED.basis_upstream_fingerprint
                    THEN NULL
                    ELSE age_gate_reviews.approved_through
                END,
                basis_mode = EXCLUDED.basis_mode,
                basis_upstream_fingerprint = EXCLUDED.basis_upstream_fingerprint
            WHERE age_gate_reviews.last_requested_at < $5
               OR age_gate_reviews.basis_mode IS DISTINCT FROM EXCLUDED.basis_mode
               OR age_gate_reviews.basis_upstream_fingerprint IS DISTINCT FROM EXCLUDED.basis_upstream_fingerprint
               OR (age_gate_reviews.reviewed_by IS NULL AND age_gate_reviews.status = 'approved')
            RETURNING id, (request_count = 1) AS is_new
            "#,
        )
        .bind(repo.id)
        .bind(package_name)
        .bind(versions)
        .bind(published_ats)
        .bind(stale_before)
        .bind(repo.age_gate_mode.as_str())
        .bind(fingerprint)
        .fetch_all(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        for row in rows {
            let column = |e: sqlx::Error| AppError::Database(e.to_string());
            let id: Uuid = row.try_get("id").map_err(column)?;
            let is_new: bool = row.try_get("is_new").map_err(column)?;
            if is_new {
                self.event_bus
                    .emit_for_repo("age_gate.queued", id, repo.id, None);
            }
        }
        Ok(())
    }

    /// Auto-approve every pending review whose version has crossed its
    /// repository's age threshold. The background scheduler reconciles Go
    /// index evidence even when nobody requests the version again. Emit an
    /// approval event per transitioned row and return the number approved.
    ///
    /// The age predicate mirrors [`Self::meets_age_threshold`] exactly: for an
    /// integer threshold `n`, `floor(age_days) >= n` is equivalent to
    /// `age >= n days`, so the served-vs-blocked decision on the read path and
    /// the row's persisted status never disagree once this sweep has run.
    ///
    /// Concurrency-safe across replicas: `WHERE status = 'pending'` plus row
    /// locking means each row is transitioned (and returned) by exactly one
    /// runner, so no duplicate `age_gate.approved` events are emitted.
    /// The sweep only honors a basis whose recorded identity matches the
    /// repository's CURRENT policy (mode + normalized upstream fingerprint).
    /// That closes both stale-row and in-flight-write races: a basis recorded
    /// before a mode switch or repoint — or written by a request that
    /// resolved the old policy and landed after the switch — carries the old
    /// identity and is never swept. Because the fingerprint normalization is
    /// Rust-side, each gated repository's policy is resolved here and the
    /// sweep runs per repository.
    ///
    /// Legacy pre-identity rows (both columns NULL, written before migration
    /// 185) are swept only while the repository still runs
    /// `upstream_publish_time` — the only mode that existed when they were
    /// written — preserving their pre-upgrade behavior without reopening the
    /// race: post-upgrade writes always stamp a full identity, so NULL cannot
    /// be minted anew.
    pub async fn auto_approve_aged_reviews(&self) -> Result<u64> {
        use sqlx::Row as _;
        let column = |e: sqlx::Error| AppError::Database(e.to_string());

        let repos = sqlx::query(
            "SELECT id, age_gate_mode, age_gate_min_age_days, upstream_url, format = 'go' AS is_go
             FROM repositories WHERE age_gate_enabled = true",
        )
        .fetch_all(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        let mut approved: u64 = 0;
        for repo in repos {
            let repo_id: Uuid = repo.try_get("id").map_err(column)?;
            let mode =
                AgeGateMode::parse(&repo.try_get::<String, _>("age_gate_mode").map_err(column)?)?;
            let min_age_days: i32 = repo.try_get("age_gate_min_age_days").map_err(column)?;
            let upstream_url: Option<String> = repo.try_get("upstream_url").map_err(column)?;
            let fingerprint = upstream_fingerprint(upstream_url.as_deref());

            // The public index may have caught up or gone stale since a
            // pending row was recorded. Never sweep its cached time blindly.
            // At zero days even an undated review with no observation qualifies.
            if min_age_days > 0
                && repo.try_get::<bool, _>("is_go").map_err(column)?
                && mode == AgeGateMode::UpstreamPublishTime
            {
                if super::age_gate_go::supports_upstream(upstream_url.as_deref()) {
                    approved += self
                        .resolve_go_index(repo_id, &fingerprint, min_age_days, None)
                        .await?
                        .1;
                }
                continue;
            }

            let rows = sqlx::query(
                r#"
                UPDATE age_gate_reviews
                SET status = 'approved', reviewed_by = NULL, reviewed_at = NOW(),
                    approved_through = NULL, review_reason = $2
                WHERE repository_id = $1
                  AND status = 'pending'
                  AND ($3 = 0
                       OR (upstream_published_at IS NOT NULL
                           AND NOW() - upstream_published_at >= make_interval(days => $3)))
                  AND ((basis_mode = $4 AND basis_upstream_fingerprint = $5)
                       OR (basis_mode IS NULL AND basis_upstream_fingerprint IS NULL
                           AND $4 = 'upstream_publish_time'))
                RETURNING id
                "#,
            )
            .bind(repo_id)
            .bind(AUTO_APPROVE_REASON)
            .bind(min_age_days)
            .bind(mode.as_str())
            .bind(&fingerprint)
            .fetch_all(&self.db)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

            approved += rows.len() as u64;
            for row in rows {
                let id: Uuid = row.try_get("id").map_err(column)?;
                self.event_bus
                    .emit_for_repo("age_gate.approved", id, repo_id, None);
            }
        }
        Ok(approved)
    }
}

/// Collect version keys and publish times from an npm packument for batch evaluation.
pub(crate) fn collect_npm_packument_versions(
    packument: &serde_json::Value,
    publish_times: &std::collections::HashMap<String, DateTime<Utc>>,
) -> Vec<(String, Option<DateTime<Utc>>)> {
    packument
        .get("versions")
        .and_then(|v| v.as_object())
        .map(|o| o.keys().cloned().collect::<Vec<_>>())
        .unwrap_or_default()
        .into_iter()
        .map(|v| (v.clone(), publish_times.get(&v).copied()))
        .collect()
}

/// Remove blocked versions from a packument and reconcile `dist-tags`.
pub(crate) fn apply_npm_packument_blocks(
    packument: &mut serde_json::Value,
    blocked: &std::collections::HashSet<String>,
) -> Vec<String> {
    let version_keys: Vec<String> = packument
        .get("versions")
        .and_then(|v| v.as_object())
        .map(|o| o.keys().cloned().collect())
        .unwrap_or_default();

    let mut allowed: Vec<String> = Vec::new();
    for version in version_keys {
        if blocked.contains(&version) {
            if let Some(versions_obj) = packument
                .get_mut("versions")
                .and_then(|v| v.as_object_mut())
            {
                versions_obj.remove(&version);
            }
            if let Some(time_map) = packument.get_mut("time").and_then(|t| t.as_object_mut()) {
                time_map.remove(&version);
            }
        } else {
            allowed.push(version);
        }
    }

    allowed.sort_by(|a, b| version_compare_desc(a, b));
    reconcile_dist_tags(packument, &allowed);
    allowed
}

/// One anchor span in a PyPI simple-index HTML document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PypiAnchorSpan {
    pub start: usize,
    pub end: usize,
    pub version: Option<String>,
    pub filename: Option<String>,
    pub upload_time: Option<DateTime<Utc>>,
}

/// One distribution file in a PyPI listing, with its own publish time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PypiListedFile {
    pub filename: String,
    pub version: String,
    pub published_at: Option<DateTime<Utc>>,
}

type PypiSimpleIndexParseResult = (Vec<PypiAnchorSpan>, Vec<(String, Option<DateTime<Utc>>)>);

/// What a distribution filename says about the project and version it belongs
/// to, read under the project a client asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PypiDistributionIdentity {
    /// It names this project, with the version it spells if it has one.
    ThisProject { version: Option<String> },
    /// It names another project, or cannot be a single file's name at all.
    OtherProject,
    /// Not a distribution shape, so it names no project to compare.
    Unreadable,
}

/// Archive suffixes of a source distribution. The name and version split at a
/// hyphen that the filename itself does not mark, see below.
const PYPI_SDIST_SUFFIXES: [&str; 6] = [".tar.gz", ".tar.bz2", ".tar.xz", ".tgz", ".zip", ".tar"];

/// Suffixes of the other legacy built distributions.
const PYPI_BUILD_SUFFIXES: [&str; 4] = [".exe", ".msi", ".rpm", ".dmg"];

/// Read a filename under `project` (its PEP 503 form). This is the one reading:
/// every gate keys on the project in the URL and the version from here, while
/// storage resolves the filename, so a filename read differently by any of them
/// would be gated as one package and served as another.
///
/// - `/`, `\` or `%` cannot be in a distribution's name. The route has already
///   decoded once, so these are an encoded path or a double encoding, and the
///   suffix lookup would read the rest as a path.
/// - A wheel or egg marks its name with the first hyphen, since both escape any
///   in the name, and its second field must be a PEP 440 version. Otherwise
///   `requests-evil-1.0-py3-none-any.whl` would read as `requests` version `evil`.
///   A signature is read as the file it signs, and suffixes match in any case.
/// - A Windows, RPM or disk-image build runs to the first hyphen before a digit.
///   With no such hyphen there is no name to read.
/// - An sdist does not mark its name, so `foo-1.0-1.tar.gz` could be `foo` version
///   `1.0-1` or `foo-1.0` version `1`. The last hyphen is the normal split. If that
///   does not give this project, an earlier split gives it only when the rest is a
///   PEP 440 version beginning with a dotted release. So `foo-1.0-1` is `foo`
///   `1.0.post1`, and `foo-1-2` is project `foo-1`. This is stricter than `pip`, which
///   on `foo`'s page reads both as `foo`, so the listing drops what this refuses.
pub(crate) fn pypi_distribution_identity(
    filename: &str,
    project: &str,
) -> PypiDistributionIdentity {
    use crate::formats::pypi::PypiHandler;
    use PypiDistributionIdentity::{OtherProject, ThisProject, Unreadable};

    if filename.contains(['/', '\\', '%']) {
        return OtherProject;
    }
    let names_project = |name: &str| PypiHandler::normalize_name(name) == project;
    // ASCII lowercasing keeps byte offsets, so a suffix found here cuts `file` too.
    let strip = |text: &str, suffix: &str| -> Option<usize> {
        text.to_ascii_lowercase()
            .ends_with(suffix)
            .then(|| text.len() - suffix.len())
    };
    let file = strip(filename, ".asc")
        .or_else(|| strip(filename, ".sig"))
        .map_or(filename, |end| &filename[..end]);
    if let Some(end) = strip(file, ".whl").or_else(|| strip(file, ".egg")) {
        let stem = &file[..end];
        let mut parts = stem.split('-');
        let name = parts.next().unwrap_or(stem);
        let version = parts.next().filter(|v| !v.is_empty());
        if !names_project(name)
            || version.is_some_and(|v| PypiHandler::pep440_sort_key(v).is_none())
        {
            return OtherProject;
        }
        return ThisProject {
            version: version.map(str::to_string),
        };
    }
    if let Some(end) = PYPI_BUILD_SUFFIXES
        .iter()
        .find_map(|suffix| strip(file, suffix))
    {
        let stem = &file[..end];
        let name_end = stem
            .match_indices('-')
            .map(|(at, _)| at)
            .find(|at| stem[at + 1..].starts_with(|c: char| c.is_ascii_digit()));
        return match name_end {
            Some(at) if names_project(&stem[..at]) => ThisProject { version: None },
            Some(_) => OtherProject,
            None => Unreadable,
        };
    }
    let Some(stem) = PYPI_SDIST_SUFFIXES
        .iter()
        .find_map(|suffix| strip(file, suffix))
        .map(|end| &file[..end])
    else {
        return Unreadable;
    };
    let Some((name, version)) = stem.rsplit_once('-') else {
        return if names_project(stem) {
            ThisProject { version: None }
        } else {
            OtherProject
        };
    };
    if names_project(name) {
        return ThisProject {
            version: Some(version.to_string()),
        };
    }
    let earlier_split = stem.match_indices('-').find_map(|(at, _)| {
        let rest = &stem[at + 1..];
        (names_project(&stem[..at])
            && rest.split('-').next().is_some_and(|r| r.contains('.'))
            && PypiHandler::pep440_sort_key(rest).is_some())
        .then(|| rest.to_string())
    });
    match earlier_split {
        Some(version) => ThisProject {
            version: Some(version),
        },
        None => OtherProject,
    }
}

/// Whether a client may ask for `filename` under `project`.
pub(crate) fn pypi_distribution_belongs_to_project(filename: &str, project: &str) -> bool {
    pypi_distribution_identity(filename, project) != PypiDistributionIdentity::OtherProject
}

/// The version `filename` spells under `project`. Another project's file has none
/// here, and a shape with no readable name falls back to the plain parse.
pub(crate) fn pypi_distribution_version(filename: &str, project: &str) -> Option<String> {
    match pypi_distribution_identity(filename, project) {
        PypiDistributionIdentity::ThisProject { version } => version,
        PypiDistributionIdentity::OtherProject => None,
        PypiDistributionIdentity::Unreadable => pypi_filename_version(filename),
    }
}

/// First pass over PyPI simple-index HTML: locate anchors and dedupe versions.
pub(crate) fn parse_pypi_simple_index_anchors(html: &str) -> PypiSimpleIndexParseResult {
    let mut spans: Vec<PypiAnchorSpan> = Vec::new();
    let mut seen: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    let mut versions: Vec<(String, Option<DateTime<Utc>>)> = Vec::new();
    let mut cursor = 0usize;
    while let Some(rel) = html[cursor..].find("<a ") {
        let start = cursor + rel;
        let Some(end_rel) = html[start..].find("</a>") else {
            break;
        };
        let end = start + end_rel + 4;
        let anchor = &html[start..end];
        let version = pypi_anchor_version(anchor);
        let upload_time = pypi_anchor_upload_time(anchor);
        if let Some(ver) = &version {
            // A version is as old as its earliest file, as in the PEP 691 walk.
            let index = *seen.entry(ver.clone()).or_insert_with(|| {
                versions.push((ver.clone(), None));
                versions.len() - 1
            });
            if let Some(uploaded) = upload_time {
                let earliest = &mut versions[index].1;
                if earliest.is_none_or(|existing| uploaded < existing) {
                    *earliest = Some(uploaded);
                }
            }
        }
        spans.push(PypiAnchorSpan {
            start,
            end,
            version,
            filename: extract_href_filename(anchor),
            upload_time,
        });
        cursor = end;
    }
    (spans, versions)
}

/// Find a version in a parsed simple index, matching PEP 440-equal spellings.
/// `Some(time)` when it is listed, where a spelling with no time makes the
/// answer `Some(None)`: the fallback must never be more permissive than an
/// exact hit, the same rule as [`PypiReleaseTimes::version_time`].
pub(crate) fn pypi_listed_version(
    versions: &[(String, Option<DateTime<Utc>>)],
    version: &str,
) -> Option<Option<DateTime<Utc>>> {
    if let Some((_, time)) = versions.iter().find(|(listed, _)| listed == version) {
        return Some(*time);
    }
    let wanted = crate::formats::pypi::PypiHandler::pep440_sort_key(version)?;
    versions
        .iter()
        .filter(|(listed, _)| {
            crate::formats::pypi::PypiHandler::pep440_sort_key(listed).as_ref() == Some(&wanted)
        })
        .map(|(_, time)| *time)
        .reduce(|a, b| a.zip(b).map(|(a, b)| a.max(b)))
}

/// Look up a PyPI version's publish time, matching PEP 440-equal spellings.
///
/// Warehouse keys `releases` by the release's own spelling (`13.0.3`), but a
/// distribution filename may spell the same version differently
/// (`cuda_toolkit-13.0.3.0-...whl`, `setuptools-69.3.tar.gz` under `69.3.0`).
/// An exact-string miss reads as "no publish time", which the gate treats as
/// young and blocks (#2066), so an old release would be withheld forever.
/// Falls back to comparing PEP 440 sort keys; on more than one match the
/// youngest wins, so the fallback is never more permissive than an exact hit.
pub(crate) fn pypi_publish_time(
    publish_times: &std::collections::HashMap<String, DateTime<Utc>>,
    version: &str,
) -> Option<DateTime<Utc>> {
    if let Some(ts) = publish_times.get(version) {
        return Some(*ts);
    }
    let wanted = crate::formats::pypi::PypiHandler::pep440_sort_key(version)?;
    publish_times
        .iter()
        .filter(|(key, _)| {
            crate::formats::pypi::PypiHandler::pep440_sort_key(key).as_ref() == Some(&wanted)
        })
        .map(|(_, ts)| *ts)
        .max()
}

/// When the upstream's JSON document says `filename` was published. A file it
/// names is dated by its own entry. A file it does not name is not dated by its
/// siblings if the release names its files, because this document is cached and
/// the file may be newer than it. Only a release whose entries name no files
/// falls back to the release's time.
pub(crate) fn pypi_file_time(
    times: &PypiReleaseTimes,
    filename: &str,
    version: &str,
) -> Option<DateTime<Utc>> {
    if let Some(uploaded) = times.files.get(filename) {
        return Some(*uploaded);
    }
    let wanted = pep440_identity(version);
    if times.release_names_files(&wanted) {
        return None;
    }
    times.version_time(version, &wanted)
}

/// Second pass: rebuild HTML, dropping anchors of blocked versions and files.
pub(crate) fn rebuild_pypi_simple_index_html(
    html: &str,
    spans: &[PypiAnchorSpan],
    blocked: &std::collections::HashSet<String>,
) -> String {
    rebuild_pypi_simple_index_html_where(html, spans, |span| {
        !span.version.as_ref().is_some_and(|v| blocked.contains(v))
            && !span.filename.as_ref().is_some_and(|f| blocked.contains(f))
    })
}

/// Rebuild HTML keeping only the anchors `keep` accepts.
pub(crate) fn rebuild_pypi_simple_index_html_where(
    html: &str,
    spans: &[PypiAnchorSpan],
    keep: impl Fn(&PypiAnchorSpan) -> bool,
) -> String {
    let mut out = String::with_capacity(html.len());
    let mut cursor = 0usize;
    for span in spans {
        out.push_str(&html[cursor..span.start]);
        if keep(span) {
            out.push_str(&html[span.start..span.end]);
        }
        cursor = span.end;
    }
    out.push_str(&html[cursor..]);
    out
}

/// Pick the newest approved artifact from pre-filtered candidate rows.
pub(crate) fn select_newest_approved_artifact(
    candidates: &[(String, String)],
) -> Option<LastKnownGood> {
    candidates
        .iter()
        .max_by(|a, b| version_compare(&a.0, &b.0).cmp(&0))
        .map(|(version, path)| LastKnownGood {
            version: version.clone(),
            artifact_path: path.clone(),
        })
}

pub(crate) fn extract_href_filename(anchor: &str) -> Option<String> {
    let href_start = anchor.find("href=\"")? + 6;
    let rest = &anchor[href_start..];
    let href_end = rest.find('"')?;
    let href = &rest[..href_end];
    let basename = href.rsplit('/').next()?;
    // PEP 503 simple-index anchors always carry a `#sha256=...` hash fragment
    // (and may carry a query string). Strip both before the basename is handed
    // to `parse_filename`, which otherwise rejects the whole anchor and the
    // age-gate listing filter silently no-ops. Proxy-rewritten hrefs also carry
    // a repo path prefix, but `rsplit('/')` already removes that.
    let filename = basename.split(['#', '?']).next().unwrap_or(basename);
    if filename.is_empty() {
        None
    } else {
        Some(decoded_index_filename(filename))
    }
}

/// A PEP 691 file entry's PEP 700 `upload-time`
pub(crate) fn pypi_json_file_upload_time(file: &serde_json::Value) -> Option<DateTime<Utc>> {
    file.get("upload-time")
        .and_then(|t| t.as_str())
        .and_then(|t| DateTime::parse_from_rfc3339(t).ok())
        .map(|t| t.with_timezone(&Utc))
}

/// A filename as an index spells it. A local version's `+` arrives as `%2B` on some
/// indexes (#5151), in an HTML link or a PEP 691 `filename`.
fn decoded_index_filename(filename: &str) -> String {
    urlencoding::decode(filename)
        .map(|decoded| decoded.into_owned())
        .unwrap_or_else(|_| filename.to_string())
}

/// An anchor's `data-upload-time`, the HTML form of PEP 700 `upload-time`.
pub(crate) fn pypi_anchor_upload_time(anchor: &str) -> Option<DateTime<Utc>> {
    let start_tag = &anchor[..anchor.find('>').unwrap_or(anchor.len())];
    let rest = &start_tag[start_tag.find("data-upload-time=\"")? + 18..];
    let value = &rest[..rest.find('"')?];
    crate::services::upstream_metadata::parse_iso_timestamp(&serde_json::Value::from(value))
}

/// Extract the package version a PyPI simple-index anchor links to, if any.
fn pypi_anchor_version(anchor: &str) -> Option<String> {
    extract_href_filename(anchor)
        .as_deref()
        .and_then(pypi_filename_version)
}

/// Extract the package version encoded in a PyPI distribution filename, if
/// any. Shared by the HTML anchor parser and the PEP 691 JSON `files` walker
/// so both representations classify a filename identically.
pub(crate) fn pypi_filename_version(filename: &str) -> Option<String> {
    crate::formats::pypi::PypiHandler::parse_filename(filename)
        .ok()
        .and_then(|info| info.version)
}

/// Collect deduped `(version, earliest upload-time)` pairs from a PEP 691
/// JSON simple index's `files` array. A version is as old as its earliest
/// file's PEP 700 `upload-time`; files without one contribute `None` (to be
/// filled from a fallback source). Files whose names don't parse to a
/// version are skipped here and kept by [`apply_pypi_simple_json_blocks`],
/// matching the HTML path's treatment of unparseable anchors.
pub(crate) fn collect_pypi_simple_json_versions(
    index: &serde_json::Value,
) -> Vec<(String, Option<DateTime<Utc>>)> {
    let Some(files) = index.get("files").and_then(|f| f.as_array()) else {
        return Vec::new();
    };

    let mut order: Vec<String> = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut times: std::collections::HashMap<String, DateTime<Utc>> =
        std::collections::HashMap::new();

    for file in files {
        let Some(version) = file
            .get("filename")
            .and_then(|f| f.as_str())
            .and_then(pypi_filename_version)
        else {
            continue;
        };
        if let Some(ts) = pypi_json_file_upload_time(file) {
            times
                .entry(version.clone())
                .and_modify(|earliest| {
                    if ts < *earliest {
                        *earliest = ts;
                    }
                })
                .or_insert(ts);
        }
        if seen.insert(version.clone()) {
            order.push(version);
        }
    }

    order
        .into_iter()
        .map(|version| {
            let ts = times.get(&version).copied();
            (version, ts)
        })
        .collect()
}

/// Collect the distribution files of a PEP 691 JSON simple index, each with its
/// own PEP 700 `upload-time`. Files whose names don't parse to a version are
/// skipped here and kept by [`apply_pypi_simple_json_blocks`], matching the HTML
/// path's treatment of unparseable anchors.
pub(crate) fn collect_pypi_simple_json_files(
    index: &serde_json::Value,
    project: &str,
) -> Vec<PypiListedFile> {
    let files = index.get("files").and_then(|f| f.as_array());
    files
        .into_iter()
        .flatten()
        .filter_map(|file| {
            let filename = decoded_index_filename(file.get("filename")?.as_str()?);
            Some(PypiListedFile {
                version: pypi_distribution_version(&filename, project)?,
                filename,
                published_at: pypi_json_file_upload_time(file),
            })
        })
        .collect()
}

/// Remove what is blocked from a PEP 691 JSON simple index: the `files` entries
/// of blocked files and versions, and the PEP 700 `versions` entries of blocked
/// versions. Files that don't parse
/// to a version are kept, matching [`rebuild_pypi_simple_index_html`]'s
/// treatment of unparseable anchors.
pub(crate) fn apply_pypi_simple_json_blocks(
    index: &mut serde_json::Value,
    blocked: &std::collections::HashSet<String>,
) {
    if let Some(files) = index.get_mut("files").and_then(|f| f.as_array_mut()) {
        files.retain(|file| {
            let Some(filename) = file.get("filename").and_then(|f| f.as_str()) else {
                return true;
            };
            let filename = decoded_index_filename(filename);
            !blocked.contains(&filename)
                && pypi_filename_version(&filename).is_none_or(|v| !blocked.contains(&v))
        });
    }
    if let Some(versions) = index.get_mut("versions").and_then(|v| v.as_array_mut()) {
        versions.retain(|v| v.as_str().map(|s| !blocked.contains(s)).unwrap_or(true));
    }
}

/// Map a repository format to the bounded Prometheus label owned by the
/// age-gate capability registry. Unsupported formats collapse to `"other"`
/// rather than widening the label set.
///
/// `pub(crate)` so handlers that run their own listing filter — the Cargo
/// sparse index (#3480), which parses NDJSON this service does not model —
/// emit the same label from the same registry rather than hardcoding one.
pub(crate) fn format_label(format: &RepositoryFormat) -> &'static str {
    crate::formats::age_gate_spec(format)
        .map(|spec| spec.label)
        .unwrap_or("other")
}

/// Drop any `dist-tags` entry whose target version is no longer present in the
/// filtered packument, then re-point `latest` if the gate removed its target.
///
/// `latest` is the publisher's choice, so a surviving `latest` is kept even when
/// a higher prerelease also survived: re-pointing it to the newest version would
/// hand `npm install pkg` a nightly. When the gate removed it, the replacement is
/// the newest allowed release at or below the old `latest`, then the newest
/// allowed release, then the newest allowed version of any kind. A blocked
/// prerelease `latest` is therefore replaced by a release whenever one
/// survives.
///
/// `allowed` is the set of versions that survived age-gate filtering and must be
/// sorted newest-first. When `allowed` is empty every tag is removed, leaving an
/// empty (but consistent) `dist-tags` object.
fn reconcile_dist_tags(packument: &mut serde_json::Value, allowed: &[String]) {
    let allowed_set: std::collections::HashSet<&str> = allowed.iter().map(String::as_str).collect();
    let Some(dist_tags) = packument
        .get_mut("dist-tags")
        .and_then(|d| d.as_object_mut())
    else {
        return;
    };
    let previous_latest = dist_tags
        .get("latest")
        .and_then(|v| v.as_str())
        .map(str::to_owned);
    dist_tags.retain(|_tag, target| target.as_str().is_some_and(|v| allowed_set.contains(v)));
    if dist_tags.contains_key("latest") {
        return;
    }

    let is_release = |v: &&String| split_version_prerelease(v).1.is_none();
    let replacement = allowed
        .iter()
        .filter(is_release)
        .find(|v| {
            previous_latest
                .as_deref()
                .is_none_or(|latest| version_compare(v, latest) <= 0)
        })
        .or_else(|| allowed.iter().find(is_release))
        .or_else(|| allowed.first());
    if let Some(latest) = replacement {
        dist_tags.insert(
            "latest".to_string(),
            serde_json::Value::String(latest.clone()),
        );
    }
}

fn version_compare_desc(a: &str, b: &str) -> std::cmp::Ordering {
    match version_compare(a, b).cmp(&0) {
        std::cmp::Ordering::Equal => std::cmp::Ordering::Equal,
        std::cmp::Ordering::Less => std::cmp::Ordering::Greater,
        std::cmp::Ordering::Greater => std::cmp::Ordering::Less,
    }
}

fn version_compare(a: &str, b: &str) -> i32 {
    let (main_a, pre_a) = split_version_prerelease(a);
    let (main_b, pre_b) = split_version_prerelease(b);

    let main_cmp = compare_dot_segments(main_a, main_b, compare_natural_segment);
    if main_cmp != 0 {
        return main_cmp;
    }

    match (pre_a, pre_b) {
        (None, None) => 0,
        (None, Some(_)) => 1,
        (Some(_), None) => -1,
        (Some(pa), Some(pb)) => compare_dot_segments(pa, pb, compare_semver_prerelease_identifier),
    }
}

fn split_version_prerelease(version: &str) -> (&str, Option<&str>) {
    version
        .split_once('-')
        .map_or((version, None), |(main, pre)| (main, Some(pre)))
}

/// Compare two dot-separated version segment lists (the numeric core such as
/// `1.2.3`, or a prerelease tail such as `alpha.1`), one segment at a time with
/// `compare_segment`. Missing trailing segments default to `0`. Returns -1, 0,
/// or 1.
///
/// `compare_segment` must be a total order, or so is not the result: `sort_by`
/// panics on a comparator with a cycle once the slice is long enough.
fn compare_dot_segments(a: &str, b: &str, compare_segment: fn(&str, &str) -> Ordering) -> i32 {
    let seg_a: Vec<&str> = a.split('.').collect();
    let seg_b: Vec<&str> = b.split('.').collect();

    for i in 0..seg_a.len().max(seg_b.len()) {
        let sa = seg_a.get(i).unwrap_or(&"0");
        let sb = seg_b.get(i).unwrap_or(&"0");

        match compare_segment(sa, sb) {
            Ordering::Less => return -1,
            Ordering::Greater => return 1,
            Ordering::Equal => {}
        }
    }
    0
}

#[cfg(ak_test_shard = "services-1")]
#[cfg(test)]
mod tests {
    use super::*;

    // -- #4238: the instance-admin lock ------------------------------------------

    #[test]
    fn actor_tier_follows_the_instance_admin_bit() {
        assert_eq!(ActorTier::of(true), ActorTier::Instance);
        assert_eq!(ActorTier::of(false), ActorTier::Repository);
    }

    #[test]
    fn only_an_instance_admin_may_relax_an_instance_locked_review() {
        assert!(require_may_relax_review(ActorTier::Instance, true).is_ok());
        assert!(require_may_relax_review(ActorTier::Instance, false).is_ok());
        assert!(require_may_relax_review(ActorTier::Repository, false).is_ok());
        assert!(matches!(
            require_may_relax_review(ActorTier::Repository, true),
            Err(AppError::Authorization(_))
        ));
    }

    // -- the laws proved in formal/ArtifactKeeper/AgeGate, on the real functions --

    /// `AgeGate/PolicyRelaxation.lean`, `allowed_run_never_relaxes`: however
    /// many individually allowed changes are applied to an enabled gate, it
    /// stays enabled, in the same mode, with a minimum age that never drops.
    mod policy_relaxation_props {
        use super::super::{AgeGateMode, AgeGatePolicy};
        use proptest::prelude::*;

        fn any_policy() -> impl Strategy<Value = AgeGatePolicy> {
            (any::<bool>(), 0i32..60, any::<bool>()).prop_map(
                |(enabled, min_age_days, first_seen)| AgeGatePolicy {
                    enabled,
                    min_age_days,
                    mode: if first_seen {
                        AgeGateMode::FirstSeen
                    } else {
                        AgeGateMode::UpstreamPublishTime
                    },
                },
            )
        }

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(4000))]

            #[test]
            fn a_run_of_allowed_changes_never_relaxes_an_enabled_gate(
                start in any_policy(),
                proposals in proptest::collection::vec(any_policy(), 0..10),
            ) {
                let start = AgeGatePolicy { enabled: true, ..start };
                let mut current = start;
                for next in proposals {
                    if !current.is_relaxed_by(next) {
                        current = next;
                    }
                }
                prop_assert!(current.enabled);
                prop_assert_eq!(current.mode, start.mode);
                prop_assert!(current.min_age_days >= start.min_age_days);
            }
        }
    }

    /// `AgeGate/CheckDecision.lean`, `serves_iff`: over every review row and
    /// both sides of the threshold, a version is served exactly when it is
    /// not rejected and either meets the threshold or carries a manual
    /// approval the current policy still honours.
    #[test]
    fn a_version_is_served_exactly_when_the_model_says_so() {
        use ReviewIdentityMatch::{Differs, Legacy, Matches};
        let serves = |action: AgeGateCheckAction| {
            matches!(
                action,
                AgeGateCheckAction::Allow
                    | AgeGateCheckAction::AllowAndAutoApprovePending
                    | AgeGateCheckAction::AllowAlreadyApproved
            )
        };
        let mut rows: Vec<Option<ReviewPolicyView>> = vec![None];
        for status in ["pending", "approved", "rejected", "some_future_status"] {
            for is_automatic in [false, true] {
                for identity in [Matches, Differs, Legacy] {
                    rows.push(Some(view(status, is_automatic, identity)));
                }
            }
        }
        for row in &rows {
            for meets in [false, true] {
                let rejected = row.as_ref().is_some_and(|r| r.status == "rejected");
                let honoured_manual_approval = row.as_ref().is_some_and(|r| {
                    r.status == "approved" && !r.is_automatic && r.identity != Differs
                });
                let expected = !rejected && (meets || honoured_manual_approval);
                assert_eq!(
                    serves(decide_age_gate_check(row.as_ref(), meets)),
                    expected,
                    "row {row:?}, meets_threshold {meets}"
                );
            }
        }
    }

    #[test]
    fn a_policy_is_relaxed_by_disabling_lowering_or_switching_mode() {
        let set = AgeGatePolicy {
            enabled: true,
            min_age_days: 30,
            mode: AgeGateMode::FirstSeen,
        };
        let with = |f: fn(&mut AgeGatePolicy)| {
            let mut p = set;
            f(&mut p);
            p
        };
        assert!(set.is_relaxed_by(with(|p| p.enabled = false)));
        assert!(set.is_relaxed_by(with(|p| p.min_age_days = 29)));
        assert!(set.is_relaxed_by(with(|p| p.mode = AgeGateMode::UpstreamPublishTime)));
        assert!(
            !set.is_relaxed_by(set),
            "an identical write is not a relaxation"
        );
        assert!(!set.is_relaxed_by(with(|p| p.min_age_days = 60)));

        // A disabled gate cannot be weakened further, whatever the new values.
        let off = AgeGatePolicy {
            enabled: false,
            ..set
        };
        assert!(!off.is_relaxed_by(with(|p| p.min_age_days = 0)));
        assert!(!off.is_relaxed_by(off));
    }
    use chrono::{Duration, TimeZone};

    async fn try_db_pool() -> Option<sqlx::PgPool> {
        crate::testing::try_pool_with(3).await
    }

    fn lazy_pool() -> sqlx::PgPool {
        sqlx::PgPool::connect_lazy("postgres://fake:fake@localhost/fake")
            .expect("connect_lazy should not contact the database")
    }

    async fn create_age_gate_repo(
        pool: &sqlx::PgPool,
        format: RepositoryFormat,
        min_age_days: i32,
    ) -> (Uuid, String) {
        create_age_gate_repo_with(
            pool,
            format,
            min_age_days,
            AgeGateMode::default(),
            TEST_UPSTREAM,
        )
        .await
    }

    async fn create_age_gate_repo_with(
        pool: &sqlx::PgPool,
        format: RepositoryFormat,
        min_age_days: i32,
        mode: AgeGateMode,
        upstream_url: &str,
    ) -> (Uuid, String) {
        let id = Uuid::new_v4();
        let key = format!("age-gate-lib-{}-{}", format_label(&format), id);
        let format_sql = match format {
            RepositoryFormat::Npm => "npm",
            RepositoryFormat::Go => "go",
            RepositoryFormat::Pypi => "pypi",
            _ => "generic",
        };
        sqlx::query(
            "INSERT INTO repositories (
                id, key, name, storage_path, repo_type, format, upstream_url,
                age_gate_enabled, age_gate_min_age_days, age_gate_mode
             )
             VALUES ($1, $2, $2, $3, 'remote', $4::repository_format, $5, true, $6, $7)",
        )
        .bind(id)
        .bind(&key)
        .bind(format!("/tmp/age-gate-lib/{id}"))
        .bind(format_sql)
        .bind(upstream_url)
        .bind(min_age_days)
        .bind(mode.as_str())
        .execute(pool)
        .await
        .expect("create age-gate repo");
        (id, key)
    }

    async fn create_reviewer(pool: &sqlx::PgPool) -> Uuid {
        let id = Uuid::new_v4();
        let username = format!("age-gate-reviewer-{id}");
        sqlx::query(
            "INSERT INTO users (id, username, email, password_hash, auth_provider, is_admin, is_active)
             VALUES ($1, $2, $3, 'unused', 'local', true, true)",
        )
        .bind(id)
        .bind(&username)
        .bind(format!("{username}@test.local"))
        .execute(pool)
        .await
        .expect("create reviewer");
        id
    }

    async fn insert_review_row(
        pool: &sqlx::PgPool,
        repository_id: Uuid,
        package_name: &str,
        version: &str,
        status: &str,
        published_at: Option<DateTime<Utc>>,
    ) -> Uuid {
        sqlx::query_scalar(
            "INSERT INTO age_gate_reviews (
                repository_id, package_name, package_version, upstream_published_at, status
             )
             VALUES ($1, $2, $3, $4, $5)
             RETURNING id",
        )
        .bind(repository_id)
        .bind(package_name)
        .bind(version)
        .bind(published_at)
        .bind(status)
        .fetch_one(pool)
        .await
        .expect("insert review row")
    }

    /// Insert a review row with an explicit basis identity and reviewer
    /// (None = automatic), for the F2 state-transition tests.
    #[allow(clippy::too_many_arguments)]
    async fn insert_review_row_with_identity(
        pool: &sqlx::PgPool,
        repository_id: Uuid,
        package_name: &str,
        version: &str,
        status: &str,
        published_at: Option<DateTime<Utc>>,
        reviewed_by: Option<Uuid>,
        basis_mode: Option<&str>,
        basis_fingerprint: Option<&str>,
    ) -> Uuid {
        sqlx::query_scalar(
            "INSERT INTO age_gate_reviews (
                repository_id, package_name, package_version, upstream_published_at,
                status, reviewed_by, basis_mode, basis_upstream_fingerprint
             )
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
             RETURNING id",
        )
        .bind(repository_id)
        .bind(package_name)
        .bind(version)
        .bind(published_at)
        .bind(status)
        .bind(reviewed_by)
        .bind(basis_mode)
        .bind(basis_fingerprint)
        .fetch_one(pool)
        .await
        .expect("insert review row with identity")
    }

    async fn insert_artifact(
        pool: &sqlx::PgPool,
        repository_id: Uuid,
        package_name: &str,
        version: &str,
        path: &str,
    ) {
        sqlx::query(
            "INSERT INTO artifacts (
                repository_id, path, name, version, size_bytes, checksum_sha256,
                content_type, storage_key, is_deleted
             )
             VALUES ($1, $2, $3, $4, 128, $5, 'application/octet-stream', $2, false)",
        )
        .bind(repository_id)
        .bind(path)
        .bind(package_name)
        .bind(version)
        .bind("a".repeat(64))
        .execute(pool)
        .await
        .expect("insert artifact");
    }

    const TEST_UPSTREAM: &str = "https://upstream.example.test";

    /// #4467: state recorded under the pre-#4467 (userinfo-bearing)
    /// fingerprint moves to the current one with its earliest first-seen time
    /// and its review decision, so neither the upgrade nor a later credential
    /// rotation restarts a clock or voids an approval. A repoint to another
    /// host still gets a fresh identity.
    #[tokio::test]
    async fn rekey_keeps_first_seen_and_reviews_across_credential_rotation_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_id, _key, dir) = tdh::create_repo(&pool, "remote", "npm").await;
        let old_url = "https://svc:old-4467@registry.example.test/npm";
        sqlx::query("UPDATE repositories SET upstream_url = $2 WHERE id = $1")
            .bind(repo_id)
            .bind(old_url)
            .execute(&pool)
            .await
            .unwrap();
        let legacy = legacy_upstream_fingerprint(Some(old_url)).expect("credentialed url");
        let current = upstream_fingerprint(Some(old_url));
        // 1.0.0 seen 30 days ago under the legacy key, and again just now
        // under the new key (a request served after the upgrade): the
        // earliest time must win.
        for (fp, age) in [(&legacy, 30), (&current, 0)] {
            sqlx::query(
                "INSERT INTO age_gate_version_observations \
                 (repository_id, upstream_fingerprint, package_name, package_version, first_seen_at) \
                 VALUES ($1, $2, 'pkg', '1.0.0', NOW() - make_interval(days => $3))",
            )
            .bind(repo_id)
            .bind(fp)
            .bind(age)
            .execute(&pool)
            .await
            .unwrap();
        }
        sqlx::query(
            "INSERT INTO age_gate_reviews (repository_id, package_name, package_version, status, \
             basis_mode, basis_upstream_fingerprint) \
             VALUES ($1, 'pkg', '2.0.0', 'approved', 'first_seen', $2)",
        )
        .bind(repo_id)
        .bind(&legacy)
        .execute(&pool)
        .await
        .unwrap();

        rekey_all_legacy_fingerprints(&pool).await.expect("rekey");
        // Idempotent.
        assert_eq!(
            rekey_legacy_fingerprint(&pool, repo_id, Some(old_url))
                .await
                .unwrap(),
            0
        );

        // The credential rotation keeps the (now current) identity.
        let rotated = "https://svc:new-4467@registry.example.test/npm";
        assert_eq!(upstream_fingerprint(Some(rotated)), current);
        let observations: Vec<(String, i32)> = sqlx::query_as(
            "SELECT upstream_fingerprint, \
             EXTRACT(DAY FROM NOW() - first_seen_at)::int \
             FROM age_gate_version_observations WHERE repository_id = $1",
        )
        .bind(repo_id)
        .fetch_all(&pool)
        .await
        .unwrap();
        let basis: Option<String> = sqlx::query_scalar(
            "SELECT basis_upstream_fingerprint FROM age_gate_reviews WHERE repository_id = $1",
        )
        .bind(repo_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        tdh::cleanup_member_repo(&pool, repo_id, &dir).await;

        assert_eq!(observations, vec![(current.clone(), 30)]);
        assert_eq!(basis.as_deref(), Some(current.as_str()));
        assert_eq!(
            review_identity_match(
                Some("first_seen"),
                basis.as_deref(),
                AgeGateMode::FirstSeen,
                &upstream_fingerprint(Some(rotated)),
            ),
            ReviewIdentityMatch::Matches
        );
        // A repoint to another host is a different identity.
        assert_ne!(
            upstream_fingerprint(Some("https://svc:new-4467@other.example.test/npm")),
            current
        );
    }

    fn npm_params(id: Uuid, key: String, min_age_days: i32) -> AgeGateRepoParams {
        params_with_mode(
            id,
            key,
            RepositoryFormat::Npm,
            min_age_days,
            AgeGateMode::UpstreamPublishTime,
        )
    }

    fn pypi_params(id: Uuid, key: String, min_age_days: i32) -> AgeGateRepoParams {
        params_with_mode(
            id,
            key,
            RepositoryFormat::Pypi,
            min_age_days,
            AgeGateMode::UpstreamPublishTime,
        )
    }

    fn params_with_mode(
        id: Uuid,
        key: String,
        format: RepositoryFormat,
        min_age_days: i32,
        mode: AgeGateMode,
    ) -> AgeGateRepoParams {
        AgeGateRepoParams::from_parts(
            id,
            key,
            RepositoryType::Remote,
            format,
            true,
            min_age_days,
            mode,
            Some(TEST_UPSTREAM.to_string()),
        )
    }

    #[test]
    fn package_age_days_at_threshold() {
        let published = Utc.with_ymd_and_hms(2024, 1, 1, 0, 0, 0).unwrap();
        let now = published + Duration::days(7);
        assert_eq!(AgeGateService::package_age_days(published, now), 7);
        assert!(AgeGateService::meets_age_threshold(Some(published), 7, now));
        assert!(!AgeGateService::meets_age_threshold(
            Some(published),
            8,
            now
        ));
    }

    #[test]
    fn missing_timestamp_does_not_meet_threshold() {
        let now = Utc::now();
        assert!(!AgeGateService::meets_age_threshold(None, 7, now));
    }

    /// #5151: no age is required at 0, so an unknown one cannot fall short.
    #[test]
    fn zero_days_is_met_without_a_timestamp_5151() {
        let now = Utc::now();
        assert!(AgeGateService::meets_age_threshold(None, 0, now));
        assert!(AgeGateService::meets_age_threshold(Some(now), 0, now));
        assert!(!AgeGateService::meets_age_threshold(None, 1, now));
    }

    /// #5151: a listing makes the same decision as a download at 0 days, and
    /// a rejection is still honoured there.
    #[test]
    fn listing_at_zero_days_withholds_only_a_rejection_5151() {
        let now = Utc::now();
        let versions = vec![("1.0.0".to_string(), None), ("2.0.0".to_string(), None)];
        let existing = std::collections::HashMap::from([(
            "2.0.0".to_string(),
            PackageReviewRow {
                status: AgeGateReviewStatus::Rejected.as_str().to_string(),
                is_automatic: false,
                basis_mode: None,
                basis_upstream_fingerprint: None,
            },
        )]);
        let out = classify_versions_for_metadata_listing(
            &versions,
            &existing,
            0,
            AgeGateMode::UpstreamPublishTime,
            "fp",
            now,
        );
        assert_eq!(
            out.blocked,
            std::collections::HashSet::from(["2.0.0".to_string()])
        );
        assert!(out.request_versions.is_empty());
    }

    /// #5151: an anchor's upload time is the version's, as old as its earliest
    /// file, and a percent-encoded local version parses to its real spelling.
    #[test]
    fn simple_index_anchors_carry_their_upload_time_5151() {
        let html = "<a href=\"/f/a-1.0.0-py3-none-any.whl\" \
                    data-upload-time=\"2023-10-06T00:25:26Z\">x</a>\
                    <a href=\"/f/a-1.0.0.tar.gz\" \
                    data-upload-time=\"2022-01-02T03:04:05Z\">x</a>\
                    <a href=\"/f/a-2.0.0%2Bcpu-py3-none-any.whl#sha256=ab\">x</a>\
                    <a href=\"/f/a-3.0.0-py3-none-any.whl\" \
                    data-upload-time=\"not a date\">x</a>";
        let (spans, versions) = parse_pypi_simple_index_anchors(html);
        assert_eq!(spans.len(), 4);
        let expected = "2022-01-02T03:04:05Z".parse::<DateTime<Utc>>().unwrap();
        assert_eq!(
            versions,
            vec![
                ("1.0.0".to_string(), Some(expected)),
                ("2.0.0+cpu".to_string(), None),
                ("3.0.0".to_string(), None),
            ]
        );
    }

    /// Eight times the input takes about eight times as long when `run` is linear and
    /// 64 times when it is quadratic, on any machine. `run` returns the time it measured,
    /// and the best of three runs each discounts a busy host.
    fn assert_scales_linearly(size: usize, mut run: impl FnMut(usize) -> std::time::Duration) {
        let mut best = |n: usize| (0..3).map(|_| run(n)).min().expect("three runs");
        let small = best(size);
        let large = best(size * 8);
        eprintln!("{size} took {small:?}, {} took {large:?}", size * 8);
        assert!(
            large <= small * 24 + std::time::Duration::from_millis(50),
            "{size} took {small:?}, {} took {large:?}",
            size * 8
        );
    }

    /// A listing runs unauthenticated on the async worker, so resolving review
    /// spellings has to stay linear in a large project.
    #[test]
    fn spreading_reviews_is_linear_in_a_large_project() {
        // A project's versions, listed at 8 files each.
        assert_scales_linearly(3_000, |files| {
            let row = || PackageReviewRow {
                status: AgeGateReviewStatus::Approved.as_str().to_string(),
                is_automatic: false,
                basis_mode: None,
                basis_upstream_fingerprint: None,
            };
            let mut reviews: std::collections::HashMap<String, PackageReviewRow> =
                (0..files / 8).map(|i| (format!("1.{i}"), row())).collect();
            let versions: Vec<(String, Option<DateTime<Utc>>)> = (0..files)
                .map(|i| (format!("1.{}.0", i / 8), None))
                .collect();
            let started = std::time::Instant::now();
            spread_reviews_over_pep440_spellings(&mut reviews, &versions);
            let elapsed = started.elapsed();
            assert!(reviews.contains_key(&format!("1.{}.0", files / 8 - 1)));
            elapsed
        });
    }

    /// Dating a listing is linear in its files. An upstream with no times misses
    /// on every file, so the release lookup must not parse every release each time.
    #[test]
    fn dating_files_is_linear_when_the_upstream_has_no_times() {
        for named in [true, false] {
            assert_scales_linearly(250, |count| {
                let releases: serde_json::Map<String, serde_json::Value> = (0..count)
                    .map(|i| {
                        let file = if named {
                            serde_json::json!({ "filename": format!("a-1.{i}.tar.gz") })
                        } else {
                            serde_json::json!({ "upload_time_iso_8601": "2020-01-01T00:00:00Z" })
                        };
                        (format!("1.{i}"), serde_json::json!([file]))
                    })
                    .collect();
                let times = crate::services::upstream_metadata::parse_pypi_release_times(
                    &serde_json::json!({ "releases": releases }),
                );
                let started = std::time::Instant::now();
                for i in 0..count * 3 {
                    let version = format!("1.{}.0", i % count);
                    let file = format!("a-{version}-py3-none-any.whl");
                    std::hint::black_box(pypi_file_time(&times, &file, &version));
                }
                started.elapsed()
            });
        }
    }

    /// A local version's `+` arrives as `%2B` on some indexes. The link's file still
    /// finds its own time, which is keyed on the real filename.
    #[test]
    fn a_percent_encoded_html_link_keeps_its_own_time() {
        let old = Utc.with_ymd_and_hms(2020, 1, 1, 0, 0, 0).unwrap();
        let new = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
        let wheel = "torch-2.0+cpu-cp311-cp311-win_amd64.whl";
        let times = PypiReleaseTimes {
            versions: std::collections::HashMap::from([("2.0+cpu".to_string(), old)]),
            files: std::collections::HashMap::from([
                ("torch-2.0+cpu.tar.gz".to_string(), old),
                (wheel.to_string(), new),
            ]),
            releases_naming_files: std::collections::HashSet::from(["2.0+cpu".to_string()]),
            ..PypiReleaseTimes::default()
        }
        .indexed();
        let html = r#"<a href="../torch-2.0%2Bcpu-cp311-cp311-win_amd64.whl#sha256=a">x</a>"#;
        let (spans, _) = parse_pypi_simple_index_anchors(html);
        let filename = spans[0].filename.as_deref().expect("a filename");
        assert_eq!(filename, wheel);
        let version = pypi_distribution_version(filename, "torch").expect("a version");
        assert_eq!(version, "2.0+cpu");
        assert_eq!(pypi_file_time(&times, filename, &version), Some(new));
        let blocked = std::collections::HashSet::from([filename.to_string()]);
        assert!(!rebuild_pypi_simple_index_html(html, &spans, &blocked).contains("torch"));
    }

    /// The same spelling in a PEP 691 document is judged as the same file.
    #[test]
    fn a_percent_encoded_json_filename_is_judged() {
        let new = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
        let index = serde_json::json!({ "files": [{
            "filename": "torch-2.0%2Bcpu-cp311-cp311-win_amd64.whl",
            "upload-time": "2026-01-01T00:00:00Z",
        }]});
        let files = collect_pypi_simple_json_files(&index, "torch");
        assert_eq!(files.len(), 1, "the file is judged");
        assert_eq!(files[0].version, "2.0+cpu");
        assert_eq!(files[0].published_at, Some(new));
        let blocked = std::collections::HashSet::from([files[0].filename.clone()]);
        let mut filtered = index.clone();
        apply_pypi_simple_json_blocks(&mut filtered, &blocked);
        assert_eq!(filtered["files"], serde_json::json!([]));
    }

    /// #5150: what counts as "not hosted" in a packument, and what does not.
    #[test]
    fn npm_packument_evidence_separates_a_miss_from_no_answer_5150() {
        use UpstreamVersionEvidence::{Listed, NotHosted, Unknown};
        let at = "2024-06-01T12:00:00.000Z".parse::<DateTime<Utc>>().unwrap();
        let check = |doc: serde_json::Value| {
            npm_packument_version_evidence(doc.to_string().as_bytes(), "1.0.0")
        };
        assert_eq!(
            check(serde_json::json!({
                "versions": {"1.0.0": {}}, "time": {"1.0.0": "2024-06-01T12:00:00.000Z"}
            })),
            Listed(Some(at))
        );
        assert_eq!(
            check(serde_json::json!({"versions": {"1.0.0": {}}})),
            Listed(None)
        );
        assert_eq!(
            check(serde_json::json!({"time": {"1.0.0": "2024-06-01T12:00:00.000Z"}})),
            Listed(Some(at))
        );
        assert_eq!(
            check(serde_json::json!({"versions": {"2.0.0": {}}})),
            NotHosted
        );
        // Fully unpublished: npm keeps `time` and drops `versions`.
        assert_eq!(
            check(serde_json::json!({"time": {"unpublished": {"time": "x"}}})),
            NotHosted
        );
        assert_eq!(check(serde_json::json!({"error": "not_found"})), Unknown);
        assert_eq!(check(serde_json::json!(["1.0.0"])), Unknown);
        assert_eq!(npm_packument_version_evidence(b"<html>", "1.0.0"), Unknown);
    }

    /// PEP 440-equal spellings match, and any spelling without a time leaves
    /// the answer undated, so the fallback never admits more than an exact hit.
    #[test]
    fn pypi_listed_version_matches_spellings_conservatively_5151() {
        let old = "2020-01-01T00:00:00Z".parse::<DateTime<Utc>>().unwrap();
        let new = "2024-01-01T00:00:00Z".parse::<DateTime<Utc>>().unwrap();
        let versions = vec![
            ("1.0".to_string(), Some(old)),
            ("2.0".to_string(), Some(old)),
            ("2.0.0".to_string(), Some(new)),
            ("3.0".to_string(), Some(old)),
            ("3.0.0".to_string(), None),
        ];
        assert_eq!(pypi_listed_version(&versions, "1.0"), Some(Some(old)));
        assert_eq!(pypi_listed_version(&versions, "1.0.0"), Some(Some(old)));
        assert_eq!(pypi_listed_version(&versions, "2.0.0.0"), Some(Some(new)));
        assert_eq!(pypi_listed_version(&versions, "3.0.0.0"), Some(None));
        assert_eq!(pypi_listed_version(&versions, "9.0"), None);
    }

    /// #5151: the sweep mirrors the threshold at 0 too, so a row with no time
    /// does not sit pending in the queue after the read path would allow it.
    #[tokio::test]
    async fn sweep_releases_an_undated_pending_row_only_at_zero_days_5151() {
        let Some(pool) = try_db_pool().await else {
            return;
        };
        let svc = AgeGateService::new(pool.clone(), Arc::new(EventBus::new(4)));
        let (zero, _) = create_age_gate_repo(&pool, RepositoryFormat::Npm, 0).await;
        let (seven, _) = create_age_gate_repo(&pool, RepositoryFormat::Npm, 7).await;
        let (go, _) = create_age_gate_repo_with(
            &pool,
            RepositoryFormat::Go,
            0,
            AgeGateMode::UpstreamPublishTime,
            "https://proxy.golang.org",
        )
        .await;
        let go_row =
            insert_review_row(&pool, go, "example.org/pkg", "v1.0.0", "pending", None).await;
        let zero_row = insert_review_row(&pool, zero, "pkg", "1.0.0", "pending", None).await;
        let seven_row = insert_review_row(&pool, seven, "pkg", "1.0.0", "pending", None).await;

        svc.auto_approve_aged_reviews().await.expect("sweep");
        let status = |id: Uuid| {
            let pool = pool.clone();
            async move {
                sqlx::query_scalar::<_, String>("SELECT status FROM age_gate_reviews WHERE id = $1")
                    .bind(id)
                    .fetch_one(&pool)
                    .await
                    .expect("row")
            }
        };
        let zero_status = status(zero_row).await;
        let seven_status = status(seven_row).await;
        assert_eq!(status(go_row).await, "approved");
        for repo in [zero, seven, go] {
            let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
                .bind(repo)
                .execute(&pool)
                .await;
        }

        assert_eq!(zero_status, "approved");
        assert_eq!(seven_status, "pending");
    }

    #[tokio::test]
    async fn service_constructs_and_exposes_metadata_cache() {
        let svc = AgeGateService::new(lazy_pool(), Arc::new(EventBus::new(4)));
        let packument = serde_json::json!({
            "time": { "1.0.0": "2024-01-01T00:00:00.000Z" }
        });

        let _cache = svc.metadata_cache();
        let parsed = UpstreamMetadataCache::parse_npm_publish_times(&packument);
        assert_eq!(parsed.len(), 1);
    }

    #[tokio::test]
    async fn disabled_or_unsupported_filters_return_without_db_access() {
        let svc = AgeGateService::new(lazy_pool(), Arc::new(EventBus::new(4)));
        let disabled = AgeGateRepoParams::from_parts(
            Uuid::new_v4(),
            "npm-disabled",
            RepositoryType::Remote,
            RepositoryFormat::Npm,
            false,
            7,
            AgeGateMode::UpstreamPublishTime,
            Some(TEST_UPSTREAM.to_string()),
        );

        assert_eq!(
            svc.check(&disabled, "pkg", "1.0.0", None).await.unwrap(),
            AgeGateDecision::Allow
        );

        let mut packument = serde_json::json!({
            "versions": { "1.0.0": {} },
            "time": { "1.0.0": "2024-01-01T00:00:00.000Z" }
        });
        svc.filter_npm_packument(&disabled, "pkg", &mut packument)
            .await
            .unwrap();
        assert!(packument["versions"].get("1.0.0").is_some());
    }

    /// #7393: a rejection that lands between `check`'s read and the upsert
    /// is kept by the upsert, and the block reports it as rejected.
    #[tokio::test]
    async fn request_review_reports_a_rejection_it_keeps_7393() {
        let Some(pool) = try_db_pool().await else {
            return;
        };
        let svc = AgeGateService::new(pool.clone(), Arc::new(EventBus::new(4)));
        let (repo_id, repo_key) = create_age_gate_repo(&pool, RepositoryFormat::Npm, 7).await;
        let params = npm_params(repo_id, repo_key, 7);
        let fingerprint = upstream_fingerprint(params.upstream_url.as_deref());
        let young = Some(Utc::now() - Duration::days(1));

        let (fresh, fresh_status) = svc
            .request_review(&params, "pkg", "1.0.0", young, true, &fingerprint)
            .await
            .expect("request");
        let rejected = insert_review_row(&pool, repo_id, "pkg", "2.0.0", "rejected", young).await;
        let (kept, kept_status) = svc
            .request_review(&params, "pkg", "2.0.0", young, false, &fingerprint)
            .await
            .expect("request over a rejection");
        let row_status: String =
            sqlx::query_scalar("SELECT status FROM age_gate_reviews WHERE id = $1")
                .bind(kept)
                .fetch_one(&pool)
                .await
                .expect("row");
        let _ = sqlx::query("DELETE FROM age_gate_reviews WHERE repository_id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await;

        assert_ne!(fresh, uuid::Uuid::nil());
        assert_eq!(fresh_status, AgeGateReviewStatus::Pending);
        assert_eq!(kept, rejected);
        assert_eq!(row_status, "rejected");
        assert_eq!(kept_status, AgeGateReviewStatus::Rejected);
    }

    /// The substitute for a withheld version is the newest stored version its own
    /// row allows: a rejected or held one is passed over for the next older one,
    /// and a hold that has ended is no hold.
    #[tokio::test]
    async fn last_known_good_passes_over_rows_that_may_not_be_downloaded() {
        let Some(pool) = try_db_pool().await else {
            return;
        };
        let svc = AgeGateService::new(pool.clone(), Arc::new(EventBus::new(4)));
        let past = Utc::now() - Duration::hours(1);
        let future = Utc::now() + Duration::hours(1);
        let mut found = Vec::new();
        for format in [RepositoryFormat::Npm, RepositoryFormat::Pypi] {
            let (repo_id, _) = create_age_gate_repo(&pool, format, 7).await;
            for version in ["1.0.0", "1.1.0"] {
                // Files of one name are one download on PyPI, so each has its own.
                let path = format!("pkg/{version}/pkg-{version}.tar.gz");
                insert_artifact(&pool, repo_id, "pkg", version, &path).await;
            }
            for (status, until, expected) in [
                (None, None, Some("1.1.0")),
                (Some("released"), None, Some("1.1.0")),
                (Some("quarantined"), Some(past), Some("1.1.0")),
                (Some("quarantined"), Some(future), Some("1.0.0")),
                (Some("quarantined"), None, Some("1.0.0")),
                (Some("rejected"), None, Some("1.0.0")),
            ] {
                sqlx::query(
                    "UPDATE artifacts SET quarantine_status = $1, quarantine_until = $2 \
                     WHERE repository_id = $3 AND version = '1.1.0'",
                )
                .bind(status)
                .bind(until)
                .bind(repo_id)
                .execute(&pool)
                .await
                .expect("set the row's hold");
                let lkg = svc
                    .find_last_known_good(repo_id, "pkg", "2.0.0")
                    .await
                    .expect("select");
                found.push((status, until, expected, lkg.map(|l| l.version)));
            }
            sqlx::query(
                "UPDATE artifacts SET quarantine_status = 'rejected' WHERE repository_id = $1",
            )
            .bind(repo_id)
            .execute(&pool)
            .await
            .expect("reject every row");
            let none = svc
                .find_last_known_good(repo_id, "pkg", "2.0.0")
                .await
                .expect("select");
            found.push((
                Some("every row rejected"),
                None,
                None,
                none.map(|l| l.version),
            ));
            for sql in [
                "DELETE FROM artifacts WHERE repository_id = $1",
                "DELETE FROM repositories WHERE id = $1",
            ] {
                let _ = sqlx::query(sql).bind(repo_id).execute(&pool).await;
            }
        }
        for (status, until, expected, got) in found {
            assert_eq!(got.as_deref(), expected, "{status:?} until {until:?}");
        }
    }

    /// A refused download stays refused when another row would be served as the same
    /// one: any row of the version on npm, a row of the same file name on PyPI. The
    /// other files of a PyPI version stay available.
    #[tokio::test]
    async fn last_known_good_passes_over_every_row_of_a_refused_download() {
        let Some(pool) = try_db_pool().await else {
            return;
        };
        let svc = AgeGateService::new(pool.clone(), Arc::new(EventBus::new(4)));
        let mut found = Vec::new();
        for (format, second, expected) in [
            (RepositoryFormat::Npm, "Pkg/1.1.0/Pkg-1.1.0.tgz", "1.0.0"),
            (RepositoryFormat::Npm, "pkg/1.1.0/other.tgz", "1.0.0"),
            (RepositoryFormat::Pypi, "simple/pkg/pkg-1.1.0.tgz", "1.0.0"),
            (RepositoryFormat::Pypi, "pkg/1.1.0/pkg-1.1.0.whl", "1.1.0"),
        ] {
            let (repo_id, _) = create_age_gate_repo(&pool, format, 7).await;
            for (version, path) in [
                ("1.0.0", "pkg/1.0.0/pkg-1.0.0.tgz"),
                ("1.1.0", "pkg/1.1.0/pkg-1.1.0.tgz"),
                ("1.1.0", second),
            ] {
                insert_artifact(&pool, repo_id, "pkg", version, path).await;
            }
            for (status, expected) in [(None, "1.1.0"), (Some("rejected"), expected)] {
                sqlx::query(
                    "UPDATE artifacts SET quarantine_status = $1 \
                     WHERE repository_id = $2 AND path = 'pkg/1.1.0/pkg-1.1.0.tgz'",
                )
                .bind(status)
                .bind(repo_id)
                .execute(&pool)
                .await
                .expect("set the row's status");
                let lkg = svc
                    .find_last_known_good(repo_id, "pkg", "2.0.0")
                    .await
                    .expect("select");
                found.push((second, status, expected, lkg.map(|l| l.version)));
            }
            for sql in [
                "DELETE FROM artifacts WHERE repository_id = $1",
                "DELETE FROM repositories WHERE id = $1",
            ] {
                let _ = sqlx::query(sql).bind(repo_id).execute(&pool).await;
            }
        }
        for (second, status, expected, got) in found {
            assert_eq!(got.as_deref(), Some(expected), "{second} {status:?}");
        }
    }

    /// An enabled scan policy decides too, for a bounded number of versions: the
    /// newest allowed one within the bound is the substitute, and with every
    /// version inside it refused there is none, though an older one would pass.
    #[tokio::test]
    async fn last_known_good_checks_the_scan_policy_within_a_bound() {
        let Some(pool) = try_db_pool().await else {
            return;
        };
        let svc = AgeGateService::new(pool.clone(), Arc::new(EventBus::new(4)));
        let (repo_id, _) = create_age_gate_repo(&pool, RepositoryFormat::Npm, 7).await;
        sqlx::query(
            "INSERT INTO scan_policies (name, repository_id, max_severity, block_unscanned, \
             block_on_fail, is_enabled) VALUES ($1, $2, 'critical', true, false, true)",
        )
        .bind(format!("lkg-bound-{repo_id}"))
        .bind(repo_id)
        .execute(&pool)
        .await
        .expect("block unscanned rows");
        insert_artifact(&pool, repo_id, "pkg", "1.0.0", "pkg/1.0.0/f").await;
        sqlx::query(
            "INSERT INTO scan_results (artifact_id, repository_id, scan_type, status, \
             completed_at) SELECT id, repository_id, 'dependency', 'completed', NOW() \
             FROM artifacts WHERE repository_id = $1",
        )
        .bind(repo_id)
        .execute(&pool)
        .await
        .expect("scan the oldest row");

        let mut found = Vec::new();
        let mut unscanned = 0;
        for wanted in [LKG_SCAN_POLICY_CHECKS - 1, LKG_SCAN_POLICY_CHECKS] {
            while unscanned < wanted {
                unscanned += 1;
                let version = format!("1.{unscanned}.0");
                insert_artifact(&pool, repo_id, "pkg", &version, &format!("pkg/{version}/f")).await;
            }
            let lkg = svc
                .find_last_known_good(repo_id, "pkg", "2.0.0")
                .await
                .expect("select");
            found.push(lkg.map(|l| l.version));
        }
        for sql in [
            "DELETE FROM scan_results WHERE repository_id = $1",
            "DELETE FROM scan_policies WHERE repository_id = $1",
            "DELETE FROM artifacts WHERE repository_id = $1",
            "DELETE FROM repositories WHERE id = $1",
        ] {
            let _ = sqlx::query(sql).bind(repo_id).execute(&pool).await;
        }
        assert_eq!(found, [Some("1.0.0".to_string()), None]);
    }

    #[tokio::test]
    async fn db_check_review_crud_lkg_and_config_paths() {
        let Some(pool) = try_db_pool().await else {
            return;
        };
        let bus = Arc::new(EventBus::new(64));
        let svc = AgeGateService::new(pool.clone(), bus);
        let (repo_id, repo_key) = create_age_gate_repo(&pool, RepositoryFormat::Npm, 7).await;
        let params = npm_params(repo_id, repo_key.clone(), 7);
        let reviewer = create_reviewer(&pool).await;

        insert_artifact(&pool, repo_id, "pkg", "1.0.0", "pkg/-/pkg-1.0.0.tgz").await;

        let young = Utc::now() - Duration::days(1);
        let decision = svc
            .check(&params, "pkg", "2.0.0", Some(young))
            .await
            .expect("young version should create pending review");
        let pending_id = match decision {
            AgeGateDecision::Block {
                review_id,
                status,
                last_known_good,
            } => {
                assert_eq!(status, AgeGateReviewStatus::Pending);
                let lkg = last_known_good.expect("old cached artifact is last-known-good");
                assert_eq!(lkg.version, "1.0.0");
                assert_eq!(lkg.artifact_path, "pkg/-/pkg-1.0.0.tgz");
                review_id
            }
            AgeGateDecision::Allow => panic!("young version should be blocked"),
        };

        let pending = svc
            .get_review_by_id(pending_id)
            .await
            .expect("pending review");
        assert_eq!(pending.repository_key.as_deref(), Some(repo_key.as_str()));
        let (items, total) = svc
            .list_reviews(Some(&repo_key), Some(&["pending".to_string()]), 0, 10)
            .await
            .expect("list reviews");
        assert!(total >= 1);
        assert!(items.iter().any(|r| r.id == pending_id));

        let approved = svc
            .approve(pending_id, reviewer, Some("unit test approval"))
            .await
            .expect("approve pending review");
        assert_eq!(approved.status, "approved");
        assert_eq!(
            approved.review_reason.as_deref(),
            Some("unit test approval")
        );
        assert!(matches!(
            svc.check(&params, "pkg", "2.0.0", Some(young))
                .await
                .expect("approved review allows"),
            AgeGateDecision::Allow
        ));

        let reject_id =
            insert_review_row(&pool, repo_id, "pkg", "3.0.0", "pending", Some(young)).await;
        let rejected = svc
            .reject(reject_id, reviewer, Some("unit test rejection"))
            .await
            .expect("reject pending review");
        assert_eq!(rejected.status, "rejected");
        assert!(matches!(
            svc.check(
                &params,
                "pkg",
                "3.0.0",
                Some(Utc::now() - Duration::days(30))
            )
            .await
            .expect("rejected review stays blocked"),
            AgeGateDecision::Block {
                status: AgeGateReviewStatus::Rejected,
                ..
            }
        ));

        insert_review_row(
            &pool,
            repo_id,
            "pkg",
            "4.0.0",
            "pending",
            Some(Utc::now() - Duration::days(30)),
        )
        .await;
        assert!(matches!(
            svc.check(
                &params,
                "pkg",
                "4.0.0",
                Some(Utc::now() - Duration::days(30))
            )
            .await
            .expect("old pending auto-approves"),
            AgeGateDecision::Allow
        ));

        svc.update_repo_config(repo_id, false, 14, AgeGateMode::UpstreamPublishTime)
            .await
            .expect("update repo config");
        let min_age_days: i32 =
            sqlx::query_scalar("SELECT age_gate_min_age_days FROM repositories WHERE id = $1")
                .bind(repo_id)
                .fetch_one(&pool)
                .await
                .expect("config row");
        assert_eq!(min_age_days, 14);

        assert!(svc.get_review_by_id(Uuid::new_v4()).await.is_err());
    }

    #[tokio::test]
    async fn db_reopen_and_redecide_flips_enforcement() {
        let Some(pool) = try_db_pool().await else {
            return;
        };
        let bus = Arc::new(EventBus::new(64));
        let svc = AgeGateService::new(pool.clone(), bus);
        let (repo_id, repo_key) = create_age_gate_repo(&pool, RepositoryFormat::Npm, 7).await;
        let params = npm_params(repo_id, repo_key, 7);
        let reviewer = create_reviewer(&pool).await;

        // A young version is blocked and creates a pending review.
        let young = Utc::now() - Duration::days(1);
        let review_id = match svc.check(&params, "reopen-pkg", "1.0.0", Some(young)).await {
            Ok(AgeGateDecision::Block { review_id, .. }) => review_id,
            other => panic!("young version should block, got {other:?}"),
        };

        // Admin approves -> pulls are now allowed.
        let approved = svc
            .approve(review_id, reviewer, Some("looked fine"))
            .await
            .expect("approve pending");
        assert_eq!(approved.status, "approved");
        assert!(matches!(
            svc.check(&params, "reopen-pkg", "1.0.0", Some(young)).await,
            Ok(AgeGateDecision::Allow)
        ));

        // Re-approving an already-approved review is a refused no-op.
        assert!(svc.approve(review_id, reviewer, None).await.is_err());

        // Reopen the terminal review -> back to pending, and the young version is
        // re-blocked on the very next pull.
        let (prev, reopened) = svc
            .reopen(review_id, reviewer, Some("turned out bad"))
            .await
            .expect("reopen approved review");
        assert_eq!(prev, "approved");
        assert_eq!(reopened.status, "pending");
        assert!(matches!(
            svc.check(&params, "reopen-pkg", "1.0.0", Some(young)).await,
            Ok(AgeGateDecision::Block { .. })
        ));

        // Reject the reopened review -> hard block regardless of age.
        let rejected = svc
            .reject(review_id, reviewer, Some("confirmed bad"))
            .await
            .expect("reject reopened review");
        assert_eq!(rejected.status, "rejected");
        assert!(matches!(
            svc.check(
                &params,
                "reopen-pkg",
                "1.0.0",
                Some(Utc::now() - Duration::days(90))
            )
            .await,
            Ok(AgeGateDecision::Block { .. })
        ));

        // Directly re-approve the rejected review (no reopen step) -> unblocked.
        let reapproved = svc
            .approve(review_id, reviewer, Some("now fine"))
            .await
            .expect("re-approve rejected review");
        assert_eq!(reapproved.status, "approved");
        assert!(matches!(
            svc.check(&params, "reopen-pkg", "1.0.0", Some(young)).await,
            Ok(AgeGateDecision::Allow)
        ));

        // Direct re-decide the other way: reject an approved review -> re-blocked.
        let reblocked = svc
            .reject(review_id, reviewer, Some("re-block"))
            .await
            .expect("reject approved review");
        assert_eq!(reblocked.status, "rejected");
        assert!(matches!(
            svc.check(&params, "reopen-pkg", "1.0.0", Some(young)).await,
            Ok(AgeGateDecision::Block { .. })
        ));

        // Reopening an already-pending review is a refused no-op.
        let pending_id = insert_review_row(
            &pool,
            repo_id,
            "reopen-pkg",
            "2.0.0",
            "pending",
            Some(young),
        )
        .await;
        assert!(svc.reopen(pending_id, reviewer, None).await.is_err());
    }

    #[tokio::test]
    async fn db_metadata_filters_batch_reviews_and_sweep() {
        let Some(pool) = try_db_pool().await else {
            return;
        };
        let bus = Arc::new(EventBus::new(64));
        let svc = AgeGateService::new(pool.clone(), bus);
        let (npm_id, npm_key) = create_age_gate_repo(&pool, RepositoryFormat::Npm, 7).await;
        let (pypi_id, pypi_key) = create_age_gate_repo(&pool, RepositoryFormat::Pypi, 7).await;
        let npm = npm_params(npm_id, npm_key, 7);
        let pypi = pypi_params(pypi_id, pypi_key, 7);

        let young = (Utc::now() - Duration::days(1)).to_rfc3339();
        let old = (Utc::now() - Duration::days(30)).to_rfc3339();
        let mut packument = serde_json::json!({
            "dist-tags": { "latest": "2.0.0" },
            "versions": {
                "1.0.0": { "name": "batch-pkg", "version": "1.0.0" },
                "2.0.0": { "name": "batch-pkg", "version": "2.0.0" }
            },
            "time": {
                "1.0.0": old,
                "2.0.0": young
            }
        });
        svc.filter_npm_packument(&npm, "batch-pkg", &mut packument)
            .await
            .expect("filter npm packument");
        assert!(packument["versions"].get("1.0.0").is_some());
        assert!(packument["versions"].get("2.0.0").is_none());
        assert_eq!(packument["dist-tags"]["latest"], serde_json::json!("1.0.0"));

        let request_count: i32 = sqlx::query_scalar(
            "SELECT request_count FROM age_gate_reviews
             WHERE repository_id = $1 AND package_name = 'batch-pkg' AND package_version = '2.0.0'",
        )
        .bind(npm_id)
        .fetch_one(&pool)
        .await
        .expect("batch review row");
        assert_eq!(request_count, 1);

        let old_ts = Utc::now() - Duration::days(30);
        let young_ts = Utc::now() - Duration::days(1);
        let times = std::collections::HashMap::from([
            ("1.0.0".to_string(), old_ts),
            ("9.9.9".to_string(), young_ts),
        ]);
        let html = r#"<html><body>
<a href="/packages/demo-1.0.0.tar.gz#sha256=old">demo-1.0.0.tar.gz</a>
<a href="/packages/demo-9.9.9-py3-none-any.whl#sha256=young">demo-9.9.9-py3-none-any.whl</a>
</body></html>"#;
        let filtered = svc
            .filter_pypi_simple_index(&pypi, "demo", &times, html)
            .await
            .expect("filter pypi simple index");
        assert!(filtered.contains("demo-1.0.0.tar.gz"));
        assert!(!filtered.contains("demo-9.9.9"));

        insert_review_row(&pool, pypi_id, "sweep", "1.0.0", "pending", Some(old_ts)).await;
        insert_review_row(&pool, pypi_id, "sweep", "2.0.0", "pending", Some(young_ts)).await;
        svc.auto_approve_aged_reviews()
            .await
            .expect("sweep aged reviews");
        // Assert on row state, not the returned count: the sweep is global,
        // so a concurrently running test's sweep may legitimately get to the
        // aged row first.
        let status: String = sqlx::query_scalar(
            "SELECT status FROM age_gate_reviews
             WHERE repository_id = $1 AND package_name = 'sweep' AND package_version = '1.0.0'",
        )
        .bind(pypi_id)
        .fetch_one(&pool)
        .await
        .expect("aged sweep row");
        assert_eq!(status, "approved");
        let status: String = sqlx::query_scalar(
            "SELECT status FROM age_gate_reviews
             WHERE repository_id = $1 AND package_name = 'sweep' AND package_version = '2.0.0'",
        )
        .bind(pypi_id)
        .fetch_one(&pool)
        .await
        .expect("young sweep row");
        assert_eq!(status, "pending");
    }

    #[test]
    fn version_compare_orders_semverish() {
        assert!(version_compare("2.0.0", "1.0.0") > 0);
        assert!(version_compare("1.0.0", "2.0.0") < 0);
        assert_eq!(version_compare("1.0.0", "1.0.0"), 0);
    }

    #[test]
    fn format_label_maps_to_bounded_set() {
        assert_eq!(format_label(&RepositoryFormat::Npm), "npm");
        assert_eq!(format_label(&RepositoryFormat::Pypi), "pypi");
        assert_eq!(format_label(&RepositoryFormat::Go), "go");
        assert_eq!(format_label(&RepositoryFormat::Vscode), "vscode");
        assert_eq!(format_label(&RepositoryFormat::Yarn), "npm");
        assert_eq!(format_label(&RepositoryFormat::Poetry), "pypi");
        assert_eq!(format_label(&RepositoryFormat::Jupyter), "pypi");
        assert_eq!(format_label(&RepositoryFormat::Maven), "maven");
        assert_eq!(format_label(&RepositoryFormat::Gradle), "maven");
        // Anything outside the gate's supported formats collapses to "other"
        // so the metric label set stays bounded.
        assert_eq!(format_label(&RepositoryFormat::Generic), "other");
    }

    #[test]
    fn extract_href_filename_parses_anchor() {
        let html = r#"<a href="/packages/requests/2.31.0/requests-2.31.0.tar.gz">link</a>"#;
        assert_eq!(
            extract_href_filename(html),
            Some("requests-2.31.0.tar.gz".to_string())
        );
    }

    #[test]
    fn extract_href_filename_strips_sha256_fragment() {
        // Real PEP 503 anchors always carry a `#sha256=...` hash fragment; the
        // proxy also rewrites the href to a repo-relative path. Both must reduce
        // to the bare filename, otherwise `parse_filename` rejects every anchor
        // and the simple-index age-gate filter silently passes everything.
        let html = r#"<a href="/pypi/pypi-proxy/simple/click/click-8.4.2-py3-none-any.whl#sha256=deadbeef">click-8.4.2-py3-none-any.whl</a>"#;
        assert_eq!(
            extract_href_filename(html),
            Some("click-8.4.2-py3-none-any.whl".to_string())
        );
        assert_eq!(pypi_anchor_version(html), Some("8.4.2".to_string()));
    }

    #[test]
    fn extract_href_filename_strips_query_string() {
        let html = r#"<a href="../requests-2.31.0.tar.gz?foo=bar">link</a>"#;
        assert_eq!(
            extract_href_filename(html),
            Some("requests-2.31.0.tar.gz".to_string())
        );
    }

    #[test]
    fn reconcile_dist_tags_repoints_latest_to_newest_allowed() {
        // `latest` pointed at 3.0.0, which was blocked/removed.
        let mut packument = serde_json::json!({
            "dist-tags": { "latest": "3.0.0" },
            "versions": { "1.0.0": {}, "2.0.0": {} },
        });
        reconcile_dist_tags(&mut packument, &["2.0.0".to_string(), "1.0.0".to_string()]);
        assert_eq!(packument["dist-tags"]["latest"], serde_json::json!("2.0.0"));
    }

    #[test]
    fn reconcile_dist_tags_keeps_surviving_latest_over_newer_prerelease() {
        // typescript: `latest` is a release, nightlies above it are allowed too.
        // `npm install typescript` must keep resolving to the release.
        let mut packument = serde_json::json!({
            "dist-tags": { "latest": "7.0.2", "next": "7.1.0-dev.20260926.1" },
            "versions": { "7.0.2": {}, "7.1.0-dev.20260926.1": {} },
        });
        reconcile_dist_tags(
            &mut packument,
            &["7.1.0-dev.20260926.1".to_string(), "7.0.2".to_string()],
        );
        let tags = packument["dist-tags"].as_object().unwrap();
        assert_eq!(tags.get("latest"), Some(&serde_json::json!("7.0.2")));
        assert_eq!(
            tags.get("next"),
            Some(&serde_json::json!("7.1.0-dev.20260926.1"))
        );
    }

    #[test]
    fn reconcile_dist_tags_repoints_blocked_latest_to_a_release_not_a_prerelease() {
        // `latest` was blocked; the newest survivor is a prerelease and a release
        // line above the old `latest` survives as well. Neither is a fit for
        // `latest`: the replacement is the newest release at or below it.
        let mut packument = serde_json::json!({
            "dist-tags": { "latest": "7.0.2" },
            "versions": { "8.0.0": {}, "7.1.0-dev.1": {}, "7.0.1": {}, "7.0.0": {} },
        });
        reconcile_dist_tags(
            &mut packument,
            &[
                "8.0.0".to_string(),
                "7.1.0-dev.1".to_string(),
                "7.0.1".to_string(),
                "7.0.0".to_string(),
            ],
        );
        assert_eq!(packument["dist-tags"]["latest"], serde_json::json!("7.0.1"));
    }

    #[test]
    fn reconcile_dist_tags_takes_a_newer_release_when_none_at_or_below_latest_survives() {
        let mut packument = serde_json::json!({
            "dist-tags": { "latest": "1.0.0" },
            "versions": { "3.0.0-rc.1": {}, "3.0.0": {}, "2.0.0": {} },
        });
        reconcile_dist_tags(
            &mut packument,
            &[
                "3.0.0".to_string(),
                "3.0.0-rc.1".to_string(),
                "2.0.0".to_string(),
            ],
        );
        assert_eq!(packument["dist-tags"]["latest"], serde_json::json!("3.0.0"));
    }

    #[test]
    fn reconcile_dist_tags_replaces_a_blocked_prerelease_latest_with_a_release() {
        // A publisher may tag a prerelease as `latest`. When the gate blocks
        // it, the replacement is the newest release below it, not an older
        // prerelease of the same line.
        let mut packument = serde_json::json!({
            "dist-tags": { "latest": "3.0.0-beta.5" },
            "versions": { "3.0.0-beta.4": {}, "2.9.0": {} },
        });
        reconcile_dist_tags(
            &mut packument,
            &["3.0.0-beta.4".to_string(), "2.9.0".to_string()],
        );
        assert_eq!(packument["dist-tags"]["latest"], serde_json::json!("2.9.0"));
    }

    #[test]
    fn reconcile_dist_tags_falls_back_to_a_prerelease_when_no_release_survives() {
        let mut packument = serde_json::json!({
            "dist-tags": { "latest": "1.0.0" },
            "versions": { "1.0.0-rc.2": {}, "1.0.0-rc.1": {} },
        });
        reconcile_dist_tags(
            &mut packument,
            &["1.0.0-rc.2".to_string(), "1.0.0-rc.1".to_string()],
        );
        assert_eq!(
            packument["dist-tags"]["latest"],
            serde_json::json!("1.0.0-rc.2")
        );
    }

    #[test]
    fn reconcile_dist_tags_removes_dangling_non_latest_tag() {
        // A prerelease `beta` tag points at a blocked version; it must be dropped so
        // `npm install pkg@beta` does not resolve to a missing manifest.
        let mut packument = serde_json::json!({
            "dist-tags": { "latest": "1.0.0", "beta": "2.0.0-beta.1" },
            "versions": { "1.0.0": {} },
        });
        reconcile_dist_tags(&mut packument, &["1.0.0".to_string()]);
        let tags = packument["dist-tags"].as_object().unwrap();
        assert_eq!(tags.get("latest"), Some(&serde_json::json!("1.0.0")));
        assert!(!tags.contains_key("beta"));
    }

    #[test]
    fn reconcile_dist_tags_empties_when_all_versions_blocked() {
        // Every version was blocked: dist-tags must end up empty rather than dangling.
        let mut packument = serde_json::json!({
            "dist-tags": { "latest": "1.0.0", "next": "1.1.0" },
            "versions": {},
        });
        reconcile_dist_tags(&mut packument, &[]);
        assert!(packument["dist-tags"].as_object().unwrap().is_empty());
    }

    fn view(status: &str, is_automatic: bool, identity: ReviewIdentityMatch) -> ReviewPolicyView {
        ReviewPolicyView {
            status: status.to_string(),
            is_automatic,
            identity,
        }
    }

    #[test]
    fn decide_age_gate_check_truth_table() {
        use ReviewIdentityMatch::{Differs, Legacy, Matches};
        // Rejections block coordinate-wide, regardless of threshold,
        // identity, or who recorded them.
        for identity in [Matches, Differs, Legacy] {
            for meets in [false, true] {
                assert_eq!(
                    decide_age_gate_check(Some(&view("rejected", false, identity)), meets),
                    AgeGateCheckAction::BlockRejected
                );
            }
        }
        // The current-clock threshold decides; pending rows are retired on
        // the way through.
        assert_eq!(
            decide_age_gate_check(Some(&view("pending", true, Matches)), true),
            AgeGateCheckAction::AllowAndAutoApprovePending
        );
        assert_eq!(decide_age_gate_check(None, true), AgeGateCheckAction::Allow);
        assert_eq!(
            decide_age_gate_check(Some(&view("approved", true, Differs)), true),
            AgeGateCheckAction::Allow,
            "meeting the threshold on the current basis allows regardless of row state"
        );
        // Below the threshold, only an identity-bound (or legacy) MANUAL
        // approval still allows.
        assert_eq!(
            decide_age_gate_check(Some(&view("approved", false, Matches)), false),
            AgeGateCheckAction::AllowAlreadyApproved
        );
        assert_eq!(
            decide_age_gate_check(Some(&view("approved", false, Legacy)), false),
            AgeGateCheckAction::AllowAlreadyApproved,
            "pre-identity manual approvals keep their effect"
        );
        assert_eq!(
            decide_age_gate_check(Some(&view("approved", false, Differs)), false),
            AgeGateCheckAction::BlockAndResetReview,
            "a manual approval under a different identity is voided"
        );
        // Automatic approvals are never sticky.
        for identity in [Matches, Differs, Legacy] {
            assert_eq!(
                decide_age_gate_check(Some(&view("approved", true, identity)), false),
                AgeGateCheckAction::BlockAndResetReview,
                "an automatic approval that no longer holds is voided ({identity:?})"
            );
        }
        assert_eq!(
            decide_age_gate_check(None, false),
            AgeGateCheckAction::BlockAndRequestReview
        );
        assert_eq!(
            decide_age_gate_check(Some(&view("pending", true, Matches)), false),
            AgeGateCheckAction::BlockAndRequestReview
        );
    }

    #[test]
    fn review_identity_match_rules() {
        use ReviewIdentityMatch::{Differs, Legacy, Matches};
        let fp = "aaaa";
        assert_eq!(
            review_identity_match(Some("first_seen"), Some(fp), AgeGateMode::FirstSeen, fp),
            Matches
        );
        assert_eq!(
            review_identity_match(None, None, AgeGateMode::FirstSeen, fp),
            Legacy
        );
        assert_eq!(
            review_identity_match(
                Some("upstream_publish_time"),
                Some(fp),
                AgeGateMode::FirstSeen,
                fp
            ),
            Differs,
            "mode changed"
        );
        assert_eq!(
            review_identity_match(Some("first_seen"), Some("bbbb"), AgeGateMode::FirstSeen, fp),
            Differs,
            "upstream changed"
        );
        assert_eq!(
            review_identity_match(Some("first_seen"), None, AgeGateMode::FirstSeen, fp),
            Differs,
            "half-recorded identity is not legacy"
        );
    }

    fn package_review(
        status: &str,
        is_automatic: bool,
        identity_fp: Option<&str>,
    ) -> PackageReviewRow {
        PackageReviewRow {
            status: status.to_string(),
            is_automatic,
            basis_mode: identity_fp.map(|_| "upstream_publish_time".to_string()),
            basis_upstream_fingerprint: identity_fp.map(str::to_string),
        }
    }

    #[test]
    fn classify_versions_for_metadata_listing_classifies_correctly() {
        let now = Utc.with_ymd_and_hms(2024, 7, 1, 0, 0, 0).unwrap();
        let young = now - Duration::days(1);
        let old = now - Duration::days(30);
        let fp = "current-fp";
        let mut existing = std::collections::HashMap::new();
        // Rejected: blocked, no re-request.
        existing.insert(
            "1.0.0".to_string(),
            package_review("rejected", false, Some(fp)),
        );
        // Manual approval bound to the current identity: listed while young.
        existing.insert(
            "2.0.0".to_string(),
            package_review("approved", false, Some(fp)),
        );
        // Manual approval bound to a DIFFERENT identity: withheld + re-requested.
        existing.insert(
            "5.0.0".to_string(),
            package_review("approved", false, Some("other-fp")),
        );
        // AUTOMATIC approval (same identity) whose eligibility no longer
        // holds on the current clock: withheld + re-requested.
        existing.insert(
            "6.0.0".to_string(),
            package_review("approved", true, Some(fp)),
        );
        // Legacy (pre-identity) manual approval: listed.
        existing.insert("7.0.0".to_string(), package_review("approved", false, None));

        let versions = vec![
            ("1.0.0".to_string(), Some(young)),
            ("2.0.0".to_string(), Some(young)),
            ("3.0.0".to_string(), Some(old)),
            ("4.0.0".to_string(), Some(young)),
            ("5.0.0".to_string(), Some(young)),
            ("6.0.0".to_string(), Some(young)),
            ("7.0.0".to_string(), Some(young)),
        ];
        let out = classify_versions_for_metadata_listing(
            &versions,
            &existing,
            7,
            AgeGateMode::UpstreamPublishTime,
            fp,
            now,
        );
        assert!(out.blocked.contains("1.0.0"));
        assert!(!out.blocked.contains("2.0.0"));
        assert!(!out.blocked.contains("3.0.0"));
        assert!(out.blocked.contains("4.0.0"));
        assert!(
            out.blocked.contains("5.0.0"),
            "stale-identity manual approval"
        );
        assert!(
            out.blocked.contains("6.0.0"),
            "automatic approval recomputed"
        );
        assert!(
            !out.blocked.contains("7.0.0"),
            "legacy manual approval honored"
        );
        let mut requested = out.request_versions.clone();
        requested.sort();
        assert_eq!(
            requested,
            vec![
                "4.0.0".to_string(),
                "5.0.0".to_string(),
                "6.0.0".to_string()
            ],
            "stale approvals re-enter the queue; rejections do not"
        );
    }

    #[test]
    fn listing_reports_when_the_first_withheld_version_is_released_7400() {
        let now = Utc.with_ymd_and_hms(2024, 7, 1, 0, 0, 0).unwrap();
        let fp = "current-fp";
        let mut existing = std::collections::HashMap::new();
        existing.insert(
            "1.0.0".to_string(),
            package_review("rejected", false, Some(fp)),
        );
        let classify = |versions: &[(&str, Option<DateTime<Utc>>)]| {
            let versions: Vec<_> = versions
                .iter()
                .map(|(v, at)| (v.to_string(), *at))
                .collect();
            classify_versions_for_metadata_listing(
                &versions,
                &existing,
                7,
                AgeGateMode::UpstreamPublishTime,
                fp,
                now,
            )
            .next_release
        };
        let one_day = now - Duration::days(1);
        let five_days = now - Duration::days(5);
        assert_eq!(
            classify(&[("2.0.0", Some(one_day)), ("3.0.0", Some(five_days))]),
            Some(five_days + Duration::days(7)),
            "the earliest release"
        );
        assert_eq!(
            classify(&[("1.0.0", Some(five_days))]),
            None,
            "a rejection is not released by time"
        );
        assert_eq!(classify(&[("2.0.0", None)]), None, "no known time");
        assert_eq!(
            classify(&[("2.0.0", Some(now - Duration::days(30)))]),
            None,
            "nothing withheld"
        );
    }

    #[test]
    fn validate_min_age_days_range() {
        assert!(
            validate_min_age_days(0).is_ok(),
            "0 is the trusted-remote setting: no delay, rejections still block"
        );
        assert!(validate_min_age_days(1).is_ok());
        assert!(validate_min_age_days(3650).is_ok());
        assert!(validate_min_age_days(-1).is_err());
        assert!(validate_min_age_days(3651).is_err());
    }

    #[test]
    fn require_distinct_status_refuses_only_noop_transitions() {
        // Approve is allowed from pending and rejected, refused from approved.
        assert!(require_distinct_status("pending", AgeGateReviewStatus::Approved).is_ok());
        assert!(require_distinct_status("rejected", AgeGateReviewStatus::Approved).is_ok());
        assert!(require_distinct_status("approved", AgeGateReviewStatus::Approved).is_err());
        // Reject is allowed from pending and approved, refused from rejected.
        assert!(require_distinct_status("approved", AgeGateReviewStatus::Rejected).is_ok());
        assert!(require_distinct_status("rejected", AgeGateReviewStatus::Rejected).is_err());
        // Reopen is allowed from any terminal state, refused when already pending.
        assert!(require_distinct_status("approved", AgeGateReviewStatus::Pending).is_ok());
        assert!(require_distinct_status("rejected", AgeGateReviewStatus::Pending).is_ok());
        assert!(require_distinct_status("pending", AgeGateReviewStatus::Pending).is_err());
    }

    #[test]
    fn collect_and_apply_npm_packument_blocks() {
        let mut packument = serde_json::json!({
            "dist-tags": { "latest": "2.0.0" },
            "versions": { "1.0.0": {}, "2.0.0": {} },
            "time": { "1.0.0": "2024-01-01T00:00:00.000Z", "2.0.0": "2024-06-01T00:00:00.000Z" }
        });
        let mut blocked = std::collections::HashSet::new();
        blocked.insert("2.0.0".to_string());
        let allowed = apply_npm_packument_blocks(&mut packument, &blocked);
        assert_eq!(allowed, vec!["1.0.0".to_string()]);
        assert!(packument["versions"].get("2.0.0").is_none());
        assert!(packument["time"].get("2.0.0").is_none());
        assert_eq!(packument["dist-tags"]["latest"], serde_json::json!("1.0.0"));

        let times = UpstreamMetadataCache::parse_npm_publish_times(&packument);
        let collected = collect_npm_packument_versions(&packument, &times);
        assert_eq!(collected.len(), 1);
        assert_eq!(collected[0].0, "1.0.0");
    }

    #[test]
    fn collect_and_apply_npm_handles_missing_shapes() {
        let mut packument = serde_json::json!({ "name": "empty" });
        let blocked = std::collections::HashSet::from(["1.0.0".to_string()]);
        assert!(
            collect_npm_packument_versions(&packument, &std::collections::HashMap::new())
                .is_empty()
        );
        assert!(apply_npm_packument_blocks(&mut packument, &blocked).is_empty());
        assert_eq!(packument["name"], "empty");
    }

    #[test]
    fn parse_and_rebuild_pypi_simple_index() {
        let html = r#"<html><body>
<a href="/pkg/requests-1.0.0.tar.gz">1.0.0</a>
<a href="/pkg/requests-2.0.0.tar.gz">2.0.0</a>
<a href="/pkg/readme">readme</a>
</body></html>"#;
        let (spans, versions) = parse_pypi_simple_index_anchors(html);
        assert_eq!(spans.len(), 3);
        assert_eq!(versions.len(), 2);
        let mut blocked = std::collections::HashSet::new();
        blocked.insert("2.0.0".to_string());
        let out = rebuild_pypi_simple_index_html(html, &spans, &blocked);
        assert!(out.contains("requests-1.0.0.tar.gz"));
        assert!(!out.contains("requests-2.0.0.tar.gz"));
        assert!(out.contains("readme"));

        let by_file = std::collections::HashSet::from(["requests-1.0.0.tar.gz".to_string()]);
        let out = rebuild_pypi_simple_index_html(html, &spans, &by_file);
        assert!(!out.contains("requests-1.0.0.tar.gz"));
        assert!(out.contains("requests-2.0.0.tar.gz"));
        assert!(versions.iter().all(|(_, ts)| ts.is_none()));
    }

    #[test]
    fn parse_pypi_simple_index_dedupes_and_attaches_publish_times() {
        let html = r#"<a href="/pkg/demo-1.0.0.tar.gz">sdist</a>
<a href="/pkg/demo-1.0.0-py3-none-any.whl#sha256=abc">wheel</a>
<a href="">empty</a>
<a href="/pkg/demo-2.0.0.tar.gz">missing close"#;
        let (spans, versions) = parse_pypi_simple_index_anchors(html);
        assert_eq!(spans.len(), 3);
        assert_eq!(versions, vec![("1.0.0".to_string(), None)]);

        let rebuilt = rebuild_pypi_simple_index_html(
            html,
            &spans,
            &std::collections::HashSet::from(["1.0.0".to_string()]),
        );
        assert!(!rebuilt.contains("demo-1.0.0"));
        assert!(rebuilt.contains("missing close"));
    }

    #[test]
    fn collect_pypi_simple_json_files_keeps_each_files_own_time() {
        let early = Utc.with_ymd_and_hms(2024, 1, 1, 0, 0, 0).unwrap();
        let late = Utc.with_ymd_and_hms(2024, 6, 1, 0, 0, 0).unwrap();
        let index = serde_json::json!({
            "files": [
                { "filename": "demo-1.0.0.tar.gz", "upload-time": late.to_rfc3339() },
                { "filename": "demo-1.0.0-py3-none-any.whl", "upload-time": early.to_rfc3339() },
                { "filename": "demo-2.0.0.tar.gz" },
                { "filename": "not-a-parseable-dist" },
            ],
        });
        let file = |filename: &str, version: &str, published_at| PypiListedFile {
            filename: filename.to_string(),
            version: version.to_string(),
            published_at,
        };
        assert_eq!(
            collect_pypi_simple_json_files(&index, "demo"),
            vec![
                file("demo-1.0.0.tar.gz", "1.0.0", Some(late)),
                file("demo-1.0.0-py3-none-any.whl", "1.0.0", Some(early)),
                file("demo-2.0.0.tar.gz", "2.0.0", None),
            ]
        );
        assert!(collect_pypi_simple_json_files(&serde_json::json!({}), "demo").is_empty());
    }

    /// A release that names its files is not dated for a file it does not name,
    /// whichever way the file spells the version.
    #[test]
    fn pypi_file_time_never_borrows_a_siblings_time() {
        let old = Utc.with_ymd_and_hms(2020, 1, 1, 0, 0, 0).unwrap();
        let new = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
        let times = PypiReleaseTimes {
            versions: std::collections::HashMap::from([
                ("1.0".to_string(), old),
                ("2.0".to_string(), old),
            ]),
            files: std::collections::HashMap::from([
                ("a-1.0.tar.gz".to_string(), old),
                ("a-1.0-py3-none-any.whl".to_string(), new),
            ]),
            releases_naming_files: std::collections::HashSet::from(["1.0".to_string()]),
            ..PypiReleaseTimes::default()
        }
        .indexed();
        assert_eq!(pypi_file_time(&times, "a-1.0.tar.gz", "1.0"), Some(old));
        assert_eq!(
            pypi_file_time(&times, "a-1.0-py3-none-any.whl", "1.0"),
            Some(new)
        );
        assert_eq!(pypi_file_time(&times, "a-1.0-cp312-win32.whl", "1.0"), None);
        assert_eq!(
            pypi_file_time(&times, "a-1.0.0-cp312-win32.whl", "1.0.0"),
            None
        );
        // This release's entries name no files, so its time is all there is.
        assert_eq!(pypi_file_time(&times, "a-2.0.tar.gz", "2.0"), Some(old));
        assert_eq!(pypi_file_time(&times, "a-2.0.0.tar.gz", "2.0.0"), Some(old));
        assert_eq!(pypi_file_time(&times, "a-3.0.tar.gz", "3.0"), None);
    }

    fn pypi_publish_time(
        times: &std::collections::HashMap<String, DateTime<Utc>>,
        version: &str,
    ) -> Option<DateTime<Utc>> {
        PypiReleaseTimes::from(times).version_time(version, &pep440_identity(version))
    }

    #[test]
    fn pypi_publish_time_matches_pep440_equal_spellings() {
        // Real Warehouse shapes: `cuda-toolkit` release `13.0.3` ships
        // `cuda_toolkit-13.0.3.0-py2.py3-none-any.whl`, and `setuptools`
        // release `69.3.0` ships `setuptools-69.3.tar.gz`. Exact-string
        // lookup missed both, so an old release was gated as young forever.
        let published = Utc.with_ymd_and_hms(2026, 4, 14, 0, 50, 8).unwrap();
        let times = std::collections::HashMap::from([
            ("13.0.3".to_string(), published),
            ("69.3.0".to_string(), published),
            ("4.21.0rc1".to_string(), published),
        ]);

        assert_eq!(pypi_publish_time(&times, "13.0.3"), Some(published));
        assert_eq!(pypi_publish_time(&times, "13.0.3.0"), Some(published));
        assert_eq!(pypi_publish_time(&times, "69.3"), Some(published));
        assert_eq!(pypi_publish_time(&times, "4.21.0_rc_1"), Some(published));

        // Not the same version under PEP 440: still a miss, still gated.
        assert_eq!(pypi_publish_time(&times, "13.0.3.1"), None);
        assert_eq!(pypi_publish_time(&times, "13.0.3.post0"), None);
        assert_eq!(pypi_publish_time(&times, "not-a-version"), None);
    }

    #[test]
    fn pypi_publish_time_prefers_youngest_of_equal_spellings() {
        let old = Utc.with_ymd_and_hms(2020, 1, 1, 0, 0, 0).unwrap();
        let young = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
        let times = std::collections::HashMap::from([
            ("1.0".to_string(), old),
            ("1.0.0".to_string(), young),
        ]);
        assert_eq!(pypi_publish_time(&times, "1.0.0.0"), Some(young));
        assert_eq!(
            pypi_publish_time(&times, "1.0"),
            Some(old),
            "exact hit wins"
        );
    }

    #[test]
    fn listing_dates_pep440_equal_filename_versions() {
        let published = Utc.with_ymd_and_hms(2026, 4, 14, 0, 50, 8).unwrap();
        let warehouse = std::collections::HashMap::from([("13.0.3".to_string(), published)]);

        let html = r#"<a href="/pkg/cuda_toolkit-13.0.3.0-py2.py3-none-any.whl">wheel</a>"#;
        let (_, versions) = parse_pypi_simple_index_anchors(html);
        assert_eq!(versions, vec![("13.0.3.0".to_string(), None)]);
        let times = PypiReleaseTimes::from(&warehouse);
        assert_eq!(
            pypi_file_time(
                &times,
                "cuda_toolkit-13.0.3.0-py2.py3-none-any.whl",
                "13.0.3.0"
            ),
            Some(published)
        );
    }

    #[test]
    fn apply_pypi_simple_json_blocks_removes_files_and_versions_entries() {
        let mut index = serde_json::json!({
            "name": "demo",
            "files": [
                { "filename": "demo-1.0.0.tar.gz", "url": "u1" },
                { "filename": "demo-2.0.0.tar.gz", "url": "u2" },
                { "filename": "demo-2.0.0-py3-none-any.whl", "url": "u3" },
                { "filename": "not-a-parseable-dist", "url": "u4" },
            ],
            "versions": ["1.0.0", "2.0.0"],
        });
        let blocked = std::collections::HashSet::from(["2.0.0".to_string()]);
        apply_pypi_simple_json_blocks(&mut index, &blocked);

        let files: Vec<&str> = index["files"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["filename"].as_str().unwrap())
            .collect();
        assert_eq!(
            files,
            vec!["demo-1.0.0.tar.gz", "not-a-parseable-dist"],
            "blocked version's files removed, unparseable filename kept"
        );
        assert_eq!(
            index["versions"],
            serde_json::json!(["1.0.0"]),
            "PEP 700 versions entry for the blocked version removed"
        );
    }

    #[test]
    fn select_newest_approved_artifact_picks_highest_version() {
        let candidates = vec![
            ("1.0.0".to_string(), "path/a".to_string()),
            ("2.0.0".to_string(), "path/b".to_string()),
            ("1.5.0".to_string(), "path/c".to_string()),
        ];
        let lkg = select_newest_approved_artifact(&candidates).unwrap();
        assert_eq!(lkg.version, "2.0.0");
        assert_eq!(lkg.artifact_path, "path/b");
        assert!(select_newest_approved_artifact(&[]).is_none());
    }

    #[test]
    fn is_applicable_matrix() {
        let npm_remote = AgeGateRepoParams::from_parts(
            Uuid::new_v4(),
            "npm-remote",
            RepositoryType::Remote,
            RepositoryFormat::Npm,
            true,
            7,
            Default::default(),
            None,
        );
        assert!(AgeGateService::is_applicable(&npm_remote));

        let disabled = AgeGateRepoParams::from_parts(
            Uuid::new_v4(),
            "npm-off",
            RepositoryType::Remote,
            RepositoryFormat::Npm,
            false,
            7,
            Default::default(),
            None,
        );
        assert!(!AgeGateService::is_applicable(&disabled));

        let local = AgeGateRepoParams::from_parts(
            Uuid::new_v4(),
            "local",
            RepositoryType::Local,
            RepositoryFormat::Npm,
            true,
            7,
            Default::default(),
            None,
        );
        assert!(!AgeGateService::is_applicable(&local));
    }

    #[test]
    fn version_compare_prerelease_segments() {
        assert!(version_compare("1.0.0-beta.1", "1.0.0") < 0);
        assert!(version_compare("2.0.0-alpha", "2.0.0-beta") < 0);
    }

    #[test]
    fn version_compare_desc_inverts_ascending_order() {
        use std::cmp::Ordering;
        // Descending: the newer version sorts first.
        assert_eq!(version_compare_desc("1.0.0", "2.0.0"), Ordering::Greater);
        assert_eq!(version_compare_desc("2.0.0", "1.0.0"), Ordering::Less);
        assert_eq!(version_compare_desc("1.2.3", "1.2.3"), Ordering::Equal);
    }

    #[test]
    fn version_compare_non_numeric_segments_fall_back_to_lexical() {
        // Core segments that do not parse as integers compare lexically.
        assert!(version_compare("1.0.x", "1.0.y") < 0);
        assert!(version_compare("1.0.y", "1.0.x") > 0);
        // An equal non-numeric segment advances to the next differing segment.
        assert!(version_compare("1.x.0", "1.x.1") < 0);
    }

    #[test]
    fn version_compare_prerelease_numeric_and_release_precedence() {
        // Numeric prerelease identifiers compare numerically, not lexically.
        assert!(version_compare("1.0.0-1", "1.0.0-2") < 0);
        assert!(version_compare("1.0.0-2", "1.0.0-1") > 0);
        // A release outranks any prerelease of the same core version.
        assert!(version_compare("1.0.0", "1.0.0-rc.1") > 0);
        // A higher alphanumeric prerelease sorts after a lower one.
        assert!(version_compare("2.0.0-beta", "2.0.0-alpha") > 0);
        // Identical prerelease tails are equal.
        assert_eq!(version_compare("1.0.0-alpha.1", "1.0.0-alpha.1"), 0);
    }

    #[test]
    fn version_compare_numeric_prerelease_sorts_below_alphanumeric() {
        // SemVer 2.0.0 §11.4.3: numeric identifiers have lower precedence
        // than alphanumeric ones, whatever their lexical order.
        assert!(version_compare("2.0.0-next.103", "2.0.0-next.2150693d") < 0);
        assert!(version_compare("2.0.0-next.74", "2.0.0-next.2150693d") < 0);
        assert!(version_compare("2.0.0-next.2150693d", "2.0.0-next.74") > 0);
        assert!(version_compare("1.0.0-1", "1.0.0-alpha") < 0);
    }

    #[test]
    fn version_compare_ranks_digit_led_core_segments_by_their_digits() {
        // The core uses natural order, not the SemVer prerelease rule, so a
        // PyPI pre-release or a build suffix stays below the next release.
        assert!(version_compare("2.0.0rc1", "2.0.1") < 0);
        assert!(version_compare("1.1rc1", "1.2") < 0);
        assert!(version_compare("2.0.0+cu118", "2.0.1") < 0);
    }

    #[test]
    fn version_compare_is_transitive_across_numeric_and_hash_prereleases() {
        // The three versions that formed a cycle under the old comparator.
        let cycle = ["2.0.0-next.74", "2.0.0-next.103", "2.0.0-next.2150693d"];
        for a in cycle {
            for b in cycle {
                for c in cycle {
                    if version_compare(a, b) <= 0 && version_compare(b, c) <= 0 {
                        assert!(version_compare(a, c) <= 0, "{a} <= {b} <= {c}");
                    }
                }
            }
        }
    }

    #[test]
    fn apply_npm_packument_blocks_sorts_mixed_prereleases_without_panicking() {
        // The version keys of confusing-browser-globals, whose packument made
        // `sort_by` panic with "user-provided comparison function does not
        // correctly implement a total order". Insertion sort on a short slice
        // never notices, so the test needs the full, long list.
        let keys: Vec<&str> = concat!(
            "0.0.0 1.0.1 1.0.2 1.0.3 1.0.4 1.0.5 1.0.5-next.9b4009d7 1.0.5-next.c662dfb0 ",
            "1.0.6 1.0.6-next.6a95aae9 1.0.7 1.0.8 1.0.9 1.0.10 1.0.11 1.1.0-next.14 ",
            "1.1.0-next.61 1.1.0-next.62 1.1.0-next.85 1.1.0-next.103 2.0.0-next.03604a46 ",
            "2.0.0-next.096703ab 2.0.0-next.101 2.0.0-next.102 2.0.0-next.103 ",
            "2.0.0-next.104 2.0.0-next.2150693d 2.0.0-next.247 2.0.0-next.260 ",
            "2.0.0-next.279 2.0.0-next.281 2.0.0-next.299 2.0.0-next.300 ",
            "2.0.0-next.3e165448 2.0.0-next.47d2d941 2.0.0-next.66cc7a90 2.0.0-next.74 ",
            "2.0.0-next.75 2.0.0-next.81 2.0.0-next.91 2.0.0-next.9754a231 ",
            "2.0.0-next.a671462c 2.0.0-next.b0cbf2ca 2.0.0-next.b2fd8db8 ",
            "2.0.0-next.fb6e6f70 ",
        )
        .split_whitespace()
        .collect();
        let versions: serde_json::Map<String, serde_json::Value> = keys
            .iter()
            .map(|k| (k.to_string(), serde_json::json!({})))
            .collect();
        let mut packument = serde_json::json!({
            "dist-tags": {"latest": "1.0.11"},
            "versions": versions,
        });

        let allowed = apply_npm_packument_blocks(&mut packument, &std::collections::HashSet::new());

        assert_eq!(allowed.len(), keys.len());
        for pair in allowed.windows(2) {
            assert!(version_compare(&pair[0], &pair[1]) >= 0, "{pair:?}");
        }
        // Numeric prereleases rank below hash prereleases of the same core.
        let pos = |v: &str| allowed.iter().position(|a| a == v).unwrap();
        assert!(pos("2.0.0-next.2150693d") < pos("2.0.0-next.300"));
        assert!(pos("2.0.0-next.300") < pos("2.0.0-next.74"));
    }

    #[test]
    fn pypi_anchor_version_parses_wheel() {
        let anchor =
            r#"<a href="/packages/requests/2.31.0/requests-2.31.0-py3-none-any.whl">link</a>"#;
        assert_eq!(pypi_anchor_version(anchor), Some("2.31.0".to_string()));
    }

    #[test]
    fn mode_round_trips_through_its_wire_form() {
        for mode in [AgeGateMode::UpstreamPublishTime, AgeGateMode::FirstSeen] {
            assert_eq!(AgeGateMode::parse(mode.as_str()).unwrap(), mode);
        }
        assert_eq!(AgeGateMode::default(), AgeGateMode::UpstreamPublishTime);
        // An unknown mode is a client error, never a silent default: a typo
        // must not quietly downgrade a repository to publish-time trust.
        assert!(matches!(
            AgeGateMode::parse("firstseen"),
            Err(AppError::Validation(_))
        ));
    }

    #[test]
    fn upstream_fingerprint_is_stable_across_cosmetic_spellings() {
        let canonical = upstream_fingerprint(Some("https://registry.npmjs.org"));
        // Trailing slash, upper-case host and an explicit default port all
        // name the same registry.
        assert_eq!(
            canonical,
            upstream_fingerprint(Some("https://registry.npmjs.org/"))
        );
        assert_eq!(
            canonical,
            upstream_fingerprint(Some("https://Registry.NPMJS.org"))
        );
        assert_eq!(
            canonical,
            upstream_fingerprint(Some("https://registry.npmjs.org:443"))
        );
        // A different registry — or none at all — must not share the bucket,
        // or a repoint would inherit the previous upstream's elapsed age.
        assert_ne!(
            canonical,
            upstream_fingerprint(Some("https://evil.example.test"))
        );
        assert_ne!(canonical, upstream_fingerprint(None));
        // #4467: rotating userinfo keeps the identity; host and path do not.
        let rotated_old = Some("https://alice:old@registry.example.test/npm");
        let rotated_new = Some("https://alice:new@registry.example.test/npm");
        assert_eq!(
            upstream_fingerprint(rotated_old),
            upstream_fingerprint(rotated_new)
        );
        assert_eq!(
            upstream_fingerprint(rotated_old),
            upstream_fingerprint(Some("https://registry.example.test/npm"))
        );
        assert_ne!(
            upstream_fingerprint(rotated_old),
            upstream_fingerprint(Some("https://alice:old@other.example.test/npm"))
        );
        assert_ne!(
            upstream_fingerprint(rotated_old),
            upstream_fingerprint(Some("https://alice:old@registry.example.test/pypi"))
        );
        assert!(legacy_upstream_fingerprint(rotated_old).is_some());
        assert_ne!(
            legacy_upstream_fingerprint(rotated_old),
            legacy_upstream_fingerprint(rotated_new)
        );
        assert_eq!(
            legacy_upstream_fingerprint(Some("https://registry.npmjs.org")),
            None
        );
        assert_eq!(legacy_upstream_fingerprint(None), None);
        // Paths stay case-sensitive: most registries treat them that way.
        assert_ne!(
            upstream_fingerprint(Some("https://example.test/Repo")),
            upstream_fingerprint(Some("https://example.test/repo"))
        );
    }

    #[test]
    fn normalize_format_collapses_registry_protocol_aliases() {
        use RepositoryFormat as F;
        assert_eq!(AgeGateService::normalize_format(F::Yarn), F::Npm);
        assert_eq!(AgeGateService::normalize_format(F::Pnpm), F::Npm);
        assert_eq!(AgeGateService::normalize_format(F::Poetry), F::Pypi);
        assert_eq!(AgeGateService::normalize_format(F::Jupyter), F::Pypi);
        assert_eq!(AgeGateService::normalize_format(F::Npm), F::Npm);
        assert_eq!(AgeGateService::normalize_format(F::Pypi), F::Pypi);
        assert_eq!(AgeGateService::normalize_format(F::Vscode), F::Vscode);
        assert_eq!(AgeGateService::normalize_format(F::Generic), F::Generic);
    }

    #[test]
    fn supported_format_mode_matrix() {
        for mode in [AgeGateMode::UpstreamPublishTime, AgeGateMode::FirstSeen] {
            assert!(AgeGateService::supports_format_mode(
                &RepositoryFormat::Npm,
                mode
            ));
            assert!(AgeGateService::supports_format_mode(
                &RepositoryFormat::Pypi,
                mode
            ));
            assert!(AgeGateService::supports_format_mode(
                &RepositoryFormat::Vscode,
                mode
            ));
            // #4702: Maven (and Gradle, same handler) in both modes.
            assert!(AgeGateService::supports_format_mode(
                &RepositoryFormat::Maven,
                mode
            ));
            assert!(AgeGateService::supports_format_mode(
                &RepositoryFormat::Gradle,
                mode
            ));
            // No registry entry -> not gateable in any mode. NuGet stays
            // here until its enforcement seam lands; sbt has its own handler
            // with no age-gate seam.
            assert!(!AgeGateService::supports_format_mode(
                &RepositoryFormat::Nuget,
                mode
            ));
            assert!(!AgeGateService::supports_format_mode(
                &RepositoryFormat::Sbt,
                mode
            ));
        }
        // The Go publish-time resolver is restricted to the public proxy.
        assert!(AgeGateService::supports_format_mode(
            &RepositoryFormat::Go,
            AgeGateMode::FirstSeen
        ));
        assert!(AgeGateService::supports_format_mode(
            &RepositoryFormat::Go,
            AgeGateMode::UpstreamPublishTime
        ));
        // Cargo (#3480): the sparse-index `pubtime` field is a direct
        // publish-time resolver, so upstream_publish_time is supported.
        // crates.io permits administrative delete/reuse of a coordinate, so
        // first_seen stays unsupported until that threat model is resolved.
        assert!(AgeGateService::supports_format_mode(
            &RepositoryFormat::Cargo,
            AgeGateMode::UpstreamPublishTime
        ));
        assert!(!AgeGateService::supports_format_mode(
            &RepositoryFormat::Cargo,
            AgeGateMode::FirstSeen
        ));
    }

    /// F3: an ENABLED gate on a format/mode pair the server cannot enforce is
    /// a fail-closed configuration error on every policy path — check and
    /// listing filters alike — never a silent no-op that reports an enabled
    /// gate while serving everything. (A DISABLED unsupported repo simply
    /// isn't gated; see the test above.)
    #[tokio::test]
    async fn enabled_unsupported_configuration_fails_closed() {
        let svc = AgeGateService::new(lazy_pool(), Arc::new(EventBus::new(4)));
        // Cargo supports upstream_publish_time (#3480) but NOT first_seen —
        // crates.io permits administrative delete/reuse of a coordinate, so
        // this (format, mode) pair stays unenforceable and is still the
        // right fixture for this test.
        let cargo = AgeGateRepoParams::from_parts(
            Uuid::new_v4(),
            "cargo-remote",
            RepositoryType::Remote,
            RepositoryFormat::Cargo,
            true,
            7,
            AgeGateMode::FirstSeen,
            Some(TEST_UPSTREAM.to_string()),
        );

        assert!(matches!(
            svc.check(&cargo, "pkg", "1.0.0", None).await,
            Err(AppError::Internal(_))
        ));

        let html = "<a href=\"pkg-1.0.0.tar.gz\">pkg-1.0.0.tar.gz</a>";
        assert!(matches!(
            svc.filter_pypi_simple_index(&cargo, "pkg", &std::collections::HashMap::new(), html)
                .await,
            Err(AppError::Internal(_))
        ));

        let mut packument = serde_json::json!({
            "versions": { "1.0.0": {} },
            "time": { "1.0.0": "2024-01-01T00:00:00.000Z" }
        });
        assert!(matches!(
            svc.filter_npm_packument(&cargo, "pkg", &mut packument)
                .await,
            Err(AppError::Internal(_))
        ));
    }

    /// Gate policy comes from the repository row, on every request.
    #[tokio::test]
    async fn db_resolve_repo_params_reads_policy_from_the_row() {
        let Some(pool) = try_db_pool().await else {
            return;
        };
        let (repo_id, repo_key) = create_age_gate_repo_with(
            &pool,
            RepositoryFormat::Pypi,
            21,
            AgeGateMode::FirstSeen,
            "https://pypi.example.test/simple",
        )
        .await;

        let params = resolve_repo_params(&pool, repo_id).await.expect("resolve");
        assert_eq!(params.key, repo_key);
        assert_eq!(params.format, RepositoryFormat::Pypi);
        assert_eq!(params.repo_type, RepositoryType::Remote);
        assert!(params.age_gate_enabled);
        assert_eq!(params.age_gate_min_age_days, 21);
        assert_eq!(params.age_gate_mode, AgeGateMode::FirstSeen);
        assert_eq!(
            params.upstream_url.as_deref(),
            Some("https://pypi.example.test/simple")
        );
        assert!(AgeGateService::is_applicable(&params));

        // A repository that cannot be read fails the request rather than
        // impersonating a disabled gate.
        assert!(matches!(
            resolve_repo_params(&pool, Uuid::new_v4()).await,
            Err(AppError::NotFound(_))
        ));
    }

    /// Observations are insert-once, and they belong to the upstream they were
    /// made against: repointing a remote at a different registry must not let
    /// a same-named version inherit the age of the version it replaces.
    #[tokio::test]
    async fn db_first_seen_observations_are_insert_once_and_upstream_bound() {
        let Some(pool) = try_db_pool().await else {
            return;
        };
        let svc = AgeGateService::new(pool.clone(), Arc::new(EventBus::new(16)));
        let (repo_id, repo_key) = create_age_gate_repo_with(
            &pool,
            RepositoryFormat::Npm,
            7,
            AgeGateMode::FirstSeen,
            "https://registry-a.example.test",
        )
        .await;
        let mut params = params_with_mode(
            repo_id,
            repo_key,
            RepositoryFormat::Npm,
            7,
            AgeGateMode::FirstSeen,
        );
        params.upstream_url = Some("https://registry-a.example.test".to_string());

        let versions = vec!["1.0.0".to_string(), "2.0.0".to_string()];
        let first = svc
            .observe_versions_first_seen(&params, "pkg", &versions)
            .await
            .expect("first observation");
        assert_eq!(first.len(), 2);

        // Re-observing reads the original timestamps back rather than moving
        // the clock forward — otherwise a version would never age while it was
        // being listed.
        let again = svc
            .observe_versions_first_seen(&params, "pkg", &versions)
            .await
            .expect("second observation");
        assert_eq!(first, again);

        // Repointed upstream: same repository, same coordinates, different
        // registry -> a fresh clock, with the original observation preserved.
        let mut repointed = params.clone();
        repointed.upstream_url = Some("https://registry-b.example.test".to_string());
        let after_repoint = svc
            .observe_versions_first_seen(&repointed, "pkg", &versions)
            .await
            .expect("observation after repoint");
        assert_ne!(after_repoint["1.0.0"], first["1.0.0"]);
        assert!(after_repoint["1.0.0"] > first["1.0.0"]);

        let rows: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM age_gate_version_observations WHERE repository_id = $1",
        )
        .bind(repo_id)
        .fetch_one(&pool)
        .await
        .expect("count observations");
        assert_eq!(rows, 4, "two versions on each of two upstreams");
    }

    /// The `first_seen` clock starts at first contact and needs no upstream
    /// metadata: a version nobody has asked for before is blocked on sight,
    /// and the same version allowed once its observation has aged past the
    /// threshold.
    #[tokio::test]
    async fn db_first_seen_blocks_on_first_sight_and_allows_once_aged() {
        let Some(pool) = try_db_pool().await else {
            return;
        };
        let svc = AgeGateService::new(pool.clone(), Arc::new(EventBus::new(16)));
        let (repo_id, repo_key) = create_age_gate_repo_with(
            &pool,
            RepositoryFormat::Npm,
            7,
            AgeGateMode::FirstSeen,
            TEST_UPSTREAM,
        )
        .await;
        let params = params_with_mode(
            repo_id,
            repo_key,
            RepositoryFormat::Npm,
            7,
            AgeGateMode::FirstSeen,
        );

        // No publish time is consulted anywhere in this flow. A lookup
        // before any evidence records nothing; the observation is created
        // only once existence is proven.
        assert!(svc
            .lookup_first_seen(&params, "pkg", "1.0.0")
            .await
            .expect("lookup before evidence")
            .is_none());
        let basis = svc
            .observe_first_seen(&params, "pkg", "1.0.0")
            .await
            .expect("observe with evidence");
        assert!(basis.is_some());

        let decision = svc
            .check(&params, "pkg", "1.0.0", basis)
            .await
            .expect("first sight decides");
        let review_id = match decision {
            AgeGateDecision::Block { review_id, .. } => review_id,
            AgeGateDecision::Allow => panic!("a just-observed version must not pass a 7-day gate"),
        };

        // The review records the basis the decision was made from.
        let recorded: Option<DateTime<Utc>> =
            sqlx::query_scalar("SELECT upstream_published_at FROM age_gate_reviews WHERE id = $1")
                .bind(review_id)
                .fetch_one(&pool)
                .await
                .expect("review row");
        assert_eq!(recorded, basis);

        // Age the observation past the threshold; the same request now passes
        // (and retires the pending review).
        sqlx::query(
            "UPDATE age_gate_version_observations SET first_seen_at = NOW() - INTERVAL '30 days'
             WHERE repository_id = $1 AND package_name = 'pkg'",
        )
        .bind(repo_id)
        .execute(&pool)
        .await
        .expect("backdate observation");

        let aged = svc
            .lookup_first_seen(&params, "pkg", "1.0.0")
            .await
            .expect("read back aged observation");
        assert!(matches!(
            svc.check(&params, "pkg", "1.0.0", aged).await.unwrap(),
            AgeGateDecision::Allow
        ));
    }

    /// In `first_seen` mode the listing filter ignores the upstream's own
    /// timestamps — that claim is exactly what the mode declines to trust — so
    /// even objectively ancient versions are withheld until this server has
    /// watched them for the threshold. Listing and download therefore agree.
    #[tokio::test]
    async fn db_first_seen_listing_filter_ignores_upstream_publish_times() {
        let Some(pool) = try_db_pool().await else {
            return;
        };
        let svc = AgeGateService::new(pool.clone(), Arc::new(EventBus::new(16)));
        let (repo_id, repo_key) = create_age_gate_repo_with(
            &pool,
            RepositoryFormat::Npm,
            7,
            AgeGateMode::FirstSeen,
            TEST_UPSTREAM,
        )
        .await;
        let params = params_with_mode(
            repo_id,
            repo_key,
            RepositoryFormat::Npm,
            7,
            AgeGateMode::FirstSeen,
        );

        let packument = || {
            serde_json::json!({
                "versions": { "1.0.0": {}, "2.0.0": {} },
                "time": {
                    // The registry says these are years old.
                    "1.0.0": "2019-01-01T00:00:00.000Z",
                    "2.0.0": "2020-01-01T00:00:00.000Z"
                }
            })
        };

        let mut doc = packument();
        svc.filter_npm_packument(&params, "pkg", &mut doc)
            .await
            .expect("filter on first sight");
        assert!(
            doc["versions"].as_object().unwrap().is_empty(),
            "first_seen must withhold every unobserved version regardless of \
             the publish times the upstream reports"
        );

        // Once the observations themselves have aged, the versions appear.
        sqlx::query(
            "UPDATE age_gate_version_observations SET first_seen_at = NOW() - INTERVAL '30 days'
             WHERE repository_id = $1 AND package_name = 'pkg'",
        )
        .bind(repo_id)
        .execute(&pool)
        .await
        .expect("backdate observations");

        let mut doc = packument();
        svc.filter_npm_packument(&params, "pkg", &mut doc)
            .await
            .expect("filter once aged");
        assert_eq!(doc["versions"].as_object().unwrap().len(), 2);
    }

    /// A pending review's basis timestamp means something different under each
    /// mode, so switching the mode invalidates it: those versions block until
    /// re-observed on the new clock. Reviewed rows are not rewritten by the
    /// switch itself — their staleness is enforced at decision time through
    /// the basis identity.
    #[tokio::test]
    async fn db_mode_switch_invalidates_pending_review_basis() {
        let Some(pool) = try_db_pool().await else {
            return;
        };
        let svc = AgeGateService::new(pool.clone(), Arc::new(EventBus::new(16)));
        let (repo_id, _key) = create_age_gate_repo(&pool, RepositoryFormat::Npm, 7).await;

        let published = Utc::now() - Duration::days(1);
        let pending =
            insert_review_row(&pool, repo_id, "pkg", "1.0.0", "pending", Some(published)).await;
        let approved =
            insert_review_row(&pool, repo_id, "pkg", "0.9.0", "approved", Some(published)).await;

        svc.update_repo_config(repo_id, true, 7, AgeGateMode::FirstSeen)
            .await
            .expect("switch to first_seen");

        let pending_basis: Option<DateTime<Utc>> =
            sqlx::query_scalar("SELECT upstream_published_at FROM age_gate_reviews WHERE id = $1")
                .bind(pending)
                .fetch_one(&pool)
                .await
                .expect("pending row");
        assert!(
            pending_basis.is_none(),
            "a publish-time basis must not survive a switch to first_seen: the \
             sweep would auto-approve on a clock the repository no longer runs"
        );

        let approved_basis: Option<DateTime<Utc>> =
            sqlx::query_scalar("SELECT upstream_published_at FROM age_gate_reviews WHERE id = $1")
                .bind(approved)
                .fetch_one(&pool)
                .await
                .expect("approved row");
        assert!(approved_basis.is_some());

        // The mode is persisted and visible to the next request.
        let params = resolve_repo_params(&pool, repo_id)
            .await
            .expect("resolve after switch");
        assert_eq!(params.age_gate_mode, AgeGateMode::FirstSeen);

        // Re-applying the same mode is not a switch: it must not wipe a basis
        // that was just re-observed.
        sqlx::query("UPDATE age_gate_reviews SET upstream_published_at = $2 WHERE id = $1")
            .bind(pending)
            .bind(published)
            .execute(&pool)
            .await
            .expect("restore basis");
        svc.update_repo_config(repo_id, true, 14, AgeGateMode::FirstSeen)
            .await
            .expect("threshold-only change");
        let untouched: Option<DateTime<Utc>> =
            sqlx::query_scalar("SELECT upstream_published_at FROM age_gate_reviews WHERE id = $1")
                .bind(pending)
                .fetch_one(&pool)
                .await
                .expect("pending row");
        assert!(untouched.is_some());
    }

    /// F2: an automatic approval is bookkeeping, not authority. Switching the
    /// age source must not let a publish-time auto-approval keep allowing the
    /// version under `first_seen`; the row is voided back to pending under
    /// the new identity and the version blocks until its new clock ages.
    #[tokio::test]
    async fn db_auto_approval_does_not_bypass_mode_switch() {
        let Some(pool) = try_db_pool().await else {
            return;
        };
        let svc = AgeGateService::new(pool.clone(), Arc::new(EventBus::new(16)));
        let (repo_id, repo_key) = create_age_gate_repo(&pool, RepositoryFormat::Npm, 7).await;
        let fingerprint = upstream_fingerprint(Some(TEST_UPSTREAM));

        // Publish-time auto-approval: aged basis, correct identity for the
        // OLD policy.
        let review_id = insert_review_row_with_identity(
            &pool,
            repo_id,
            "pkg",
            "1.0.0",
            "approved",
            Some(Utc::now() - Duration::days(30)),
            None,
            Some("upstream_publish_time"),
            Some(&fingerprint),
        )
        .await;

        svc.update_repo_config(repo_id, true, 7, AgeGateMode::FirstSeen)
            .await
            .expect("switch to first_seen");
        let params = params_with_mode(
            repo_id,
            repo_key,
            RepositoryFormat::Npm,
            7,
            AgeGateMode::FirstSeen,
        );

        // Under first_seen the basis is a fresh observation: below threshold.
        let basis = svc
            .observe_first_seen(&params, "pkg", "1.0.0")
            .await
            .expect("observe under new mode");
        assert!(matches!(
            svc.check(&params, "pkg", "1.0.0", basis)
                .await
                .expect("check under new mode"),
            AgeGateDecision::Block { .. }
        ));

        let (status, basis_mode): (String, Option<String>) =
            sqlx::query_as("SELECT status, basis_mode FROM age_gate_reviews WHERE id = $1")
                .bind(review_id)
                .fetch_one(&pool)
                .await
                .expect("review row");
        assert_eq!(status, "pending", "stale automatic approval is voided");
        assert_eq!(basis_mode.as_deref(), Some("first_seen"));
    }

    /// F2: repointing the upstream voids recorded approvals — manual and
    /// automatic alike — because they answered a question about a different
    /// registry. Rejections deliberately stay coordinate-wide.
    #[tokio::test]
    async fn db_repointing_upstream_voids_approvals_but_not_rejections() {
        let Some(pool) = try_db_pool().await else {
            return;
        };
        let svc = AgeGateService::new(pool.clone(), Arc::new(EventBus::new(16)));
        let (repo_id, repo_key) = create_age_gate_repo(&pool, RepositoryFormat::Npm, 7).await;
        let reviewer = create_reviewer(&pool).await;
        let old_fingerprint = upstream_fingerprint(Some(TEST_UPSTREAM));
        let young = Utc::now() - Duration::days(1);

        let manual = insert_review_row_with_identity(
            &pool,
            repo_id,
            "pkg",
            "1.0.0",
            "approved",
            Some(young),
            Some(reviewer),
            Some("upstream_publish_time"),
            Some(&old_fingerprint),
        )
        .await;
        insert_review_row_with_identity(
            &pool,
            repo_id,
            "pkg",
            "2.0.0",
            "rejected",
            Some(young),
            Some(reviewer),
            Some("upstream_publish_time"),
            Some(&old_fingerprint),
        )
        .await;

        // Sanity: under the original upstream the manual approval allows.
        let params = npm_params(repo_id, repo_key.clone(), 7);
        assert!(matches!(
            svc.check(&params, "pkg", "1.0.0", Some(young))
                .await
                .unwrap(),
            AgeGateDecision::Allow
        ));

        // Repoint: same coordinates, different registry.
        let mut repointed = npm_params(repo_id, repo_key, 7);
        repointed.upstream_url = Some("https://registry-b.example.test".to_string());
        assert!(matches!(
            svc.check(&repointed, "pkg", "1.0.0", Some(young))
                .await
                .unwrap(),
            AgeGateDecision::Block { .. }
        ));
        let status: String =
            sqlx::query_scalar("SELECT status FROM age_gate_reviews WHERE id = $1")
                .bind(manual)
                .fetch_one(&pool)
                .await
                .expect("manual row");
        assert_eq!(
            status, "pending",
            "stale manual approval re-enters the queue"
        );

        // The rejection still blocks under the new upstream.
        assert!(matches!(
            svc.check(&repointed, "pkg", "2.0.0", Some(young))
                .await
                .unwrap(),
            AgeGateDecision::Block { .. }
        ));
    }

    /// F2: raising the threshold restrains versions carrying an earlier
    /// automatic approval — eligibility is recomputed against the current
    /// threshold, never read off the row's status.
    #[tokio::test]
    async fn db_raising_threshold_restrains_automatic_approvals() {
        let Some(pool) = try_db_pool().await else {
            return;
        };
        let svc = AgeGateService::new(pool.clone(), Arc::new(EventBus::new(16)));
        let (repo_id, repo_key) = create_age_gate_repo(&pool, RepositoryFormat::Npm, 7).await;
        let fingerprint = upstream_fingerprint(Some(TEST_UPSTREAM));
        let basis = Utc::now() - Duration::days(10);

        insert_review_row_with_identity(
            &pool,
            repo_id,
            "pkg",
            "1.0.0",
            "approved",
            Some(basis),
            None,
            Some("upstream_publish_time"),
            Some(&fingerprint),
        )
        .await;

        // 10 days old, threshold 7: allowed (recomputed, identity matches).
        let params = npm_params(repo_id, repo_key.clone(), 7);
        assert!(matches!(
            svc.check(&params, "pkg", "1.0.0", Some(basis))
                .await
                .unwrap(),
            AgeGateDecision::Allow
        ));

        // Threshold raised to 30: the same auto-approved row must block.
        svc.update_repo_config(repo_id, true, 30, AgeGateMode::UpstreamPublishTime)
            .await
            .expect("raise threshold");
        let params = npm_params(repo_id, repo_key, 30);
        assert!(matches!(
            svc.check(&params, "pkg", "1.0.0", Some(basis))
                .await
                .unwrap(),
            AgeGateDecision::Block { .. }
        ));
    }

    /// F2: the background sweep honors only a basis recorded under the
    /// repository's CURRENT policy identity. Stale rows and in-flight writes
    /// carrying the old identity are never swept; pre-identity legacy rows
    /// are swept only while the repository still runs publish-time mode.
    #[tokio::test]
    async fn db_sweep_requires_current_identity() {
        let Some(pool) = try_db_pool().await else {
            return;
        };
        let svc = AgeGateService::new(pool.clone(), Arc::new(EventBus::new(16)));
        let (repo_id, _key) = create_age_gate_repo(&pool, RepositoryFormat::Npm, 7).await;
        let current = upstream_fingerprint(Some(TEST_UPSTREAM));
        let aged = Some(Utc::now() - Duration::days(30));

        let current_identity = insert_review_row_with_identity(
            &pool,
            repo_id,
            "pkg",
            "1.0.0",
            "pending",
            aged,
            None,
            Some("upstream_publish_time"),
            Some(&current),
        )
        .await;
        let stale_identity = insert_review_row_with_identity(
            &pool,
            repo_id,
            "pkg",
            "2.0.0",
            "pending",
            aged,
            None,
            Some("upstream_publish_time"),
            Some("stale-fingerprint"),
        )
        .await;
        let stale_mode = insert_review_row_with_identity(
            &pool,
            repo_id,
            "pkg",
            "3.0.0",
            "pending",
            aged,
            None,
            Some("first_seen"),
            Some(&current),
        )
        .await;
        let legacy = insert_review_row_with_identity(
            &pool, repo_id, "pkg", "4.0.0", "pending", aged, None, None, None,
        )
        .await;

        svc.auto_approve_aged_reviews().await.expect("sweep");

        let status = |id: Uuid| {
            let pool = pool.clone();
            async move {
                sqlx::query_scalar::<_, String>("SELECT status FROM age_gate_reviews WHERE id = $1")
                    .bind(id)
                    .fetch_one(&pool)
                    .await
                    .expect("row status")
            }
        };
        assert_eq!(status(current_identity).await, "approved");
        assert_eq!(
            status(stale_identity).await,
            "pending",
            "a basis recorded against a different upstream is never swept"
        );
        assert_eq!(
            status(stale_mode).await,
            "pending",
            "a basis recorded under a different mode is never swept"
        );
        assert_eq!(
            status(legacy).await,
            "approved",
            "legacy pre-identity rows keep sweeping while the repo runs publish-time"
        );

        // Under first_seen the legacy arm closes too: a fresh legacy-shaped
        // row (as an in-flight pre-upgrade write would leave) is not swept.
        let svc2 = AgeGateService::new(pool.clone(), Arc::new(EventBus::new(16)));
        svc2.update_repo_config(repo_id, true, 7, AgeGateMode::FirstSeen)
            .await
            .expect("switch to first_seen");
        let legacy_after_switch = insert_review_row_with_identity(
            &pool, repo_id, "pkg", "5.0.0", "pending", aged, None, None, None,
        )
        .await;
        svc2.auto_approve_aged_reviews().await.expect("sweep 2");
        assert_eq!(
            status(legacy_after_switch).await,
            "pending",
            "legacy rows are not swept under first_seen"
        );
    }

    // -- property test: the version comparator is a total order ---------------

    crate::testing::props::total_order_proptest!(
        version_compare_is_a_total_order,
        |a: &str, b: &str| version_compare(a, b).cmp(&0)
    );

    /// The comparator orders valid SemVer versions exactly as npm's `semver`
    /// does (reference fixture, `scripts/reference/gen_npm_fixture.js`).
    #[test]
    fn version_compare_agrees_with_npm_semver() {
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../../test_fixtures/reference/npm.json")).unwrap();
        let versions: Vec<(String, u64)> = fixture["versions"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| r["valid"].as_bool().unwrap())
            .map(|r| {
                (
                    r["version"].as_str().unwrap().to_string(),
                    r["rank"].as_u64().unwrap(),
                )
            })
            .collect();
        assert!(versions.len() > 200, "fixture loaded");
        let mut wrong = Vec::new();
        for (i, (a, ra)) in versions.iter().enumerate() {
            for (b, rb) in versions.iter().skip(i + 1) {
                let got = version_compare(a, b).cmp(&0);
                if got != ra.cmp(rb) {
                    wrong.push(format!("{a:?} vs {b:?}: {got:?}, semver {:?}", ra.cmp(rb)));
                }
            }
        }
        assert!(
            wrong.is_empty(),
            "{} disagreements:\n{}",
            wrong.len(),
            wrong[..wrong.len().min(10)].join("\n")
        );
    }
}
