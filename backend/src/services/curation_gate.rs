//! The curation gate of a proxy download: whether a repository's rules, or a
//! Virtual's members' own rules, block a package. The handlers render a
//! refusal; `services::mcp_virtual_serve` asks the same question without one.

use sqlx::PgPool;
use uuid::Uuid;

use crate::models::repository::Repository;

/// The structured facts behind a curation `block` verdict (#3110).
///
/// The enforcement seam used to hand callers an already-rendered `Response`,
/// which made the rule's `reason` unreachable to any caller that needs to
/// serve a different body shape. The OCI `/v2` surface is exactly that case:
/// it must emit the distribution-spec error envelope, and the spec provides
/// `detail` ("OPTIONAL and MAY contain arbitrary JSON data providing
/// information the client can use to resolve the issue", `spec.md` "Error
/// Codes") for precisely this payload. Every non-OCI format renders this
/// through `CurationBlock::into_rest_response`, so their wire body is
/// byte-identical to before.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CurationBlock {
    /// The package identity the rule matched (npm name, OCI image,
    /// `groupId:artifactId`, crate name, nuget id, …).
    pub package: String,
    /// Human-readable statement of which rule fired, from
    /// `CurationService::evaluate_pep503_package`.
    pub reason: String,
    /// The policy could not be read, so the pull is refused as retryable
    /// rather than denied by a rule
    pub unavailable: bool,
}

impl CurationBlock {
    /// Refusal for a curation config or rule read that errored
    pub fn unavailable(package: &str) -> Self {
        CurationBlock {
            package: package.to_string(),
            reason: "curation policy temporarily unavailable".to_string(),
            unavailable: true,
        }
    }
}

/// The repository fields curation enforcement needs, decoupled from any one
/// handler's repo struct so every proxy format can reach the shared seam.
///
/// Most format handlers carry a `RepoInfo` (which converts for free via
/// `From`); the OCI/Docker handler carries its own `OciRepoInfo`, so it builds
/// this borrow-only view by hand.
pub struct CurationTarget<'a> {
    pub id: Uuid,
    pub key: &'a str,
    pub repo_type: &'a str,
    pub curation_enabled: bool,
    pub default_action: &'a str,
    /// The repository's format key (`npm`, `pypi`, …). `popularity` rules
    /// apply only to formats with a popularity ecosystem (#5159); `None`
    /// skips them.
    pub format: Option<&'a str>,
}

impl<'a> From<&'a Repository> for CurationTarget<'a> {
    fn from(repo: &'a Repository) -> Self {
        CurationTarget {
            id: repo.id,
            key: &repo.key,
            repo_type: repo.repo_type.as_str(),
            curation_enabled: repo.curation_enabled,
            default_action: &repo.curation_default_action,
            format: Some(repo.format.as_key()),
        }
    }
}

/// `enforce_curation` without the rendering step: yields the structured
/// [`CurationBlock`] so a caller whose surface has its own error contract
/// (the OCI `/v2` envelope, #3110) can carry the package and the rule
/// `reason` into that shape instead of losing them inside an opaque
/// `Response`.
pub async fn evaluate_curation<'a>(
    db: &PgPool,
    target: impl Into<CurationTarget<'a>>,
    package: &str,
    version: Option<&str>,
) -> Result<(), CurationBlock> {
    let target = target.into();
    if !target.curation_enabled || !matches!(target.repo_type, "remote" | "virtual") {
        return Ok(());
    }
    let svc = crate::services::curation_service::CurationService::new(db.clone());
    let eval = svc
        .evaluate_pep503_package(
            target.id,
            target.default_action,
            target.format,
            package,
            version,
        )
        .await
        .map_err(|e| {
            tracing::warn!(
                repo_id = %target.id,
                repo_key = %target.key,
                package = %package,
                error = %e,
                "curation evaluation failed; failing closed"
            );
            CurationBlock::unavailable(package)
        })?;
    curation_verdict(&target, package, eval)
}

/// Map a proxy-path rule evaluation onto the download outcome: `block`
/// refuses, anything else serves.
///
/// A `review` verdict from a rule is a `popularity` `Flag` (#5159; `pattern`
/// rules only take `allow` / `block`). The proxy path has no review queue,
/// so the pull is served and the flag is logged with the rule and reason.
/// A `review` default stance with no matching rule serves silently, as it
/// always has.
///
/// The flag line is logged at `warn` the first time a (repository, package,
/// rule) is flagged within [`CURATION_FLAG_LOG_WINDOW`], and at `debug` after
/// that (#5840): a flagged package is pulled again and again (on PyPI the
/// index and then the file, on a Virtual once per member checked), and the
/// repeats buried the first sighting of a new name. Every flag is counted in
/// `ak_curation_proxy_flags_total{repository, rule_id}`, so the volume stays
/// visible.
pub(crate) fn curation_verdict(
    target: &CurationTarget<'_>,
    package: &str,
    eval: crate::services::curation_service::RuleEvaluation,
) -> Result<(), CurationBlock> {
    match (eval.action.as_str(), eval.rule_id) {
        ("block", _) => Err(CurationBlock {
            package: package.to_string(),
            reason: eval.reason,
            unavailable: false,
        }),
        ("review", Some(rule_id)) => {
            crate::services::metrics_service::record_curation_proxy_flag(target.key, rule_id);
            // `warn`, like the failed-evaluation line above: a flagged download is
            // served, so deployments that log at warn must still see it. Once per
            // window per (repository, package, rule); repeats at `debug` (#5840).
            if curation_flag_first_sighting(target.id, package, rule_id) {
                tracing::warn!(
                    repo_id = %target.id,
                    repo_key = %target.key,
                    package = %package,
                    rule_id = %rule_id,
                    reason = %eval.reason,
                    repeat_log_window_secs = CURATION_FLAG_LOG_WINDOW.as_secs(),
                    "curation flagged a proxy download; serving it (no review queue on the proxy path)"
                );
            } else {
                tracing::debug!(
                    repo_id = %target.id,
                    repo_key = %target.key,
                    package = %package,
                    rule_id = %rule_id,
                    reason = %eval.reason,
                    "curation flagged a proxy download again; serving it"
                );
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// How long a curation flag on a proxy download is logged at `warn` only once
/// per (repository, package, rule) (#5840).
const CURATION_FLAG_LOG_WINDOW: std::time::Duration = std::time::Duration::from_secs(3600);

/// Most (repository, package, rule) keys the flag-log dedup remembers.
const CURATION_FLAG_LOG_MAX_KEYS: usize = 10_000;

/// Whether this is the first flag of `package` by `rule_id` on `repo_id`
/// within [`CURATION_FLAG_LOG_WINDOW`] in this process (#5840).
pub(crate) fn curation_flag_first_sighting(repo_id: Uuid, package: &str, rule_id: Uuid) -> bool {
    use crate::services::log_throttle::FirstSighting;
    static SEEN: std::sync::OnceLock<FirstSighting<(Uuid, String, Uuid)>> =
        std::sync::OnceLock::new();
    SEEN.get_or_init(|| FirstSighting::new(CURATION_FLAG_LOG_WINDOW, CURATION_FLAG_LOG_MAX_KEYS))
        .first((repo_id, package.to_owned(), rule_id))
}

/// The members of a virtual repository whose OWN curation rules allow
/// `package`, in their original order (GHSA-hm87-38mh-69vr).
///
/// The entry gate of a download reads only the repository named in the URL, so
/// each Remote member's rules are applied here before the member may serve. A
/// member that blocks is left out and one that does not still resolves, as on
/// the PyPI member walk (#2912). When the rules leave no member at all, the
/// first block is the answer, so the client reads the same refusal the Remote
/// itself gives. A policy that cannot be read refuses the request as retryable.
/// Hosted members are never curated ([`evaluate_curation`]).
pub async fn curation_allowed_members(
    db: &PgPool,
    members: Vec<Repository>,
    package: &str,
    version: Option<&str>,
) -> Result<Vec<Repository>, CurationBlock> {
    let mut verdicts = Vec::with_capacity(members.len());
    for member in members {
        let verdict = evaluate_curation(db, &member, package, version).await;
        verdicts.push((member, verdict));
    }
    members_left_by_curation(verdicts)
}

/// The members a walk may still ask, from each one's own curation verdict: the
/// rule [`curation_allowed_members`] describes, for a caller that evaluates the
/// members itself.
pub fn members_left_by_curation(
    verdicts: Vec<(Repository, Result<(), CurationBlock>)>,
) -> Result<Vec<Repository>, CurationBlock> {
    let mut allowed = Vec::with_capacity(verdicts.len());
    let mut first_block = None;
    for (member, verdict) in verdicts {
        match verdict {
            Ok(()) => allowed.push(member),
            Err(block) if block.unavailable => return Err(block),
            Err(block) => {
                tracing::debug!(
                    member_key = %member.key,
                    package = %block.package,
                    "virtual member left out: its curation rules block the package"
                );
                first_block.get_or_insert(block);
            }
        }
    }
    match first_block {
        Some(block) if allowed.is_empty() => Err(block),
        _ => Ok(allowed),
    }
}
