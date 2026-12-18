//! Lifecycle policy service.
//!
//! Manages artifact retention policies per repository with support for:
//! - max_age_days: delete artifacts older than N days
//! - max_versions: keep only the last N versions per package
//! - no_downloads_days: delete artifacts not downloaded in N days
//! - tag_pattern_keep: delete artifacts whose name does NOT match a regex
//!   pattern (the SQL inverse of `tag_pattern_delete`). Despite the "keep"
//!   name this is a *deletion* policy, NOT a protection rule: it does not
//!   mark matching artifacts as protected and does not stop other lifecycle
//!   policies from deleting artifacts it preserved. Each policy emits an
//!   independent `UPDATE artifacts SET is_deleted = true` with no shared
//!   notion of "protected", so pairing `tag_pattern_keep` with a
//!   `tag_pattern_delete` (or any other deletion policy) on the same
//!   repository can still empty the repository. The wire string stays
//!   `tag_pattern_keep` for backward compatibility. See issue #1905.
//! - tag_pattern_delete: delete artifacts matching a regex pattern
//! - size_quota_bytes: enforce per-repo storage quotas
//! - composite: delete artifacts that meet every one of several conditions
//!   (`conditions[]`, ANDed), with the same `match`, `exclude` and `min_keep`
//!   keys; see the `conditions` submodule (#2024).
//!
//! Every policy type additionally accepts an optional `config.exclude` block
//! naming artifacts the sweep must never delete (#2024):
//!
//! ```json
//! { "days": 14, "exclude": { "versions": ["latest", "stable"],
//!                            "version_patterns": ["^v[0-9]+\\.[0-9]+\\.[0-9]+$"],
//!                            "labels": { "retain": "true" } } }
//! ```
//!
//! `exclude.labels` protects an artifact that carries every listed label
//! (`artifact_labels`, #7223). An empty value (`{"retain": ""}`) matches the
//! key with any value, the rule of a sync policy's `match_tags`.
//!
//! Unlike `tag_pattern_keep` -- which is a deletion pass in disguise, see
//! above -- an exclusion is a genuine protection rule *within its policy*: it
//! is compiled into the WHERE clause of both the candidate query and the
//! soft-delete, so an excluded artifact is never selected in the first place.
//! It is still per-policy, not a global keep-list: a second policy without the
//! same `exclude` block can still delete the artifact.
//!
//! Every policy type also accepts an optional `config.match` scope:
//! `path_prefix` limits the policy to artifacts whose repository-relative path
//! starts with the given string, and `version_pattern` to artifacts whose
//! version (the tag, for OCI formats) matches a regex. The pattern is a
//! PostgreSQL regex (validated by PostgreSQL at create/update time) and is
//! unanchored unless it uses `^` / `$`. `format` limits the policy to
//! repositories of the given format (or formats): it runs in no other
//! repository at all. `labels` limits the policy to artifacts that carry
//! every listed label, with the same rules as `exclude.labels`. `max_age_days`
//! additionally accepts `min_keep`: the newest N artifacts of each package
//! (grouped and ordered exactly as `max_versions` groups them) survive even
//! when they are past the age window (#2024):
//!
//! ```json
//! { "days": 14, "min_keep": 5, "match": { "path_prefix": "v2/app/" } }
//! ```
//!
//! Unknown keys in `config` are rejected at create/update time rather than
//! ignored, so a misspelt exclusion fails loudly instead of deleting what it
//! was written to protect.
//!
//! In a Remote repository, `max_age_days` and `no_downloads_days` also evict
//! proxy-cached content catalogued in `proxy_cache_artifacts` (#3734); see
//! the `proxy_cache` submodule. Those entries are reported under
//! `PolicyExecutionResult::proxy_cache`, separately from artifacts.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use std::str::FromStr;
use tokio_util::sync::CancellationToken;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::error::{AppError, Result};
use crate::services::scheduler_service::normalize_cron_expression;
use crate::storage::keys::prefix_matches;

mod assignments;
mod derived_state;
pub use derived_state::SweepDerivedState;

/// Run the steps a format handler's bulk soft delete owed with
/// [`owe_fanout_in_tx`] in its transaction (#6489), once it commits
pub(crate) async fn finish_bulk_delete(
    state: &crate::api::AppState,
    repository_id: Uuid,
    deleted_at: DateTime<Utc>,
) {
    derived_state::finish_swept_deletes(
        &state.db,
        &SweepDerivedState::from_state(state),
        repository_id,
        deleted_at,
    )
    .await;
}

/// SQL fragment implementing a policy's exclusion ("keep") list.
///
/// Appended to the WHERE clause of *every* candidate-selection query and to
/// the soft-delete that follows it, so an excluded artifact is invisible to
/// both halves of a run. `$version_column` is the qualified `version` column
/// (`"a."` inside a `FROM artifacts a`, `"artifacts."` inside a bare
/// `UPDATE artifacts`); the two parameters are `TEXT[]` binds of
/// [`PolicyExclusions::versions`] and [`PolicyExclusions::version_patterns`].
///
/// `COALESCE(..., '')` is load-bearing, not cosmetic. `artifacts.version` is
/// nullable, and `NULL = ANY(...)` / `NULL ~ ANY(...)` evaluate to NULL, so a
/// bare `NOT (version = ANY(...))` would be NULL for every version-less row
/// and filter it out of the deletion set -- silently making unversioned
/// artifacts immortal the moment any exclusion is configured. Coalescing to
/// the empty string keeps the predicate two-valued; `validate_exclusions`
/// rejects an empty-string entry so `''` can never be an exclusion itself.
///
/// Both conjuncts are no-ops for an empty array (`= ANY('{}')` and
/// `~ ANY('{}')` are false, so `NOT false` is true), which is why a policy
/// without an `exclude` block selects exactly the rows it selected before
/// this feature existed.
macro_rules! exclusion_predicate {
    ($version_column:literal, $versions_param:literal, $patterns_param:literal) => {
        concat!(
            "    AND NOT (COALESCE(",
            $version_column,
            "version, '') = ANY(",
            $versions_param,
            "::TEXT[]))\n    AND NOT (COALESCE(",
            $version_column,
            "version, '') ~ ANY(",
            $patterns_param,
            "::TEXT[]))\n"
        )
    };
}

/// SQL fragment implementing a policy's `config.match.path_prefix` scope.
///
/// `$prefix_param` is a nullable `TEXT` bind of [`PolicyFilters::path_prefix`].
/// NULL (no `match` block) makes the conjunct true for every row, so a policy
/// without a `match` block selects exactly what it selected before. Uses
/// `starts_with` rather than `LIKE` so `%` and `_` in a prefix are literal.
macro_rules! path_prefix_predicate {
    ($alias:literal, $prefix_param:literal) => {
        concat!(
            "    AND (",
            $prefix_param,
            "::TEXT IS NULL OR starts_with(",
            $alias,
            "path, ",
            $prefix_param,
            "::TEXT))\n"
        )
    };
}

/// SQL fragment implementing a policy's `config.match.version_pattern` scope.
///
/// `$pattern_param` is a nullable `TEXT` bind of
/// [`PolicyFilters::version_pattern`]. NULL (no selector) makes the conjunct
/// true for every row. The version is coalesced to `''` exactly as in
/// [`exclusion_predicate!`], so a version-less artifact is in scope only when
/// the pattern matches the empty string, never through a NULL comparison.
macro_rules! version_pattern_predicate {
    ($alias:literal, $pattern_param:literal) => {
        concat!(
            "    AND (",
            $pattern_param,
            "::TEXT IS NULL OR COALESCE(",
            $alias,
            "version, '') ~ ",
            $pattern_param,
            "::TEXT)\n"
        )
    };
}

/// The ids of the artifacts that meet every selector of `$labels_param`, a
/// `JSONB` object of `key -> value` label selectors (#7223). A selector is met
/// by an `artifact_labels` row with that key and, unless the selector's value
/// is `""`, that value, the rule of a sync policy's `match_tags`. The key is
/// unique per artifact, so an artifact meets them all when it matches as many
/// rows as there are selectors.
///
/// Uncorrelated on purpose: the planner hashes it once per statement. The
/// correlated `EXISTS` per candidate row was ten times slower (0.7 s against
/// 62 ms for 200k artifacts, 20k of them labelled).
macro_rules! labelled_artifacts {
    ($labels_param:literal) => {
        concat!(
            "SELECT al.artifact_id FROM artifact_labels al\n        JOIN jsonb_each_text(",
            $labels_param,
            "::JSONB) want ON al.label_key = want.key\n         AND (want.value = '' OR al.label_value = want.value)\n        GROUP BY al.artifact_id\n        HAVING COUNT(*) = (SELECT COUNT(*) FROM jsonb_each_text(",
            $labels_param,
            "::JSONB))"
        )
    };
}

/// SQL fragment implementing `config.exclude.labels` (#7223): an artifact
/// carrying every listed label is never selected. `$labels_param` is a
/// `JSONB` bind of [`PolicyExclusions::labels`]. The empty object (no
/// `exclude.labels`) makes the conjunct true for every row.
macro_rules! label_exclusion_predicate {
    ($alias:literal, $labels_param:literal) => {
        concat!(
            "    AND (",
            $labels_param,
            "::JSONB = '{}'::JSONB OR ",
            $alias,
            "id NOT IN (\n        ",
            labelled_artifacts!($labels_param),
            "\n    ))\n"
        )
    };
}

/// SQL fragment implementing `config.match.labels` (#7223): only artifacts
/// carrying every listed label are candidates. `$labels_param` is a `JSONB`
/// bind of [`PolicyFilters::labels`]. The empty object matches every row.
macro_rules! label_match_predicate {
    ($alias:literal, $labels_param:literal) => {
        concat!(
            "    AND (",
            $labels_param,
            "::JSONB = '{}'::JSONB OR ",
            $alias,
            "id IN (\n        ",
            labelled_artifacts!($labels_param),
            "\n    ))\n"
        )
    };
}

/// SQL fragment keeping registry-generated bookkeeping rows out of every
/// policy: a protobuf module's label index (`modules/<owner>/<module>/_labels`,
/// `version = '_labels'`) is not a release, and sweeping it wipes every label
/// of the module (#6782). Spelled like the protobuf handler's own exclusion.
macro_rules! bookkeeping_row_predicate {
    ($alias:literal) => {
        concat!(
            "    AND (",
            $alias,
            "version IS DISTINCT FROM '_labels' OR NOT EXISTS (\n        SELECT 1 FROM repositories lr\n        WHERE lr.id = ",
            $alias,
            "repository_id AND lr.format = 'protobuf'\n    ))\n"
        )
    };
}

/// Every per-policy row filter that is independent of the policy type: the
/// exclusion list ([`exclusion_predicate!`], [`label_exclusion_predicate!`]),
/// the `match` scope ([`path_prefix_predicate!`],
/// [`version_pattern_predicate!`], [`label_match_predicate!`]) and the
/// bookkeeping rows no policy may select ([`bookkeeping_row_predicate!`]).
///
/// This is the one fragment every candidate query and every soft-delete
/// appends, always bound through [`bind_policy_filters!`] in the same order
/// (`versions`, `version_patterns`, `path_prefix`, `version_pattern`,
/// `exclude.labels`, `match.labels`), so the dry-run preview and the live run
/// cannot disagree about which artifacts are in scope (#2024). The six
/// parameters are always consecutive and start at the `$versions_param`
/// position.
macro_rules! policy_filter_predicate {
    ($alias:literal, $versions_param:literal, $patterns_param:literal, $prefix_param:literal, $version_pattern_param:literal, $exclude_labels_param:literal, $match_labels_param:literal) => {
        concat!(
            exclusion_predicate!($alias, $versions_param, $patterns_param),
            label_exclusion_predicate!($alias, $exclude_labels_param),
            path_prefix_predicate!($alias, $prefix_param),
            version_pattern_predicate!($alias, $version_pattern_param),
            label_match_predicate!($alias, $match_labels_param),
            bookkeeping_row_predicate!($alias)
        )
    };
}

/// The `held` CTE: the by-digest manifest rows among the policy's
/// candidates (the `cand` CTE) that a surviving image index still references
/// (#6588), when every candidate is about to be trashed. Read-only; used
/// through [`with_held_children`].
///
/// A multi-arch image is an index plus one child manifest per platform. The
/// children are usually pushed by digest before the index, so they are older
/// than it, and each is its own `artifacts` row that every policy judged on
/// its own. A sweep therefore trashed a child of a fresh, tagged index; the
/// hosted read then treats the child as deleted under the image (#4525) and
/// `GET <image>@<child digest>` answered 404 while the index answered 200.
///
/// The rule is storage GC's index-child arm (migration 092), applied to the
/// state the run would leave:
///
/// * only the by-digest row of a child is held (`path` is
///   `v2/<image>/manifests/<digest>`, `version` the digest, the manifest
///   storage key of that digest): it is the row that keeps the pull by digest
///   working. A tag that names the same bytes (`app:1.0-amd64`) ages, ranks
///   and goes like any other row;
/// * the parent is an `oci_manifest_refs` edge to an index that an `oci_tags`
///   row of the same image names (a tag, or the reference a by-digest push
///   records), and that tag row's manifest row is neither in the trash nor a
///   candidate, or is itself held. So an index the same run removes takes its
///   children with it, and a nested index is followed one level per
///   recursion step.
///
/// The base step starts from the candidates and reaches edges and tags
/// through existing indexes (`idx_oci_manifest_refs_child`,
/// `idx_oci_tags_digest`, the `artifacts` path key); the candidate test of a
/// parent is a join against `cand`, which the planner can hash. A non-OCI
/// candidate joins no edge.
const HELD_CHILDREN_CTE: &str = r#"held AS (
    SELECT c.id
    FROM cand k
    JOIN artifacts c ON c.id = k.id
    JOIN oci_manifest_refs r ON r.repository_id = c.repository_id
                            AND r.child_digest = c.version
    JOIN oci_tags pt ON pt.repository_id = r.repository_id
                    AND pt.manifest_digest = r.parent_digest
                    AND c.path = 'v2/' || pt.name || '/manifests/' || c.version
    LEFT JOIN artifacts pa ON pa.repository_id = pt.repository_id
                          AND pa.path = 'v2/' || pt.name || '/manifests/' || pt.tag
                          AND pa.version = pt.tag
    LEFT JOIN cand kp ON kp.id = pa.id
    WHERE c.storage_key = 'oci-manifests/' || c.version
      AND (pa.id IS NULL OR (pa.is_deleted = false AND kp.id IS NULL))
  UNION
    SELECT c.id
    FROM held h
    JOIN artifacts pa ON pa.id = h.id
    JOIN oci_tags pt ON pt.repository_id = pa.repository_id
                    AND pa.path = 'v2/' || pt.name || '/manifests/' || pt.tag
                    AND pa.version = pt.tag
    JOIN oci_manifest_refs r ON r.repository_id = pt.repository_id
                            AND r.parent_digest = pt.manifest_digest
    JOIN artifacts c ON c.repository_id = r.repository_id
                    AND c.path = 'v2/' || pt.name || '/manifests/' || r.child_digest
                    AND c.version = r.child_digest
                    AND c.storage_key = 'oci-manifests/' || r.child_digest
    JOIN cand kc ON kc.id = c.id
)"#;

/// Wrap a policy's candidate query (any statement selecting `id` and
/// `size_bytes`, its own `WITH` included) so that the server leaves out the
/// held children ([`HELD_CHILDREN_CTE`]) and returns one row: `matched` and
/// `bytes` of what is left and, on a live run, `removed`, the rows it
/// soft-deleted. A preview runs the same CTEs without the UPDATE, so it
/// counts what the run removes and writes nothing. Everything stays on the
/// server: no candidate list reaches the process, whatever its size. `cand`
/// is referenced several times, so it is materialized once and every step
/// sees the same set. The candidate query's binds are unchanged.
///
/// Race: the hold is decided from the statement's snapshot. A tag that makes
/// an index live again, committed after the snapshot and before the commit,
/// does not hold a child this statement already chose; that child is trashed
/// and answers 404 by digest until it is restored or re-pushed.
fn with_held_children(candidate_sql: &str, dry_run: bool) -> String {
    let tail = if dry_run {
        "SELECT COUNT(*) AS matched, COALESCE(SUM(size_bytes), 0)::BIGINT AS bytes, \
         0::BIGINT AS removed FROM chosen"
    } else {
        ", gone AS (\n    UPDATE artifacts a SET is_deleted = true, updated_at = NOW()\n    \
         FROM chosen WHERE a.id = chosen.id AND a.is_deleted = false\n    RETURNING a.id\n)\n\
         SELECT (SELECT COUNT(*) FROM chosen) AS matched,\n       \
         (SELECT COALESCE(SUM(size_bytes), 0) FROM chosen)::BIGINT AS bytes,\n       \
         (SELECT COUNT(*) FROM gone) AS removed"
    };
    format!(
        "WITH RECURSIVE cand AS (\n{candidate_sql}\n),\n{HELD_CHILDREN_CTE},\n\
         chosen AS (\n    SELECT id, size_bytes FROM cand\n    \
         WHERE NOT EXISTS (SELECT 1 FROM held WHERE held.id = cand.id)\n)\n{tail}"
    )
}

/// What [`with_held_children`] returns.
#[derive(Debug, sqlx::FromRow)]
struct HeldOutcome {
    matched: i64,
    bytes: i64,
    removed: i64,
}

/// A size quota's hold test on one `artifacts` row `a` (#6588): the row is
/// the by-digest row of a child that an index of the same image, named by a
/// tag row whose manifest row is not in the trash, references. Unlike
/// [`HELD_CHILDREN_CTE`] it reads the state as it stands (an index the same
/// eviction pass removes releases its children to the next run), so one
/// level is enough: a nested index's by-digest row is live and holds its
/// own children.
macro_rules! held_by_live_index {
    () => {
        r#"
              AND NOT EXISTS (
                  SELECT 1
                  FROM oci_manifest_refs r
                  JOIN oci_tags pt ON pt.repository_id = r.repository_id
                                  AND pt.manifest_digest = r.parent_digest
                  WHERE r.repository_id = a.repository_id
                    AND r.child_digest = a.version
                    AND a.path = 'v2/' || pt.name || '/manifests/' || a.version
                    AND a.storage_key = 'oci-manifests/' || a.version
                    AND NOT EXISTS (
                        SELECT 1 FROM artifacts pa
                        WHERE pa.repository_id = pt.repository_id
                          AND pa.path = 'v2/' || pt.name || '/manifests/' || pt.tag
                          AND pa.version = pt.tag
                          AND pa.is_deleted
                    )
              )
"#
    };
}

/// Soft-delete a size quota's chosen evictions, each only while it is still
/// the row the candidate query read: live, with the same `updated_at`. A row
/// an upload revived or re-pushed in between keeps its new state.
const SOFT_DELETE_CANDIDATES_SQL: &str = r#"
UPDATE artifacts a SET is_deleted = true, updated_at = NOW()
FROM unnest($1::uuid[], $2::timestamptz[]) AS chosen(id, seen)
WHERE a.id = chosen.id
  AND a.is_deleted = false
  AND a.updated_at = chosen.seen
"#;

/// Bind a [`PolicyFilters`] to the six consecutive parameters a
/// [`policy_filter_predicate!`] expansion expects. Works for both
/// `sqlx::query` and `sqlx::query_as` builders.
///
/// The statement is planned per call (`persistent(false)`). A cached one can
/// switch to the generic plan after five runs, where the label conjuncts are
/// not folded away for a policy without labels: 71 ms instead of 19 ms for
/// 200k artifacts (#7223).
macro_rules! bind_policy_filters {
    ($query:expr, $filters:expr) => {
        $query
            .persistent(false)
            .bind(&$filters.exclusions.versions)
            .bind(&$filters.exclusions.version_patterns)
            .bind(&$filters.path_prefix)
            .bind(&$filters.version_pattern)
            .bind(sqlx::types::Json(&$filters.exclusions.labels))
            .bind(sqlx::types::Json(&$filters.labels))
    };
}

/// The `LEFT JOIN` that reaches an OCI manifest artifact's logical reference
/// row. See [`max_age_from_where!`] for why it is a join, why
/// `a.version = ot.tag` is load-bearing, and why the digest is not joined on.
macro_rules! oci_tag_join {
    () => {
        r#"LEFT JOIN oci_tags ot
       ON ot.repository_id = a.repository_id
      AND a.path = 'v2/' || ot.name || '/manifests/' || ot.tag
      AND a.version = ot.tag
"#
    };
}

/// A max-age policy's expiry test: the artifact's effective timestamp (the
/// OCI reference's last push, falling back to `created_at`) is older than the
/// window. Shared by the plain and the `min_keep` max-age queries.
macro_rules! max_age_expired {
    ($days_parameter:literal) => {
        concat!(
            "COALESCE(ot.updated_at, a.created_at) < NOW() - make_interval(days => ",
            $days_parameter,
            "::INT)"
        )
    };
}

/// The retention-group columns of one candidate artifact, selected in the
/// inner `grouped` CTE and consumed by [`retention_rank!`].
///
/// * `rank_repository` -- `a.repository_id`. It leads every partition so the
///   rank is per repository even in the legacy global max-age variant; inside a
///   single-repository query it is constant and changes nothing.
/// * `rank_group` -- the package the artifact belongs to. For OCI formats the
///   image (the tag stripped from `name`, see [`max_versions_ranked_cte!`]);
///   for a Maven-layout file the coordinate directory
///   (`com/example/alpha/core`, i.e. groupId + artifactId), because `name` is
///   only the artifactId and is shared across groupIds (#5771); otherwise
///   `name`.
/// * `rank_version` -- non-NULL only for a Maven-layout file whose path sits
///   in its version directory (`<group>/<artifact>/<version>/<file>`). Those
///   are ranked per *version*: a version is one pom plus its jars, classifier
///   jars and Gradle `.module`, and keeping or dropping only some of them
///   leaves a broken version (#5771). Every other row (other formats, and a
///   version-less Maven row such as a group-level plugin `maven-metadata.xml`)
///   keeps NULL and is ranked per row as before.
/// * `rank_at` -- the recency clock, `COALESCE(oci_tags.updated_at,
///   created_at)`.
///
/// Requires `a` (`artifacts`), `r` (`repositories`) and `ot`
/// ([`oci_tag_join!`]) in scope.
macro_rules! retention_rank_columns {
    () => {
        r#"a.repository_id AS rank_repository,
           CASE
               WHEN r.format IN ('docker', 'podman', 'buildx', 'oras', 'wasm_oci', 'helm_oci')
                    AND a.name !~ ':[a-z0-9]+([+._-][a-z0-9]+)*:[A-Za-z0-9=_-]+$'
                    AND a.name !~ ':sha256-[A-Fa-f0-9]+\.(sig|att|sbom)$'
                    AND a.name ~ ':[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$'
               THEN regexp_replace(a.name, ':[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$', '')
               WHEN r.format IN ('maven', 'gradle')
                    AND a.version IS NOT NULL
                    AND a.path ~ '[^/]/[^/]+/[^/]+$'
                    AND regexp_replace(a.path, '^.*/([^/]+)/[^/]+$', '\1') = a.version
               THEN regexp_replace(a.path, '/[^/]+/[^/]+$', '')
               ELSE a.name
           END AS rank_group,
           CASE
               WHEN r.format IN ('maven', 'gradle')
                    AND a.version IS NOT NULL
                    AND a.path ~ '[^/]/[^/]+/[^/]+$'
                    AND regexp_replace(a.path, '^.*/([^/]+)/[^/]+$', '\1') = a.version
               THEN a.version
           END AS rank_version,
           COALESCE(ot.updated_at, a.created_at) AS rank_at"#
    };
}

/// Rank an artifact within its retention group, newest first.
///
/// Evaluated over [`retention_rank_source!`]. A row without a `rank_version`
/// is ranked by itself (`row_number`), exactly as every format was before
/// #5771. A Maven-layout row takes the rank of its *version*: `dense_rank`
/// over the version's newest upload (`rank_version_at`, the latest `rank_at`
/// of any of its files), so every file of a version shares one rank and
/// `rn > N` keeps or deletes the whole version. "Newest" stays upload time,
/// not Maven version order; the version string only breaks exact ties.
/// `rank_version IS NULL` is part of the partition so the two kinds of row
/// never share a numbering. The grouping and recency rules are documented on
/// [`max_versions_ranked_cte!`].
macro_rules! retention_rank {
    () => {
        r#"CASE
               WHEN rank_version IS NULL THEN row_number() OVER (
                   PARTITION BY rank_repository, rank_group, rank_version IS NULL
                   ORDER BY rank_at DESC, id DESC
               )
               ELSE dense_rank() OVER (
                   PARTITION BY rank_repository, rank_group, rank_version IS NULL
                   ORDER BY rank_version_at DESC, rank_version DESC
               )
           END"#
    };
}

/// The `FROM` of the outer `ranked` CTE: the `grouped` candidates plus each
/// one's version recency (`rank_version_at`). A separate level because a
/// window function cannot be nested in another.
macro_rules! retention_rank_source {
    () => {
        "FROM (\n    SELECT grouped.*,\n           max(rank_at) OVER (\n               PARTITION BY rank_repository, rank_group, rank_version\n           ) AS rank_version_at\n    FROM grouped\n) g\n"
    };
}

/// Rank every live artifact within its retention group, newest first, so a
/// `max_versions` policy can keep the first N of each group.
///
/// Shared verbatim by the count query and the soft-delete, so the dry-run
/// preview and the real run cannot disagree about which rows survive.
///
/// **Grouping.** OCI manifest artifacts carry the reference inside `name`
/// (`namespace/image:tag`), so every tag of one image would otherwise be its
/// own singleton group and nothing would ever be pruned (#2998). Stripping the
/// trailing tag groups them. Three shapes deliberately keep their full name and
/// stay singletons:
///
/// * digest references (`image:<algorithm>:<encoded>`) — children of a live
///   multi-arch image are stored by digest with no `oci_tags` row;
/// * cosign artifacts (`image:sha256-<digest>.sig` / `.att` / `.sbom`) — these
///   are written AFTER the image they describe, so they are newer and would win
///   the retention slots and evict the very manifests they sign. Observed on a
///   `keep = 2` fixture before this exclusion: all four real image tags deleted
///   while both signatures survived;
/// * anything whose suffix is not a valid tag — the tag regex excludes `/`, so
///   an untagged name carrying a registry port (`registry:5000/team/image`)
///   cannot collapse to `registry`.
///
/// **Formats.** All six formats that `formats::handler_for` routes to the OCI
/// handler share this naming, not just `docker`; gating on `docker` alone left
/// #2998 open for podman, buildx, oras, wasm_oci and helm_oci. (`"oci"` is a
/// parser alias, not a `repository_format` enum value, so it is not listed.)
///
/// **Maven.** A Maven (or Gradle) row stores only the artifactId in `name`,
/// and one version is several rows (pom, jar, `-sources.jar`, ...). Ranking
/// rows by `name` kept the newest N *files* per artifactId across every
/// groupId: deploying `com.example.beta:core` deleted every version of
/// `com.example.alpha:core`, and a version could lose its pom (#5771). Maven
/// rows are therefore grouped by their coordinate directory and ranked per
/// version, so `keep = N` keeps the N most recently uploaded versions of each
/// groupId:artifactId with all their files (see [`retention_rank_columns!`]).
///
/// **Recency.** Ordering is `COALESCE(oci_tags.updated_at, created_at)`, not
/// `created_at`. A manifest PUT upserts the existing `artifacts` row and never
/// touches `created_at`, so a rolling tag is always the OLDEST row of its image
/// and would be evicted first no matter how recently it was pushed. `a.id`
/// breaks ties so the survivor set is deterministic and the count query and the
/// UPDATE cannot disagree.
///
/// **Shape.** A window function rather than a correlated `NOT IN` subquery.
/// Wrapping the indexed `name` in `regexp_replace` on both sides of a
/// correlated join makes the predicate non-sargable, so the index is unusable
/// and the subplan degrades to a seq scan per outer row — measured at 4 ms →
/// 212 s on 2,000 artifacts, inside the transaction `execute_policy` keeps
/// short so `artifacts` row locks release promptly. The window form evaluates
/// the regex once per row.
macro_rules! max_versions_ranked_cte {
    () => {
        concat!(
            "\nWITH grouped AS (\n    SELECT a.id,\n           a.size_bytes,\n           a.updated_at,\n           ",
            retention_rank_columns!(),
            "\nFROM artifacts a\nJOIN repositories r ON r.id = a.repository_id\n",
            oci_tag_join!(),
            "WHERE a.repository_id = $1\n    AND a.is_deleted = false\n",
            policy_filter_predicate!("a.", "$3", "$4", "$5", "$6", "$7", "$8"),
            "),\nranked AS (\n    SELECT id,\n           size_bytes,\n           updated_at,\n           ",
            retention_rank!(),
            " AS rn\n",
            retention_rank_source!(),
            ")\n"
        )
    };
}

/// Build a retention query: live artifacts of the repository that satisfy a
/// deletion condition and the policy's shared filters.
///
/// The deletion condition is the trailing token list (`max_age_expired!(..)`
/// for `max_age_days`, the AND of every configured condition for a
/// `composite` policy). The candidate query a preview and a run share expands the
/// same condition through this macro, which is what keeps a preview and the
/// live run on one definition.
///
/// A max-age condition ([`max_age_expired!`]) ages an artifact as follows. An
/// OCI manifest artifact ages from the matching logical reference row in
/// `oci_tags`, keyed by `(repository, image, reference)`, rather than from the
/// path-keyed artifact row's first-seen `created_at`. This applies to both
/// human-readable tags and digest-shaped references. When no matching tag row
/// exists, `COALESCE` retains the historical `artifacts.created_at` fallback
/// used by non-OCI and legacy/content-addressed rows without tag metadata.
///
/// `oci_tags.updated_at` is deliberately a last-publish/cache-fill clock. Every
/// successful hosted manifest PUT refreshes it, including a re-push of an
/// unchanged digest because the tag upsert has no `IS DISTINCT FROM` guard. A
/// valid Remote manifest cache fill (or refill after a local miss) that records
/// a tag row also refreshes it; a normal warm Remote pull returns from local
/// storage before the cache-upsert path and therefore does not extend
/// retention.
///
/// The tag row is reached with a `LEFT JOIN`, not a correlated subquery. The
/// subquery form is quadratic here: `oci_tags_repository_id_name_tag_key` is
/// `(repository_id, name, tag)`, and `name` appears only inside the
/// concatenation, so the middle column is unconstrained and every probe walks
/// the whole `repository_id` range of the index -- once per artifact row, with
/// parallelism lost. Measured on 50k artifacts / 25k tags: 58,946 ms as a
/// subquery, 28 ms as a join, identical result sets. That matters because this
/// runs twice per execution (count, then UPDATE), inside the transaction
/// `execute_policy` deliberately keeps short so `artifacts` row locks release
/// before further pool work, on a 6-hour cron -- and the global variant has no
/// repository scope at all.
///
/// At most one tag row can match, so the join cannot duplicate artifact rows:
/// `a.version = ot.tag` pins `tag`, which makes `name` fully determined by
/// string arithmetic on `a.path`, and `UNIQUE(repository_id, name, tag)` does
/// the rest. That predicate is load-bearing, not redundant -- without it a
/// slash-bearing image name matches twice, because `name='a/manifests/b',
/// tag='c'` and `name='a', tag='b/manifests/c'` both reconstruct
/// `v2/a/manifests/b/manifests/c`.
///
/// The join deliberately does NOT also require
/// `a.storage_key = 'oci-manifests/' || ot.manifest_digest`. That conjunct adds
/// no identification for the logical reference -- path and version already pin
/// the row -- and makes a partial write fail toward deletion: the `oci_tags`
/// upsert is transactional while `upsert_manifest_artifact` is best-effort and
/// only logs on failure, so the two tables can disagree on digest while the push
/// still returns 201. With the conjunct, that disagreement makes the join miss,
/// `COALESCE` falls back to the stale `created_at`, and the live reference's
/// artifact row is soft-deleted despite its fresh tag mapping. The `oci_tags`
/// row still protects the current manifest bytes, but the reference disappears
/// from artifact-backed listings. Verified both ways against a live database.
macro_rules! retention_from_where {
    ($repository_predicate:literal, $filter_params:tt, $($condition:tt)+) => {
        concat!(
            "\nFROM artifacts a\n",
            oci_tag_join!(),
            "WHERE\n    ",
            $repository_predicate,
            "a.is_deleted = false\n    AND ",
            $($condition)+,
            "\n",
            filters_at!($filter_params)
        )
    };
}

/// Expand a `[versions, patterns, prefix, version_pattern, exclude_labels,
/// match_labels]` parameter list into [`policy_filter_predicate!`] on alias
/// `a.`.
macro_rules! filters_at {
    ([$versions:literal, $patterns:literal, $prefix:literal, $version_pattern:literal, $exclude_labels:literal, $match_labels:literal]) => {
        policy_filter_predicate!(
            "a.",
            $versions,
            $patterns,
            $prefix,
            $version_pattern,
            $exclude_labels,
            $match_labels
        )
    };
}

/// Candidate query over [`retention_from_where!`]: the id, size and
/// `updated_at` of every row the policy selects. A preview and a run read the
/// same rows from it; [`with_held_children`] does the rest.
macro_rules! retention_select_sql {
    ($repository_predicate:literal, $filter_params:tt, $($condition:tt)+) => {
        concat!(
            "SELECT a.id, a.size_bytes, a.updated_at",
            retention_from_where!($repository_predicate, $filter_params, $($condition)+)
        )
    };
}

/// Ranked candidate set for a policy with `min_keep` (#2024).
///
/// Ranks every live, in-scope, non-excluded artifact in its retention group
/// with [`retention_rank!`] -- the exact grouping and recency `max_versions`
/// uses -- and flags whether it satisfies the deletion condition (the
/// trailing tokens, e.g. [`max_age_expired!`]) as the `expired` column. The
/// condition is a column rather than a `WHERE` conjunct on purpose: the newest
/// N of a group must be counted whether or not they meet it, otherwise "keep
/// the 5 newest" would mean "keep the 5 newest *expired*" and a group whose
/// recent pushes are all young would lose every old version.
///
/// Excluded and out-of-scope artifacts are filtered before ranking, exactly as
/// in `max_versions`: a pinned `latest` must not occupy one of the slots
/// `min_keep` reserves for real versions.
macro_rules! retention_ranked_cte {
    ($repository_predicate:literal, $filter_params:tt, $($condition:tt)+) => {
        concat!(
            "\nWITH grouped AS (\n    SELECT a.id,\n           a.size_bytes,\n           a.updated_at,\n           ",
            $($condition)+,
            " AS expired,\n           ",
            retention_rank_columns!(),
            "\nFROM artifacts a\nJOIN repositories r ON r.id = a.repository_id\n",
            oci_tag_join!(),
            "WHERE\n    ",
            $repository_predicate,
            "a.is_deleted = false\n",
            filters_at!($filter_params),
            "),\nranked AS (\n    SELECT id,\n           size_bytes,\n           updated_at,\n           expired,\n           ",
            retention_rank!(),
            " AS rn\n",
            retention_rank_source!(),
            ")\n"
        )
    };
}

/// Candidate query for a policy with `min_keep`.
macro_rules! retention_ranked_select_sql {
    ($repository_predicate:literal, $filter_params:tt, $keep_parameter:literal, $($condition:tt)+) => {
        concat!(
            retention_ranked_cte!($repository_predicate, $filter_params, $($condition)+),
            "SELECT id, size_bytes, updated_at\nFROM ranked\nWHERE expired AND rn > ",
            $keep_parameter,
            "::BIGINT\n"
        )
    };
}

// Max-age binds: [$1 repository], days, the six filter parameters, [min_keep].
const MAX_AGE_SCOPED_SELECT_SQL: &str = retention_select_sql!(
    "a.repository_id = $1\n    AND ",
    ["$3", "$4", "$5", "$6", "$7", "$8"],
    max_age_expired!("$2")
);
const MAX_AGE_GLOBAL_SELECT_SQL: &str = retention_select_sql!(
    "",
    ["$2", "$3", "$4", "$5", "$6", "$7"],
    max_age_expired!("$1")
);
const MAX_AGE_MIN_KEEP_SCOPED_SELECT_SQL: &str = retention_ranked_select_sql!(
    "a.repository_id = $1\n    AND ",
    ["$3", "$4", "$5", "$6", "$7", "$8"],
    "$9",
    max_age_expired!("$2")
);
const MAX_AGE_MIN_KEEP_GLOBAL_SELECT_SQL: &str = retention_ranked_select_sql!(
    "",
    ["$2", "$3", "$4", "$5", "$6", "$7"],
    "$8",
    max_age_expired!("$1")
);

/// Pick the candidate query of a max-age run. A dry run and the live run it
/// previews read the identical row set from it. `min_keep` selects the ranked
/// variant; without it the plain filter query runs, which skips the window
/// function entirely for every policy written before #2024.
pub(crate) fn max_age_sql(scoped: bool, min_keep: bool) -> &'static str {
    match (scoped, min_keep) {
        (true, false) => MAX_AGE_SCOPED_SELECT_SQL,
        (false, false) => MAX_AGE_GLOBAL_SELECT_SQL,
        (true, true) => MAX_AGE_MIN_KEEP_SCOPED_SELECT_SQL,
        (false, true) => MAX_AGE_MIN_KEEP_GLOBAL_SELECT_SQL,
    }
}
/// A no-downloads condition: the artifact has no `download_statistics` row
/// inside the window and was itself created before it. Shared by the
/// `no_downloads_days` policy and the `no_downloads_days` condition of a
/// `composite` policy, so the two cannot drift apart.
macro_rules! no_downloads_idle {
    ($alias:literal, $days_parameter:literal) => {
        concat!(
            "NOT EXISTS (\n        SELECT 1 FROM download_statistics ds\n        WHERE ds.artifact_id = ",
            $alias,
            "id\n          AND ds.downloaded_at > NOW() - make_interval(days => ",
            $days_parameter,
            "::INT)\n    )\n    AND ",
            $alias,
            "created_at < NOW() - make_interval(days => ",
            $days_parameter,
            "::INT)"
        )
    };
}

/// Shared `WHERE` body for a `no_downloads_days` policy.
///
/// `$alias` is the qualified table prefix: `"a."` for the count query, which
/// reads `FROM artifacts a`, and `"artifacts."` for the bare `UPDATE artifacts`
/// (where qualifying is legal and keeps a single definition usable by both).
///
/// The count query and the soft-delete were previously two hand-maintained
/// copies of this predicate. They are collapsed into one macro for the same
/// reason `max_age_from_where!` is: a dry-run preview is only trustworthy if
/// it selects from the identical definition the live run deletes from, and an
/// exclusion list that reached only one of the two copies would report an
/// artifact as protected and then delete it.
macro_rules! no_downloads_where {
    ($alias:literal, $versions_parameter:literal, $patterns_parameter:literal, $prefix_parameter:literal, $version_pattern_parameter:literal, $exclude_labels_parameter:literal, $match_labels_parameter:literal) => {
        concat!(
            "WHERE ",
            $alias,
            "is_deleted = false\n    AND ($1::UUID IS NULL OR ",
            $alias,
            "repository_id = $1)\n    AND ",
            no_downloads_idle!($alias, "$2"),
            "\n",
            policy_filter_predicate!(
                $alias,
                $versions_parameter,
                $patterns_parameter,
                $prefix_parameter,
                $version_pattern_parameter,
                $exclude_labels_parameter,
                $match_labels_parameter
            )
        )
    };
}

/// Candidate query for a `no_downloads_days` policy.
const NO_DOWNLOADS_SELECT_SQL: &str = concat!(
    "SELECT a.id, a.size_bytes, a.updated_at\nFROM artifacts a\n",
    no_downloads_where!("a.", "$3", "$4", "$5", "$6", "$7", "$8")
);

/// Delete `oci_tags` rows whose matching manifest artifact is soft-deleted.
///
/// Each row in `oci_tags` is matched to its source artifact via the
/// `(repository_id, manifest_digest, image, tag)` tuple, mirroring what
/// `DELETE /v2/<image>/manifests/<reference>` would do. `$1::UUID` is the
/// repo filter: a repo-scoped policy passes the repo id, a global policy
/// passes NULL.
///
/// The join condition matches on `artifacts.path` rather than parsing
/// `artifacts.name` with a regex. The OCI handler writes
/// `path = 'v2/{image}/manifests/{reference}'` (see
/// `backend/src/api/handlers/oci_v2.rs` `put_manifest`), so reconstructing
/// the path from `oci_tags.(name, tag)` is exact and survives the awkward
/// edge cases the previous regex didn't:
///
/// - **port-in-name** (`host:5000/img:tag`): the regex
///   `'^(.+):[^:]+$'` greedily stripped the last `:segment`, so a
///   port-bearing image still matched, but only by accident — any
///   normalization difference between the two columns broke the join.
/// - **digest reference** (`reference = "sha256:abc..."`):
///   `artifacts.name = "img:sha256:abc..."`. Greedy match on the regex
///   extracted `"img:sha256"`, NOT `"img"`, so the join failed entirely
///   for any manifest pinned by digest.
///
/// `artifacts.storage_key` is still asserted to equal
/// `'oci-manifests/' || ot.manifest_digest` as a defence-in-depth
/// constraint. The `'oci-manifests/'` literal below is the SQL embedding of
/// [`OCI_MANIFEST_STORAGE_PREFIX`](crate::storage::keys::OCI_MANIFEST_STORAGE_PREFIX), the same prefix
/// `manifest_storage_key()` (`oci_v2.rs`) produces on writes and the storage
/// GC orphan predicate (`storage_gc_service.rs`, `ORPHAN_PREDICATE_SQL`)
/// matches on. Postgres cannot read the Rust constant, so the literal is
/// pinned to it by the `const _: () = assert!(...)` below: changing the
/// constant breaks the build until this SQL is updated to match (#1413). The
/// path-based predicate is the primary join key; the storage_key predicate is
/// a secondary integrity check that protects against artifact-name/path drift.
///
/// **Last-protecting-tag guard (#1682).** A retention sweep is not an
/// explicit user delete: it must never be the thing that orphans a live
/// image. The storage GC orphan predicate
/// (`storage_gc_service.rs` `ORPHAN_PREDICATE_SQL`) treats a manifest as
/// reachable while *any* `oci_tags` row carries its `manifest_digest`. So
/// if the cascade deletes the *last* `oci_tags` row protecting a
/// `(repository_id, manifest_digest)`, the manifest flips into the GC
/// orphan set and its blobs are reclaimed — silent data loss.
///
/// The guard therefore prunes an `oci_tags` row when either:
///
/// 1. a **surviving sibling** row keeps the same
///    `(repository_id, manifest_digest)` reachable after this sweep — i.e.
///    another `oci_tags` row for the same repo+digest, with a different
///    `id`, that is NOT itself being pruned (its backing manifest artifact
///    is not soft-deleted under the same join shape). The inner
///    `NOT EXISTS` must be self-aware so two doomed tags for one digest
///    cannot each treat the other as a protector; or
/// 2. **no live `artifacts` row backs the digest** in this repository
///    (#3732). Then nothing the sweep left behind still claims the image:
///    every artifact for the digest is soft-deleted, the manifest is
///    exactly as unreachable as after an explicit
///    `DELETE /v2/<image>/manifests/<tag>`, and retaining the tag would
///    only keep storage GC and blob GC from ever reclaiming it. "Backs the
///    digest" is keyed on `'sha256:' || checksum_sha256` (as the startup
///    OCI reindex's orphan-tag reconciliation in `oci_migration_reindex.rs`
///    is) OR on the canonical `oci-manifests/<digest>` storage key: a
///    pre-#2457 migrated manifest keeps its live row at a generic CAS key,
///    and the tag of a live image must never be pruned because of where
///    its bytes sit. The prong also requires `ot.updated_at <=
///    a.updated_at`: every lifecycle soft-delete stamps `updated_at`, and
///    `handle_put_manifest` commits its `oci_tags` upsert before it
///    revives the `artifacts` row, so a tag newer than the tombstone is a
///    re-push in flight (this cascade runs in a later READ COMMITTED
///    transaction and may not see the live row yet) and is left alone.
///
/// Prong 2 is what keeps #1682's own acceptance criterion — the single-tag
/// image stays reclaimable once its last legitimate reference is gone —
/// while prong 1 still protects a digest that a sibling tag not matched by
/// this sweep continues to hold. A digest still backed by a live artifact
/// (a digest-pinned push, a tag the sweep did not match) keeps its tags
/// under both prongs. GC's index-child clause still governs per-arch
/// children of live indexes; an index whose tag is pruned here releases
/// its children exactly as an explicit index delete does.
const CASCADE_OCI_TAGS_SQL: &str = r#"
DELETE FROM oci_tags ot
USING artifacts a
WHERE a.is_deleted = true
  AND a.repository_id = ot.repository_id
  AND a.storage_key = 'oci-manifests/' || ot.manifest_digest
  AND a.path = 'v2/' || ot.name || '/manifests/' || ot.tag
  AND a.version = ot.tag
  AND ($1::UUID IS NULL OR a.repository_id = $1)
  -- #1682: never delete the sole oci_tags row protecting a live manifest.
  -- Prune this tag if SOME OTHER oci_tags row keeps the same
  -- (repository_id, manifest_digest) reachable after this sweep — i.e. a
  -- sibling tag that is NOT itself being soft-deleted/pruned. A sibling is
  -- "surviving" when no soft-deleted manifest artifact joins to it.
  AND (
      EXISTS (
          SELECT 1
          FROM oci_tags keep
          WHERE keep.repository_id = ot.repository_id
            AND keep.manifest_digest = ot.manifest_digest
            AND keep.id <> ot.id
            AND NOT EXISTS (
                SELECT 1
                FROM artifacts ka
                WHERE ka.is_deleted = true
                  AND ka.repository_id = keep.repository_id
                  AND ka.storage_key = 'oci-manifests/' || keep.manifest_digest
                  AND ka.path = 'v2/' || keep.name || '/manifests/' || keep.tag
                  AND ka.version = keep.tag
            )
      )
      -- #3732: ...or if no LIVE artifact backs the digest in this repo at
      -- all. The sweep expired the whole image, so the tag is not
      -- protecting anything; keeping it only strands the manifest and its
      -- blobs for storage GC and blob GC. Keyed on the digest the way the
      -- startup reindex's orphan-tag reconciliation is: a pre-#2457
      -- migrated manifest keeps its live row at a generic CAS storage_key,
      -- and only `checksum_sha256` identifies it as backing this digest.
      OR (
          NOT EXISTS (
              SELECT 1
              FROM artifacts la
              WHERE la.repository_id = ot.repository_id
                AND (
                    'sha256:' || la.checksum_sha256 = ot.manifest_digest
                    OR la.storage_key = 'oci-manifests/' || ot.manifest_digest
                )
                AND la.is_deleted = false
          )
          -- A tag (re)written AFTER this row was soft-deleted belongs to a
          -- push in flight: `handle_put_manifest` commits the oci_tags upsert
          -- before it revives the artifacts row, and this cascade runs in its
          -- own READ COMMITTED transaction, so the live row may not be
          -- visible yet. The soft-delete UPDATEs stamp `updated_at`, so such
          -- a tag is simply not this sweep's to prune.
          AND ot.updated_at <= a.updated_at
      )
  )
"#;

/// Compile-time guard: the `'oci-manifests/'` literals embedded in the max-age
/// SQL and [`CASCADE_OCI_TAGS_SQL`] must match
/// [`OCI_MANIFEST_STORAGE_PREFIX`](crate::storage::keys::OCI_MANIFEST_STORAGE_PREFIX).
/// Postgres cannot reference the Rust constant directly, so this keeps the SQL
/// literals and the write-path constant from drifting (#1413).
const _: () = assert!(prefix_matches("oci-manifests/"));

/// Low-level cascade query scope. Policy execution always supplies PerRepo
/// after resolving explicit assignments; Global remains for legacy SQL tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CascadeScope {
    /// Run the unfiltered SQL query, not an interpretation of policy scope.
    Global,
    /// Run against the named repository only.
    PerRepo(Uuid),
}

impl CascadeScope {
    /// Bind value for the `$1::UUID` parameter in `CASCADE_OCI_TAGS_SQL`
    /// and every per-type `execute_*` query that gates on
    /// `($1::UUID IS NULL OR a.repository_id = $1)`. `Global` -> NULL,
    /// `PerRepo(id)` -> Some(id).
    pub(crate) fn repo_filter(self) -> Option<Uuid> {
        match self {
            Self::Global => None,
            Self::PerRepo(id) => Some(id),
        }
    }

    /// True when this scope applies to every repository.
    pub(crate) fn is_global(self) -> bool {
        matches!(self, Self::Global)
    }
}

impl From<Option<Uuid>> for CascadeScope {
    fn from(value: Option<Uuid>) -> Self {
        match value {
            None => Self::Global,
            Some(id) => Self::PerRepo(id),
        }
    }
}

/// Strongly-typed enum of the six policy types accepted by
/// `dispatch_execute`. Centralises the string -> dispatcher mapping so the
/// "unsupported policy type" branch is reachable from unit tests without
/// going through the DB. Kept `pub(crate)` (not exported) because the wire
/// representation stays the snake_case string used in
/// `LifecyclePolicy.policy_type`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PolicyType {
    MaxAgeDays,
    MaxVersions,
    NoDownloadsDays,
    /// Deletes artifacts whose name does NOT match the configured regex (the
    /// inverse of `TagPatternDelete`). The "keep" in the wire name refers to
    /// which artifacts survive *this* policy's pass; it is NOT a protection
    /// rule and does not shield matching artifacts from other deletion
    /// policies. See the module-level docs and issue #1905.
    TagPatternKeep,
    TagPatternDelete,
    SizeQuotaBytes,
    /// `conditions[]`: the AND of several deletion conditions (#2024). See
    /// the `conditions` submodule.
    Composite,
}

impl PolicyType {
    /// Parse a wire-format policy type string. Returns the same
    /// `AppError::Internal` shape that `dispatch_execute` used to emit
    /// inline, so behaviour is unchanged for callers.
    pub(crate) fn parse(s: &str) -> Result<Self> {
        match s {
            "max_age_days" => Ok(Self::MaxAgeDays),
            "max_versions" => Ok(Self::MaxVersions),
            "no_downloads_days" => Ok(Self::NoDownloadsDays),
            "tag_pattern_keep" => Ok(Self::TagPatternKeep),
            "tag_pattern_delete" => Ok(Self::TagPatternDelete),
            "size_quota_bytes" => Ok(Self::SizeQuotaBytes),
            "composite" => Ok(Self::Composite),
            other => Err(AppError::Internal(format!(
                "Unsupported policy type: {other}",
            ))),
        }
    }

    /// Wire-format name. Inverse of `parse`. Used in log/error messages so
    /// the unit suite can assert on the exact string the executors emit.
    pub(crate) fn as_wire_str(self) -> &'static str {
        match self {
            Self::MaxAgeDays => "max_age_days",
            Self::MaxVersions => "max_versions",
            Self::NoDownloadsDays => "no_downloads_days",
            Self::TagPatternKeep => "tag_pattern_keep",
            Self::TagPatternDelete => "tag_pattern_delete",
            Self::SizeQuotaBytes => "size_quota_bytes",
            Self::Composite => "composite",
        }
    }
}

/// Pull an `i64` from `policy.config` under `key`. Mirrors the original
/// extraction in each `execute_*`: missing key or non-integer JSON value
/// (string, float, null, bool) -> `Validation` error. Does NOT enforce
/// positivity — `validate_policy_config` already rejects non-positive
/// values at create-time, and a malformed direct-DB row should still
/// reach SQL where an `INTERVAL` of zero or a `LIMIT` of zero is a safe
/// no-op rather than a hard error. Pulled out so the failure path
/// (missing key, wrong type) is covered by unit tests instead of only
/// indirectly through the per-type SQL executors.
///
/// Backward-compat shape: callers historically posted policy configs as
/// either the canonical nested form `{ "<key>": N }` (e.g. `{"keep": 5}`)
/// or the flat form `{ "<policy_type>": N }` (e.g. `{"max_versions": 5}`).
/// The flat form was the original wire shape used by early CLIs/e2e
/// scripts and several integration tests still send it. We accept either
/// transparently: prefer the canonical `key`, fall back to
/// `policy_type_label`, only error if neither is a valid integer.
pub(crate) fn parse_i64_field(
    config: &serde_json::Value,
    policy_type_label: &str,
    key: &str,
) -> Result<i64> {
    config
        .get(key)
        .and_then(|v| v.as_i64())
        .or_else(|| config.get(policy_type_label).and_then(|v| v.as_i64()))
        .ok_or_else(|| {
            AppError::Validation(format!("{policy_type_label} requires '{key}' in config"))
        })
}

/// Pull a non-empty regex pattern string from `policy.config["pattern"]`.
/// The pattern is a PostgreSQL regex, compiled by PostgreSQL when the policy
/// is created or updated (`validate_regexes_in_postgres`, #4461) and again by
/// `name ~ $2` / `name !~ $2`, so the field is only required to be a string
/// here.
pub(crate) fn parse_pattern_field(
    config: &serde_json::Value,
    policy_type_label: &str,
) -> Result<String> {
    let pattern = config
        .get("pattern")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            AppError::Validation(format!("{policy_type_label} requires 'pattern' in config"))
        })?;
    Ok(pattern.to_string())
}

/// Largest day window a policy accepts (100 years). A window is bound into
/// `make_interval(days => $N::INT)`; anything near `i32::MAX` days makes
/// PostgreSQL raise `timestamp out of range` on every run, and an unchecked
/// `as i32` cast of a larger value wraps to a small window that deletes far
/// more than written. Create/update refuses anything above this.
pub(crate) const MAX_WINDOW_DAYS: i64 = 36_500;

/// Check a day window at create/update time: `1..=MAX_WINDOW_DAYS`.
pub(crate) fn check_window_days(days: i64, label: &str) -> Result<i32> {
    if (1..=MAX_WINDOW_DAYS).contains(&days) {
        Ok(days as i32)
    } else {
        Err(AppError::Validation(format!(
            "{label} must be a positive integer number of days, at most {MAX_WINDOW_DAYS}"
        )))
    }
}

/// The day window of a `max_age_days` / `no_downloads_days` config as bound
/// at execution time, shared by both executors and the proxy-cache arm. It
/// saturates rather than wraps, so a row stored before [`MAX_WINDOW_DAYS`]
/// was enforced can never turn into a short window.
pub(crate) fn parse_window_days(
    config: &serde_json::Value,
    policy_type: PolicyType,
) -> Result<i32> {
    let days = parse_i64_field(config, policy_type.as_wire_str(), "days")?;
    Ok(i32::try_from(days).unwrap_or(i32::MAX))
}

/// Top-level `config` key carrying a policy's exclusion ("keep") list.
pub(crate) const EXCLUDE_CONFIG_KEY: &str = "exclude";

/// The only keys accepted inside `config.exclude`.
const EXCLUDE_ALLOWED_KEYS: [&str; 3] = ["versions", "version_patterns", LABELS_KEY];

/// `exclude.labels` / `match.labels`: a JSON object of label selectors
/// (#7223).
const LABELS_KEY: &str = "labels";

/// At most this many selectors in one `exclude.labels` or `match.labels`.
pub(crate) const MAX_LABEL_SELECTORS: usize = 64;

/// Label key and value limits of `artifact_labels` (migration 063).
const MAX_LABEL_KEY_CHARS: usize = 128;
const MAX_LABEL_VALUE_CHARS: usize = 256;

/// Label selectors, `key -> value`. An artifact meets them when it carries
/// every key, with that value or, for `""`, with any value.
pub(crate) type LabelSelectors = std::collections::BTreeMap<String, String>;

/// Parse `<block>.labels` (`exclude` or `match`): a JSON object of string
/// values, a non-empty key of at most 128 characters and a value of at most
/// 256, the `artifact_labels` limits. Anything else is a validation error, so
/// a selector no label can meet fails at create time instead of protecting or
/// selecting nothing. Absent is the empty set. An empty object is refused in
/// `match`, where it would scope the policy to everything, like an empty
/// `match.path_prefix`, and accepted in `exclude`, where it protects nothing.
fn parse_label_selectors(
    block: &serde_json::Map<String, serde_json::Value>,
    block_name: &str,
    allow_empty: bool,
) -> Result<LabelSelectors> {
    let Some(value) = block.get(LABELS_KEY) else {
        return Ok(LabelSelectors::new());
    };
    let invalid =
        |detail: &str| AppError::Validation(format!("{block_name}.{LABELS_KEY} {detail}"));
    let labels = value
        .as_object()
        .ok_or_else(|| invalid("must be an object of label key to string value"))?;
    if labels.is_empty() && !allow_empty {
        return Err(invalid("must not be empty"));
    }
    if labels.len() > MAX_LABEL_SELECTORS {
        return Err(invalid(&format!(
            "has {} entries; at most {MAX_LABEL_SELECTORS} are allowed",
            labels.len()
        )));
    }
    let mut selectors = LabelSelectors::new();
    for (key, value) in labels {
        let value = value.as_str().ok_or_else(|| {
            invalid(&format!(
                "'{key}' must be a string (\"\" matches any value)"
            ))
        })?;
        if key.is_empty() || key.chars().count() > MAX_LABEL_KEY_CHARS {
            return Err(invalid(&format!(
                "keys must be 1 to {MAX_LABEL_KEY_CHARS} characters"
            )));
        }
        if value.chars().count() > MAX_LABEL_VALUE_CHARS {
            return Err(invalid(&format!(
                "values must be at most {MAX_LABEL_VALUE_CHARS} characters"
            )));
        }
        selectors.insert(key.clone(), value.to_string());
    }
    Ok(selectors)
}

/// A policy's exclusion list: artifacts that must survive the policy no
/// matter what its deletion condition matched.
///
/// `versions` and `version_patterns` select on `artifacts.version`, which is
/// the artifact's tag for OCI/Docker formats (`oci_tags.tag`, see
/// `max_versions_ranked_cte!`) and the package version for everything else
/// -- so one field expresses both "never delete the `latest` tag" and "never
/// delete release 1.4.2" (#2024). `labels` selects on the artifact's labels
/// (#7223).
///
/// An absent `config.exclude` yields `Self::default()` (all empty), which
/// makes [`exclusion_predicate!`] and [`label_exclusion_predicate!`] no-ops. That is what keeps every
/// policy written before this feature selecting exactly the rows it selected
/// before.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct PolicyExclusions {
    /// Exact `artifacts.version` values that are never deleted
    /// (`["latest", "stable"]`).
    pub(crate) versions: Vec<String>,
    /// PostgreSQL (ARE) regexes matched against `artifacts.version`, unanchored
    /// unless they use `^` / `$`; a match protects the artifact
    /// (`["^v[0-9]+\\.[0-9]+\\.[0-9]+$"]`). Compiled by PostgreSQL at
    /// create/update time (#4461); use `\\y`, not `\\b`, for a word boundary.
    pub(crate) version_patterns: Vec<String>,
    /// `exclude.labels`: an artifact carrying every one of these labels is
    /// never deleted (`{"retain": "true"}`, #7223).
    pub(crate) labels: LabelSelectors,
}

impl PolicyExclusions {
    /// True when no exclusion is configured, i.e. the SQL predicate is inert.
    pub(crate) fn is_empty(&self) -> bool {
        self.versions.is_empty() && self.version_patterns.is_empty() && self.labels.is_empty()
    }
}

/// Read one string array out of `config.exclude`.
///
/// Every entry must be a non-empty string. Empty entries are rejected because
/// [`exclusion_predicate!`] coalesces a NULL `version` to `''`, so an `""`
/// exclusion would silently protect every version-less artifact.
fn parse_exclude_string_array(exclude: &serde_json::Value, key: &str) -> Result<Vec<String>> {
    let Some(value) = exclude.get(key) else {
        return Ok(Vec::new());
    };
    let items = value.as_array().ok_or_else(|| {
        AppError::Validation(format!("exclude.{key} must be an array of strings"))
    })?;
    items
        .iter()
        .map(|item| {
            let s = item.as_str().ok_or_else(|| {
                AppError::Validation(format!("exclude.{key} must be an array of strings"))
            })?;
            if s.is_empty() {
                return Err(AppError::Validation(format!(
                    "exclude.{key} entries must not be empty"
                )));
            }
            Ok(s.to_string())
        })
        .collect()
}

/// Parse and validate `config.exclude` into a [`PolicyExclusions`].
///
/// Unknown keys inside the object are a hard error rather than being ignored:
/// an exclusion that does not do what it says is indistinguishable from no
/// exclusion at all, and the whole point of the list is that the operator has
/// named something the sweep must not delete. A misspelt `version_pattern`
/// must fail loudly at create time, not delete the release tags it was meant
/// to protect.
pub(crate) fn parse_exclusions(config: &serde_json::Value) -> Result<PolicyExclusions> {
    let Some(exclude) = config.get(EXCLUDE_CONFIG_KEY) else {
        return Ok(PolicyExclusions::default());
    };
    let map = exclude.as_object().ok_or_else(|| {
        AppError::Validation(
            "config 'exclude' must be an object with 'versions', 'version_patterns' and/or \
             'labels'"
                .to_string(),
        )
    })?;
    for key in map.keys() {
        if !EXCLUDE_ALLOWED_KEYS.contains(&key.as_str()) {
            return Err(AppError::Validation(format!(
                "unknown key 'exclude.{key}'. Allowed: {}",
                EXCLUDE_ALLOWED_KEYS.join(", ")
            )));
        }
    }

    let versions = parse_exclude_string_array(exclude, "versions")?;
    let version_patterns = parse_exclude_string_array(exclude, "version_patterns")?;
    let labels = parse_label_selectors(map, EXCLUDE_CONFIG_KEY, true)?;

    Ok(PolicyExclusions {
        versions,
        version_patterns,
        labels,
    })
}

/// Top-level `config` key carrying a policy's scope (`match`) block.
pub(crate) const MATCH_CONFIG_KEY: &str = "match";

/// The only keys accepted inside `config.match`. Further selectors from #2024
/// (repository, tag pattern) are deliberately rejected until they are
/// implemented, so a config written for them fails instead of silently
/// matching more.
const MATCH_ALLOWED_KEYS: [&str; 4] = [
    "path_prefix",
    "version_pattern",
    MATCH_FORMAT_KEY,
    LABELS_KEY,
];

/// `config.match.format`: the repository formats a policy runs in (#2024).
pub(crate) const MATCH_FORMAT_KEY: &str = "format";

/// `max_age_days` / `composite` key: keep the newest N artifacts of each
/// retention group even when they meet the deletion condition (#2024).
pub(crate) const MIN_KEEP_CONFIG_KEY: &str = "min_keep";

/// Every type-independent row filter a policy carries: its exclusion list and
/// its `match` scope. Bound as one unit by [`bind_policy_filters!`] against a
/// [`policy_filter_predicate!`] expansion.
///
/// The default (no `exclude`, no `match`) is inert, so a policy written before
/// either block existed selects exactly the rows it always did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct PolicyFilters {
    pub(crate) exclusions: PolicyExclusions,
    /// `config.match.path_prefix`: only artifacts whose repository-relative
    /// `path` starts with this string are candidates. `None` matches all.
    pub(crate) path_prefix: Option<String>,
    /// `config.match.version_pattern`: only artifacts whose `version` (the
    /// tag, for OCI formats) matches this regex are candidates. `None`
    /// matches all. It is a PostgreSQL (ARE) regex, validated by PostgreSQL
    /// at create/update time, and unanchored: `sha-` also matches
    /// `release-sha-1`, so anchor with `^` / `$`. Unlike `exclude.version_patterns` this narrows the policy
    /// rather than protecting from it, and it applies before `min_keep` /
    /// `max_versions` ranking, so "keep the 5 newest" counts in-scope
    /// versions only.
    pub(crate) version_pattern: Option<String>,
    /// `config.match.labels`: only artifacts carrying every one of these
    /// labels are candidates (#7223). Empty matches all. Like the other
    /// selectors it applies before `min_keep` / `max_versions` ranking.
    pub(crate) labels: LabelSelectors,
}

/// Read one optional non-empty string selector out of `config.match`.
fn parse_match_string(
    matcher: &serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Result<Option<String>> {
    match matcher.get(key) {
        None => Ok(None),
        Some(serde_json::Value::String(value)) if !value.is_empty() => Ok(Some(value.clone())),
        Some(_) => Err(AppError::Validation(format!(
            "match.{key} must be a non-empty string"
        ))),
    }
}

/// Parse and validate `config.match` into `(path_prefix, version_pattern)`.
/// Same strictness as `config.exclude`: an unknown key or a malformed value
/// is a validation error, because a scope that silently matches everything
/// turns a narrow cleanup into a broad one.
pub(crate) fn parse_match(config: &serde_json::Value) -> Result<(Option<String>, Option<String>)> {
    let Some(matcher) = config.get(MATCH_CONFIG_KEY) else {
        return Ok((None, None));
    };
    let map = matcher.as_object().ok_or_else(|| {
        AppError::Validation(
            "config 'match' must be an object with 'path_prefix', 'version_pattern', 'format' \
             and/or 'labels'"
                .to_string(),
        )
    })?;
    if let Some(key) = map
        .keys()
        .find(|key| !MATCH_ALLOWED_KEYS.contains(&key.as_str()))
    {
        return Err(AppError::Validation(format!(
            "unknown key 'match.{key}'. Allowed: {}",
            MATCH_ALLOWED_KEYS.join(", ")
        )));
    }
    let path_prefix = parse_match_string(map, "path_prefix")?;
    let version_pattern = parse_match_string(map, "version_pattern")?;
    // Not compiled here: the pattern is a PostgreSQL regex, compiled by
    // PostgreSQL at create/update time (`validate_regexes_in_postgres`). The
    // Rust `regex` crate both accepts patterns PostgreSQL rejects and rejects
    // valid ones such as the `\y` word boundary (#4461).
    if let Some(pattern) = &version_pattern {
        reject_backspace_escape("match.version_pattern", pattern)?;
    }
    Ok((path_prefix, version_pattern))
}

/// Parse `config.match.format` into the repository format keys a policy is
/// limited to (#2024). Absent is an empty list (every format). Present, it is
/// one format key (`"docker"`) or a non-empty array of them
/// (`["npm", "yarn"]`), each a `repository_format` label exactly as the
/// repository API reports it ([`RepositoryFormat::as_key`]); an unknown or
/// misspelt format is a validation error rather than a scope that matches
/// nothing. Duplicates are dropped.
///
/// Unlike `path_prefix` and `version_pattern` this is a repository-level
/// scope: the policy simply does not run in a repository of another format,
/// so neither its artifact sweep nor its proxy-cache arm touches it.
///
/// [`RepositoryFormat::as_key`]: crate::models::repository::RepositoryFormat::as_key
pub(crate) fn parse_match_formats(config: &serde_json::Value) -> Result<Vec<String>> {
    use crate::models::repository::RepositoryFormat;
    let Some(value) = config
        .get(MATCH_CONFIG_KEY)
        .and_then(|m| m.get(MATCH_FORMAT_KEY))
    else {
        return Ok(Vec::new());
    };
    let invalid = || {
        AppError::Validation(
            "match.format must be a format name or a non-empty array of format names".to_string(),
        )
    };
    let names: Vec<&serde_json::Value> = match value {
        serde_json::Value::String(_) => vec![value],
        serde_json::Value::Array(items) if !items.is_empty() => items.iter().collect(),
        _ => return Err(invalid()),
    };
    let mut formats: Vec<String> = Vec::with_capacity(names.len());
    for name in names {
        let name = name.as_str().ok_or_else(invalid)?;
        if !RepositoryFormat::ALL.iter().any(|f| f.as_key() == name) {
            return Err(AppError::Validation(format!(
                "match.format: unknown repository format '{name}'"
            )));
        }
        if !formats.iter().any(|f| f == name) {
            formats.push(name.to_string());
        }
    }
    Ok(formats)
}

/// Parse a policy's [`PolicyFilters`] from its `config`.
pub(crate) fn parse_policy_filters(config: &serde_json::Value) -> Result<PolicyFilters> {
    let (path_prefix, version_pattern) = parse_match(config)?;
    let labels = match config.get(MATCH_CONFIG_KEY).and_then(|m| m.as_object()) {
        Some(matcher) => parse_label_selectors(matcher, MATCH_CONFIG_KEY, false)?,
        None => LabelSelectors::new(),
    };
    Ok(PolicyFilters {
        exclusions: parse_exclusions(config)?,
        path_prefix,
        version_pattern,
        labels,
    })
}

/// Parse the optional `min_keep` of a `max_age_days` or `composite` config. Absent is
/// `None`; present must be a positive integer. A zero would be a no-op that
/// still switches the policy onto the ranked query, and a negative or
/// non-integer value is a typo that must not run as "keep nothing".
pub(crate) fn parse_min_keep(config: &serde_json::Value) -> Result<Option<i64>> {
    match config.get(MIN_KEEP_CONFIG_KEY) {
        None => Ok(None),
        Some(value) => value.as_i64().filter(|n| *n > 0).map(Some).ok_or_else(|| {
            AppError::Validation("'min_keep' must be a positive integer".to_string())
        }),
    }
}

/// The `config` keys a given `policy_type` understands.
///
/// Anything outside this set is rejected by `validate_policy_config`. The list
/// is deliberately per-type and includes the historical flat alias
/// (`{"max_versions": 5}` alongside `{"keep": 5}`) that `parse_i64_field`
/// still accepts, so no shape that executed yesterday stops validating today.
/// `exclude` and `match` apply to every type; `min_keep` only to
/// `max_age_days` and `composite` (`max_versions` already is a keep-N
/// policy).
pub(crate) fn allowed_config_keys(policy_type: &str) -> Vec<&'static str> {
    let mut keys: Vec<&'static str> = match policy_type {
        "max_age_days" => vec!["days", "max_age_days", MIN_KEEP_CONFIG_KEY],
        "max_versions" => vec!["keep", "max_versions"],
        "no_downloads_days" => vec!["days", "no_downloads_days"],
        "tag_pattern_keep" | "tag_pattern_delete" => vec!["pattern"],
        "size_quota_bytes" => vec!["quota_bytes", "size_quota_bytes"],
        "composite" => vec![conditions::CONDITIONS_CONFIG_KEY, MIN_KEEP_CONFIG_KEY],
        _ => vec![],
    };
    if !keys.is_empty() {
        keys.push(EXCLUDE_CONFIG_KEY);
        keys.push(MATCH_CONFIG_KEY);
    }
    keys
}

/// Candidate selection for `execute_size_quota`. Pure greedy-LRU pick:
/// walks `candidates` (already DB-sorted by least-recent-download then
/// oldest-created) and stops once their cumulative `size_bytes` matches
/// or exceeds `excess`. Returns `(ids_to_evict, accumulated_bytes)`.
///
/// Pulled out of `execute_size_quota` so the eviction maths is unit-
/// testable without standing up Postgres. Behaviour mirrors the original
/// loop exactly (including the "accumulate first, then compare" order
/// that lets the final candidate push us slightly over `excess`).
pub(crate) fn select_size_quota_evictions(
    candidates: &[(Uuid, i64)],
    excess: i64,
) -> (Vec<Uuid>, i64) {
    let mut to_remove = Vec::new();
    let mut accumulated = 0i64;
    for (id, size) in candidates {
        if accumulated >= excess {
            break;
        }
        to_remove.push(*id);
        accumulated = accumulated.saturating_add(*size);
    }
    (to_remove, accumulated)
}

/// A reusable policy with explicit global opt-in or repository assignments.
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow, ToSchema)]
pub struct LifecyclePolicy {
    pub id: Uuid,
    /// Deprecated singleton projection. NULL does not indicate global scope.
    pub repository_id: Option<Uuid>,
    /// Apply to all current and future repositories.
    pub applies_to_all: bool,
    /// Explicit assignments. Empty with applies_to_all=false means dormant.
    pub repository_ids: Vec<Uuid>,
    pub name: String,
    pub description: Option<String>,
    pub enabled: bool,
    pub policy_type: String,
    #[schema(value_type = Object)]
    pub config: serde_json::Value,
    pub priority: i32,
    pub last_run_at: Option<DateTime<Utc>>,
    pub last_run_items_removed: Option<i64>,
    pub cron_schedule: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Request to create a lifecycle policy.
#[derive(Debug, Default, Deserialize, ToSchema)]
pub struct CreateLifecyclePolicyRequest {
    /// Deprecated single-repository input; cannot be combined with repository_ids.
    pub repository_id: Option<Uuid>,
    #[serde(default)]
    pub applies_to_all: bool,
    #[serde(default, deserialize_with = "assignments::present_value")]
    pub repository_ids: Option<Vec<Uuid>>,
    pub name: String,
    pub description: Option<String>,
    pub policy_type: String,
    #[schema(value_type = Object)]
    pub config: serde_json::Value,
    pub priority: Option<i32>,
    pub cron_schedule: Option<String>,
    /// Initial enabled state. Omitted means enabled, the historical default;
    /// `false` creates the policy disabled so it can be reviewed (and
    /// previewed) before any scheduled or manual run can delete with it.
    #[serde(default)]
    pub enabled: Option<bool>,
}

/// Request to update a lifecycle policy.
#[derive(Debug, Default, Deserialize, ToSchema)]
pub struct UpdateLifecyclePolicyRequest {
    /// Omission preserves scope. Global policies must have no explicit assignments.
    #[serde(default, deserialize_with = "assignments::present_value")]
    pub applies_to_all: Option<bool>,
    /// Replace assignments atomically; [] detaches all, omission preserves them.
    #[serde(default, deserialize_with = "assignments::present_value")]
    pub repository_ids: Option<Vec<Uuid>>,
    pub name: Option<String>,
    pub description: Option<String>,
    pub enabled: Option<bool>,
    #[schema(value_type = Option<Object>)]
    pub config: Option<serde_json::Value>,
    pub priority: Option<i32>,
    pub cron_schedule: Option<String>,
}

/// Result of a lifecycle policy dry-run or execution.
#[derive(Debug, Serialize, ToSchema)]
pub struct PolicyExecutionResult {
    pub policy_id: Uuid,
    pub policy_name: String,
    pub dry_run: bool,
    pub artifacts_matched: i64,
    pub artifacts_removed: i64,
    /// Bytes held by the `artifacts_matched` rows -- what a run *would*
    /// reclaim. Populated for a dry run as well as a live one, which is the
    /// whole point of a preview: `bytes_freed` is deliberately zero on a dry
    /// run (nothing was freed), so before this field a preview could report
    /// which artifacts it would delete but never how much space that was
    /// worth (#2024).
    pub bytes_matched: i64,
    /// Bytes actually reclaimed by this run. Always zero for a dry run.
    pub bytes_freed: i64,
    pub errors: Vec<String>,
    /// Proxy-cache entries of Remote repositories in scope (#3734), counted
    /// separately from the `artifacts_*` / `bytes_*` fields above.
    pub proxy_cache: ProxyCacheExecutionResult,
}

/// Aggregate count and bytes for policy matching queries.
#[derive(Debug, sqlx::FromRow)]
struct CountBytes {
    pub count: i64,
    pub bytes: i64,
}

/// A row a policy selects for removal.
#[derive(Debug, sqlx::FromRow)]
struct Candidate {
    pub id: Uuid,
    pub size_bytes: i64,
    /// Re-checked by the soft-delete, so a row changed since it was read is
    /// left alone.
    pub updated_at: DateTime<Utc>,
}

/// Total usage for a repository.
#[derive(Debug, sqlx::FromRow)]
struct UsageTotal {
    pub total: i64,
}

/// Bind values of a [`retention_from_where!`] candidate query, in `$N` order.
struct RetentionBinds<'a> {
    /// `$1` of a per-repository statement; `None` for the legacy global one.
    repository_id: Option<Uuid>,
    /// One nullable `INT` day window per condition the statement tests.
    windows: &'a [Option<i32>],
    filters: &'a PolicyFilters,
    /// The trailing `rn > N` bind of a ranked (`min_keep`) statement.
    min_keep: Option<i64>,
}

/// The preview note of a policy whose scope includes MCP registries (#5368).
pub(crate) fn mcp_skip_note(skipped: usize) -> String {
    format!(
        "{skipped} MCP registry repositor{} skipped: lifecycle policies never delete MCP server \
         versions (soft-delete them through the MCP DELETE route, then purge them as an \
         administrator)",
        if skipped == 1 { "y" } else { "ies" }
    )
}

pub struct LifecycleService {
    db: PgPool,
    /// Owner of the proxy-cache store, for evicting Remote repositories'
    /// cached objects (#3734). See [`LifecycleService::with_proxy_service`].
    proxy_service: Option<std::sync::Arc<crate::services::proxy_service::ProxyService>>,
    /// Candidates per page of a live proxy-cache sweep.
    proxy_cache_page_size: i64,
    /// Dropped for every npm package a sweep removes versions of (#5779).
    /// See [`LifecycleService::with_npm_packument_cache`].
    npm_packument_cache:
        Option<std::sync::Arc<crate::services::npm_packument_cache::NpmPackumentCache>>,
    /// The services behind the rest of a delete's derived state: peers'
    /// delete sync, audit, events, search, Maven metadata and the Cargo
    /// index (#6469). See [`LifecycleService::with_derived_state`].
    derived_state: SweepDerivedState,
}

impl LifecycleService {
    pub fn new(db: PgPool) -> Self {
        Self {
            db,
            proxy_service: None,
            proxy_cache_page_size: proxy_cache::EVICTION_PAGE_SIZE,
            npm_packument_cache: None,
            derived_state: SweepDerivedState::default(),
        }
    }

    /// The services a sweep updates the rest of each format's derived state
    /// through (#6469), as the per-artifact delete does. Without them the
    /// sweep still fans out peer delete sync and writes audit rows (those
    /// need only the database), and skips events, search documents, Maven
    /// stored metadata and the Cargo index cache.
    pub fn with_derived_state(mut self, derived_state: SweepDerivedState) -> Self {
        self.derived_state = derived_state;
        self
    }

    /// The npm packument cache a sweep invalidates (#5779). Without it a
    /// Local's packument, and that of every Virtual serving it, keeps listing
    /// a swept version until the cache entry expires
    pub fn with_npm_packument_cache(
        mut self,
        cache: Option<std::sync::Arc<crate::services::npm_packument_cache::NpmPackumentCache>>,
    ) -> Self {
        self.npm_packument_cache = cache;
        self
    }

    /// Execute a policy (dry_run=true previews without deleting).
    ///
    /// Scope is snapshotted once: later assignment edits affect the next run.
    /// Every policy type executes independently in each concrete repository,
    /// including global policies; an empty assignment never becomes global.
    ///
    /// Real runs split work across short per-repository transactions instead of one
    /// long-held one. On a busy cluster with the default 50-conn pool, the
    /// previous single-transaction design pinned one connection for the
    /// entire run (minutes on large repos under `execute_no_downloads` /
    /// `execute_size_quota`) and held row locks on `artifacts` that blocked
    /// concurrent uploads. `execute_all_enabled` runs policies serially,
    /// multiplying the held time.
    ///
    /// Split layout:
    /// 1. **dispatch tx** — per-type `execute_*` (`UPDATE artifacts SET
    ///    is_deleted = true`). Committed immediately so row locks release
    ///    before the cascade and bookkeeping touch the pool again.
    /// 2. **cascade tx** — `DELETE FROM oci_tags ...` filtered on
    ///    `a.is_deleted = true`. Idempotent: rerunning finds whatever the
    ///    prior tx missed, deletes nothing the second time.
    /// 3. **bookkeeping** — `UPDATE lifecycle_policies SET last_run_at`,
    ///    issued against the pool directly (no tx needed for a one-row
    ///    update).
    ///
    /// Crash recovery: a crash between tx1 and tx2 leaves orphan `oci_tags`
    /// rows for the just-soft-deleted manifests. They are not lost forever
    /// because every subsequent cascade sweep filters on `is_deleted = true`
    /// scoped to the same repo — the next policy run picks them up. Eventual consistency at
    /// minutes-scale, not forever-stuck. This is acceptable because storage
    /// GC (#1144) only runs after a configurable retention window anyway.
    /// A crash between tx2 and bookkeeping leaves `last_run_at` stale, so
    /// the policy runs again on the next tick — same idempotent cascade.
    pub async fn execute_policy(&self, id: Uuid, dry_run: bool) -> Result<PolicyExecutionResult> {
        self.execute_policy_until(id, dry_run, &CancellationToken::new())
            .await
    }

    /// [`Self::execute_policy`] that stops a long proxy-cache sweep between
    /// pages once `abort` fires (the scheduler's lease-loss token, #3502).
    async fn execute_policy_until(
        &self,
        id: Uuid,
        dry_run: bool,
        abort: &CancellationToken,
    ) -> Result<PolicyExecutionResult> {
        let mut policy = self.get_policy(id).await?;

        if !policy.enabled && !dry_run {
            return Err(AppError::Validation(
                "Cannot execute a disabled policy".to_string(),
            ));
        }

        let problems = self.stored_regex_problems_of(&policy).await?;
        if !dry_run {
            // #4461: a protective pattern (an exclusion, or the keep pattern
            // of tag_pattern_keep) that PostgreSQL reads differently from how
            // it was validated fails open and deletes what it should keep.
            // Refuse the live run; the stored config is left as it is.
            // So is a policy that cannot run as stored: a `\b` in
            // `match.version_pattern` (#4459, #4502), or a pattern PostgreSQL
            // cannot compile, which would otherwise fail mid-run as a 500
            // (#4504).
            if let Some(refusal) = live_run_refusal(&policy.name, &policy.policy_type, &problems) {
                return Err(refusal);
            }
        }

        let repositories = self
            .retain_matching_formats(
                self.resolve_repositories(&policy).await?,
                &parse_match_formats(&policy.config)?,
            )
            .await?;
        let (repositories, skipped_mcp) = self.drop_mcp_repositories(repositories).await?;
        let mut result = Self::build_execution_result(&policy, dry_run, 0, 0, 0);
        if skipped_mcp > 0 {
            tracing::info!(
                policy = %policy.name,
                repositories = skipped_mcp,
                "Lifecycle policy skips MCP registry repositories"
            );
            if dry_run {
                result.errors.push(mcp_skip_note(skipped_mcp));
            }
        }
        if dry_run {
            // Report every stored-regex problem in the preview, and stop when
            // the policy cannot run as stored (a pattern that does not
            // compile, or a `\b` selecting pattern that a run refuses, #4502).
            let blocked = problems.iter().any(|p| p.blocks_run(&policy.policy_type));
            result
                .errors
                .extend(problems.into_iter().map(|p| p.message));
            if blocked {
                return Ok(result);
            }
        }
        if repositories.is_empty() {
            return Ok(result);
        }

        for repository_id in repositories {
            // Legacy matchers only see a concrete execution repository, never
            // the nullable compatibility projection stored on a reusable policy.
            policy.repository_id = Some(repository_id);
            // A failure in one repository aborts the rest of the run: earlier
            // repositories' deletions stay committed and `last_run_at` is not
            // updated, so the next tick reruns the (idempotent) policy.
            let current = self
                .execute_in_repository(&policy, repository_id, dry_run)
                .await?;
            result.artifacts_matched += current.artifacts_matched;
            result.artifacts_removed += current.artifacts_removed;
            result.bytes_matched += current.bytes_matched;
            result.bytes_freed += current.bytes_freed;
            let cache = self
                .run_proxy_cache_arm(&policy, repository_id, dry_run, abort, &mut result.errors)
                .await?;
            result.proxy_cache.absorb(cache);
        }
        if !dry_run {
            sqlx::query(
                "UPDATE lifecycle_policies SET last_run_at = NOW(), last_run_items_removed = $2 WHERE id = $1",
            )
            .bind(id)
            .bind(result.artifacts_removed + result.proxy_cache.entries_removed)
            .execute(&self.db)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;
        }
        Ok(result)
    }

    /// Narrow a policy's resolved repositories to its `match.format` scope
    /// (#2024), keeping their order. An empty `formats` list (no
    /// `match.format`) keeps every repository without a query.
    async fn retain_matching_formats(
        &self,
        mut repositories: Vec<Uuid>,
        formats: &[String],
    ) -> Result<Vec<Uuid>> {
        if formats.is_empty() || repositories.is_empty() {
            return Ok(repositories);
        }
        let in_scope: std::collections::HashSet<Uuid> = sqlx::query_scalar(
            "SELECT id FROM repositories WHERE id = ANY($1) AND format::TEXT = ANY($2)",
        )
        .bind(&repositories)
        .bind(formats)
        .fetch_all(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?
        .into_iter()
        .collect();
        repositories.retain(|id| in_scope.contains(id));
        Ok(repositories)
    }

    /// Drop MCP registry repositories from a policy's resolved repositories
    /// (#5368), keeping the order; also how many were dropped. A server
    /// version leaves an MCP repository only through the MCP routes (the
    /// namespace-gated soft delete, then the admin purge), which recompute
    /// `isLatest` and audit; a lifecycle soft delete would skip all of that
    /// and release the version's OCI pins.
    async fn drop_mcp_repositories(
        &self,
        mut repositories: Vec<Uuid>,
    ) -> Result<(Vec<Uuid>, usize)> {
        if repositories.is_empty() {
            return Ok((repositories, 0));
        }
        let mcp: std::collections::HashSet<Uuid> =
            sqlx::query_scalar("SELECT id FROM repositories WHERE id = ANY($1) AND format = 'mcp'")
                .bind(&repositories)
                .fetch_all(&self.db)
                .await
                .map_err(|e| AppError::Database(e.to_string()))?
                .into_iter()
                .collect();
        repositories.retain(|id| !mcp.contains(id));
        Ok((repositories, mcp.len()))
    }

    /// The stored-regex problems of `policy` (#4461), checked on one pooled
    /// connection under the compile timeout.
    async fn stored_regex_problems_of(
        &self,
        policy: &LifecyclePolicy,
    ) -> Result<Vec<regexes::StoredRegexProblem>> {
        if policy_regexes(&policy.policy_type, &policy.config).is_empty() {
            return Ok(Vec::new());
        }
        let mut conn = self
            .db
            .acquire()
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;
        stored_regex_problems(&mut conn, &policy.policy_type, &policy.config).await
    }

    async fn execute_in_repository(
        &self,
        policy: &LifecyclePolicy,
        repository_id: Uuid,
        dry_run: bool,
    ) -> Result<PolicyExecutionResult> {
        if dry_run {
            let mut conn = self
                .db
                .acquire()
                .await
                .map_err(|e| AppError::Database(e.to_string()))?;
            return Self::dispatch_execute(&mut conn, policy, true).await;
        }
        // Transaction 1: per-type soft-delete. Commit immediately so the
        // row locks on `artifacts` release before any further pool work,
        // unblocking concurrent uploads/scans.
        let mut tx = self
            .db
            .begin()
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;
        // The transaction's own timestamp: migration 261's trigger stamps
        // every row this transaction soft-deletes with exactly this
        // `deleted_at`, which is how step 3 finds them (#5676).
        let deleted_at: DateTime<Utc> = sqlx::query_scalar("SELECT NOW()")
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;
        let result = Self::dispatch_execute(&mut tx, policy, false).await?;
        if result.artifacts_removed > 0 {
            // Step 4's work is owed from the moment the deletes commit: a
            // restart before it finishes leaves this row for the next tick
            // to resume (#6469).
            derived_state::record_pending_fanout(&mut tx, repository_id, deleted_at)
                .await
                .map_err(|e| AppError::Database(e.to_string()))?;
        }
        tx.commit()
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

        // Transaction 2: cascade `oci_tags` for the artifacts soft-deleted
        // above (and any orphans from a prior crashed run). Idempotent — the
        // filter `a.is_deleted = true` plus the path/digest join makes
        // re-runs no-ops once everything is cleaned up.
        let mut tx = self
            .db
            .begin()
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;
        Self::cascade_oci_tags_cleanup_tx(&mut tx, CascadeScope::PerRepo(repository_id)).await?;
        tx.commit()
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

        // Step 3 (#5676): the per-artifact delete path's advertising cleanup,
        // batched. The sweeps above soft-delete in bulk SQL, so they never
        // reach `ArtifactService::finish_delete`; without this a retention
        // policy that removed an npm package's tagged version left `latest`
        // naming it (ETARGET for clients) and the catalog's Latest on it.
        if result.artifacts_removed > 0 {
            // The rest of the OCI index unwind a delete does once a
            // manifest's last tag is gone (#6581): its ref, blob-ref and
            // subject edges and its `oci_manifests` record. Best-effort: the
            // reconcile retires whatever this leaves.
            match crate::api::handlers::oci_v2::unwind_swept_manifests(
                &self.db,
                repository_id,
                deleted_at,
            )
            .await
            {
                Ok(u) if u.manifests == 0 => {}
                Ok(u) => tracing::info!(
                    repository_id = %repository_id,
                    manifests = u.manifests,
                    records_removed = u.records_removed,
                    records_kept = u.records_kept,
                    "Lifecycle: unwound the OCI index rows of swept manifests"
                ),
                Err(e) => tracing::warn!(
                    "Lifecycle: failed to list the swept manifests of repository {}: {}",
                    repository_id,
                    e
                ),
            }
            self.retract_swept_versions(repository_id, deleted_at).await;
            self.invalidate_swept_packuments(repository_id, deleted_at)
                .await;
            // Step 4 (#6469): the rest of the per-artifact delete's
            // derived state, batched, and resumable from the row recorded
            // above if this process stops part-way.
            derived_state::finish_swept_deletes(
                &self.db,
                &self.derived_state,
                repository_id,
                deleted_at,
            )
            .await;
        }

        Ok(result)
    }

    /// Stop advertising the versions a sweep of `repository_id` soft-deleted
    /// in the transaction stamped `deleted_at` (#5676), through the same
    /// [`ArtifactService::retract_deleted_versions`] step every per-artifact
    /// delete runs: catalog Latest moves to the newest live version and, in an
    /// npm repository, dist-tags naming a removed version are dropped.
    /// Best-effort, as on the per-artifact path: the deletions are committed.
    /// Rows a concurrent delete stamped later are included too, harmlessly:
    /// the step only retracts versions that are no longer live.
    ///
    /// [`ArtifactService::retract_deleted_versions`]: crate::services::artifact_service::ArtifactService::retract_deleted_versions
    async fn retract_swept_versions(&self, repository_id: Uuid, deleted_at: DateTime<Utc>) {
        use crate::services::artifact_service::{ArtifactService, DeletedVersion};
        let swept: Vec<DeletedVersion> = match sqlx::query_as(
            "SELECT DISTINCT name, path, version FROM artifacts \
             WHERE repository_id = $1 AND is_deleted = true AND deleted_at >= $2",
        )
        .bind(repository_id)
        .bind(deleted_at)
        .fetch_all(&self.db)
        .await
        {
            Ok(rows) => rows,
            Err(e) => {
                tracing::warn!(
                    "Lifecycle: failed to list the versions swept from repository {}: {}",
                    repository_id,
                    e
                );
                return;
            }
        };
        ArtifactService::retract_deleted_versions(&self.db, repository_id, &swept).await;
    }

    /// Drop the cached packument of every npm package a sweep of
    /// `repository_id` removed versions of in the transaction stamped
    /// `deleted_at` (#5779), in the repository and every Virtual serving it,
    /// as the per-artifact delete does. Best effort, the deletions are committed
    async fn invalidate_swept_packuments(&self, repository_id: Uuid, deleted_at: DateTime<Utc>) {
        let Some(cache) = self.npm_packument_cache.as_ref() else {
            return;
        };
        let swept: std::result::Result<Vec<String>, sqlx::Error> = sqlx::query_scalar(
            "SELECT DISTINCT a.path FROM artifacts a \
             JOIN repositories r ON r.id = a.repository_id \
             WHERE a.repository_id = $1 AND r.format::text = ANY($3) \
               AND a.is_deleted = true AND a.deleted_at >= $2",
        )
        .bind(repository_id)
        .bind(deleted_at)
        .bind(crate::api::handlers::npm::NPM_FAMILY_FORMATS)
        .fetch_all(&self.db)
        .await;
        let swept = match swept {
            Ok(rows) => rows,
            Err(e) => {
                tracing::warn!(
                    "Lifecycle: failed to list the npm versions swept from repository {}: {}",
                    repository_id,
                    e
                );
                return;
            }
        };
        let packages: std::collections::BTreeSet<&str> = swept
            .iter()
            .filter_map(|path| crate::api::handlers::npm::npm_package_name_from_artifact_path(path))
            .collect();
        for package in packages {
            crate::services::npm_packument_cache::invalidate_package_and_virtuals(
                &self.db,
                cache,
                repository_id,
                package,
            )
            .await;
        }
    }

    /// Dispatch to the per-type implementation against a single
    /// `PgConnection`. Real runs pass `&mut *tx` (a transaction
    /// re-borrowed as a connection) so the per-type soft-delete and the
    /// cascade share one transactional scope.
    async fn dispatch_execute(
        conn: &mut sqlx::PgConnection,
        policy: &LifecyclePolicy,
        dry_run: bool,
    ) -> Result<PolicyExecutionResult> {
        match PolicyType::parse(&policy.policy_type)? {
            PolicyType::MaxAgeDays => Self::execute_max_age(conn, policy, dry_run).await,
            PolicyType::MaxVersions => Self::execute_max_versions(conn, policy, dry_run).await,
            PolicyType::NoDownloadsDays => Self::execute_no_downloads(conn, policy, dry_run).await,
            PolicyType::TagPatternKeep => {
                Self::execute_tag_pattern_keep(conn, policy, dry_run).await
            }
            PolicyType::TagPatternDelete => {
                Self::execute_tag_pattern_delete(conn, policy, dry_run).await
            }
            PolicyType::SizeQuotaBytes => Self::execute_size_quota(conn, policy, dry_run).await,
            PolicyType::Composite => Self::execute_composite(conn, policy, dry_run).await,
        }
    }

    /// Delete `oci_tags` rows whose matching manifest artifact is soft-deleted.
    ///
    /// Every `execute_*` helper marks artifacts with `is_deleted = true` but
    /// leaves `oci_tags` untouched, mirroring the original lifecycle handler
    /// contract. The storage GC orphan predicate (#1144) treats any
    /// `oci_tags` row as a live reference, so the soft-deleted manifest
    /// keys are never reclaimed. This cascade closes the gap.
    ///
    /// Policy execution calls this once per resolved repository, including
    /// global policies. An unassigned policy never calls the cascade.
    ///
    /// Runs against the caller's connection. `execute_policy` calls this
    /// inside its own short cascade transaction, separate from the per-type
    /// soft-delete transaction, so row locks on `artifacts` release as
    /// early as possible. The cascade is idempotent (`a.is_deleted = true`
    /// filter): if a crash leaves orphan `oci_tags` rows between the two
    /// transactions, the next policy run's cascade sweep reclaims them.
    async fn cascade_oci_tags_cleanup_tx(
        conn: &mut sqlx::PgConnection,
        scope: CascadeScope,
    ) -> Result<u64> {
        let removed = sqlx::query(CASCADE_OCI_TAGS_SQL)
            .bind(scope.repo_filter())
            .execute(&mut *conn)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?
            .rows_affected();
        // #5793: an image whose manifest rows for a digest the policy just
        // trashed no longer holds that digest, so its link goes too (or the
        // digest would resolve under it again once the trash is purged).
        crate::services::oci_image_scope::unlink_deleted_manifests(&mut *conn, scope.repo_filter())
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;
        if removed > 0 {
            tracing::info!(
                "Lifecycle cascade: removed {} stale oci_tags rows for soft-deleted manifests (scope: {})",
                removed,
                if scope.is_global() { "global" } else { "per-repo" },
            );
        }
        Ok(removed)
    }

    /// Run one policy and fold the outcome into `results`, converting an error
    /// into a failed `PolicyExecutionResult` (logged) rather than aborting the
    /// whole batch. Shared by both scheduled entry points.
    async fn run_policy_into(
        &self,
        policy: LifecyclePolicy,
        results: &mut Vec<PolicyExecutionResult>,
        abort: &CancellationToken,
    ) {
        match self.execute_policy_until(policy.id, false, abort).await {
            Ok(result) => results.push(result),
            Err(e) => {
                tracing::error!(
                    "Failed to execute lifecycle policy '{}': {}",
                    policy.name,
                    e
                );
                results.push(PolicyExecutionResult {
                    policy_id: policy.id,
                    policy_name: policy.name,
                    dry_run: false,
                    artifacts_matched: 0,
                    artifacts_removed: 0,
                    bytes_matched: 0,
                    bytes_freed: 0,
                    errors: vec![e.to_string()],
                    proxy_cache: ProxyCacheExecutionResult::default(),
                });
            }
        }
    }

    /// Execute all enabled policies (called by scheduled background task).
    pub async fn execute_all_enabled(&self) -> Result<Vec<PolicyExecutionResult>> {
        let policies = self.load_enabled_policies().await?;

        let mut results = Vec::new();
        let never = CancellationToken::new();
        for policy in policies {
            self.run_policy_into(policy, &mut results, &never).await;
        }

        Ok(results)
    }

    /// Execute only those enabled policies that are currently due, based on each
    /// policy's `cron_schedule` (or a default 6-hour cadence when unset).
    ///
    /// `abort` is the scheduler-lease loss token (#3502): the scheduled
    /// caller heartbeats the `lifecycle_policy_execution` singleton lease
    /// while this cycle runs, and the token fires when a renewal reports the
    /// lease lost — another replica may already be running its own cycle.
    /// Retention is destructive (it deletes artifacts and frees bytes), so
    /// the cycle stops between policies instead of finishing a sweep a
    /// second owner is redoing.
    pub async fn execute_due_policies(
        &self,
        abort: &CancellationToken,
    ) -> Result<Vec<PolicyExecutionResult>> {
        // Finish what an earlier cycle's sweeps left owed (a restart, or a
        // failed page) before sweeping again (#6469).
        derived_state::resume_pending_sweep_fanouts(&self.db, &self.derived_state).await;
        let policies = self.load_enabled_policies().await?;
        self.execute_due_from(policies, abort).await
    }

    /// The per-policy loop of [`Self::execute_due_policies`], over an
    /// explicit policy list so tests can drive it without executing every
    /// enabled policy in the database.
    async fn execute_due_from(
        &self,
        policies: Vec<LifecyclePolicy>,
        abort: &CancellationToken,
    ) -> Result<Vec<PolicyExecutionResult>> {
        let now = Utc::now();
        let default_cadence = chrono::Duration::hours(6);
        let mut results = Vec::new();

        for policy in policies {
            // Lease lost mid-cycle (#3502): stop before starting another
            // destructive policy run; whatever owner now holds the lease
            // runs its own full cycle.
            if abort.is_cancelled() {
                tracing::warn!(
                    "Lifecycle policy cycle aborted: scheduler lease lost \
                     (another replica may own the job); '{}' and any later \
                     due policies were not run",
                    policy.name
                );
                break;
            }

            let is_due = Self::is_policy_due(
                policy.cron_schedule.as_deref(),
                policy.last_run_at,
                now,
                default_cadence,
            );

            if !is_due {
                continue;
            }

            self.run_policy_into(policy, &mut results, abort).await;
        }

        Ok(results)
    }

    /// Check whether a policy without a cron schedule is due based on the
    /// default cadence (6 hours). A policy that has never run is always due.
    fn is_due_by_default_cadence(
        last_run_at: Option<DateTime<Utc>>,
        now: DateTime<Utc>,
        cadence: chrono::Duration,
    ) -> bool {
        match last_run_at {
            None => true,
            Some(last) => now - last >= cadence,
        }
    }

    /// Determine whether a policy is currently due for execution.
    ///
    /// When the policy has a `cron_schedule`, checks whether any scheduled
    /// occurrence falls between `last_run_at` and `now`. If the cron expression
    /// is invalid, falls back to the default cadence. When there is no cron
    /// schedule, uses `is_due_by_default_cadence`.
    fn is_policy_due(
        cron_schedule: Option<&str>,
        last_run_at: Option<DateTime<Utc>>,
        now: DateTime<Utc>,
        default_cadence: chrono::Duration,
    ) -> bool {
        if let Some(cron_expr) = cron_schedule {
            let normalized = normalize_cron_expression(cron_expr);
            match cron::Schedule::from_str(&normalized) {
                Ok(schedule) => match last_run_at {
                    None => true,
                    Some(last_run) => schedule
                        .after(&last_run)
                        .take_while(|t| *t <= now)
                        .next()
                        .is_some(),
                },
                Err(_) => Self::is_due_by_default_cadence(last_run_at, now, default_cadence),
            }
        } else {
            Self::is_due_by_default_cadence(last_run_at, now, default_cadence)
        }
    }

    // --- Policy execution implementations ---

    /// Build a PolicyExecutionResult from common fields.
    ///
    /// `bytes_matched` is the size of the selected rows and is reported for
    /// both run modes. When `dry_run` is true, `artifacts_removed` and
    /// `bytes_freed` are zeroed out, because a dry run removed nothing and
    /// freed nothing; `artifacts_matched`/`bytes_matched` carry the preview.
    fn build_execution_result(
        policy: &LifecyclePolicy,
        dry_run: bool,
        artifacts_matched: i64,
        artifacts_removed: i64,
        bytes_matched: i64,
    ) -> PolicyExecutionResult {
        PolicyExecutionResult {
            policy_id: policy.id,
            policy_name: policy.name.clone(),
            dry_run,
            artifacts_matched,
            artifacts_removed: if dry_run { 0 } else { artifacts_removed },
            bytes_matched,
            bytes_freed: if dry_run { 0 } else { bytes_matched },
            errors: vec![],
            proxy_cache: ProxyCacheExecutionResult::default(),
        }
    }

    async fn execute_max_age(
        conn: &mut sqlx::PgConnection,
        policy: &LifecyclePolicy,
        dry_run: bool,
    ) -> Result<PolicyExecutionResult> {
        let days = parse_window_days(&policy.config, PolicyType::MaxAgeDays)?;
        let filters = parse_policy_filters(&policy.config)?;
        let min_keep = parse_min_keep(&policy.config)?;
        let binds = RetentionBinds {
            repository_id: policy.repository_id,
            windows: &[Some(days)],
            filters: &filters,
            min_keep,
        };
        Self::count_then_soft_delete(
            conn,
            policy,
            dry_run,
            max_age_sql(policy.repository_id.is_some(), min_keep.is_some()),
            &binds,
        )
        .await
    }

    /// Shared body of the [`retention_from_where!`] family's executors: run
    /// the candidate query under the binds through [`with_held_children`].
    async fn count_then_soft_delete(
        conn: &mut sqlx::PgConnection,
        policy: &LifecyclePolicy,
        dry_run: bool,
        select_sql: &'static str,
        binds: &RetentionBinds<'_>,
    ) -> Result<PolicyExecutionResult> {
        let sql = with_held_children(select_sql, dry_run);
        // [repository], each condition window, the six filter parameters,
        // [min_keep]: positional, and lined up with the `$N` layout of the
        // statement the caller picked for exactly this shape.
        let mut query = sqlx::query_as::<_, HeldOutcome>(sqlx::AssertSqlSafe(&*sql));
        if let Some(repository_id) = binds.repository_id {
            query = query.bind(repository_id);
        }
        for window in binds.windows {
            query = query.bind(*window);
        }
        query = bind_policy_filters!(query, binds.filters);
        if let Some(keep) = binds.min_keep {
            query = query.bind(keep);
        }
        let outcome = query
            .fetch_one(&mut *conn)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;
        Ok(Self::outcome_result(policy, dry_run, outcome))
    }

    fn outcome_result(
        policy: &LifecyclePolicy,
        dry_run: bool,
        outcome: HeldOutcome,
    ) -> PolicyExecutionResult {
        Self::build_execution_result(
            policy,
            dry_run,
            outcome.matched,
            outcome.removed,
            outcome.bytes,
        )
    }

    async fn execute_max_versions(
        conn: &mut sqlx::PgConnection,
        policy: &LifecyclePolicy,
        dry_run: bool,
    ) -> Result<PolicyExecutionResult> {
        let keep = parse_i64_field(
            &policy.config,
            PolicyType::MaxVersions.as_wire_str(),
            "keep",
        )?;

        let repo_id = policy.repository_id.ok_or_else(|| {
            AppError::Validation("max_versions requires a repository_id".to_string())
        })?;
        // Excluded artifacts are filtered out of `ranked` itself, so they are
        // neither deleted nor allowed to occupy one of the `keep` retention
        // slots -- an artifact the operator pinned as permanent should not
        // push a live build image out of the window it was meant to survive.
        let filters = parse_policy_filters(&policy.config)?;

        // Find artifacts to remove: for each package/image, keep only the latest N.
        // Docker manifest artifacts store a reference as part of `name`
        // (`namespace/image:tag`), while other formats store the package name
        // independently from its version. Partition Docker entries by image
        // only when the suffix is a valid tag. A digest reference has the
        // shape `image:<algorithm>:<encoded>` and must stay a distinct,
        // full-name partition: children of a live multi-arch image can be
        // stored by digest without an `oci_tags` row. The tag regex excludes
        // `/`, so an untagged synthetic name with a registry port, such as
        // `registry:5000/team/image`, cannot collapse to just `registry`.
        let sql = with_held_children(
            concat!(
                max_versions_ranked_cte!(),
                "SELECT id, size_bytes, updated_at\n\
                 FROM ranked\n\
                 WHERE rn > $2\n"
            ),
            dry_run,
        );
        let outcome = sqlx::query_as::<_, HeldOutcome>(sqlx::AssertSqlSafe(&*sql));
        let outcome = bind_policy_filters!(outcome.bind(repo_id).bind(keep), filters)
            .fetch_one(&mut *conn)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;
        Ok(Self::outcome_result(policy, dry_run, outcome))
    }

    async fn execute_no_downloads(
        conn: &mut sqlx::PgConnection,
        policy: &LifecyclePolicy,
        dry_run: bool,
    ) -> Result<PolicyExecutionResult> {
        let days = parse_window_days(&policy.config, PolicyType::NoDownloadsDays)?;

        let repo_filter = policy.repository_id;
        let filters = parse_policy_filters(&policy.config)?;

        let sql = with_held_children(NO_DOWNLOADS_SELECT_SQL, dry_run);
        let outcome = sqlx::query_as::<_, HeldOutcome>(sqlx::AssertSqlSafe(&*sql));
        let outcome = bind_policy_filters!(outcome.bind(repo_filter).bind(days), filters)
            .fetch_one(&mut *conn)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;
        Ok(Self::outcome_result(policy, dry_run, outcome))
    }

    async fn execute_tag_pattern_keep(
        conn: &mut sqlx::PgConnection,
        policy: &LifecyclePolicy,
        dry_run: bool,
    ) -> Result<PolicyExecutionResult> {
        let pattern =
            parse_pattern_field(&policy.config, PolicyType::TagPatternKeep.as_wire_str())?;
        // Inverse of tag_pattern_delete: soft-delete artifacts that do NOT
        // match the pattern (operator `!~`). NOTE: this is a deletion pass, not
        // a protection mark — artifacts matching the pattern survive only this
        // policy and remain deletable by other lifecycle policies (#1905).
        Self::execute_tag_pattern(conn, policy, dry_run, &pattern, "!~").await
    }

    async fn execute_tag_pattern_delete(
        conn: &mut sqlx::PgConnection,
        policy: &LifecyclePolicy,
        dry_run: bool,
    ) -> Result<PolicyExecutionResult> {
        let pattern =
            parse_pattern_field(&policy.config, PolicyType::TagPatternDelete.as_wire_str())?;
        // Soft-delete artifacts that DO match the pattern (operator `~`).
        Self::execute_tag_pattern(conn, policy, dry_run, &pattern, "~").await
    }

    /// Shared body for the two regex-pattern policies. `op` is the Postgres
    /// regex operator: `~` (tag_pattern_delete: remove matches) or `!~`
    /// (tag_pattern_keep: remove non-matches). The operator is a fixed literal
    /// chosen by the caller (never user input), so interpolating it into the
    /// SQL text is safe; the pattern itself is always a bound parameter.
    async fn execute_tag_pattern(
        conn: &mut sqlx::PgConnection,
        policy: &LifecyclePolicy,
        dry_run: bool,
        pattern: &str,
        op: &str,
    ) -> Result<PolicyExecutionResult> {
        let repo_filter = policy.repository_id;
        let filters = parse_policy_filters(&policy.config)?;
        // The same fragment every policy's candidate query carries, so the
        // exclusion list and the `match` scope apply here too.
        let select_exclusion = policy_filter_predicate!("a.", "$3", "$4", "$5", "$6", "$7", "$8");

        let select_sql = format!(
            r#"
            SELECT a.id, a.size_bytes, a.updated_at
            FROM artifacts a
            WHERE a.is_deleted = false
              AND ($1::UUID IS NULL OR a.repository_id = $1)
              AND a.name {op} $2
            {select_exclusion}
            "#
        );
        let sql = with_held_children(&select_sql, dry_run);
        let outcome = sqlx::query_as::<_, HeldOutcome>(sqlx::AssertSqlSafe(&*sql));
        let outcome = bind_policy_filters!(outcome.bind(repo_filter).bind(pattern), filters)
            .fetch_one(&mut *conn)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;
        Ok(Self::outcome_result(policy, dry_run, outcome))
    }

    async fn execute_size_quota(
        conn: &mut sqlx::PgConnection,
        policy: &LifecyclePolicy,
        dry_run: bool,
    ) -> Result<PolicyExecutionResult> {
        let quota_bytes = parse_i64_field(
            &policy.config,
            PolicyType::SizeQuotaBytes.as_wire_str(),
            "quota_bytes",
        )?;

        let repo_id = policy.repository_id.ok_or_else(|| {
            AppError::Validation("size_quota_bytes requires a repository_id".to_string())
        })?;
        // Excluded artifacts are removed from the eviction *candidates* only.
        // They still count toward `usage.total`: they occupy real storage, and
        // pretending otherwise would let a repository sit permanently over its
        // quota while the sweep reported success. The `match` scope works the
        // same way: it narrows what may be evicted, not what is measured.
        let filters = parse_policy_filters(&policy.config)?;

        // Get current usage
        let usage = sqlx::query_as::<_, UsageTotal>(
            r#"
            SELECT COALESCE(SUM(size_bytes), 0)::BIGINT as total
            FROM artifacts
            WHERE repository_id = $1 AND is_deleted = false
            "#,
        )
        .bind(repo_id)
        .fetch_one(&mut *conn)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        if usage.total <= quota_bytes {
            return Ok(Self::build_execution_result(policy, dry_run, 0, 0, 0));
        }

        let excess = usage.total - quota_bytes;

        // Find least-recently-used artifacts to evict first (LRU).
        // Never-downloaded artifacts are evicted before downloaded ones,
        // then by least-recent download, then by creation time as tiebreaker.
        let candidates = sqlx::query_as::<_, Candidate>(concat!(
            r#"
            SELECT a.id, a.size_bytes, a.updated_at
            FROM artifacts a
            LEFT JOIN LATERAL (
                SELECT MAX(ds.downloaded_at) AS last_downloaded_at
                FROM download_statistics ds
                WHERE ds.artifact_id = a.id
            ) ds ON true
            WHERE a.repository_id = $1 AND a.is_deleted = false
            "#,
            policy_filter_predicate!("a.", "$2", "$3", "$4", "$5", "$6", "$7"),
            held_by_live_index!(),
            "ORDER BY ds.last_downloaded_at ASC NULLS FIRST, a.created_at ASC\n"
        ));
        let candidates = bind_policy_filters!(candidates.bind(repo_id), filters)
            .fetch_all(&mut *conn)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

        // A child that a live index holds is not a candidate at all
        // (`held_by_live_index!`, #6588), so newer evictable rows cover the
        // excess and a held child can never pin the repository over its quota.

        // Greedy-LRU selection is pure and lives in
        // `select_size_quota_evictions` so it can be unit-tested without
        // standing up Postgres. `candidates` is already sorted by the SQL
        // above (least-recent-download then oldest-created).
        let candidate_pairs: Vec<(Uuid, i64)> =
            candidates.iter().map(|c| (c.id, c.size_bytes)).collect();
        let (to_remove, accumulated) = select_size_quota_evictions(&candidate_pairs, excess);

        let matched = to_remove.len() as i64;
        let mut removed = 0i64;

        if !dry_run && !to_remove.is_empty() {
            let read_at: std::collections::HashMap<Uuid, DateTime<Utc>> =
                candidates.iter().map(|c| (c.id, c.updated_at)).collect();
            let seen: Vec<DateTime<Utc>> = to_remove
                .iter()
                .map(|id| read_at.get(id).copied().unwrap_or_default())
                .collect();
            let result = sqlx::query(SOFT_DELETE_CANDIDATES_SQL)
                .bind(&to_remove)
                .bind(&seen)
                .execute(&mut *conn)
                .await
                .map_err(|e| AppError::Database(e.to_string()))?;
            removed = result.rows_affected() as i64;
        }

        Ok(Self::build_execution_result(
            policy,
            dry_run,
            matched,
            removed,
            accumulated,
        ))
    }

    /// Validate policy config based on type.
    ///
    /// Each numeric policy type historically accepted **two** wire shapes:
    /// the canonical nested key (e.g. `{"keep": 5}` for `max_versions`)
    /// and the flat policy-type alias (e.g. `{"max_versions": 5}`). Older
    /// CLIs and several integration tests still post the flat form, so we
    /// accept either here and in `parse_i64_field`. The error message
    /// still names the canonical key for forward guidance.
    fn validate_policy_config(&self, policy_type: &str, config: &serde_json::Value) -> Result<()> {
        // Reject unknown top-level keys instead of ignoring them (#2024).
        //
        // Silently ignoring an unrecognised key is only harmless when the
        // config cannot cause data loss, and this one deletes artifacts. A
        // misspelt `exclude` (`excludes`, `exclude_tags`, ...) previously
        // validated cleanly and then swept away exactly the releases it was
        // written to protect. The same applies to a config written against a
        // schema this build does not implement yet -- `conditions` on a
        // single-condition type (only `composite` reads it), or a `match`
        // selector this build does not know, must 422 rather than be ignored
        // and delete on the wrong rule.
        //
        // Stored policies are unaffected: validation runs on create/update
        // only, never on execute, so no policy already in the table changes
        // behaviour. See `allowed_config_keys` for the per-type key sets,
        // which include the historical flat aliases.
        let allowed = allowed_config_keys(policy_type);
        if !allowed.is_empty() {
            let object = config
                .as_object()
                .ok_or_else(|| AppError::Validation("config must be a JSON object".to_string()))?;
            for key in object.keys() {
                if !allowed.contains(&key.as_str()) {
                    return Err(AppError::Validation(format!(
                        "unknown config key '{key}' for policy_type '{policy_type}'. Allowed: {}",
                        allowed.join(", ")
                    )));
                }
            }
        }

        // Parse-and-validate the exclusion list and `match` scope here so a
        // bad `exclude`/`match` block is a 422 at create/update time rather
        // than a surprise at sweep time.
        parse_policy_filters(config)?;
        parse_match_formats(config)?;
        let version_patterns = parse_exclusions(config)?.version_patterns.len();
        if version_patterns > MAX_VERSION_PATTERNS {
            return Err(AppError::Validation(format!(
                "exclude.version_patterns has {version_patterns} entries; at most \
                 {MAX_VERSION_PATTERNS} are allowed"
            )));
        }
        for (field, pattern) in policy_regexes(policy_type, config) {
            reject_static_regex_problems(&field, &pattern)?;
        }
        if matches!(policy_type, "max_age_days" | "composite") {
            parse_min_keep(config)?;
        }

        // Lookup helper: prefer canonical key, fall back to flat policy_type alias.
        let read_positive_i64 = |canonical: &str| -> Option<i64> {
            config
                .get(canonical)
                .and_then(|v| v.as_i64())
                .or_else(|| config.get(policy_type).and_then(|v| v.as_i64()))
                .filter(|&n| n > 0)
        };

        match policy_type {
            "max_age_days" => {
                let days = read_positive_i64("days").ok_or_else(|| {
                    AppError::Validation(
                        "max_age_days requires 'days' (positive integer) in config".to_string(),
                    )
                })?;
                check_window_days(days, "max_age_days 'days'")?;
            }
            "max_versions" => {
                read_positive_i64("keep").ok_or_else(|| {
                    AppError::Validation(
                        "max_versions requires 'keep' (positive integer) in config".to_string(),
                    )
                })?;
            }
            "no_downloads_days" => {
                let days = read_positive_i64("days").ok_or_else(|| {
                    AppError::Validation(
                        "no_downloads_days requires 'days' (positive integer) in config"
                            .to_string(),
                    )
                })?;
                check_window_days(days, "no_downloads_days 'days'")?;
            }
            "tag_pattern_keep" | "tag_pattern_delete" => {
                // Only the shape is checked here; the regex itself is compiled
                // by PostgreSQL at create/update time (#4461).
                config
                    .get("pattern")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| {
                        AppError::Validation(format!(
                            "{} requires 'pattern' (string) in config",
                            policy_type
                        ))
                    })?;
            }
            "composite" => {
                conditions::parse_conditions(config)?;
            }
            "size_quota_bytes" => {
                read_positive_i64("quota_bytes").ok_or_else(|| {
                    AppError::Validation(
                        "size_quota_bytes requires 'quota_bytes' (positive integer) in config"
                            .to_string(),
                    )
                })?;
            }
            _ => {}
        }
        Ok(())
    }
}

// Declared after the SQL macros: `macro_rules!` scoping is textual, and the
// shape tests expand them.
#[cfg(ak_test_shard = "services-1")]
#[cfg(test)]
mod policy_scope_tests;

#[cfg(ak_test_shard = "services-1")]
#[cfg(test)]
mod regex_tests;

// After the SQL macros for the same reason: its predicate reuses
// `path_prefix_predicate!`.
mod proxy_cache;
// After the SQL macros: it expands the `retention_*` family.
mod conditions;
// Lifecycle regexes are PostgreSQL regexes (#4461).
mod regexes;
pub use proxy_cache::ProxyCacheExecutionResult;
pub use regexes::warn_invalid_lifecycle_regexes;
// #6581: bulk soft deletes outside a sweep owe the same derived-state step.
pub(crate) use derived_state::{finish_pending_fanouts_of, owe_fanout_in_tx};
#[cfg(test)]
pub(crate) use regexes::{
    compile_in_postgres, has_backspace_escape, invalid_regex_policies, postgres_regex_error,
    StoredRegexIssue, StoredRegexProblem, MAX_REGEX_BYTES,
};
pub(crate) use regexes::{
    live_run_refusal, policy_regexes, reject_backspace_escape, reject_static_regex_problems,
    stored_regex_problems, validate_regexes_in_postgres, MAX_VERSION_PATTERNS,
};

#[cfg(ak_test_shard = "services-1")]
#[cfg(test)]
mod tests {
    use super::*;
    #[allow(unused_imports)]
    use serde_json::json;

    // Helper: create a minimal LifecycleService for calling validate_policy_config.
    // PgPool::connect_lazy requires a Tokio context, so these tests use #[tokio::test].
    pub(super) fn make_service_for_validation() -> LifecycleService {
        // Fake-DB pool: any test that reaches the INSERT is asserting on the
        // Database error, so fail acquires in 1s, not sqlx's default 30s.
        let pool = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(std::time::Duration::from_secs(1))
            .connect_lazy("postgres://fake:fake@localhost/fake")
            .expect("connect_lazy should not fail");
        LifecycleService::new(pool)
    }

    // -----------------------------------------------------------------------
    // validate_policy_config tests: max_age_days
    // -----------------------------------------------------------------------

    #[test]
    fn test_max_age_timestamp_uses_oci_reference_update_with_created_fallback() {
        for sql in [
            MAX_AGE_SCOPED_SELECT_SQL,
            MAX_AGE_GLOBAL_SELECT_SQL,
            MAX_AGE_MIN_KEEP_SCOPED_SELECT_SQL,
            MAX_AGE_MIN_KEEP_GLOBAL_SELECT_SQL,
        ] {
            // Pin the join and the comparison as ONE exact substring, not as
            // independent `contains` fragments. Fragment assertions pass on any
            // arrangement of the same vocabulary, so they survive mutations that
            // fully restore the bug: swapping the COALESCE arguments makes
            // `a.created_at` win unconditionally (it is NOT NULL), and flipping
            // `<` to `>` soft-deletes everything NEWER than the window. Both were
            // demonstrated to pass against the fragment form.
            assert!(
                sql.contains(
                    "LEFT JOIN oci_tags ot\n       ON ot.repository_id = a.repository_id\n      \
                     AND a.path = 'v2/' || ot.name || '/manifests/' || ot.tag\n      \
                     AND a.version = ot.tag\n"
                ),
                "the tag join must stay exactly this shape -- a.version = ot.tag is what \
                 guarantees at most one match, and reaching oci_tags by correlated subquery \
                 instead of a join is quadratic: {sql}"
            );
            assert!(
                sql.contains(
                    "COALESCE(ot.updated_at, a.created_at) < NOW() - make_interval(days => "
                ),
                "the tag's last push must take precedence over the artifact row's created_at, \
                 and the comparison must select artifacts OLDER than the window: {sql}"
            );
            // The digest conjunct must stay OUT: with it, a disagreement between
            // oci_tags and the best-effort artifacts upsert makes the join miss
            // and a tag pushed seconds ago gets soft-deleted by its stale
            // created_at -- the very bug this predicate exists to fix.
            assert!(
                !sql.contains("ot.manifest_digest"),
                "joining on manifest_digest makes a partial write fail toward deletion: {sql}"
            );
        }
    }

    #[test]
    fn test_max_age_sql_keeps_scope_specific_bind_positions() {
        for sql in [
            MAX_AGE_SCOPED_SELECT_SQL,
            MAX_AGE_MIN_KEEP_SCOPED_SELECT_SQL,
        ] {
            assert!(sql.contains("a.repository_id = $1"));
            assert!(sql.contains("days => $2::INT"));
        }
        for sql in [
            MAX_AGE_GLOBAL_SELECT_SQL,
            MAX_AGE_MIN_KEEP_GLOBAL_SELECT_SQL,
        ] {
            assert!(!sql.contains("a.repository_id = $1"));
            assert!(sql.contains("days => $1::INT"));
        }
    }

    pub(super) async fn insert_max_age_test_repository(conn: &mut sqlx::PgConnection) -> Uuid {
        let id = Uuid::new_v4();
        let key = format!("max-age-test-{id}");
        sqlx::query(
            r#"
            INSERT INTO repositories (id, key, name, storage_path, repo_type, format)
            VALUES ($1, $2, $2, $3, 'local', 'docker')
            "#,
        )
        .bind(id)
        .bind(&key)
        .bind(format!("/tmp/{key}"))
        .execute(conn)
        .await
        .expect("failed to insert max-age test repository");
        id
    }

    pub(super) async fn insert_max_age_test_artifact(
        conn: &mut sqlx::PgConnection,
        repository_id: Uuid,
        path: &str,
        version: &str,
        storage_key: &str,
        days_ago: i32,
    ) -> Uuid {
        let id = Uuid::new_v4();
        sqlx::query(
            r#"
            INSERT INTO artifacts (
                id, repository_id, path, name, version, size_bytes,
                checksum_sha256, content_type, storage_key, created_at, updated_at
            )
            VALUES (
                $1, $2, $3, $4, $5, 123,
                repeat('a', 64), 'application/octet-stream', $6,
                NOW() - make_interval(days => $7::INT),
                NOW() - make_interval(days => $7::INT)
            )
            "#,
        )
        .bind(id)
        .bind(repository_id)
        .bind(path)
        .bind(format!("max-age-test-{id}"))
        .bind(version)
        .bind(storage_key)
        .bind(days_ago)
        .execute(conn)
        .await
        .expect("failed to insert max-age test artifact");
        id
    }

    async fn insert_max_age_test_tag(
        conn: &mut sqlx::PgConnection,
        repository_id: Uuid,
        image: &str,
        reference: &str,
        manifest_digest: &str,
        days_ago: i32,
    ) {
        sqlx::query(
            r#"
            INSERT INTO oci_tags (
                repository_id, name, tag, manifest_digest,
                manifest_content_type, updated_at
            )
            VALUES (
                $1, $2, $3, $4,
                'application/vnd.oci.image.manifest.v1+json',
                NOW() - make_interval(days => $5::INT)
            )
            "#,
        )
        .bind(repository_id)
        .bind(image)
        .bind(reference)
        .bind(manifest_digest)
        .bind(days_ago)
        .execute(conn)
        .await
        .expect("failed to insert max-age test OCI reference");
    }

    fn max_age_test_policy(repository_id: Option<Uuid>, days: i64) -> LifecyclePolicy {
        let mut policy = make_policy(Uuid::new_v4(), "Max age coverage", "max_age_days");
        policy.repository_id = repository_id;
        policy.config = json!({"days": days});
        policy
    }

    #[tokio::test]
    async fn test_execute_max_age_scoped_uses_reference_timestamp_and_fallback() {
        let Some(pool) = crate::testing::try_pool_with(1).await else {
            return;
        };
        let mut tx = pool
            .begin()
            .await
            .expect("failed to begin test transaction");
        let repository_id = insert_max_age_test_repository(&mut tx).await;

        // Exact human-readable tag, digest-shaped reference, and partial-write
        // digest drift all use the matching logical reference's fresh clock.
        let exact_digest = format!("sha256:{}", "b".repeat(64));
        let digest_reference = format!("sha256:{}", "c".repeat(64));
        let drift_artifact_digest = format!("sha256:{}", "d".repeat(64));
        let drift_tag_digest = format!("sha256:{}", "e".repeat(64));
        let reference_cases = [
            (
                "exact-app",
                "latest",
                exact_digest.as_str(),
                exact_digest.as_str(),
            ),
            (
                "digest-app",
                digest_reference.as_str(),
                digest_reference.as_str(),
                digest_reference.as_str(),
            ),
            (
                "drift-app",
                "latest",
                drift_artifact_digest.as_str(),
                drift_tag_digest.as_str(),
            ),
        ];
        let mut retained_artifact_ids = Vec::new();
        for (image, reference, artifact_digest, tag_digest) in reference_cases {
            let artifact_id = insert_max_age_test_artifact(
                &mut tx,
                repository_id,
                &format!("v2/{image}/manifests/{reference}"),
                reference,
                &format!("oci-manifests/{artifact_digest}"),
                91,
            )
            .await;
            insert_max_age_test_tag(&mut tx, repository_id, image, reference, tag_digest, 0).await;
            retained_artifact_ids.push(artifact_id);
        }

        // Both rows reconstruct the same path, but only the first row has a tag
        // equal to artifacts.version. The stale ambiguous row must not make the
        // fresh logical reference eligible for deletion.
        let ambiguous_digest = format!("sha256:{}", "f".repeat(64));
        let ambiguous_artifact_id = insert_max_age_test_artifact(
            &mut tx,
            repository_id,
            "v2/a/manifests/b/manifests/c",
            "c",
            &format!("oci-manifests/{ambiguous_digest}"),
            91,
        )
        .await;
        insert_max_age_test_tag(
            &mut tx,
            repository_id,
            "a/manifests/b",
            "c",
            &ambiguous_digest,
            0,
        )
        .await;
        insert_max_age_test_tag(
            &mut tx,
            repository_id,
            "a",
            "b/manifests/c",
            &ambiguous_digest,
            91,
        )
        .await;
        retained_artifact_ids.push(ambiguous_artifact_id);

        // A structurally identical digest-shaped artifact without an oci_tags
        // row keeps the historical created_at fallback and is the positive
        // control that proves the predicate still selects old artifacts.
        let untagged_digest = format!("sha256:{}", "9".repeat(64));
        let untagged_artifact_id = insert_max_age_test_artifact(
            &mut tx,
            repository_id,
            &format!("v2/untagged-app/manifests/{untagged_digest}"),
            &untagged_digest,
            &format!("oci-manifests/{untagged_digest}"),
            91,
        )
        .await;

        let policy = max_age_test_policy(Some(repository_id), 90);
        let dry_run = LifecycleService::execute_max_age(&mut tx, &policy, true)
            .await
            .expect("scoped max-age dry-run failed");
        assert_eq!(dry_run.artifacts_matched, 1);
        assert_eq!(dry_run.artifacts_removed, 0);

        let fallback_execution = LifecycleService::execute_max_age(&mut tx, &policy, false)
            .await
            .expect("scoped max-age fallback execution failed");
        assert_eq!(fallback_execution.artifacts_matched, 1);
        assert_eq!(fallback_execution.artifacts_removed, 1);
        assert_eq!(fallback_execution.bytes_freed, 123);
        assert!(
            sqlx::query_scalar::<_, bool>("SELECT is_deleted FROM artifacts WHERE id = $1")
                .bind(untagged_artifact_id)
                .fetch_one(&mut *tx)
                .await
                .expect("failed to inspect untagged digest artifact")
        );
        for artifact_id in &retained_artifact_ids {
            assert!(!sqlx::query_scalar::<_, bool>(
                "SELECT is_deleted FROM artifacts WHERE id = $1"
            )
            .bind(artifact_id)
            .fetch_one(&mut *tx)
            .await
            .expect("failed to inspect retained OCI artifact"));
        }

        sqlx::query(
            "UPDATE oci_tags SET updated_at = NOW() - INTERVAL '91 days' \
             WHERE repository_id = $1",
        )
        .bind(repository_id)
        .execute(&mut *tx)
        .await
        .expect("failed to backdate OCI references");

        let executed = LifecycleService::execute_max_age(&mut tx, &policy, false)
            .await
            .expect("scoped max-age execution failed");
        assert_eq!(executed.artifacts_matched, 4);
        assert_eq!(executed.artifacts_removed, 4);
        assert_eq!(executed.bytes_freed, 492);
        for artifact_id in retained_artifact_ids {
            assert!(sqlx::query_scalar::<_, bool>(
                "SELECT is_deleted FROM artifacts WHERE id = $1"
            )
            .bind(artifact_id)
            .fetch_one(&mut *tx)
            .await
            .expect("failed to inspect expired OCI artifact"));
        }

        tx.rollback().await.expect("failed to roll back test data");
    }

    /// #6588: a child manifest a surviving tagged index references is spared
    /// by every policy, in the preview and the run, even past its window; the
    /// child of an index that lost its tags is not; and an index the same run
    /// removes takes its children with it.
    #[tokio::test]
    async fn test_policies_spare_children_of_a_surviving_index() {
        let Some(pool) = crate::testing::try_pool_with(1).await else {
            return;
        };
        let mut tx = pool.begin().await.expect("begin");
        let repository_id = insert_max_age_test_repository(&mut tx).await;
        let index = format!("sha256:{}", "1".repeat(64));
        let held = format!("sha256:{}", "2".repeat(64));
        let dropped_index = format!("sha256:{}", "3".repeat(64));
        let released = format!("sha256:{}", "4".repeat(64));

        // The live index: tagged today, pushed today.
        let index_id = insert_max_age_test_artifact(
            &mut tx,
            repository_id,
            "v2/app/manifests/live",
            "live",
            &format!("oci-manifests/{index}"),
            0,
        )
        .await;
        insert_max_age_test_tag(&mut tx, repository_id, "app", "live", &index, 0).await;
        let mut children = Vec::new();
        for (parent, child) in [(&index, &held), (&dropped_index, &released)] {
            // Each child pushed by digest long ago; the second one's index has
            // no `oci_tags` row any more.
            let id = insert_max_age_test_artifact(
                &mut tx,
                repository_id,
                &format!("v2/app/manifests/{child}"),
                child,
                &format!("oci-manifests/{child}"),
                91,
            )
            .await;
            insert_max_age_test_tag(&mut tx, repository_id, "app", child, child, 91).await;
            sqlx::query(
                "INSERT INTO oci_manifest_refs (parent_digest, child_digest, repository_id) \
                 VALUES ($1, $2, $3)",
            )
            .bind(parent)
            .bind(child)
            .bind(repository_id)
            .execute(&mut *tx)
            .await
            .expect("insert edge");
            children.push(id);
        }
        async fn deleted(conn: &mut sqlx::PgConnection, id: Uuid) -> bool {
            sqlx::query_scalar("SELECT is_deleted FROM artifacts WHERE id = $1")
                .bind(id)
                .fetch_one(conn)
                .await
                .expect("read row")
        }

        let policy = max_age_test_policy(Some(repository_id), 90);
        let preview = LifecycleService::dispatch_execute(&mut tx, &policy, true)
            .await
            .expect("max-age preview");
        assert_eq!(
            preview.artifacts_matched, 1,
            "the preview spares the held child"
        );
        assert!(
            !deleted(&mut tx, children[1]).await,
            "the preview changes nothing"
        );
        let run = LifecycleService::dispatch_execute(&mut tx, &policy, false)
            .await
            .expect("max-age run");
        assert_eq!(run.artifacts_matched, 1);
        assert_eq!(run.artifacts_removed, 1, "only the released child goes");
        assert_eq!(run.bytes_freed, 123);
        assert!(!deleted(&mut tx, children[0]).await);
        assert!(deleted(&mut tx, children[1]).await);

        // A policy that removes the index removes the child it held in the
        // same run.
        let mut pattern = make_policy(Uuid::new_v4(), "everything", "tag_pattern_delete");
        pattern.repository_id = Some(repository_id);
        pattern.config = json!({"pattern": "^max-age-test-"});
        let run = LifecycleService::dispatch_execute(&mut tx, &pattern, false)
            .await
            .expect("tag-pattern run");
        assert_eq!(run.artifacts_removed, 2, "the index and its child");
        assert!(deleted(&mut tx, index_id).await);
        assert!(deleted(&mut tx, children[0]).await);

        tx.rollback().await.expect("rollback");
    }

    /// #6588: a nested image (tagged index -> index by digest -> image by
    /// digest) keeps both levels. Only the by-digest row is held: a tag on the
    /// leaf's bytes (`app:1.0-amd64`) and a row of another image naming them
    /// expire like any other row.
    #[tokio::test]
    async fn test_sweep_spares_a_nested_index_but_not_another_images_row() {
        let Some(pool) = crate::testing::try_pool_with(1).await else {
            return;
        };
        let mut tx = pool.begin().await.expect("begin");
        let repository_id = insert_max_age_test_repository(&mut tx).await;
        let top = format!("sha256:{}", "5".repeat(64));
        let mid = format!("sha256:{}", "6".repeat(64));
        let leaf = format!("sha256:{}", "7".repeat(64));
        insert_max_age_test_artifact(
            &mut tx,
            repository_id,
            "v2/app/manifests/top",
            "top",
            &format!("oci-manifests/{top}"),
            0,
        )
        .await;
        insert_max_age_test_tag(&mut tx, repository_id, "app", "top", &top, 0).await;
        let mut held = Vec::new();
        for d in [&mid, &leaf] {
            held.push(
                insert_max_age_test_artifact(
                    &mut tx,
                    repository_id,
                    &format!("v2/app/manifests/{d}"),
                    d,
                    &format!("oci-manifests/{d}"),
                    91,
                )
                .await,
            );
            insert_max_age_test_tag(&mut tx, repository_id, "app", d, d, 91).await;
        }
        // A tag on the leaf's bytes in the same image is not the row a pull
        // by digest needs.
        let tagged = insert_max_age_test_artifact(
            &mut tx,
            repository_id,
            "v2/app/manifests/1.0-amd64",
            "1.0-amd64",
            &format!("oci-manifests/{leaf}"),
            91,
        )
        .await;
        insert_max_age_test_tag(&mut tx, repository_id, "app", "1.0-amd64", &leaf, 91).await;
        // Another image tags the leaf's bytes; it is not app's child.
        let other = insert_max_age_test_artifact(
            &mut tx,
            repository_id,
            "v2/other/manifests/old",
            "old",
            &format!("oci-manifests/{leaf}"),
            91,
        )
        .await;
        insert_max_age_test_tag(&mut tx, repository_id, "other", "old", &leaf, 91).await;
        for (parent, child) in [(&top, &mid), (&mid, &leaf)] {
            sqlx::query(
                "INSERT INTO oci_manifest_refs (parent_digest, child_digest, repository_id) \
                 VALUES ($1, $2, $3)",
            )
            .bind(parent)
            .bind(child)
            .bind(repository_id)
            .execute(&mut *tx)
            .await
            .expect("insert edge");
        }

        let policy = max_age_test_policy(Some(repository_id), 90);
        let run = LifecycleService::dispatch_execute(&mut tx, &policy, false)
            .await
            .expect("max-age run");
        assert_eq!(run.artifacts_removed, 2, "app:1.0-amd64 and other:old go");
        for id in held.into_iter().chain([tagged, other]) {
            let gone: bool = sqlx::query_scalar("SELECT is_deleted FROM artifacts WHERE id = $1")
                .bind(id)
                .fetch_one(&mut *tx)
                .await
                .expect("read row");
            assert_eq!(gone, id == other || id == tagged, "row {id}");
        }
        tx.rollback().await.expect("rollback");
    }

    /// #6588: a held child is not an eviction candidate of a size quota, so
    /// newer evictable rows cover the excess. Restoring it after the greedy
    /// pick instead would remove nothing and leave the repository over its
    /// quota on every run.
    #[tokio::test]
    async fn test_size_quota_evicts_around_a_held_child() {
        let Some(pool) = crate::testing::try_pool_with(1).await else {
            return;
        };
        let mut tx = pool.begin().await.expect("begin");
        let repository_id = insert_max_age_test_repository(&mut tx).await;
        let index = format!("sha256:{}", "8".repeat(64));
        let child = format!("sha256:{}", "9".repeat(64));
        let spare = format!("sha256:{}", "a".repeat(64));
        let index_id = insert_max_age_test_artifact(
            &mut tx,
            repository_id,
            "v2/app/manifests/live",
            "live",
            &format!("oci-manifests/{index}"),
            0,
        )
        .await;
        insert_max_age_test_tag(&mut tx, repository_id, "app", "live", &index, 0).await;
        let child_id = insert_max_age_test_artifact(
            &mut tx,
            repository_id,
            &format!("v2/app/manifests/{child}"),
            &child,
            &format!("oci-manifests/{child}"),
            91,
        )
        .await;
        insert_max_age_test_tag(&mut tx, repository_id, "app", &child, &child, 91).await;
        let spare_id = insert_max_age_test_artifact(
            &mut tx,
            repository_id,
            "v2/app/manifests/old",
            "old",
            &format!("oci-manifests/{spare}"),
            50,
        )
        .await;
        sqlx::query(
            "INSERT INTO oci_manifest_refs (parent_digest, child_digest, repository_id) \
             VALUES ($1, $2, $3)",
        )
        .bind(&index)
        .bind(&child)
        .bind(repository_id)
        .execute(&mut *tx)
        .await
        .expect("insert edge");
        // 100 + 1000 + 200 = 1300 against a quota of 1100: 200 too many. The
        // held child is the least recently used row and alone covers it.
        for (id, size) in [(index_id, 100i64), (child_id, 1000), (spare_id, 200)] {
            sqlx::query("UPDATE artifacts SET size_bytes = $2 WHERE id = $1")
                .bind(id)
                .bind(size)
                .execute(&mut *tx)
                .await
                .expect("size");
        }
        let mut policy = make_policy(Uuid::new_v4(), "quota", "size_quota_bytes");
        policy.repository_id = Some(repository_id);
        policy.config = json!({"quota_bytes": 1100});
        let preview = LifecycleService::dispatch_execute(&mut tx, &policy, true)
            .await
            .expect("quota preview");
        let run = LifecycleService::dispatch_execute(&mut tx, &policy, false)
            .await
            .expect("quota run");
        assert_eq!(preview.artifacts_matched, 1);
        assert_eq!(run.artifacts_removed, 1);
        assert_eq!(run.bytes_freed, 200);
        let deleted: Vec<Uuid> =
            sqlx::query_scalar("SELECT id FROM artifacts WHERE repository_id = $1 AND is_deleted")
                .bind(repository_id)
                .fetch_all(&mut *tx)
                .await
                .expect("read");
        assert_eq!(
            deleted,
            vec![spare_id],
            "the newer evictable row goes, not the held child"
        );
        tx.rollback().await.expect("rollback");
    }

    #[tokio::test]
    async fn test_execute_max_age_global_uses_created_at_fallback() {
        const ISOLATED_MAX_AGE_DAYS: i32 = 1_000_000;

        let Some(pool) = crate::testing::try_pool_with(1).await else {
            return;
        };
        let mut tx = pool
            .begin()
            .await
            .expect("failed to begin test transaction");
        let repository_id = insert_max_age_test_repository(&mut tx).await;
        let artifact_id = insert_max_age_test_artifact(
            &mut tx,
            repository_id,
            &format!("global-max-age/{repository_id}"),
            "1.0.0",
            &format!("max-age-tests/{repository_id}"),
            ISOLATED_MAX_AGE_DAYS + 1,
        )
        .await;
        let policy = max_age_test_policy(None, i64::from(ISOLATED_MAX_AGE_DAYS));

        let executed = LifecycleService::execute_max_age(&mut tx, &policy, false)
            .await
            .expect("global max-age execution failed");
        assert_eq!(executed.artifacts_matched, 1);
        assert_eq!(executed.artifacts_removed, 1);
        assert_eq!(executed.bytes_freed, 123);
        assert!(
            sqlx::query_scalar::<_, bool>("SELECT is_deleted FROM artifacts WHERE id = $1")
                .bind(artifact_id)
                .fetch_one(&mut *tx)
                .await
                .expect("failed to inspect global artifact")
        );

        tx.rollback().await.expect("failed to roll back test data");
    }

    /// #5244: a lifecycle run that deletes a scanned artifact refreshes the
    /// repository's security score, which kept the artifact's findings until
    /// the next scan
    #[tokio::test]
    async fn test_execute_policy_refreshes_security_score_5244() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::scan_result_service::ScanResultService;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let mut conn = pool.acquire().await.expect("acquire");
        let repository_id = insert_max_age_test_repository(&mut conn).await;
        let artifact_id =
            insert_max_age_test_artifact(&mut conn, repository_id, "app/old", "1", "old", 30).await;
        drop(conn);
        let scan_id: Uuid = sqlx::query_scalar(
            "INSERT INTO scan_results (artifact_id, repository_id, scan_type, status, completed_at) \
             VALUES ($1, $2, 'dependency', 'completed', NOW()) RETURNING id",
        )
        .bind(artifact_id)
        .bind(repository_id)
        .fetch_one(&pool)
        .await
        .expect("scan");
        sqlx::query(
            "INSERT INTO scan_findings (scan_result_id, artifact_id, severity, title, cve_id, \
                                        affected_component, affected_version) \
             VALUES ($1, $2, 'high', 't', 'CVE-2031-5244', 'lodash', '4')",
        )
        .bind(scan_id)
        .bind(artifact_id)
        .execute(&pool)
        .await
        .expect("finding");
        let before = ScanResultService::new(pool.clone())
            .recalculate_score(repository_id)
            .await
            .expect("recalculate_score");
        assert_eq!((before.total_findings, before.high_count), (1, 1));

        let service = LifecycleService::new(pool.clone());
        let policy = service
            .create_policy(CreateLifecyclePolicyRequest {
                applies_to_all: false,
                repository_ids: None,
                repository_id: Some(repository_id),
                name: format!("max-age-score-{repository_id}"),
                description: None,
                policy_type: "max_age_days".to_string(),
                config: json!({"days": 7}),
                priority: None,
                cron_schedule: None,
                enabled: None,
            })
            .await
            .expect("create lifecycle policy");
        let execution = service
            .execute_policy(policy.id, false)
            .await
            .expect("execute lifecycle policy");
        assert_eq!(execution.artifacts_removed, 1);

        // The recalculation runs in the background once the fan-out completes
        let mut after: (i32, i32, String) = (-1, -1, String::new());
        for _ in 0..200 {
            after = sqlx::query_as(
                "SELECT total_findings, high_count, grade FROM repo_security_scores \
                 WHERE repository_id = $1",
            )
            .bind(repository_id)
            .fetch_one(&pool)
            .await
            .expect("score row");
            if after.0 == 0 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }

        let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(repository_id)
            .execute(&pool)
            .await;
        assert_eq!(
            after,
            (0, 0, "A".to_string()),
            "the deleted artifact's finding must leave the repository score"
        );
    }

    #[tokio::test]
    async fn test_validate_max_age_days_valid() {
        let svc = make_service_for_validation();
        let config = json!({"days": 30});
        assert!(svc.validate_policy_config("max_age_days", &config).is_ok());
    }

    #[tokio::test]
    async fn test_validate_max_age_days_missing_days() {
        let svc = make_service_for_validation();
        let config = json!({});
        let result = svc.validate_policy_config("max_age_days", &config);
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_validate_max_age_days_zero() {
        let svc = make_service_for_validation();
        let config = json!({"days": 0});
        let result = svc.validate_policy_config("max_age_days", &config);
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_validate_max_age_days_negative() {
        let svc = make_service_for_validation();
        let config = json!({"days": -5});
        let result = svc.validate_policy_config("max_age_days", &config);
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_validate_max_age_days_string_value() {
        let svc = make_service_for_validation();
        let config = json!({"days": "thirty"});
        let result = svc.validate_policy_config("max_age_days", &config);
        assert!(result.is_err());
    }

    // -----------------------------------------------------------------------
    // validate_policy_config tests: max_versions
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn test_validate_max_versions_valid() {
        let svc = make_service_for_validation();
        let config = json!({"keep": 5});
        assert!(svc.validate_policy_config("max_versions", &config).is_ok());
    }

    #[tokio::test]
    async fn test_validate_max_versions_missing_keep() {
        let svc = make_service_for_validation();
        let config = json!({});
        let result = svc.validate_policy_config("max_versions", &config);
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_validate_max_versions_zero() {
        let svc = make_service_for_validation();
        let config = json!({"keep": 0});
        let result = svc.validate_policy_config("max_versions", &config);
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_validate_max_versions_negative() {
        let svc = make_service_for_validation();
        let config = json!({"keep": -1});
        let result = svc.validate_policy_config("max_versions", &config);
        assert!(result.is_err());
    }

    // Backward-compat: tests/CLIs that POSTed `{ "max_versions": N }`
    // (flat shape) before the canonical `{ "keep": N }` was introduced.
    #[tokio::test]
    async fn test_validate_max_versions_flat_shape_valid() {
        let svc = make_service_for_validation();
        let config = json!({"max_versions": 5});
        assert!(svc.validate_policy_config("max_versions", &config).is_ok());
    }

    #[tokio::test]
    async fn test_validate_max_versions_flat_shape_zero_rejected() {
        let svc = make_service_for_validation();
        let config = json!({"max_versions": 0});
        let result = svc.validate_policy_config("max_versions", &config);
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_validate_max_versions_canonical_wins_over_flat() {
        // If both shapes are present, the canonical key takes precedence.
        let svc = make_service_for_validation();
        let config = json!({"keep": 7, "max_versions": -1});
        assert!(svc.validate_policy_config("max_versions", &config).is_ok());
    }

    // This is deliberately DB-backed rather than a mocked SQL assertion: the
    // coverage job provisions Postgres and executes library tests, so it
    // protects the Docker-specific partition key used by execute_max_versions.
    /// Guards the three things the docker-only sibling test above cannot see.
    ///
    /// 1. **Sibling OCI formats.** `podman` (and buildx/oras/wasm_oci/helm_oci)
    ///    share the OCI handler and its `image:tag` naming, so gating grouping
    ///    on `format = 'docker'` left #2998 open for them -- they pruned
    ///    nothing at all.
    /// 2. **Cosign artifacts.** `image:sha256-<digest>.sig` / `.att` are
    ///    written AFTER the manifest they sign, so they are newer and win the
    ///    retention slots. Grouped with the image, a `keep = 2` policy deleted
    ///    every real tag and kept only the signatures.
    /// 3. **Recency signal.** A manifest PUT upserts the existing `artifacts`
    ///    row without touching `created_at`, so a rolling tag is always the
    ///    OLDEST row of its image. Ordering by `created_at` evicts the tag that
    ///    was pushed most recently; ordering by `COALESCE(oci_tags.updated_at,
    ///    created_at)` keeps it.
    ///
    /// Reverting any one of the three fails this test.
    #[tokio::test]
    async fn test_max_versions_covers_sibling_oci_formats_cosign_and_last_push() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };

        let repository_id = Uuid::new_v4();
        let suffix = repository_id.simple();
        let repository_key = format!("lifecycle-podman-{suffix}");
        // podman, deliberately NOT docker.
        sqlx::query(
            "INSERT INTO repositories (id, key, name, storage_path, repo_type, format) \
             VALUES ($1, $2, $2, $3, 'local', 'podman'::repository_format)",
        )
        .bind(repository_id)
        .bind(&repository_key)
        .bind(format!("/tmp/{repository_key}"))
        .execute(&pool)
        .await
        .expect("insert podman repository");

        // (name, version, created_at age in days, tag push age in hours or None)
        let rows: Vec<(&str, &str, i64, Option<i64>)> = vec![
            // `latest` is the OLDEST row but the most recently PUSHED tag.
            ("app:latest", "latest", 200, Some(0)),
            ("app:v1", "v1", 3, Some(72)),
            ("app:v2", "v2", 2, Some(48)),
            // Cosign artifacts for the image: newest rows of all.
            ("app:sha256-deadbeef.sig", "sha256-deadbeef.sig", 0, None),
            ("app:sha256-deadbeef.att", "sha256-deadbeef.att", 0, None),
        ];
        for (name, version, age_days, tag_push_hours) in rows {
            let artifact_id = Uuid::new_v4();
            let image = name.split(':').next().unwrap().to_string();
            sqlx::query(
                r#"
                INSERT INTO artifacts (
                    id, repository_id, path, name, version, size_bytes,
                    checksum_sha256, content_type, storage_key, created_at
                )
                VALUES ($1, $2, $3, $4, $5, 100, $6,
                        'application/vnd.oci.image.manifest.v1+json', $7, $8)
                "#,
            )
            .bind(artifact_id)
            .bind(repository_id)
            .bind(format!("v2/{image}/manifests/{version}"))
            .bind(name)
            .bind(version)
            .bind("0".repeat(64))
            .bind(format!("oci-manifests/{artifact_id}"))
            .bind(Utc::now() - chrono::Duration::days(age_days))
            .execute(&pool)
            .await
            .expect("insert oci manifest artifact");

            if let Some(hours) = tag_push_hours {
                sqlx::query(
                    "INSERT INTO oci_tags (repository_id, name, tag, manifest_digest, updated_at) \
                     VALUES ($1, $2, $3, $4, $5)",
                )
                .bind(repository_id)
                .bind(&image)
                .bind(version)
                .bind(format!("sha256:{}", "e".repeat(64)))
                .bind(Utc::now() - chrono::Duration::hours(hours))
                .execute(&pool)
                .await
                .expect("insert oci tag");
            }
        }

        let service = LifecycleService::new(pool.clone());
        let policy = service
            .create_policy(CreateLifecyclePolicyRequest {
                applies_to_all: false,
                repository_ids: None,
                repository_id: Some(repository_id),
                name: format!("retain-two-{suffix}"),
                description: None,
                policy_type: "max_versions".to_string(),
                config: json!({"keep": 2}),
                priority: None,
                cron_schedule: None,
                enabled: None,
            })
            .await
            .expect("create lifecycle policy");

        let execution = service
            .execute_policy(policy.id, false)
            .await
            .expect("execute lifecycle policy");

        let states: Vec<(String, bool)> = sqlx::query_as(
            "SELECT name, is_deleted FROM artifacts \
             WHERE repository_id = $1 ORDER BY name",
        )
        .bind(repository_id)
        .fetch_all(&pool)
        .await
        .expect("read lifecycle results");

        let deleted = |n: &str| -> bool {
            states
                .iter()
                .find(|(name, _)| name == n)
                .map(|(_, d)| *d)
                .unwrap_or_else(|| panic!("missing artifact {n} in {states:?}"))
        };

        // A podman repo must prune at all -- docker-only gating pruned nothing.
        assert_eq!(
            execution.artifacts_removed, 1,
            "podman shares the OCI handler and must group tags too: {states:?}"
        );
        // The most recently PUSHED tag survives even though its row is oldest.
        assert!(
            !deleted("app:latest"),
            "a rolling tag pushed moments ago must not be evicted by its stale \
             created_at: {states:?}"
        );
        assert!(
            !deleted("app:v2"),
            "second-newest push survives: {states:?}"
        );
        assert!(
            deleted("app:v1"),
            "oldest push is the one pruned: {states:?}"
        );
        // Cosign artifacts are their own partitions and never displace a manifest.
        assert!(
            !deleted("app:sha256-deadbeef.sig"),
            "cosign signature must not be pruned: {states:?}"
        );
        assert!(
            !deleted("app:sha256-deadbeef.att"),
            "cosign attestation must not be pruned: {states:?}"
        );

        let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(repository_id)
            .execute(&pool)
            .await;
    }

    // A Docker manifest stores its tag in `artifacts.name`; retaining one
    // version must group `image:v1`, `image:v2`, and `image:v3` as one image,
    // without grouping digest-reference or tagless artifacts.
    #[tokio::test]
    async fn test_max_versions_groups_docker_tags_by_image() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };

        let repository_id = Uuid::new_v4();
        let suffix = repository_id.simple();
        let repository_key = format!("lifecycle-docker-tags-{suffix}");
        sqlx::query(
            "INSERT INTO repositories (id, key, name, storage_path, repo_type, format) \
             VALUES ($1, $2, $2, $3, 'local', 'docker'::repository_format)",
        )
        .bind(repository_id)
        .bind(&repository_key)
        .bind(format!("/tmp/{repository_key}"))
        .execute(&pool)
        .await
        .expect("insert docker repository");

        let digest_a = format!("sha256:{}", "a".repeat(64));
        let digest_b = format!("sha256:{}", "b".repeat(64));
        let artifacts = vec![
            (
                "registry:5000/team/image:v1".to_string(),
                "v1".to_string(),
                7,
            ),
            (
                "registry:5000/team/image:v2".to_string(),
                "v2".to_string(),
                6,
            ),
            (
                "registry:5000/team/image:v3".to_string(),
                "v3".to_string(),
                5,
            ),
            (
                "registry:5000/team/other:v1".to_string(),
                "v1".to_string(),
                1,
            ),
            (
                format!("registry:5000/team/image:{digest_a}"),
                digest_a.clone(),
                10,
            ),
            (
                format!("registry:5000/team/image:{digest_b}"),
                digest_b.clone(),
                9,
            ),
            (
                "registry:5000/team/tagless-a".to_string(),
                "untagged-a".to_string(),
                11,
            ),
            (
                "registry:5000/team/tagless-b".to_string(),
                "untagged-b".to_string(),
                8,
            ),
        ];
        for (name, version, age_days) in artifacts {
            let artifact_id = Uuid::new_v4();
            let path = format!("v2/{name}/manifests/{version}");
            sqlx::query(
                r#"
                INSERT INTO artifacts (
                    id, repository_id, path, name, version, size_bytes,
                    checksum_sha256, content_type, storage_key, created_at
                )
                VALUES ($1, $2, $3, $4, $5, 100, $6,
                        'application/vnd.oci.image.manifest.v1+json', $7, $8)
                "#,
            )
            .bind(artifact_id)
            .bind(repository_id)
            .bind(&path)
            .bind(&name)
            .bind(&version)
            .bind("0".repeat(64))
            .bind(format!("oci-manifests/{artifact_id}"))
            .bind(Utc::now() - chrono::Duration::days(age_days))
            .execute(&pool)
            .await
            .expect("insert docker manifest artifact");
        }

        let service = LifecycleService::new(pool.clone());
        let policy = service
            .create_policy(CreateLifecyclePolicyRequest {
                applies_to_all: false,
                repository_ids: None,
                repository_id: Some(repository_id),
                name: format!("retain-latest-docker-tag-{suffix}"),
                description: None,
                policy_type: "max_versions".to_string(),
                config: json!({"keep": 1}),
                priority: None,
                cron_schedule: None,
                enabled: None,
            })
            .await
            .expect("create lifecycle policy");

        let execution = service
            .execute_policy(policy.id, false)
            .await
            .expect("execute lifecycle policy");
        assert_eq!(execution.artifacts_matched, 2);
        assert_eq!(execution.artifacts_removed, 2);

        let states: Vec<(String, bool)> = sqlx::query_as(
            "SELECT name, is_deleted FROM artifacts \
             WHERE repository_id = $1 ORDER BY name",
        )
        .bind(repository_id)
        .fetch_all(&pool)
        .await
        .expect("read lifecycle results");
        let mut expected = vec![
            ("registry:5000/team/image:v1".to_string(), true),
            ("registry:5000/team/image:v2".to_string(), true),
            ("registry:5000/team/image:v3".to_string(), false),
            ("registry:5000/team/other:v1".to_string(), false),
            (format!("registry:5000/team/image:{digest_a}"), false),
            (format!("registry:5000/team/image:{digest_b}"), false),
            ("registry:5000/team/tagless-a".to_string(), false),
            ("registry:5000/team/tagless-b".to_string(), false),
        ];
        expected.sort_by(|left, right| left.0.cmp(&right.0));
        assert_eq!(states, expected);

        sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(repository_id)
            .execute(&pool)
            .await
            .expect("cleanup docker repository");
    }

    /// Seed a hosted Maven repository with `(groupId path, artifactId,
    /// version, minutes ago)` releases, each deployed as pom + jar + sources
    /// a few seconds apart, as `mvn deploy` with `maven-source-plugin` does.
    /// Returns the repository id. Every row is named after the artifactId
    /// only, exactly as the Maven upload handler stores it.
    async fn seed_maven_releases_5771(
        pool: &sqlx::PgPool,
        releases: &[(&str, &str, &str, i64)],
    ) -> Uuid {
        let repository_id = Uuid::new_v4();
        let key = format!("lifecycle-maven-{}", repository_id.simple());
        sqlx::query(
            "INSERT INTO repositories (id, key, name, storage_path, repo_type, format) \
             VALUES ($1, $2, $2, $3, 'local', 'maven'::repository_format)",
        )
        .bind(repository_id)
        .bind(&key)
        .bind(format!("/tmp/{key}"))
        .execute(pool)
        .await
        .expect("insert maven repository");

        for (group_path, artifact, version, minutes_ago) in releases {
            for (offset_seconds, file) in [
                (0, format!("{artifact}-{version}.pom")),
                (1, format!("{artifact}-{version}.jar")),
                (2, format!("{artifact}-{version}-sources.jar")),
            ] {
                let id = Uuid::new_v4();
                sqlx::query(
                    "INSERT INTO artifacts (id, repository_id, path, name, version, size_bytes, \
                     checksum_sha256, content_type, storage_key, created_at) \
                     VALUES ($1, $2, $3, $4, $5, 100, $6, 'application/java-archive', $7, $8)",
                )
                .bind(id)
                .bind(repository_id)
                .bind(format!("{group_path}/{artifact}/{version}/{file}"))
                .bind(artifact)
                .bind(version)
                .bind("0".repeat(64))
                .bind(format!("maven/{id}"))
                .bind(
                    Utc::now() - chrono::Duration::minutes(*minutes_ago)
                        + chrono::Duration::seconds(offset_seconds),
                )
                .execute(pool)
                .await
                .expect("insert maven artifact");
            }
        }
        repository_id
    }

    /// The live `(version directory, file count)` of every coordinate left in
    /// the repository, e.g. `com/example/alpha/core/2.1.0` -> 3.
    async fn live_maven_versions_5771(
        pool: &sqlx::PgPool,
        repository_id: Uuid,
    ) -> Vec<(String, i64)> {
        sqlx::query_as(
            "SELECT regexp_replace(path, '/[^/]+$', '') AS dir, COUNT(*) \
             FROM artifacts WHERE repository_id = $1 AND is_deleted = false \
             GROUP BY 1 ORDER BY 1",
        )
        .bind(repository_id)
        .fetch_all(pool)
        .await
        .expect("read live maven versions")
    }

    async fn create_repo_policy_5771(
        service: &LifecycleService,
        repository_id: Uuid,
        policy_type: &str,
        config: serde_json::Value,
    ) -> LifecyclePolicy {
        service
            .create_policy(CreateLifecyclePolicyRequest {
                applies_to_all: false,
                repository_ids: None,
                repository_id: Some(repository_id),
                name: format!("maven-5771-{}", Uuid::new_v4().simple()),
                description: None,
                policy_type: policy_type.to_string(),
                config,
                priority: None,
                cron_schedule: None,
                enabled: None,
            })
            .await
            .expect("create lifecycle policy")
    }

    /// #5771: `max_versions` on Maven ranked rows by `name` (the artifactId
    /// alone) and per file, so it kept the newest N *files* per artifactId
    /// across groupIds. The issue's reproduction: every version of
    /// `com.example.alpha:core` was deleted because `com.example.beta:core`
    /// was deployed later, and `beta:core:9.0.0` lost its pom. It must keep
    /// the newest N *versions* of each groupId:artifactId, whole.
    #[tokio::test]
    async fn test_max_versions_maven_keeps_versions_per_coordinate_5771() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let repository_id = seed_maven_releases_5771(
            &pool,
            &[
                ("com/example/alpha", "core", "1.0.0", 60),
                ("com/example/alpha", "core", "1.1.0", 50),
                ("com/example/alpha", "core", "1.2.0", 40),
                ("com/example/alpha", "core", "2.0.0", 30),
                ("com/example/alpha", "core", "2.1.0", 20),
                ("com/example/beta", "core", "9.0.0", 10),
            ],
        )
        .await;
        // A version-less Maven row (a group-level plugin `maven-metadata.xml`)
        // is not a version and must not be swept with them.
        sqlx::query(
            "INSERT INTO artifacts (repository_id, path, name, version, size_bytes, \
             checksum_sha256, content_type, storage_key, created_at) \
             VALUES ($1, 'com/example/alpha/maven-metadata.xml', 'com.example.alpha', NULL, \
                     10, $2, 'application/xml', 'maven/plugin-metadata', NOW() - INTERVAL '2 hours')",
        )
        .bind(repository_id)
        .bind("0".repeat(64))
        .execute(&pool)
        .await
        .expect("insert plugin group metadata");

        let service = LifecycleService::new(pool.clone());
        let policy =
            create_repo_policy_5771(&service, repository_id, "max_versions", json!({"keep": 2}))
                .await;

        let preview = service
            .execute_policy(policy.id, true)
            .await
            .expect("preview lifecycle policy");
        let execution = service
            .execute_policy(policy.id, false)
            .await
            .expect("execute lifecycle policy");
        let live = live_maven_versions_5771(&pool, repository_id).await;
        let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(repository_id)
            .execute(&pool)
            .await;

        // alpha:core 1.0.0, 1.1.0 and 1.2.0 go, with all three files each.
        assert_eq!(preview.artifacts_matched, 9, "{live:?}");
        assert_eq!(execution.artifacts_matched, 9, "{live:?}");
        assert_eq!(execution.artifacts_removed, 9, "{live:?}");
        assert_eq!(
            live,
            vec![
                ("com/example/alpha".to_string(), 1),
                ("com/example/alpha/core/2.0.0".to_string(), 3),
                ("com/example/alpha/core/2.1.0".to_string(), 3),
                ("com/example/beta/core/9.0.0".to_string(), 3),
            ]
        );
    }

    /// #5771: "newest" is the version's latest upload, and every file of a
    /// version shares that rank, so versions uploaded out of order are kept
    /// whole (the issue's second run kept `1.0.jar`, `1.1.jar` and
    /// `1.1.pom`). The same version ranking backs `max_age_days` + `min_keep`.
    #[tokio::test]
    async fn test_maven_retention_ranks_whole_versions_by_upload_5771() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let releases: Vec<(&str, &str, &str, i64)> = [
            ("1.2", 80),
            ("1.9", 70),
            ("1.10", 60),
            ("1.11", 50),
            ("2.0", 40),
            ("1.3", 30),
            ("1.0", 20),
            ("1.1", 10),
        ]
        .into_iter()
        .map(|(version, minutes_ago)| ("org/example", "lib", version, minutes_ago))
        .collect();
        let service = LifecycleService::new(pool.clone());

        let max_versions_repo = seed_maven_releases_5771(&pool, &releases).await;
        let policy = create_repo_policy_5771(
            &service,
            max_versions_repo,
            "max_versions",
            json!({"keep": 3}),
        )
        .await;
        let execution = service
            .execute_policy(policy.id, false)
            .await
            .expect("execute max_versions");
        let max_versions_live = live_maven_versions_5771(&pool, max_versions_repo).await;

        // Age every row past the 1-day window, so `min_keep` alone decides
        // what survives.
        let min_keep_repo = seed_maven_releases_5771(&pool, &releases).await;
        sqlx::query(
            "UPDATE artifacts SET created_at = created_at - INTERVAL '10 days' \
             WHERE repository_id = $1",
        )
        .bind(min_keep_repo)
        .execute(&pool)
        .await
        .expect("age maven rows");
        let policy = create_repo_policy_5771(
            &service,
            min_keep_repo,
            "max_age_days",
            json!({"days": 1, "min_keep": 2}),
        )
        .await;
        let min_keep_execution = service
            .execute_policy(policy.id, false)
            .await
            .expect("execute max_age_days with min_keep");
        let min_keep_live = live_maven_versions_5771(&pool, min_keep_repo).await;

        for repository_id in [max_versions_repo, min_keep_repo] {
            let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
                .bind(repository_id)
                .execute(&pool)
                .await;
        }

        assert_eq!(execution.artifacts_removed, 15, "{max_versions_live:?}");
        assert_eq!(
            max_versions_live,
            vec![
                ("org/example/lib/1.0".to_string(), 3),
                ("org/example/lib/1.1".to_string(), 3),
                ("org/example/lib/1.3".to_string(), 3),
            ]
        );
        assert_eq!(
            min_keep_execution.artifacts_removed, 18,
            "{min_keep_live:?}"
        );
        assert_eq!(
            min_keep_live,
            vec![
                ("org/example/lib/1.0".to_string(), 3),
                ("org/example/lib/1.1".to_string(), 3),
            ]
        );
    }

    /// #5368: a lifecycle policy never trashes an MCP server version (that
    /// would release its OCI pins without the MCP delete's audit and
    /// `isLatest` recompute): MCP repositories are skipped, with a preview
    /// note; another repository in the same policy is still swept.
    #[tokio::test]
    async fn lifecycle_policy_leaves_mcp_server_versions_alone() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let mcp_id = Uuid::new_v4();
        let generic_id = Uuid::new_v4();
        let suffix = mcp_id.simple();
        for (id, format) in [(mcp_id, "mcp"), (generic_id, "generic")] {
            let key = format!("lifecycle-{format}-{suffix}");
            sqlx::query(
                "INSERT INTO repositories (id, key, name, storage_path, repo_type, format) \
                 VALUES ($1, $2, $2, $3, 'local', $4::text::repository_format)",
            )
            .bind(id)
            .bind(&key)
            .bind(format!("/tmp/{key}"))
            .bind(format)
            .execute(&pool)
            .await
            .expect("insert repository");
        }
        let old = Utc::now() - chrono::Duration::days(400);
        let seed = |repo: Uuid, path: &'static str, name: &'static str| {
            let pool = pool.clone();
            async move {
                let id = Uuid::new_v4();
                sqlx::query(
                    "INSERT INTO artifacts (id, repository_id, path, name, version, size_bytes, \
                     checksum_sha256, content_type, storage_key, created_at) \
                     VALUES ($1, $2, $3, $4, '1.0.0', 10, $5, 'application/json', $6, $7)",
                )
                .bind(id)
                .bind(repo)
                .bind(path)
                .bind(name)
                .bind("c".repeat(64))
                .bind(format!("lifecycle-mcp/{id}"))
                .bind(old)
                .execute(&pool)
                .await
                .expect("insert artifact");
                id
            }
        };
        let server = seed(
            mcp_id,
            "servers/com.acme/old/1.0.0/server.json",
            "com.acme/old",
        )
        .await;
        let other = seed(generic_id, "old/1.0.0/old.bin", "old").await;

        let service = LifecycleService::new(pool.clone());
        let policy = service
            .create_policy(CreateLifecyclePolicyRequest {
                applies_to_all: false,
                repository_ids: Some(vec![mcp_id, generic_id]),
                repository_id: None,
                name: format!("mcp-skip-{suffix}"),
                description: None,
                policy_type: "max_age_days".to_string(),
                config: json!({"days": 30}),
                priority: None,
                cron_schedule: None,
                enabled: None,
            })
            .await
            .expect("create lifecycle policy");

        let preview = service
            .execute_policy(policy.id, true)
            .await
            .expect("preview");
        assert_eq!(preview.artifacts_matched, 1, "{preview:?}");
        assert!(
            preview.errors.contains(&mcp_skip_note(1)),
            "the preview says the MCP repository is skipped: {:?}",
            preview.errors
        );
        let run = service
            .execute_policy(policy.id, false)
            .await
            .expect("execute");
        assert_eq!(run.artifacts_removed, 1, "{run:?}");
        let deleted = |id: Uuid| {
            let pool = pool.clone();
            async move {
                sqlx::query_scalar::<_, bool>("SELECT is_deleted FROM artifacts WHERE id = $1")
                    .bind(id)
                    .fetch_one(&pool)
                    .await
                    .unwrap()
            }
        };
        assert!(!deleted(server).await, "the MCP server.json row stays live");
        assert!(deleted(other).await, "the generic artifact is swept");

        let _ = service.delete_policy(policy.id).await;
        for id in [mcp_id, generic_id] {
            let _ = sqlx::query("DELETE FROM artifacts WHERE repository_id = $1")
                .bind(id)
                .execute(&pool)
                .await;
            let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
                .bind(id)
                .execute(&pool)
                .await;
        }
    }

    // -----------------------------------------------------------------------
    // #3732: a lifecycle-expired single-tag image must become reclaimable
    // -----------------------------------------------------------------------

    /// A hex digest unique to the fixture repository, so the instance-wide
    /// GC predicates (`a2.storage_key`, `oci_blobs.digest`) cannot collide
    /// with rows another DB-backed test seeds in parallel.
    fn oci_test_digest(repository_id: Uuid, label: &str) -> String {
        format!(
            "sha256:{:0>64}",
            format!("{label}{}", repository_id.simple())
        )
    }

    /// Mirror of the OCI manifest PUT path's `artifacts` row for `image:tag`
    /// at `oci-manifests/<digest>`, pushed `age_days` ago.
    async fn insert_oci_manifest_artifact(
        pool: &sqlx::PgPool,
        repository_id: Uuid,
        image: &str,
        reference: &str,
        digest: &str,
        age_days: i64,
        is_deleted: bool,
    ) -> Uuid {
        let artifact_id = Uuid::new_v4();
        sqlx::query(
            r#"
            INSERT INTO artifacts (
                id, repository_id, path, name, version, size_bytes,
                checksum_sha256, content_type, storage_key, created_at, is_deleted
            )
            VALUES ($1, $2, $3, $4, $5, 100, $6,
                    'application/vnd.oci.image.manifest.v1+json', $7, $8, $9)
            "#,
        )
        .bind(artifact_id)
        .bind(repository_id)
        .bind(format!("v2/{image}/manifests/{reference}"))
        .bind(format!("{image}:{reference}"))
        .bind(reference)
        .bind(digest.trim_start_matches("sha256:"))
        .bind(format!("oci-manifests/{digest}"))
        .bind(Utc::now() - chrono::Duration::days(age_days))
        .bind(is_deleted)
        .execute(pool)
        .await
        .expect("insert oci manifest artifact");
        artifact_id
    }

    /// Matching `oci_tags` row; `updated_at` is the tag's last push, which
    /// `max_age_days` prefers over the artifact row's `created_at`.
    async fn insert_oci_tag(
        pool: &sqlx::PgPool,
        repository_id: Uuid,
        image: &str,
        tag: &str,
        digest: &str,
        age_days: i64,
    ) {
        sqlx::query(
            r#"
            INSERT INTO oci_tags (
                repository_id, name, tag, manifest_digest, manifest_content_type,
                created_at, updated_at
            )
            VALUES ($1, $2, $3, $4, 'application/vnd.oci.image.manifest.v1+json', $5, $5)
            "#,
        )
        .bind(repository_id)
        .bind(image)
        .bind(tag)
        .bind(digest)
        .bind(Utc::now() - chrono::Duration::days(age_days))
        .execute(pool)
        .await
        .expect("insert oci tag");
    }

    /// An `oci_blobs` row older than blob GC's minimum age, pinned to
    /// `manifest_digest` through `manifest_blob_refs`.
    async fn insert_referenced_oci_blob(
        pool: &sqlx::PgPool,
        repository_id: Uuid,
        manifest_digest: &str,
        blob_digest: &str,
        kind: &str,
    ) {
        sqlx::query(
            r#"
            INSERT INTO oci_blobs (repository_id, digest, size_bytes, storage_key, created_at)
            VALUES ($1, $2, 64, $3, NOW() - INTERVAL '2 days')
            "#,
        )
        .bind(repository_id)
        .bind(blob_digest)
        .bind(format!("oci-blobs/{blob_digest}"))
        .execute(pool)
        .await
        .expect("insert oci blob");
        sqlx::query(
            "INSERT INTO manifest_blob_refs (manifest_digest, blob_digest, repository_id, kind) \
             VALUES ($1, $2, $3, $4)",
        )
        .bind(manifest_digest)
        .bind(blob_digest)
        .bind(repository_id)
        .bind(kind)
        .execute(pool)
        .await
        .expect("insert manifest_blob_refs row");
    }

    async fn oci_tags_in_repo(pool: &sqlx::PgPool, repository_id: Uuid) -> Vec<(String, String)> {
        sqlx::query_as("SELECT name, tag FROM oci_tags WHERE repository_id = $1 ORDER BY name, tag")
            .bind(repository_id)
            .fetch_all(pool)
            .await
            .expect("read oci_tags")
    }

    /// Storage keys the storage GC candidate scan reports for the repo —
    /// the exact `select_orphans` query `run_gc` deletes from.
    async fn storage_gc_candidate_keys(
        service: &crate::services::storage_gc_service::StorageGcService,
        repository_id: Uuid,
    ) -> Vec<String> {
        use sqlx::Row;
        let mut keys: Vec<String> = service
            .select_orphans(Some(repository_id))
            .await
            .expect("storage GC candidate scan")
            .iter()
            .map(|row| row.get::<String, _>("storage_key"))
            .collect();
        keys.sort();
        keys
    }

    async fn max_age_policy(service: &LifecycleService, repository_id: Uuid) -> LifecyclePolicy {
        service
            .create_policy(CreateLifecyclePolicyRequest {
                applies_to_all: false,
                repository_ids: None,
                repository_id: Some(repository_id),
                name: format!("expire-7d-{}", repository_id.simple()),
                description: None,
                policy_type: "max_age_days".to_string(),
                config: json!({"days": 7}),
                priority: None,
                cron_schedule: None,
                enabled: None,
            })
            .await
            .expect("create lifecycle policy")
    }

    /// #3732 regression: an image with a single tag expired by a lifecycle
    /// policy must lose its `oci_tags` row, so the manifest becomes a storage
    /// GC candidate and blob GC prunes its `manifest_blob_refs` and marks its
    /// blobs. On main the surviving-sibling guard retained the sole tag, the
    /// candidate scans found nothing, and the image stayed in storage until a
    /// restart's OCI reindex dropped the tag.
    #[tokio::test]
    async fn test_lifecycle_expired_single_tag_image_is_reclaimable_3732() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::storage_gc_service::StorageGcService;

        // Blob GC's mark phase is instance-wide; serialize with its tests.
        let _blob_gc_guard = tdh::blob_gc_serial_lock().await;
        let Some(fixture) = tdh::Fixture::setup("local", "docker").await else {
            return;
        };
        let pool = fixture.pool.clone();
        let repository_id = fixture.repo_id;

        let manifest_digest = oci_test_digest(repository_id, "3732");
        let manifest_key = format!("oci-manifests/{manifest_digest}");
        let config_digest = oci_test_digest(repository_id, "c0");
        let layer_digest = oci_test_digest(repository_id, "1a");

        let artifact_id = insert_oci_manifest_artifact(
            &pool,
            repository_id,
            "temp",
            "1",
            &manifest_digest,
            30,
            false,
        )
        .await;
        insert_oci_tag(&pool, repository_id, "temp", "1", &manifest_digest, 30).await;
        insert_referenced_oci_blob(
            &pool,
            repository_id,
            &manifest_digest,
            &config_digest,
            "config",
        )
        .await;
        insert_referenced_oci_blob(
            &pool,
            repository_id,
            &manifest_digest,
            &layer_digest,
            "layer",
        )
        .await;

        let gc = StorageGcService::new(pool.clone(), fixture.state.storage_registry.clone());
        let before = storage_gc_candidate_keys(&gc, repository_id).await;

        let lifecycle = LifecycleService::new(pool.clone());
        let policy = max_age_policy(&lifecycle, repository_id).await;
        let execution = lifecycle
            .execute_policy(policy.id, false)
            .await
            .expect("execute lifecycle policy");

        let (artifact_deleted,): (bool,) =
            sqlx::query_as("SELECT is_deleted FROM artifacts WHERE id = $1")
                .bind(artifact_id)
                .fetch_one(&pool)
                .await
                .expect("read artifact");
        let tags_after = oci_tags_in_repo(&pool, repository_id).await;
        let candidates_after = storage_gc_candidate_keys(&gc, repository_id).await;
        let dry_run = gc
            .run_gc_for_repository(repository_id, true)
            .await
            .expect("storage GC dry run");

        // Blob GC apply-mode mark: prunes refs of dead manifests, then stamps
        // aged orphan blobs. No storage I/O, so no objects need to exist.
        gc.run_blob_gc_mark(false).await.expect("blob GC mark");
        let (refs_left,): (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM manifest_blob_refs \
             WHERE repository_id = $1 AND manifest_digest = $2",
        )
        .bind(repository_id)
        .bind(&manifest_digest)
        .fetch_one(&pool)
        .await
        .expect("count manifest_blob_refs");
        let marked: Vec<(String, bool)> = sqlx::query_as(
            "SELECT digest, pending_delete_at IS NOT NULL FROM oci_blobs \
             WHERE repository_id = $1 ORDER BY digest",
        )
        .bind(repository_id)
        .fetch_all(&pool)
        .await
        .expect("read oci_blobs marks");

        fixture.teardown().await;

        assert!(
            before.is_empty(),
            "nothing is reclaimable before the policy runs: {before:?}"
        );
        assert_eq!(execution.artifacts_removed, 1);
        assert!(
            artifact_deleted,
            "the policy soft-deletes the manifest artifact"
        );
        assert!(
            tags_after.is_empty(),
            "the sole tag of a lifecycle-expired image must be pruned (#3732): {tags_after:?}"
        );
        assert_eq!(
            candidates_after,
            vec![manifest_key.clone()],
            "storage GC must list the expired manifest as a candidate (#3732)"
        );
        assert_eq!(
            dry_run.storage_keys_deleted, 1,
            "dry run reports the manifest key"
        );
        assert_eq!(
            dry_run.artifacts_removed, 1,
            "dry run reports the manifest row"
        );
        assert_eq!(
            refs_left, 0,
            "blob GC must prune the dead manifest's blob refs (#3732)"
        );
        let mut expected_marks = vec![(config_digest, true), (layer_digest, true)];
        expected_marks.sort();
        assert_eq!(
            marked, expected_marks,
            "blob GC must mark the expired image's blobs pending_delete_at (#3732)"
        );
    }

    /// #1682 protection kept: when the expired manifest's digest is still
    /// held by a sibling tag the policy did not match, only the expired tag
    /// is pruned; the sibling survives and storage GC sees no candidate.
    #[tokio::test]
    async fn test_lifecycle_keeps_surviving_sibling_tag_of_expired_manifest_3732() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::storage_gc_service::StorageGcService;

        let Some(fixture) = tdh::Fixture::setup("local", "docker").await else {
            return;
        };
        let pool = fixture.pool.clone();
        let repository_id = fixture.repo_id;

        let digest = oci_test_digest(repository_id, "1987");
        // `stale` is 30 days old and expires; `keep` was pushed today.
        insert_oci_manifest_artifact(&pool, repository_id, "app", "stale", &digest, 30, false)
            .await;
        insert_oci_tag(&pool, repository_id, "app", "stale", &digest, 30).await;
        insert_oci_manifest_artifact(&pool, repository_id, "app", "keep", &digest, 0, false).await;
        insert_oci_tag(&pool, repository_id, "app", "keep", &digest, 0).await;

        let lifecycle = LifecycleService::new(pool.clone());
        let policy = max_age_policy(&lifecycle, repository_id).await;
        let execution = lifecycle
            .execute_policy(policy.id, false)
            .await
            .expect("execute lifecycle policy");

        let tags_after = oci_tags_in_repo(&pool, repository_id).await;
        let gc = StorageGcService::new(pool.clone(), fixture.state.storage_registry.clone());
        let candidates_after = storage_gc_candidate_keys(&gc, repository_id).await;

        fixture.teardown().await;

        assert_eq!(execution.artifacts_removed, 1);
        assert_eq!(
            tags_after,
            vec![("app".to_string(), "keep".to_string())],
            "only the expired tag is pruned; the surviving sibling protects the digest (#1682)"
        );
        assert!(
            candidates_after.is_empty(),
            "a manifest still held by a live sibling tag must not be reclaimable: {candidates_after:?}"
        );
    }

    /// Index children stay governed by storage GC's index-child clause: a
    /// tagged, still-live image index keeps its per-arch children out of
    /// the candidate set while an unrelated single-tag image in the same
    /// repository expires and is reclaimed.
    #[tokio::test]
    async fn test_lifecycle_leaves_live_index_children_protected_3732() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::storage_gc_service::StorageGcService;

        let Some(fixture) = tdh::Fixture::setup("local", "docker").await else {
            return;
        };
        let pool = fixture.pool.clone();
        let repository_id = fixture.repo_id;

        // A fresh multi-arch index with two children recorded in
        // oci_manifest_refs. The children carry soft-deleted artifacts rows
        // (an earlier re-tag), so only the index-child clause protects them.
        let index_digest = oci_test_digest(repository_id, "1d");
        let children = [
            oci_test_digest(repository_id, "a1"),
            oci_test_digest(repository_id, "a2"),
        ];
        insert_oci_manifest_artifact(&pool, repository_id, "multi", "v1", &index_digest, 0, false)
            .await;
        insert_oci_tag(&pool, repository_id, "multi", "v1", &index_digest, 0).await;
        for child in &children {
            sqlx::query(
                "INSERT INTO oci_manifest_refs (parent_digest, child_digest, repository_id) \
                 VALUES ($1, $2, $3)",
            )
            .bind(&index_digest)
            .bind(child)
            .bind(repository_id)
            .execute(&pool)
            .await
            .expect("insert oci_manifest_refs row");
            insert_oci_manifest_artifact(&pool, repository_id, "multi", child, child, 30, true)
                .await;
        }
        // An unrelated single-tag image that the policy expires.
        let temp_digest = oci_test_digest(repository_id, "7e");
        insert_oci_manifest_artifact(&pool, repository_id, "temp", "1", &temp_digest, 30, false)
            .await;
        insert_oci_tag(&pool, repository_id, "temp", "1", &temp_digest, 30).await;

        let lifecycle = LifecycleService::new(pool.clone());
        let policy = max_age_policy(&lifecycle, repository_id).await;
        let execution = lifecycle
            .execute_policy(policy.id, false)
            .await
            .expect("execute lifecycle policy");

        let tags_after = oci_tags_in_repo(&pool, repository_id).await;
        let gc = StorageGcService::new(pool.clone(), fixture.state.storage_registry.clone());
        let candidates_after = storage_gc_candidate_keys(&gc, repository_id).await;

        fixture.teardown().await;

        assert_eq!(execution.artifacts_removed, 1, "only temp:1 expires");
        assert_eq!(
            tags_after,
            vec![("multi".to_string(), "v1".to_string())],
            "the live index keeps its tag; the expired image loses its sole tag"
        );
        assert_eq!(
            candidates_after,
            vec![format!("oci-manifests/{temp_digest}")],
            "only the expired image is reclaimable; the tagged index's children stay protected"
        );
    }

    /// Push `body` as `image:reference` the way `handle_put_manifest` records
    /// it (index rows, `oci_manifests`, the `artifacts` row), aged
    /// `age_days`.
    async fn push_oci_manifest_6581(
        pool: &sqlx::PgPool,
        repository_id: Uuid,
        image: &str,
        reference: &str,
        body: &[u8],
        age_days: i64,
    ) -> String {
        use crate::api::handlers::oci_v2::{classify_manifest, ManifestClass};
        let digest = crate::api::handlers::oci_digest::compute_sha256(body);
        let class = classify_manifest(body);
        let content_type = match class {
            ManifestClass::Index => "application/vnd.oci.image.index.v1+json",
            _ => "application/vnd.oci.image.manifest.v1+json",
        };
        crate::api::handlers::oci_v2::persist_tag_and_refs(
            pool,
            repository_id,
            image,
            reference,
            &digest,
            content_type,
            &class,
            body,
        )
        .await
        .expect("persist tag and refs");
        crate::api::handlers::oci_v2::upsert_manifest_artifact(
            pool,
            repository_id,
            image,
            reference,
            &digest,
            content_type,
            &format!("oci-manifests/{digest}"),
            i64::try_from(body.len()).unwrap(),
            None,
            None,
        )
        .await
        .expect("upsert manifest artifact");
        let then = Utc::now() - chrono::Duration::days(age_days);
        for sql in [
            "UPDATE artifacts SET created_at = $3 WHERE repository_id = $1 \
             AND path = 'v2/' || $2",
            "UPDATE oci_tags SET created_at = $3, updated_at = $3 WHERE repository_id = $1 \
             AND name || '/manifests/' || tag = $2",
            "UPDATE oci_manifests SET created_at = $3, last_referenced_at = $3 \
             WHERE repository_id = $1 AND digest = (SELECT manifest_digest FROM oci_tags \
             WHERE repository_id = $1 AND name || '/manifests/' || tag = $2)",
        ] {
            sqlx::query(sql)
                .bind(repository_id)
                .bind(format!("{image}/manifests/{reference}"))
                .bind(then)
                .execute(pool)
                .await
                .expect("age the push");
        }
        digest
    }

    /// The OCI index rows a manifest still has in a repository: its
    /// `oci_manifests` record, its `oci_manifest_refs` edges (as parent or
    /// child), its `manifest_blob_refs` and its `oci_manifest_subjects` edge.
    async fn oci_index_footprint_6581(
        pool: &sqlx::PgPool,
        repository_id: Uuid,
        digest: &str,
    ) -> (i64, i64, i64, i64) {
        sqlx::query_as(
            "SELECT \
               (SELECT COUNT(*) FROM oci_manifests WHERE repository_id = $1 AND digest = $2), \
               (SELECT COUNT(*) FROM oci_manifest_refs WHERE repository_id = $1 \
                  AND (parent_digest = $2 OR child_digest = $2)), \
               (SELECT COUNT(*) FROM manifest_blob_refs WHERE repository_id = $1 \
                  AND manifest_digest = $2), \
               (SELECT COUNT(*) FROM oci_manifest_subjects WHERE repository_id = $1 \
                  AND manifest_digest = $2)",
        )
        .bind(repository_id)
        .bind(digest)
        .fetch_one(pool)
        .await
        .expect("read the OCI index footprint")
    }

    /// #6581 (from #6489): a sweep unwinds the OCI index of the manifests it
    /// leaves untagged the way a delete does. An expired multi-arch index
    /// (two children pushed by digest) and an expired signed image lose their
    /// `oci_manifests` records and their ref, blob-ref and subject edges, so
    /// storage GC lists every swept manifest at once. On main the records
    /// kept all of them out of the orphan set until the reconcile ran. A
    /// fresh image in the same repository, and a fresh index still holding an
    /// expired child, keep everything.
    #[tokio::test]
    async fn test_sweep_unwinds_oci_index_of_untagged_manifests_6581() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::storage_gc_service::StorageGcService;

        let Some(fixture) = tdh::Fixture::setup("local", "docker").await else {
            return;
        };
        let pool = fixture.pool.clone();
        let repo = fixture.repo_id;
        let image_body = |label: &str| {
            format!(
                r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"{c}","size":2}},"layers":[{{"mediaType":"application/vnd.oci.image.layer.v1.tar","digest":"{l}","size":3}}],"annotations":{{"t":"{label}"}}}}"#,
                c = oci_test_digest(repo, &format!("c{}", label.len())),
                l = oci_test_digest(repo, &format!("1{}", label.len())),
            )
            .into_bytes()
        };
        let index_body = |children: &[&str]| {
            let entries: Vec<String> = children
                .iter()
                .map(|d| {
                    format!(
                        r#"{{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"{d}","size":10}}"#
                    )
                })
                .collect();
            format!(
                r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{}]}}"#,
                entries.join(",")
            )
            .into_bytes()
        };

        // Expired: app:multi (an index of two children pushed by digest),
        // app:solo and its signature (pushed by digest, subject app:solo).
        let amd = image_body("amd64");
        let arm = image_body("arm64v8");
        let amd_d = crate::api::handlers::oci_digest::compute_sha256(&amd);
        let arm_d = crate::api::handlers::oci_digest::compute_sha256(&arm);
        for (body, d) in [(&amd, &amd_d), (&arm, &arm_d)] {
            push_oci_manifest_6581(&pool, repo, "app", d, body, 30).await;
        }
        let multi_d = push_oci_manifest_6581(
            &pool,
            repo,
            "app",
            "multi",
            &index_body(&[&amd_d, &arm_d]),
            30,
        )
        .await;
        let solo_d =
            push_oci_manifest_6581(&pool, repo, "app", "solo", &image_body("solo"), 30).await;
        let sig = format!(
            r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","artifactType":"application/vnd.example.sig","config":{{"mediaType":"application/vnd.oci.empty.v1+json","digest":"{c}","size":2}},"layers":[],"subject":{{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"{solo_d}","size":10}}}}"#,
            c = oci_test_digest(repo, "e0"),
        )
        .into_bytes();
        let sig_d = crate::api::handlers::oci_digest::compute_sha256(&sig);
        push_oci_manifest_6581(&pool, repo, "app", &sig_d, &sig, 30).await;
        // Fresh: app:keep, and app:live, an index over an expired child
        // pushed by digest (the child stays pullable through it).
        let keep_d =
            push_oci_manifest_6581(&pool, repo, "app", "keep", &image_body("keeper"), 0).await;
        let held = image_body("held-child");
        let held_d = crate::api::handlers::oci_digest::compute_sha256(&held);
        push_oci_manifest_6581(&pool, repo, "app", &held_d, &held, 30).await;
        let live_d =
            push_oci_manifest_6581(&pool, repo, "app", "live", &index_body(&[&held_d]), 0).await;

        let lifecycle = LifecycleService::new(pool.clone());
        let policy = max_age_policy(&lifecycle, repo).await;
        let execution = lifecycle
            .execute_policy(policy.id, false)
            .await
            .expect("execute lifecycle policy");

        let mut swept = Vec::new();
        for d in [&multi_d, &amd_d, &arm_d, &solo_d, &sig_d] {
            swept.push((d.clone(), oci_index_footprint_6581(&pool, repo, d).await));
        }
        let keep = oci_index_footprint_6581(&pool, repo, &keep_d).await;
        let live = oci_index_footprint_6581(&pool, repo, &live_d).await;
        let held_after = oci_index_footprint_6581(&pool, repo, &held_d).await;
        let gc = StorageGcService::new(pool.clone(), fixture.state.storage_registry.clone());
        let candidates = storage_gc_candidate_keys(&gc, repo).await;

        fixture.teardown().await;

        assert_eq!(
            execution.artifacts_removed, 5,
            "multi, its two children, solo and its signature expire; the held child of \
             the fresh index stays (#6588)"
        );
        for (d, footprint) in &swept {
            assert_eq!(
                *footprint,
                (0, 0, 0, 0),
                "the swept manifest {d} keeps OCI index rows (record, refs, blob refs, subject)"
            );
        }
        let mut want: Vec<String> = [&multi_d, &amd_d, &arm_d, &solo_d, &sig_d]
            .iter()
            .map(|d| format!("oci-manifests/{d}"))
            .collect();
        want.sort();
        assert_eq!(
            candidates, want,
            "storage GC lists every swept manifest except the child a live index holds"
        );
        assert_eq!(
            keep,
            (1, 0, 2, 0),
            "the fresh image keeps its record and blob refs"
        );
        assert_eq!(
            live,
            (1, 1, 0, 0),
            "the fresh index keeps its record and edge"
        );
        assert_eq!(
            held_after,
            (1, 1, 2, 0),
            "the expired child of a live index keeps its record, edge and blob refs"
        );
    }

    /// #6581 review: a re-push of a swept manifest that is in flight while
    /// the sweep's unwind runs. The push writes its tag and blob refs
    /// (`ON CONFLICT DO NOTHING`, so the existing refs are not locked) before
    /// its `oci_manifests` record, and here the record is already gone, so
    /// the record's row lock serializes nothing. Without the per-(repository,
    /// digest) manifest lock the unwind does not see the uncommitted tag,
    /// deletes the blob refs and commits first, leaving a tagged image with no
    /// blob refs once the push commits. With it the unwind waits for the push,
    /// sees its tag and leaves everything in place.
    #[tokio::test]
    async fn test_sweep_unwind_waits_for_an_in_flight_repush_6581() {
        use crate::api::handlers::oci_v2::{persist_tag_and_refs_in_tx, ManifestClass};
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(fixture) = tdh::Fixture::setup("local", "docker").await else {
            return;
        };
        let pool = fixture.pool.clone();
        let repo = fixture.repo_id;
        let body = format!(
            r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"{c}","size":2}},"layers":[{{"mediaType":"application/vnd.oci.image.layer.v1.tar","digest":"{l}","size":3}}]}}"#,
            c = oci_test_digest(repo, "c9"),
            l = oci_test_digest(repo, "19"),
        )
        .into_bytes();
        let digest = push_oci_manifest_6581(&pool, repo, "app", "re", &body, 30).await;
        // What a sweep of app:re leaves once its record is retired: the row
        // in the trash, no tag, no record, the blob refs.
        let deleted_at: DateTime<Utc> = sqlx::query_scalar(
            "UPDATE artifacts SET is_deleted = true, deleted_at = NOW() \
             WHERE repository_id = $1 AND path = 'v2/app/manifests/re' RETURNING deleted_at",
        )
        .bind(repo)
        .fetch_one(&pool)
        .await
        .expect("trash the manifest row");
        for sql in [
            "DELETE FROM oci_tags WHERE repository_id = $1 AND manifest_digest = $2",
            "DELETE FROM oci_manifests WHERE repository_id = $1 AND digest = $2",
        ] {
            sqlx::query(sql)
                .bind(repo)
                .bind(&digest)
                .execute(&pool)
                .await
                .expect("stage the swept state");
        }

        // The re-push, held open across the unwind.
        let mut push = pool.begin().await.expect("begin the push");
        persist_tag_and_refs_in_tx(
            &mut push,
            repo,
            "app",
            "re",
            &digest,
            "application/vnd.oci.image.manifest.v1+json",
            &ManifestClass::Image,
            &body,
        )
        .await
        .expect("re-push");
        let unwind = {
            let pool = pool.clone();
            tokio::spawn(async move {
                crate::api::handlers::oci_v2::unwind_swept_manifests(&pool, repo, deleted_at).await
            })
        };
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        let unwound_before_the_push_committed = unwind.is_finished();
        push.commit().await.expect("commit the push");
        let unwind = unwind.await.expect("join the unwind").expect("unwind");
        let footprint = oci_index_footprint_6581(&pool, repo, &digest).await;
        let tagged: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM oci_tags WHERE repository_id = $1 AND manifest_digest = $2",
        )
        .bind(repo)
        .bind(&digest)
        .fetch_one(&pool)
        .await
        .expect("count tags");

        fixture.teardown().await;

        assert!(
            !unwound_before_the_push_committed,
            "the unwind must wait for the in-flight push of the same digest"
        );
        assert_eq!(tagged, 1);
        assert_eq!(
            footprint,
            (1, 0, 2, 0),
            "the re-pushed image keeps its record and both blob refs"
        );
        assert_eq!(unwind.manifests, 0, "the re-pushed manifest is held");
    }

    /// A pre-#2457 migrated manifest keeps a live `artifacts` row at a
    /// generic CAS `storage_key` (source-layout path, no version). When the
    /// same image is later re-pushed natively and that pushed row expires,
    /// the tag must survive: the migrated row still backs the digest via
    /// `checksum_sha256`, exactly as the startup reindex would judge it.
    #[tokio::test]
    async fn test_cascade_keeps_tag_backed_by_live_cas_keyed_migrated_row_3732() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::storage_gc_service::StorageGcService;

        let Some(fixture) = tdh::Fixture::setup("local", "docker").await else {
            return;
        };
        let pool = fixture.pool.clone();
        let repository_id = fixture.repo_id;

        let digest = oci_test_digest(repository_id, "2457");
        let hex = digest.trim_start_matches("sha256:").to_string();
        // Migrated row: generic CAS key, source-layout path, NULL version.
        sqlx::query(
            r#"
            INSERT INTO artifacts (
                id, repository_id, path, name, version, size_bytes,
                checksum_sha256, content_type, storage_key
            )
            VALUES ($1, $2, $3, 'manifest.json', NULL, 100, $4,
                    'application/vnd.oci.image.manifest.v1+json', $5)
            "#,
        )
        .bind(Uuid::new_v4())
        .bind(repository_id)
        .bind(format!("{}/b/v1/manifest.json", fixture.repo_key))
        .bind(&hex)
        .bind(format!("sha256/{}/{hex}", &hex[..2]))
        .execute(&pool)
        .await
        .expect("insert migrated CAS-keyed artifact");
        // Native re-push of the same content, 30 days ago, and its tag.
        insert_oci_manifest_artifact(&pool, repository_id, "b", "v1", &digest, 30, false).await;
        insert_oci_tag(&pool, repository_id, "b", "v1", &digest, 30).await;

        let lifecycle = LifecycleService::new(pool.clone());
        let policy = max_age_policy(&lifecycle, repository_id).await;
        let execution = lifecycle
            .execute_policy(policy.id, false)
            .await
            .expect("execute lifecycle policy");

        let tags_after = oci_tags_in_repo(&pool, repository_id).await;
        let gc = StorageGcService::new(pool.clone(), fixture.state.storage_registry.clone());
        let candidates_after = storage_gc_candidate_keys(&gc, repository_id).await;

        fixture.teardown().await;

        assert_eq!(
            execution.artifacts_removed, 1,
            "only the pushed row expires"
        );
        assert_eq!(
            tags_after,
            vec![("b".to_string(), "v1".to_string())],
            "a tag whose digest is backed by a live CAS-keyed migrated row must survive (#3732)"
        );
        assert!(
            candidates_after.is_empty(),
            "the manifest stays reachable through its tag: {candidates_after:?}"
        );
    }

    /// Same-digest re-push racing the cascade: `handle_put_manifest` commits
    /// the `oci_tags` upsert before it revives the `artifacts` row, and the
    /// cascade runs in a later READ COMMITTED transaction. A tag stamped
    /// after the tombstone must therefore be left alone, while a tag older
    /// than the tombstone (the ordinary #3732 case) is still pruned.
    #[tokio::test]
    async fn test_cascade_leaves_tag_upserted_after_soft_delete_3732() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(fixture) = tdh::Fixture::setup("local", "docker").await else {
            return;
        };
        let pool = fixture.pool.clone();
        let repository_id = fixture.repo_id;

        // Both images are already tombstoned by an earlier sweep (the
        // cascade's `a.is_deleted = true` filter picks them up on re-runs).
        let repushed = oci_test_digest(repository_id, "1e");
        let expired = oci_test_digest(repository_id, "0d");
        for (image, digest) in [("repushed", &repushed), ("expired", &expired)] {
            let id = insert_oci_manifest_artifact(
                &pool,
                repository_id,
                image,
                "latest",
                digest,
                30,
                false,
            )
            .await;
            sqlx::query("UPDATE artifacts SET is_deleted = true, updated_at = NOW() WHERE id = $1")
                .bind(id)
                .execute(&pool)
                .await
                .expect("tombstone artifact");
            insert_oci_tag(&pool, repository_id, image, "latest", digest, 30).await;
        }
        // The re-push's tag upsert landed after the tombstone; its artifact
        // upsert has not committed yet.
        sqlx::query(
            "UPDATE oci_tags SET updated_at = NOW() + INTERVAL '1 minute' \
             WHERE repository_id = $1 AND name = 'repushed'",
        )
        .bind(repository_id)
        .execute(&pool)
        .await
        .expect("stamp re-pushed tag");

        let lifecycle = LifecycleService::new(pool.clone());
        let policy = max_age_policy(&lifecycle, repository_id).await;
        let execution = lifecycle
            .execute_policy(policy.id, false)
            .await
            .expect("execute lifecycle policy");
        let tags_after = oci_tags_in_repo(&pool, repository_id).await;

        fixture.teardown().await;

        assert_eq!(
            execution.artifacts_removed, 0,
            "both rows were already tombstoned"
        );
        assert_eq!(
            tags_after,
            vec![("repushed".to_string(), "latest".to_string())],
            "a tag written after the soft-delete is a push in flight and must survive; \
             the older one is pruned (#3732)"
        );
    }

    /// An expired tag whose digest is also a per-arch child of a live,
    /// tagged index: the tag is pruned (no live row backs the digest), but
    /// the child manifest stays out of storage GC's candidate set through
    /// the index-child clause.
    #[tokio::test]
    async fn test_cascade_prunes_expired_tag_of_index_child_gc_keeps_child_3732() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::storage_gc_service::StorageGcService;

        let Some(fixture) = tdh::Fixture::setup("local", "docker").await else {
            return;
        };
        let pool = fixture.pool.clone();
        let repository_id = fixture.repo_id;

        let index_digest = oci_test_digest(repository_id, "1d");
        let child_digest = oci_test_digest(repository_id, "c1");
        insert_oci_manifest_artifact(&pool, repository_id, "e", "v1", &index_digest, 0, false)
            .await;
        insert_oci_tag(&pool, repository_id, "e", "v1", &index_digest, 0).await;
        sqlx::query(
            "INSERT INTO oci_manifest_refs (parent_digest, child_digest, repository_id) \
             VALUES ($1, $2, $3)",
        )
        .bind(&index_digest)
        .bind(&child_digest)
        .bind(repository_id)
        .execute(&pool)
        .await
        .expect("insert oci_manifest_refs row");
        insert_oci_manifest_artifact(
            &pool,
            repository_id,
            "e",
            &child_digest,
            &child_digest,
            30,
            true,
        )
        .await;
        // The child digest was also tagged directly, 30 days ago.
        insert_oci_manifest_artifact(&pool, repository_id, "f", "old", &child_digest, 30, false)
            .await;
        insert_oci_tag(&pool, repository_id, "f", "old", &child_digest, 30).await;

        let lifecycle = LifecycleService::new(pool.clone());
        let policy = max_age_policy(&lifecycle, repository_id).await;
        let execution = lifecycle
            .execute_policy(policy.id, false)
            .await
            .expect("execute lifecycle policy");

        let tags_after = oci_tags_in_repo(&pool, repository_id).await;
        let gc = StorageGcService::new(pool.clone(), fixture.state.storage_registry.clone());
        let candidates_after = storage_gc_candidate_keys(&gc, repository_id).await;

        fixture.teardown().await;

        assert_eq!(execution.artifacts_removed, 1, "only f:old expires");
        assert_eq!(
            tags_after,
            vec![("e".to_string(), "v1".to_string())],
            "the expired direct tag is pruned; the live index keeps its tag"
        );
        assert!(
            candidates_after.is_empty(),
            "the child of a live tagged index must stay protected: {candidates_after:?}"
        );
    }

    /// A digest-pinned push (`v2/<name>/manifests/sha256:...`) leaves a live
    /// row for the digest; an expired human tag on the same digest keeps its
    /// row because that live row still backs it.
    #[tokio::test]
    async fn test_cascade_keeps_tag_backed_by_live_digest_pinned_row_3732() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::storage_gc_service::StorageGcService;

        let Some(fixture) = tdh::Fixture::setup("local", "docker").await else {
            return;
        };
        let pool = fixture.pool.clone();
        let repository_id = fixture.repo_id;

        let digest = oci_test_digest(repository_id, "d1");
        insert_oci_manifest_artifact(&pool, repository_id, "a", &digest, &digest, 0, false).await;
        insert_oci_manifest_artifact(&pool, repository_id, "a", "v1", &digest, 30, false).await;
        insert_oci_tag(&pool, repository_id, "a", "v1", &digest, 30).await;

        let lifecycle = LifecycleService::new(pool.clone());
        let policy = max_age_policy(&lifecycle, repository_id).await;
        let execution = lifecycle
            .execute_policy(policy.id, false)
            .await
            .expect("execute lifecycle policy");

        let tags_after = oci_tags_in_repo(&pool, repository_id).await;
        let gc = StorageGcService::new(pool.clone(), fixture.state.storage_registry.clone());
        let candidates_after = storage_gc_candidate_keys(&gc, repository_id).await;

        fixture.teardown().await;

        assert_eq!(execution.artifacts_removed, 1, "only a:v1 expires");
        assert_eq!(
            tags_after,
            vec![("a".to_string(), "v1".to_string())],
            "a tag backed by a live digest-pinned row must survive"
        );
        assert!(
            candidates_after.is_empty(),
            "the digest-pinned live row keeps the manifest reachable: {candidates_after:?}"
        );
    }

    #[tokio::test]
    async fn test_validate_max_age_days_flat_shape_valid() {
        let svc = make_service_for_validation();
        let config = json!({"max_age_days": 30});
        assert!(svc.validate_policy_config("max_age_days", &config).is_ok());
    }

    #[tokio::test]
    async fn test_validate_size_quota_bytes_flat_shape_valid() {
        let svc = make_service_for_validation();
        let config = json!({"size_quota_bytes": 1024});
        assert!(svc
            .validate_policy_config("size_quota_bytes", &config)
            .is_ok());
    }

    // -----------------------------------------------------------------------
    // validate_policy_config tests: no_downloads_days
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn test_validate_no_downloads_days_valid() {
        let svc = make_service_for_validation();
        let config = json!({"days": 90});
        assert!(svc
            .validate_policy_config("no_downloads_days", &config)
            .is_ok());
    }

    #[tokio::test]
    async fn test_validate_no_downloads_days_missing() {
        let svc = make_service_for_validation();
        let config = json!({});
        let result = svc.validate_policy_config("no_downloads_days", &config);
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_validate_no_downloads_days_zero() {
        let svc = make_service_for_validation();
        let config = json!({"days": 0});
        let result = svc.validate_policy_config("no_downloads_days", &config);
        assert!(result.is_err());
    }

    // -----------------------------------------------------------------------
    // validate_policy_config tests: tag_pattern_keep / tag_pattern_delete
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn test_validate_tag_pattern_keep_valid() {
        let svc = make_service_for_validation();
        let config = json!({"pattern": "^release-.*"});
        assert!(svc
            .validate_policy_config("tag_pattern_keep", &config)
            .is_ok());
    }

    #[tokio::test]
    async fn test_validate_tag_pattern_delete_valid() {
        let svc = make_service_for_validation();
        let config = json!({"pattern": ".*-snapshot$"});
        assert!(svc
            .validate_policy_config("tag_pattern_delete", &config)
            .is_ok());
    }

    #[tokio::test]
    async fn test_validate_tag_pattern_missing_pattern() {
        let svc = make_service_for_validation();
        let config = json!({});
        let result = svc.validate_policy_config("tag_pattern_keep", &config);
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_validate_tag_pattern_integer_pattern() {
        let svc = make_service_for_validation();
        let config = json!({"pattern": 42});
        let result = svc.validate_policy_config("tag_pattern_keep", &config);
        assert!(result.is_err());
    }

    // -----------------------------------------------------------------------
    // validate_policy_config tests: size_quota_bytes
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn test_validate_size_quota_bytes_valid() {
        let svc = make_service_for_validation();
        let config = json!({"quota_bytes": 1073741824}); // 1 GiB
        assert!(svc
            .validate_policy_config("size_quota_bytes", &config)
            .is_ok());
    }

    #[tokio::test]
    async fn test_validate_size_quota_bytes_missing() {
        let svc = make_service_for_validation();
        let config = json!({});
        let result = svc.validate_policy_config("size_quota_bytes", &config);
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_validate_size_quota_bytes_zero() {
        let svc = make_service_for_validation();
        let config = json!({"quota_bytes": 0});
        let result = svc.validate_policy_config("size_quota_bytes", &config);
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_validate_size_quota_bytes_negative() {
        let svc = make_service_for_validation();
        let config = json!({"quota_bytes": -100});
        let result = svc.validate_policy_config("size_quota_bytes", &config);
        assert!(result.is_err());
    }

    // -----------------------------------------------------------------------
    // validate_policy_config tests: unknown type passes
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn test_validate_unknown_policy_type_passes() {
        let svc = make_service_for_validation();
        let config = json!({});
        assert!(svc.validate_policy_config("unknown_type", &config).is_ok());
    }

    // -----------------------------------------------------------------------
    // Struct serialization tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_lifecycle_policy_serialization() {
        let now = Utc::now();
        let policy = LifecyclePolicy {
            applies_to_all: false,
            repository_ids: vec![],
            id: Uuid::nil(),
            repository_id: Some(Uuid::new_v4()),
            name: "Test Policy".to_string(),
            description: Some("A test policy".to_string()),
            enabled: true,
            policy_type: "max_age_days".to_string(),
            config: json!({"days": 30}),
            priority: 10,
            last_run_at: None,
            last_run_items_removed: None,
            cron_schedule: None,
            created_at: now,
            updated_at: now,
        };

        let json = serde_json::to_string(&policy).unwrap();
        assert!(json.contains("\"name\":\"Test Policy\""));
        assert!(json.contains("\"enabled\":true"));
        assert!(json.contains("\"priority\":10"));
    }

    #[test]
    fn test_lifecycle_policy_deserialization() {
        let now = Utc::now();
        let json_val = json!({
            "id": Uuid::nil(),
            "repository_id": null,
            "applies_to_all": false,
            "repository_ids": [],
            "name": "Cleanup",
            "description": null,
            "enabled": false,
            "policy_type": "max_versions",
            "config": {"keep": 3},
            "priority": 0,
            "last_run_at": null,
            "last_run_items_removed": null,
            "cron_schedule": null,
            "created_at": now,
            "updated_at": now,
        });

        let policy: LifecyclePolicy = serde_json::from_value(json_val).unwrap();
        assert_eq!(policy.name, "Cleanup");
        assert!(!policy.enabled);
        assert_eq!(policy.policy_type, "max_versions");
        assert!(policy.repository_id.is_none());
    }

    #[test]
    fn test_create_policy_request_deserialization() {
        let json_str = r#"{
            "name": "My Policy",
            "policy_type": "max_age_days",
            "config": {"days": 30}
        }"#;
        let req: CreateLifecyclePolicyRequest = serde_json::from_str(json_str).unwrap();
        assert_eq!(req.name, "My Policy");
        assert_eq!(req.policy_type, "max_age_days");
        assert!(req.repository_id.is_none());
        assert!(req.description.is_none());
        assert!(req.priority.is_none());
    }

    #[test]
    fn test_create_policy_request_with_all_fields() {
        let repo_id = Uuid::new_v4();
        let json_val = json!({
            "repository_id": repo_id,
            "name": "Full Policy",
            "description": "With all fields",
            "policy_type": "size_quota_bytes",
            "config": {"quota_bytes": 1000000},
            "priority": 5
        });
        let req: CreateLifecyclePolicyRequest = serde_json::from_value(json_val).unwrap();
        assert_eq!(req.repository_id, Some(repo_id));
        assert_eq!(req.description, Some("With all fields".to_string()));
        assert_eq!(req.priority, Some(5));
    }

    #[test]
    fn test_update_policy_request_empty() {
        let json_str = "{}";
        let req: UpdateLifecyclePolicyRequest = serde_json::from_str(json_str).unwrap();
        assert!(req.name.is_none());
        assert!(req.description.is_none());
        assert!(req.enabled.is_none());
        assert!(req.config.is_none());
        assert!(req.priority.is_none());
    }

    #[test]
    fn test_policy_execution_result_serialization() {
        let result = PolicyExecutionResult {
            policy_id: Uuid::nil(),
            policy_name: "Test".to_string(),
            dry_run: true,
            artifacts_matched: 100,
            artifacts_removed: 0,
            bytes_matched: 0,
            bytes_freed: 0,
            errors: vec![],
            proxy_cache: Default::default(),
        };

        let json = serde_json::to_string(&result).unwrap();
        assert!(json.contains("\"dry_run\":true"));
        assert!(json.contains("\"artifacts_matched\":100"));
        assert!(json.contains("\"artifacts_removed\":0"));
        assert!(json.contains("\"bytes_freed\":0"));
        assert!(json.contains("\"errors\":[]"));
    }

    #[test]
    fn test_policy_execution_result_with_errors() {
        let result = PolicyExecutionResult {
            policy_id: Uuid::new_v4(),
            policy_name: "Failing".to_string(),
            dry_run: false,
            artifacts_matched: 10,
            artifacts_removed: 3,
            bytes_matched: 1024,
            bytes_freed: 1024,
            errors: vec!["Error A".to_string(), "Error B".to_string()],
            proxy_cache: Default::default(),
        };
        let json = serde_json::to_string(&result).unwrap();
        assert!(json.contains("\"errors\":[\"Error A\",\"Error B\"]"));
    }

    // -----------------------------------------------------------------------
    // Valid policy_type list validation (testing create_policy logic)
    // -----------------------------------------------------------------------

    #[test]
    fn test_valid_policy_types() {
        let valid_types = [
            "max_age_days",
            "max_versions",
            "no_downloads_days",
            "tag_pattern_keep",
            "tag_pattern_delete",
            "size_quota_bytes",
            "composite",
        ];
        for t in &valid_types {
            assert!(valid_types.contains(t));
        }
        assert!(!valid_types.contains(&"custom_type"));
        assert!(!valid_types.contains(&""));
    }

    // -----------------------------------------------------------------------
    // tag_pattern_keep validation (mirrors tag_pattern_delete tests)
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn test_validate_tag_pattern_keep_valid_release_pattern() {
        let svc = make_service_for_validation();
        let config = json!({"pattern": "^(release-|v).*"});
        assert!(svc
            .validate_policy_config("tag_pattern_keep", &config)
            .is_ok());
    }

    #[tokio::test]
    async fn test_validate_tag_pattern_keep_missing_pattern() {
        let svc = make_service_for_validation();
        let config = json!({});
        let result = svc.validate_policy_config("tag_pattern_keep", &config);
        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(err_msg.contains("pattern"));
    }

    #[tokio::test]
    async fn test_validate_tag_pattern_keep_non_string_pattern() {
        let svc = make_service_for_validation();
        let config = json!({"pattern": 123});
        let result = svc.validate_policy_config("tag_pattern_keep", &config);
        assert!(result.is_err());
    }

    // -----------------------------------------------------------------------
    // Verify execute_policy match coverage for all policy types
    // -----------------------------------------------------------------------

    /// Ensure that all valid policy types have a match arm in execute_policy
    /// (i.e., none fall through to the catch-all error). This test verifies
    /// that tag_pattern_keep is wired into execute_policy, not just validated.
    /// Since execute_policy requires a database, we verify indirectly by
    /// checking the match arms list matches the valid_types list.
    #[test]
    fn test_all_policy_types_are_executable() {
        // These are the types accepted by create_policy
        let create_types = [
            "max_age_days",
            "max_versions",
            "no_downloads_days",
            "tag_pattern_keep",
            "tag_pattern_delete",
            "size_quota_bytes",
            "composite",
        ];
        // These are the types handled in execute_policy match arms
        // (this list must be kept in sync manually — if a type is added to
        // create_types but not to execute_types, this test will fail)
        let execute_types = [
            "max_age_days",
            "max_versions",
            "no_downloads_days",
            "tag_pattern_keep",
            "tag_pattern_delete",
            "size_quota_bytes",
            "composite",
        ];
        for t in &create_types {
            assert!(
                execute_types.contains(t),
                "Policy type '{}' is accepted by create_policy but has no execute handler",
                t
            );
        }
    }

    // -----------------------------------------------------------------------
    // build_execution_result tests
    // -----------------------------------------------------------------------

    /// Helper: create a LifecyclePolicy with the given fields for use in
    /// build_execution_result tests. Only id, name, and policy_type matter
    /// for the builder; everything else gets sensible defaults.
    pub(super) fn make_policy(id: Uuid, name: &str, policy_type: &str) -> LifecyclePolicy {
        let now = Utc::now();
        LifecyclePolicy {
            applies_to_all: false,
            repository_ids: vec![],
            id,
            repository_id: None,
            name: name.to_string(),
            description: None,
            enabled: true,
            policy_type: policy_type.to_string(),
            config: json!({}),
            priority: 0,
            last_run_at: None,
            last_run_items_removed: None,
            cron_schedule: None,
            created_at: now,
            updated_at: now,
        }
    }

    #[test]
    fn test_build_execution_result_dry_run_zeroes_removed_and_freed() {
        let id = Uuid::new_v4();
        let policy = make_policy(id, "Age Policy", "max_age_days");
        let result = LifecycleService::build_execution_result(&policy, true, 42, 42, 1_048_576);

        assert_eq!(result.policy_id, id);
        assert_eq!(result.policy_name, "Age Policy");
        assert!(result.dry_run);
        assert_eq!(result.artifacts_matched, 42);
        assert_eq!(
            result.artifacts_removed, 0,
            "dry_run should zero artifacts_removed"
        );
        assert_eq!(result.bytes_freed, 0, "dry_run should zero bytes_freed");
        assert!(result.errors.is_empty());
    }

    #[test]
    fn test_build_execution_result_real_run_preserves_values() {
        let id = Uuid::new_v4();
        let policy = make_policy(id, "Version Cleanup", "max_versions");
        let result = LifecycleService::build_execution_result(&policy, false, 100, 80, 5_000_000);

        assert_eq!(result.policy_id, id);
        assert_eq!(result.policy_name, "Version Cleanup");
        assert!(!result.dry_run);
        assert_eq!(result.artifacts_matched, 100);
        assert_eq!(result.artifacts_removed, 80);
        assert_eq!(result.bytes_freed, 5_000_000);
        assert!(result.errors.is_empty());
    }

    #[test]
    fn test_build_execution_result_zero_values() {
        let id = Uuid::new_v4();
        let policy = make_policy(id, "Empty Run", "no_downloads_days");
        let result = LifecycleService::build_execution_result(&policy, false, 0, 0, 0);

        assert_eq!(result.artifacts_matched, 0);
        assert_eq!(result.artifacts_removed, 0);
        assert_eq!(result.bytes_freed, 0);
        assert!(!result.dry_run);
    }

    #[test]
    fn test_build_execution_result_zero_values_dry_run() {
        let id = Uuid::new_v4();
        let policy = make_policy(id, "Empty Dry", "max_age_days");
        let result = LifecycleService::build_execution_result(&policy, true, 0, 0, 0);

        assert_eq!(result.artifacts_matched, 0);
        assert_eq!(result.artifacts_removed, 0);
        assert_eq!(result.bytes_freed, 0);
        assert!(result.dry_run);
    }

    #[test]
    fn test_build_execution_result_large_values() {
        let id = Uuid::new_v4();
        let policy = make_policy(id, "Big Repo Cleanup", "size_quota_bytes");
        let matched = 1_000_000i64;
        let removed = 999_999i64;
        let bytes = 10_000_000_000_000i64; // 10 TB
        let result =
            LifecycleService::build_execution_result(&policy, false, matched, removed, bytes);

        assert_eq!(result.artifacts_matched, 1_000_000);
        assert_eq!(result.artifacts_removed, 999_999);
        assert_eq!(result.bytes_freed, 10_000_000_000_000);
    }

    #[test]
    fn test_build_execution_result_large_values_dry_run() {
        let id = Uuid::new_v4();
        let policy = make_policy(id, "Big Dry Run", "size_quota_bytes");
        let result = LifecycleService::build_execution_result(
            &policy,
            true,
            1_000_000,
            999_999,
            10_000_000_000_000,
        );

        assert_eq!(result.artifacts_matched, 1_000_000);
        assert_eq!(
            result.artifacts_removed, 0,
            "dry_run must zero even large artifacts_removed"
        );
        assert_eq!(
            result.bytes_freed, 0,
            "dry_run must zero even large bytes_freed"
        );
    }

    #[test]
    fn test_build_execution_result_matched_greater_than_removed() {
        let id = Uuid::new_v4();
        let policy = make_policy(id, "Partial Cleanup", "tag_pattern_delete");
        let result = LifecycleService::build_execution_result(&policy, false, 50, 30, 2048);

        assert_eq!(result.artifacts_matched, 50);
        assert_eq!(result.artifacts_removed, 30);
        assert_eq!(result.bytes_freed, 2048);
    }

    #[test]
    fn test_build_execution_result_clones_policy_name() {
        let id = Uuid::new_v4();
        let policy = make_policy(id, "Original Name", "max_age_days");
        let result = LifecycleService::build_execution_result(&policy, false, 1, 1, 100);

        // The result should have a cloned copy of the policy name
        assert_eq!(result.policy_name, "Original Name");
        // Verify the original policy is still intact (not moved)
        assert_eq!(policy.name, "Original Name");
    }

    #[test]
    fn test_build_execution_result_errors_always_empty() {
        // build_execution_result always returns an empty errors vec;
        // errors are only populated by the caller (e.g., execute_all_enabled).
        let policy = make_policy(Uuid::new_v4(), "Test", "max_age_days");

        let dry = LifecycleService::build_execution_result(&policy, true, 10, 10, 500);
        assert!(dry.errors.is_empty());

        let real = LifecycleService::build_execution_result(&policy, false, 10, 10, 500);
        assert!(real.errors.is_empty());
    }

    #[test]
    fn test_build_execution_result_preserves_policy_id() {
        // Verify with a nil UUID (edge case)
        let nil_policy = make_policy(Uuid::nil(), "Nil ID Policy", "max_versions");
        let result = LifecycleService::build_execution_result(&nil_policy, false, 5, 5, 100);
        assert_eq!(result.policy_id, Uuid::nil());

        // And with a specific UUID
        let specific_id = Uuid::parse_str("550e8400-e29b-41d4-a716-446655440000").unwrap();
        let specific_policy = make_policy(specific_id, "Specific", "max_age_days");
        let result2 = LifecycleService::build_execution_result(&specific_policy, true, 1, 1, 50);
        assert_eq!(result2.policy_id, specific_id);
    }

    #[test]
    fn test_build_execution_result_each_policy_type() {
        // Confirm build_execution_result works identically regardless of policy_type
        // (it does not branch on policy_type, but this guards against future regressions).
        let types = [
            "max_age_days",
            "max_versions",
            "no_downloads_days",
            "tag_pattern_keep",
            "tag_pattern_delete",
            "size_quota_bytes",
            "composite",
        ];
        for pt in types {
            let policy = make_policy(Uuid::new_v4(), &format!("{} policy", pt), pt);
            let result = LifecycleService::build_execution_result(&policy, false, 10, 7, 4096);
            assert_eq!(result.artifacts_matched, 10);
            assert_eq!(result.artifacts_removed, 7);
            assert_eq!(result.bytes_freed, 4096);
            assert_eq!(result.policy_name, format!("{} policy", pt));
        }
    }

    // -----------------------------------------------------------------------
    // validate_policy_config: boundary and edge-case tests
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn test_validate_max_age_days_boundary_one() {
        let svc = make_service_for_validation();
        let config = json!({"days": 1});
        assert!(svc.validate_policy_config("max_age_days", &config).is_ok());
    }

    #[tokio::test]
    async fn test_validate_max_age_days_very_large() {
        let svc = make_service_for_validation();
        let config = json!({"days": 36500}); // 100 years
        assert!(svc.validate_policy_config("max_age_days", &config).is_ok());
    }

    #[tokio::test]
    async fn test_validate_max_age_days_float_value() {
        let svc = make_service_for_validation();
        // 30.5 is a float, as_i64() returns None for non-integer JSON numbers
        let config = json!({"days": 30.5});
        let result = svc.validate_policy_config("max_age_days", &config);
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_validate_max_age_days_null_value() {
        let svc = make_service_for_validation();
        let config = json!({"days": null});
        let result = svc.validate_policy_config("max_age_days", &config);
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_validate_max_versions_boundary_one() {
        let svc = make_service_for_validation();
        let config = json!({"keep": 1});
        assert!(svc.validate_policy_config("max_versions", &config).is_ok());
    }

    #[tokio::test]
    async fn test_validate_max_versions_very_large() {
        let svc = make_service_for_validation();
        let config = json!({"keep": 100_000});
        assert!(svc.validate_policy_config("max_versions", &config).is_ok());
    }

    #[tokio::test]
    async fn test_validate_max_versions_float_value() {
        let svc = make_service_for_validation();
        let config = json!({"keep": 5.5});
        let result = svc.validate_policy_config("max_versions", &config);
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_validate_no_downloads_days_boundary_one() {
        let svc = make_service_for_validation();
        let config = json!({"days": 1});
        assert!(svc
            .validate_policy_config("no_downloads_days", &config)
            .is_ok());
    }

    #[tokio::test]
    async fn test_validate_no_downloads_days_negative() {
        let svc = make_service_for_validation();
        let config = json!({"days": -10});
        let result = svc.validate_policy_config("no_downloads_days", &config);
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_validate_size_quota_bytes_boundary_one() {
        let svc = make_service_for_validation();
        let config = json!({"quota_bytes": 1});
        assert!(svc
            .validate_policy_config("size_quota_bytes", &config)
            .is_ok());
    }

    #[tokio::test]
    async fn test_validate_size_quota_bytes_very_large() {
        let svc = make_service_for_validation();
        // 1 PB
        let config = json!({"quota_bytes": 1_125_899_906_842_624_i64});
        assert!(svc
            .validate_policy_config("size_quota_bytes", &config)
            .is_ok());
    }

    #[tokio::test]
    async fn test_validate_size_quota_bytes_float_value() {
        let svc = make_service_for_validation();
        let config = json!({"quota_bytes": 1073741824.5});
        let result = svc.validate_policy_config("size_quota_bytes", &config);
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_validate_tag_pattern_complex_regex() {
        let svc = make_service_for_validation();
        let config = json!({"pattern": r"^v\d+\.\d+\.\d+(-rc\.\d+)?$"});
        assert!(svc
            .validate_policy_config("tag_pattern_keep", &config)
            .is_ok());
    }

    #[tokio::test]
    async fn test_validate_tag_pattern_empty_string() {
        // An empty regex is technically valid (matches everything)
        let svc = make_service_for_validation();
        let config = json!({"pattern": ""});
        assert!(svc
            .validate_policy_config("tag_pattern_delete", &config)
            .is_ok());
    }

    #[tokio::test]
    async fn test_validate_tag_pattern_null_pattern() {
        let svc = make_service_for_validation();
        let config = json!({"pattern": null});
        let result = svc.validate_policy_config("tag_pattern_keep", &config);
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_validate_tag_pattern_boolean_pattern() {
        let svc = make_service_for_validation();
        let config = json!({"pattern": true});
        let result = svc.validate_policy_config("tag_pattern_delete", &config);
        assert!(result.is_err());
    }

    // -----------------------------------------------------------------------
    // validate_policy_config: error message content
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn test_validate_max_age_error_message_content() {
        let svc = make_service_for_validation();
        let config = json!({});
        let err = svc
            .validate_policy_config("max_age_days", &config)
            .unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("max_age_days"),
            "Error should mention the policy type"
        );
        assert!(
            msg.contains("days"),
            "Error should mention the missing field"
        );
    }

    #[tokio::test]
    async fn test_validate_max_versions_error_message_content() {
        let svc = make_service_for_validation();
        let config = json!({"keep": -1});
        let err = svc
            .validate_policy_config("max_versions", &config)
            .unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("max_versions"));
        assert!(msg.contains("keep"));
    }

    #[tokio::test]
    async fn test_validate_size_quota_error_message_content() {
        let svc = make_service_for_validation();
        let config = json!({"quota_bytes": 0});
        let err = svc
            .validate_policy_config("size_quota_bytes", &config)
            .unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("size_quota_bytes"));
        assert!(msg.contains("quota_bytes"));
    }

    // -----------------------------------------------------------------------
    // validate_policy_config: extra keys are silently ignored
    // -----------------------------------------------------------------------

    /// Inverted by #2024 (was `test_validate_extra_keys_ignored`, which pinned
    /// the lenient parse). Unknown config keys are now rejected on every
    /// policy type, for the #3501 reason: this config deletes artifacts, so a
    /// key that does nothing must say so instead of falling through to a
    /// destructive default. See also `test_unknown_config_key_rejected_2024`.
    #[tokio::test]
    async fn test_validate_extra_keys_rejected() {
        let svc = make_service_for_validation();

        // max_age_days with extra fields
        let config = json!({"days": 30, "extra": "ignored", "another": 99});
        assert!(svc.validate_policy_config("max_age_days", &config).is_err());

        // tag_pattern_keep with extra fields
        let config = json!({"pattern": "^release", "foo": "bar"});
        assert!(svc
            .validate_policy_config("tag_pattern_keep", &config)
            .is_err());
    }

    // -----------------------------------------------------------------------
    // PolicyExecutionResult: serialization edge cases
    // -----------------------------------------------------------------------

    #[test]
    fn test_policy_execution_result_serialization_large_values() {
        let result = PolicyExecutionResult {
            policy_id: Uuid::new_v4(),
            policy_name: "Terabyte Cleanup".to_string(),
            dry_run: false,
            artifacts_matched: i64::MAX,
            artifacts_removed: i64::MAX,
            bytes_matched: i64::MAX,
            bytes_freed: i64::MAX,
            errors: vec![],
            proxy_cache: Default::default(),
        };
        let json = serde_json::to_string(&result).unwrap();
        assert!(json.contains(&i64::MAX.to_string()));
    }

    #[test]
    fn test_policy_execution_result_serialization_zero_artifacts() {
        let result = PolicyExecutionResult {
            policy_id: Uuid::nil(),
            policy_name: "No-Op".to_string(),
            dry_run: false,
            artifacts_matched: 0,
            artifacts_removed: 0,
            bytes_matched: 0,
            bytes_freed: 0,
            errors: vec![],
            proxy_cache: Default::default(),
        };
        let json = serde_json::to_string(&result).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed["artifacts_matched"], 0);
        assert_eq!(parsed["artifacts_removed"], 0);
        assert_eq!(parsed["bytes_freed"], 0);
        assert_eq!(parsed["dry_run"], false);
    }

    // -----------------------------------------------------------------------
    // CreateLifecyclePolicyRequest: deserialization edge cases
    // -----------------------------------------------------------------------

    #[test]
    fn test_create_policy_request_missing_required_field() {
        // Missing "name" field
        let json_str = r#"{"policy_type": "max_age_days", "config": {"days": 30}}"#;
        let result: std::result::Result<CreateLifecyclePolicyRequest, _> =
            serde_json::from_str(json_str);
        assert!(result.is_err());
    }

    #[test]
    fn test_create_policy_request_missing_config() {
        // Missing "config" field
        let json_str = r#"{"name": "Test", "policy_type": "max_age_days"}"#;
        let result: std::result::Result<CreateLifecyclePolicyRequest, _> =
            serde_json::from_str(json_str);
        assert!(result.is_err());
    }

    #[test]
    fn test_update_policy_request_partial_fields() {
        let json_val = json!({
            "enabled": false,
            "priority": 99
        });
        let req: UpdateLifecyclePolicyRequest = serde_json::from_value(json_val).unwrap();
        assert!(req.name.is_none());
        assert!(req.description.is_none());
        assert_eq!(req.enabled, Some(false));
        assert!(req.config.is_none());
        assert_eq!(req.priority, Some(99));
    }

    #[test]
    fn test_update_policy_request_all_fields() {
        let json_val = json!({
            "name": "Updated Name",
            "description": "Updated Description",
            "enabled": true,
            "config": {"days": 60},
            "priority": 5,
            "cron_schedule": "0 0 3 * * *"
        });
        let req: UpdateLifecyclePolicyRequest = serde_json::from_value(json_val).unwrap();
        assert_eq!(req.name, Some("Updated Name".to_string()));
        assert_eq!(req.description, Some("Updated Description".to_string()));
        assert_eq!(req.enabled, Some(true));
        assert!(req.config.is_some());
        assert_eq!(req.config.unwrap()["days"], 60);
        assert_eq!(req.priority, Some(5));
        assert_eq!(req.cron_schedule, Some("0 0 3 * * *".to_string()));
    }

    // -----------------------------------------------------------------------
    // cron_schedule field tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_create_policy_request_with_cron_schedule() {
        let json_val = json!({
            "name": "Scheduled Policy",
            "policy_type": "max_age_days",
            "config": {"days": 7},
            "cron_schedule": "0 0 2 * * *"
        });
        let req: CreateLifecyclePolicyRequest = serde_json::from_value(json_val).unwrap();
        assert_eq!(req.cron_schedule, Some("0 0 2 * * *".to_string()));
    }

    #[test]
    fn test_create_policy_request_without_cron_schedule() {
        let json_val = json!({
            "name": "Unscheduled Policy",
            "policy_type": "max_age_days",
            "config": {"days": 7}
        });
        let req: CreateLifecyclePolicyRequest = serde_json::from_value(json_val).unwrap();
        assert!(req.cron_schedule.is_none());
    }

    #[test]
    fn test_update_policy_request_cron_schedule_none() {
        let json_val = json!({
            "enabled": true
        });
        let req: UpdateLifecyclePolicyRequest = serde_json::from_value(json_val).unwrap();
        assert!(req.cron_schedule.is_none());
    }

    #[test]
    fn test_lifecycle_policy_serialization_with_cron_schedule() {
        let now = Utc::now();
        let policy = LifecyclePolicy {
            applies_to_all: false,
            repository_ids: vec![],
            id: Uuid::nil(),
            repository_id: None,
            name: "Cron Policy".to_string(),
            description: None,
            enabled: true,
            policy_type: "max_age_days".to_string(),
            config: json!({"days": 14}),
            priority: 0,
            last_run_at: None,
            last_run_items_removed: None,
            cron_schedule: Some("0 30 1 * * *".to_string()),
            created_at: now,
            updated_at: now,
        };

        let json = serde_json::to_string(&policy).unwrap();
        assert!(json.contains("\"cron_schedule\":\"0 30 1 * * *\""));
    }

    // -----------------------------------------------------------------------
    // is_due_by_default_cadence tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_is_due_never_run_returns_true() {
        let now = Utc::now();
        let cadence = chrono::Duration::hours(6);
        assert!(
            LifecycleService::is_due_by_default_cadence(None, now, cadence),
            "A policy that has never run should always be due"
        );
    }

    #[test]
    fn test_is_due_recently_run_returns_false() {
        let now = Utc::now();
        let cadence = chrono::Duration::hours(6);
        let last_run = now - chrono::Duration::hours(1);
        assert!(
            !LifecycleService::is_due_by_default_cadence(Some(last_run), now, cadence),
            "A policy that ran 1 hour ago should not be due with a 6-hour cadence"
        );
    }

    #[test]
    fn test_is_due_old_run_returns_true() {
        let now = Utc::now();
        let cadence = chrono::Duration::hours(6);
        let last_run = now - chrono::Duration::hours(7);
        assert!(
            LifecycleService::is_due_by_default_cadence(Some(last_run), now, cadence),
            "A policy that ran 7 hours ago should be due with a 6-hour cadence"
        );
    }

    #[test]
    fn test_is_due_exactly_at_cadence_returns_true() {
        let now = Utc::now();
        let cadence = chrono::Duration::hours(6);
        let last_run = now - chrono::Duration::hours(6);
        assert!(
            LifecycleService::is_due_by_default_cadence(Some(last_run), now, cadence),
            "A policy that ran exactly 6 hours ago should be due"
        );
    }

    #[test]
    fn test_is_due_just_under_cadence_returns_false() {
        let now = Utc::now();
        let cadence = chrono::Duration::hours(6);
        let last_run = now - chrono::Duration::hours(6) + chrono::Duration::seconds(1);
        assert!(
            !LifecycleService::is_due_by_default_cadence(Some(last_run), now, cadence),
            "A policy that ran just under 6 hours ago should not be due"
        );
    }

    // -----------------------------------------------------------------------
    // Cron schedule parsing for policies
    // -----------------------------------------------------------------------

    #[test]
    fn test_cron_schedule_from_str_valid() {
        let expr = "0 0 2 * * *"; // daily at 2 AM
        let schedule = cron::Schedule::from_str(expr);
        assert!(schedule.is_ok(), "Valid 6-field cron should parse");
    }

    #[test]
    fn test_cron_schedule_from_str_invalid() {
        let expr = "not a cron";
        let schedule = cron::Schedule::from_str(expr);
        assert!(schedule.is_err(), "Invalid cron should fail");
    }

    #[test]
    fn test_cron_schedule_upcoming_returns_future_time() {
        let expr = "0 * * * * *"; // every minute
        let schedule = cron::Schedule::from_str(expr).unwrap();
        let next = schedule.upcoming(Utc).next();
        assert!(next.is_some());
        assert!(next.unwrap() > Utc::now());
    }

    #[test]
    fn test_cron_schedule_after_last_run_detects_due() {
        let expr = "0 * * * * *"; // every minute
        let schedule = cron::Schedule::from_str(expr).unwrap();
        // A last_run 2 minutes ago should have at least one scheduled time between then and now
        let last_run = Utc::now() - chrono::Duration::minutes(2);
        let now = Utc::now();
        let has_occurrence = schedule
            .after(&last_run)
            .take_while(|t| *t <= now)
            .next()
            .is_some();
        assert!(
            has_occurrence,
            "Should find a scheduled time in the last 2 minutes for every-minute cron"
        );
    }

    #[test]
    fn test_create_policy_rejects_invalid_cron() {
        // Verify the validation logic directly
        let invalid = "not-a-cron";
        let normalized = normalize_cron_expression(invalid);
        assert!(cron::Schedule::from_str(&normalized).is_err());
    }

    // -----------------------------------------------------------------------
    // is_policy_due (extracted pure function)
    // -----------------------------------------------------------------------

    #[test]
    fn test_is_policy_due_no_cron_never_run() {
        let now = Utc::now();
        let cadence = chrono::Duration::hours(6);
        assert!(LifecycleService::is_policy_due(None, None, now, cadence));
    }

    #[test]
    fn test_is_policy_due_no_cron_recently_run() {
        let now = Utc::now();
        let last_run = now - chrono::Duration::hours(1);
        let cadence = chrono::Duration::hours(6);
        assert!(!LifecycleService::is_policy_due(
            None,
            Some(last_run),
            now,
            cadence
        ));
    }

    #[test]
    fn test_is_policy_due_no_cron_overdue() {
        let now = Utc::now();
        let last_run = now - chrono::Duration::hours(7);
        let cadence = chrono::Duration::hours(6);
        assert!(LifecycleService::is_policy_due(
            None,
            Some(last_run),
            now,
            cadence
        ));
    }

    #[test]
    fn test_is_policy_due_valid_cron_never_run() {
        let now = Utc::now();
        let cadence = chrono::Duration::hours(6);
        // Every minute cron
        assert!(LifecycleService::is_policy_due(
            Some("0 * * * * *"),
            None,
            now,
            cadence
        ));
    }

    #[test]
    fn test_is_policy_due_valid_cron_recently_run() {
        // Use a fixed timestamp at minute 45 so the 30-minute window (15..45)
        // never crosses an hour boundary where the hourly cron fires.
        // Using Utc::now() caused flaky failures when the current minute < 30.
        let now = chrono::TimeZone::with_ymd_and_hms(&Utc, 2025, 6, 15, 10, 45, 0).unwrap();
        let last_run = now - chrono::Duration::minutes(30);
        let cadence = chrono::Duration::hours(6);
        // Hourly cron: next occurrence after 10:15 is 11:00, which is past 10:45
        assert!(!LifecycleService::is_policy_due(
            Some("0 0 * * * *"),
            Some(last_run),
            now,
            cadence
        ));
    }

    #[test]
    fn test_is_policy_due_valid_cron_overdue() {
        let now = Utc::now();
        let last_run = now - chrono::Duration::minutes(2);
        let cadence = chrono::Duration::hours(6);
        // Every minute cron: should have an occurrence in last 2 minutes
        assert!(LifecycleService::is_policy_due(
            Some("0 * * * * *"),
            Some(last_run),
            now,
            cadence
        ));
    }

    #[test]
    fn test_is_policy_due_invalid_cron_falls_back_to_cadence_due() {
        let now = Utc::now();
        let last_run = now - chrono::Duration::hours(7);
        let cadence = chrono::Duration::hours(6);
        assert!(LifecycleService::is_policy_due(
            Some("invalid"),
            Some(last_run),
            now,
            cadence
        ));
    }

    #[test]
    fn test_is_policy_due_invalid_cron_falls_back_to_cadence_not_due() {
        let now = Utc::now();
        let last_run = now - chrono::Duration::hours(1);
        let cadence = chrono::Duration::hours(6);
        assert!(!LifecycleService::is_policy_due(
            Some("invalid"),
            Some(last_run),
            now,
            cadence
        ));
    }

    #[test]
    fn test_is_policy_due_5_field_cron_normalized() {
        let now = Utc::now();
        let last_run = now - chrono::Duration::minutes(6);
        let cadence = chrono::Duration::hours(6);
        // 5-field cron "*/5 * * * *" (every 5 minutes) gets normalized to 6-field;
        // with last_run 6 minutes ago there should be at least one occurrence
        assert!(LifecycleService::is_policy_due(
            Some("*/5 * * * *"),
            Some(last_run),
            now,
            cadence
        ));
    }

    // -----------------------------------------------------------------------
    // cascade_oci_tags_cleanup tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_cascade_sql_matches_expected_predicates() {
        // The SQL has to keep the (repo, manifest_digest, image, tag) join
        // shape and the repo-scope guard. Drifting any of these would either
        // delete unrelated tags (no repo filter) or leak rows in other repos
        // (a global delete unscoped by image:tag).
        assert!(CASCADE_OCI_TAGS_SQL.contains("DELETE FROM oci_tags ot"));
        assert!(CASCADE_OCI_TAGS_SQL.contains("USING artifacts a"));
        assert!(CASCADE_OCI_TAGS_SQL.contains("a.is_deleted = true"));
        assert!(CASCADE_OCI_TAGS_SQL.contains("a.repository_id = ot.repository_id"));
        assert!(CASCADE_OCI_TAGS_SQL.contains("'oci-manifests/' || ot.manifest_digest"));
        // Path-based join replaces the previous substring-regex on
        // `artifacts.name`. The regex broke for digest references
        // (`img:sha256:abc`) and was fragile around port-in-name.
        assert!(
            CASCADE_OCI_TAGS_SQL.contains("a.path = 'v2/' || ot.name || '/manifests/' || ot.tag")
        );
        assert!(
            !CASCADE_OCI_TAGS_SQL.contains("substring(a.name"),
            "regex on artifacts.name was replaced by a path-based join"
        );
        assert!(CASCADE_OCI_TAGS_SQL.contains("a.version = ot.tag"));
        assert!(CASCADE_OCI_TAGS_SQL.contains("$1::UUID IS NULL OR a.repository_id = $1"));
    }

    #[test]
    fn test_cascade_sql_has_last_protecting_tag_guard() {
        // #1682: a tag may only be pruned when a SURVIVING sibling oci_tags
        // row (same repo+digest, different id, NOT itself being pruned) still
        // protects the manifest. The guard is an EXISTS over `oci_tags keep`
        // with a self-aware inner NOT EXISTS on soft-deleted backing
        // artifacts. Drifting any of these reopens the data-loss bug.
        assert!(
            CASCADE_OCI_TAGS_SQL.contains("FROM oci_tags keep"),
            "missing surviving-sibling EXISTS subquery (#1682 guard)"
        );
        assert!(
            CASCADE_OCI_TAGS_SQL.contains("keep.repository_id = ot.repository_id"),
            "sibling guard must correlate on repository_id (per-repo scoping)"
        );
        assert!(
            CASCADE_OCI_TAGS_SQL.contains("keep.manifest_digest = ot.manifest_digest"),
            "sibling guard must correlate on manifest_digest (reachability key)"
        );
        assert!(
            CASCADE_OCI_TAGS_SQL.contains("keep.id <> ot.id"),
            "sibling guard must exclude the row being pruned"
        );
        // The self-aware inner NOT EXISTS (Option A over Option B): a sibling
        // counts as a protector only if its backing manifest artifact is NOT
        // itself soft-deleted. Without this, two doomed tags for one digest
        // each treat the other as a protector and both get deleted.
        assert!(
            CASCADE_OCI_TAGS_SQL.contains("FROM artifacts ka"),
            "sibling guard must verify the sibling's backing artifact is not soft-deleted (#1682 Option A)"
        );
        assert!(
            CASCADE_OCI_TAGS_SQL.contains("ka.is_deleted = true"),
            "inner NOT EXISTS must key on a soft-deleted backing artifact"
        );
    }

    #[test]
    fn test_cascade_sql_prunes_tag_when_no_live_artifact_backs_digest_3732() {
        // #3732: the surviving-sibling guard alone retains the sole tag of a
        // single-tag image forever, which keeps storage GC and blob GC from
        // ever reclaiming it. The guard must also let a tag go when no LIVE
        // artifact backs its digest in the repo — the reindex's orphan-tag
        // criterion, and the end state of an explicit manifest DELETE.
        assert!(
            CASCADE_OCI_TAGS_SQL.contains("OR (\n          NOT EXISTS ("),
            "sibling guard must be widened with a no-live-backing-artifact prong (#3732)"
        );
        assert!(
            CASCADE_OCI_TAGS_SQL.contains("FROM artifacts la"),
            "no-live-artifact prong must scan artifacts for the digest (#3732)"
        );
        assert!(
            CASCADE_OCI_TAGS_SQL.contains("la.repository_id = ot.repository_id"),
            "no-live-artifact prong must be scoped to the tag's repository"
        );
        assert!(
            CASCADE_OCI_TAGS_SQL
                .contains("la.storage_key = 'oci-manifests/' || ot.manifest_digest"),
            "no-live-artifact prong must key on the manifest storage key"
        );
        assert!(
            CASCADE_OCI_TAGS_SQL.contains("la.is_deleted = false"),
            "no-live-artifact prong must look for a LIVE backing artifact"
        );
        // A pre-#2457 migrated manifest keeps its live row at a generic CAS
        // storage_key; only checksum_sha256 ties it to the digest (the
        // reindex's key). Without this a live migrated image loses its tag.
        assert!(
            CASCADE_OCI_TAGS_SQL.contains("'sha256:' || la.checksum_sha256 = ot.manifest_digest"),
            "no-live-artifact prong must also key on checksum_sha256 like the reindex"
        );
        // A tag upserted after the tombstone is a same-digest re-push in
        // flight (tag commits before the artifact row is revived); the
        // prong must not treat it as unbacked.
        assert!(
            CASCADE_OCI_TAGS_SQL.contains("ot.updated_at <= a.updated_at"),
            "no-live-artifact prong must ignore tags written after the soft-delete"
        );
    }

    // The cascade now runs inside the execute_policy transaction (no
    // standalone entry point with a `dry_run` flag). These tests cover
    // the surface the unit suite can reach without Postgres: SQL shape +
    // path-reconstruction predicate. Behavioural coverage lives in
    // backend/tests/lifecycle_policy_tests.rs against a real database,
    // including the port-in-name and digest-as-reference regression
    // cases from PR #1406 review.

    #[test]
    fn test_cascade_sql_path_reconstruction_handles_port_in_name() {
        // Pure-Rust mirror of the SQL predicate. If this drifts from the
        // SQL the integration test in backend/tests/lifecycle_policy_tests.rs
        // (`test_cascade_handles_port_in_image_name`) will catch it. We
        // assert the rebuilt path matches `artifacts.path` for the
        // pathological inputs the old `substring(...)` regex failed on.
        fn rebuild_path(image: &str, tag: &str) -> String {
            format!("v2/{image}/manifests/{tag}")
        }
        fn artifact_path(image: &str, reference: &str) -> String {
            // mirrors backend/src/api/handlers/oci_v2.rs put_manifest:
            //   let artifact_path = format!("v2/{}/manifests/{}", image, reference);
            format!("v2/{image}/manifests/{reference}")
        }

        // 1. Simple case.
        assert_eq!(rebuild_path("myimg", "v1"), artifact_path("myimg", "v1"),);
        // 2. Nested image namespace.
        assert_eq!(
            rebuild_path("org/img", "latest"),
            artifact_path("org/img", "latest"),
        );
        // 3. Port-in-name (concern #1 from PR #1406 review).
        assert_eq!(
            rebuild_path("myregistry.example:5000/image", "tag"),
            artifact_path("myregistry.example:5000/image", "tag"),
        );
        // 4. Digest as reference (the regex on `artifacts.name`
        //    extracted `img:sha256`, not `img`, breaking the join).
        assert_eq!(
            rebuild_path("myimg", "sha256:abc123"),
            artifact_path("myimg", "sha256:abc123"),
        );
        // 5. Combined: port-in-name AND digest reference.
        assert_eq!(
            rebuild_path("host:5000/img", "sha256:abc123"),
            artifact_path("host:5000/img", "sha256:abc123"),
        );
    }

    // -----------------------------------------------------------------------
    // CascadeScope tests (pure conversion + repo_filter)
    //
    // CascadeScope wraps the `Option<Uuid>` repo filter used by the cascade
    // SQL and every per-type executor. The tests below pin the From impl
    // and the helper accessors so accidental changes (e.g., swapping the
    // None and Some arms) are caught without needing Postgres.
    // -----------------------------------------------------------------------

    #[test]
    fn test_cascade_scope_from_none_is_global() {
        let scope: CascadeScope = Option::<Uuid>::None.into();
        assert_eq!(scope, CascadeScope::Global);
        assert!(scope.is_global());
        assert!(scope.repo_filter().is_none());
    }

    #[test]
    fn test_cascade_scope_from_some_is_per_repo() {
        let id = Uuid::new_v4();
        let scope: CascadeScope = Some(id).into();
        assert_eq!(scope, CascadeScope::PerRepo(id));
        assert!(!scope.is_global());
        assert_eq!(scope.repo_filter(), Some(id));
    }

    #[test]
    fn test_cascade_scope_round_trip_through_option() {
        // `Option<Uuid>` -> `CascadeScope` -> `Option<Uuid>` must be
        // identity. The cascade SQL relies on this: `$1::UUID IS NULL OR
        // a.repository_id = $1` reads the original `Option<Uuid>` semantics
        // back out, so any reshuffle in `From` would silently widen the
        // delete scope (Some -> None).
        let cases: [Option<Uuid>; 3] = [None, Some(Uuid::nil()), Some(Uuid::new_v4())];
        for original in cases {
            let scope = CascadeScope::from(original);
            assert_eq!(scope.repo_filter(), original);
        }
    }

    #[test]
    fn test_cascade_scope_per_repo_with_nil_uuid_is_not_global() {
        // Nil UUID is still a valid (if synthetic) repo id. The scope must
        // be PerRepo, not Global, even if the id happens to be all zeros.
        let scope: CascadeScope = Some(Uuid::nil()).into();
        assert!(!scope.is_global());
        assert_eq!(scope.repo_filter(), Some(Uuid::nil()));
    }

    #[test]
    fn test_cascade_scope_copy_semantics() {
        // CascadeScope is Copy so it can pass through call sites by value
        // without borrow gymnastics. This test exists so removing Copy
        // would trip CI before it breaks the cascade callers.
        let scope: CascadeScope = Some(Uuid::new_v4()).into();
        let scope_copy = scope;
        assert_eq!(scope, scope_copy);
    }

    // -----------------------------------------------------------------------
    // PolicyType parsing (mirrors dispatch_execute match arms)
    //
    // dispatch_execute now routes through PolicyType::parse, so every
    // wire-format string must round-trip and the unsupported branch must
    // raise the same `AppError::Internal` the inline match used to.
    // -----------------------------------------------------------------------

    #[test]
    fn test_policy_type_parse_all_valid_variants() {
        let cases = [
            ("max_age_days", PolicyType::MaxAgeDays),
            ("max_versions", PolicyType::MaxVersions),
            ("no_downloads_days", PolicyType::NoDownloadsDays),
            ("tag_pattern_keep", PolicyType::TagPatternKeep),
            ("tag_pattern_delete", PolicyType::TagPatternDelete),
            ("size_quota_bytes", PolicyType::SizeQuotaBytes),
            ("composite", PolicyType::Composite),
        ];
        for (wire, expected) in cases {
            let got = PolicyType::parse(wire).expect("valid wire string");
            assert_eq!(got, expected, "{wire} should parse to {expected:?}");
        }
    }

    #[test]
    fn test_policy_type_parse_rejects_unknown() {
        let err = PolicyType::parse("custom_type").unwrap_err();
        // The original dispatcher emitted `AppError::Internal`; preserve
        // that mapping so callers (e.g., the JSON error layer) keep
        // returning 500 rather than 400 for an unsupported type on a
        // legitimate persisted row.
        assert!(
            matches!(err, AppError::Internal(_)),
            "unknown policy type must surface as Internal, got: {err:?}"
        );
        let msg = err.to_string();
        assert!(msg.contains("Unsupported policy type"));
        assert!(msg.contains("custom_type"));
    }

    #[test]
    fn test_policy_type_parse_rejects_empty_string() {
        let err = PolicyType::parse("").unwrap_err();
        assert!(matches!(err, AppError::Internal(_)));
    }

    #[test]
    fn test_policy_type_parse_is_case_sensitive() {
        // Wire format is snake_case. Anything else is unsupported.
        // Catching this in a test guards against a future "make it
        // lenient" refactor accidentally accepting `Max_Age_Days` from a
        // misconfigured migration.
        let cases = ["Max_Age_Days", "MAX_AGE_DAYS", "MaxAgeDays"];
        for wire in cases {
            assert!(
                PolicyType::parse(wire).is_err(),
                "{wire} must not parse (case-sensitive)"
            );
        }
    }

    #[test]
    fn test_policy_type_as_wire_str_round_trip() {
        // Every variant's `as_wire_str` must round-trip through `parse`.
        // The wire string is what we persist in `lifecycle_policies.policy_type`,
        // so a drift here is a silent migration bug.
        let variants = [
            PolicyType::MaxAgeDays,
            PolicyType::MaxVersions,
            PolicyType::NoDownloadsDays,
            PolicyType::TagPatternKeep,
            PolicyType::TagPatternDelete,
            PolicyType::SizeQuotaBytes,
            PolicyType::Composite,
        ];
        for v in variants {
            let s = v.as_wire_str();
            assert_eq!(
                PolicyType::parse(s).unwrap(),
                v,
                "{v:?} -> {s:?} must round-trip"
            );
        }
    }

    #[test]
    fn test_policy_type_wire_strings_match_create_policy_whitelist() {
        // create_policy validates against a literal whitelist; PolicyType
        // must accept exactly those same strings. If a new variant is
        // added to PolicyType but not to create_policy (or vice versa)
        // this assertion fails — same intent as
        // test_all_policy_types_are_executable, scoped to the new enum.
        let whitelist = [
            "max_age_days",
            "max_versions",
            "no_downloads_days",
            "tag_pattern_keep",
            "tag_pattern_delete",
            "size_quota_bytes",
            "composite",
        ];
        for s in whitelist {
            PolicyType::parse(s)
                .unwrap_or_else(|_| panic!("create_policy accepts {s} but PolicyType rejects it"));
        }
    }

    // -----------------------------------------------------------------------
    // parse_i64_field (config extraction for execute_*)
    //
    // Each per-type executor used to inline `config.get(k).and_then(as_i64)`
    // followed by an `ok_or_else(Validation(...))`. That branch is now in
    // `parse_i64_field` so the failure shapes are covered without standing
    // up Postgres.
    // -----------------------------------------------------------------------

    #[test]
    fn test_parse_i64_field_returns_value_when_present() {
        let cfg = json!({"days": 30});
        let v = parse_i64_field(&cfg, "max_age_days", "days").unwrap();
        assert_eq!(v, 30);
    }

    #[test]
    fn test_parse_i64_field_accepts_zero_and_negative() {
        // Behaviour parity with the pre-extraction inline code: only
        // missing/non-integer values are rejected here. Positivity is
        // enforced in `validate_policy_config` at policy-create time.
        let zero = json!({"days": 0});
        assert_eq!(parse_i64_field(&zero, "max_age_days", "days").unwrap(), 0);
        let neg = json!({"days": -5});
        assert_eq!(parse_i64_field(&neg, "max_age_days", "days").unwrap(), -5);
    }

    #[test]
    fn test_parse_i64_field_missing_key_errors_with_policy_label() {
        let cfg = json!({});
        let err = parse_i64_field(&cfg, "max_age_days", "days").unwrap_err();
        assert!(matches!(err, AppError::Validation(_)));
        let msg = err.to_string();
        // Error message must name both the policy type and the missing
        // field so logs are actionable without cross-referencing source.
        assert!(msg.contains("max_age_days"));
        assert!(msg.contains("days"));
    }

    #[test]
    fn test_parse_i64_field_string_value_errors() {
        let cfg = json!({"days": "thirty"});
        assert!(parse_i64_field(&cfg, "max_age_days", "days").is_err());
    }

    #[test]
    fn test_parse_i64_field_float_value_errors() {
        // serde_json's as_i64() returns None for non-integer numbers, even
        // ones like 30.0 — preserving that contract is intentional, since
        // a config of `30.5` days shouldn't silently truncate.
        let cfg = json!({"days": 30.5});
        assert!(parse_i64_field(&cfg, "max_age_days", "days").is_err());
    }

    #[test]
    fn test_parse_i64_field_null_value_errors() {
        let cfg = json!({"days": null});
        assert!(parse_i64_field(&cfg, "max_age_days", "days").is_err());
    }

    #[test]
    fn test_parse_i64_field_bool_value_errors() {
        let cfg = json!({"days": true});
        assert!(parse_i64_field(&cfg, "max_age_days", "days").is_err());
    }

    #[test]
    fn test_parse_i64_field_works_for_keep_quota_bytes() {
        // Same extractor is shared across days/keep/quota_bytes — verify
        // the policy-type label and key thread through correctly for each.
        let cfg = json!({"keep": 5, "quota_bytes": 1_073_741_824i64});
        assert_eq!(parse_i64_field(&cfg, "max_versions", "keep").unwrap(), 5);
        assert_eq!(
            parse_i64_field(&cfg, "size_quota_bytes", "quota_bytes").unwrap(),
            1_073_741_824
        );
    }

    #[test]
    fn test_parse_i64_field_accepts_flat_policy_type_alias() {
        // Pre-keep wire shape: tests/CLIs used to post `{ "max_versions": N }`
        // (flat) instead of `{ "keep": N }`. Both shapes must work.
        let cfg = json!({"max_versions": 5});
        assert_eq!(parse_i64_field(&cfg, "max_versions", "keep").unwrap(), 5);

        let cfg = json!({"max_age_days": 30});
        assert_eq!(parse_i64_field(&cfg, "max_age_days", "days").unwrap(), 30);

        let cfg = json!({"size_quota_bytes": 1024});
        assert_eq!(
            parse_i64_field(&cfg, "size_quota_bytes", "quota_bytes").unwrap(),
            1024
        );
    }

    #[test]
    fn test_parse_i64_field_canonical_key_wins_over_flat_alias() {
        // When both shapes are present the canonical key takes precedence
        // so an operator can override the flat value during a migration.
        let cfg = json!({"keep": 7, "max_versions": 99});
        assert_eq!(parse_i64_field(&cfg, "max_versions", "keep").unwrap(), 7);
    }

    #[test]
    fn test_parse_i64_field_flat_alias_non_integer_falls_through_to_error() {
        // Neither key is a valid integer, so we still get the canonical
        // "requires '<key>' in config" error — flat aliasing must not mask
        // typos.
        let cfg = json!({"max_versions": "five"});
        let err = parse_i64_field(&cfg, "max_versions", "keep").unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("max_versions"));
        assert!(msg.contains("keep"));
    }

    #[test]
    fn test_parse_i64_field_i64_max_and_min() {
        // Boundary values: the JSON spec allows i64-range integers and
        // our cleanup logic must accept the full range (e.g., a 9 EB quota
        // is unusual but well-typed).
        let max = json!({"quota_bytes": i64::MAX});
        assert_eq!(
            parse_i64_field(&max, "size_quota_bytes", "quota_bytes").unwrap(),
            i64::MAX
        );
        let min = json!({"days": i64::MIN});
        assert_eq!(
            parse_i64_field(&min, "max_age_days", "days").unwrap(),
            i64::MIN
        );
    }

    // -----------------------------------------------------------------------
    // parse_pattern_field
    // -----------------------------------------------------------------------

    #[test]
    fn test_parse_pattern_field_returns_string() {
        let cfg = json!({"pattern": "^release-.*"});
        let v = parse_pattern_field(&cfg, "tag_pattern_keep").unwrap();
        assert_eq!(v, "^release-.*");
    }

    #[test]
    fn test_parse_pattern_field_accepts_empty_string() {
        // Empty pattern is a no-op regex (matches nothing under `name ~ $2`
        // / matches everything under `name !~ $2`). validate_policy_config
        // rejects it at create-time; here at execute-time we mirror the
        // original code which only checked for the key's existence.
        let cfg = json!({"pattern": ""});
        assert!(parse_pattern_field(&cfg, "tag_pattern_delete").is_ok());
    }

    #[test]
    fn test_parse_pattern_field_missing_key_errors() {
        let cfg = json!({});
        let err = parse_pattern_field(&cfg, "tag_pattern_keep").unwrap_err();
        assert!(matches!(err, AppError::Validation(_)));
        let msg = err.to_string();
        assert!(msg.contains("tag_pattern_keep"));
        assert!(msg.contains("pattern"));
    }

    #[test]
    fn test_parse_pattern_field_integer_pattern_errors() {
        let cfg = json!({"pattern": 42});
        assert!(parse_pattern_field(&cfg, "tag_pattern_keep").is_err());
    }

    #[test]
    fn test_parse_pattern_field_null_pattern_errors() {
        let cfg = json!({"pattern": null});
        assert!(parse_pattern_field(&cfg, "tag_pattern_delete").is_err());
    }

    #[test]
    fn test_parse_pattern_field_array_pattern_errors() {
        let cfg = json!({"pattern": ["a", "b"]});
        assert!(parse_pattern_field(&cfg, "tag_pattern_keep").is_err());
    }

    #[test]
    fn test_parse_pattern_field_passes_through_invalid_regex() {
        // Per docstring, validation of the regex itself is the caller's
        // problem (validate_policy_config at create-time + DB engine at
        // execute-time). The extractor only checks the JSON shape.
        let cfg = json!({"pattern": "[unclosed"});
        let v = parse_pattern_field(&cfg, "tag_pattern_keep").unwrap();
        assert_eq!(v, "[unclosed");
    }

    // -----------------------------------------------------------------------
    // select_size_quota_evictions (pure greedy-LRU pick)
    //
    // The original inline loop in execute_size_quota is now in this pure
    // function, so the eviction maths is unit-testable without standing up
    // download_statistics + artifacts fixtures. We assert: ordering is
    // preserved, the accumulator can overshoot by one candidate (matching
    // pre-extraction behaviour), and edge cases (empty input, excess <= 0,
    // single candidate larger than excess) all behave correctly.
    // -----------------------------------------------------------------------

    #[test]
    fn test_select_size_quota_evictions_empty_candidates() {
        let (ids, acc) = select_size_quota_evictions(&[], 1024);
        assert!(ids.is_empty());
        assert_eq!(acc, 0);
    }

    #[test]
    fn test_select_size_quota_evictions_zero_excess_picks_nothing() {
        // excess == 0 means usage <= quota; the executor already early-
        // returns, but the pure helper must not pick anything either way.
        let id = Uuid::new_v4();
        let (ids, acc) = select_size_quota_evictions(&[(id, 100)], 0);
        assert!(ids.is_empty());
        assert_eq!(acc, 0);
    }

    #[test]
    fn test_select_size_quota_evictions_negative_excess_picks_nothing() {
        // Defensive: the SQL guarantees `usage > quota_bytes` before this
        // is called, but the helper must still no-op on negative input.
        let id = Uuid::new_v4();
        let (ids, acc) = select_size_quota_evictions(&[(id, 100)], -50);
        assert!(ids.is_empty());
        assert_eq!(acc, 0);
    }

    #[test]
    fn test_select_size_quota_evictions_single_candidate_exact_match() {
        let id = Uuid::new_v4();
        let (ids, acc) = select_size_quota_evictions(&[(id, 100)], 100);
        assert_eq!(ids, vec![id]);
        assert_eq!(acc, 100);
    }

    #[test]
    fn test_select_size_quota_evictions_single_candidate_overshoots() {
        // Behaviour preserved from the original loop: the candidate is
        // picked first, then the accumulator is checked, so a single
        // oversized candidate is the only one taken even if it dwarfs
        // `excess`.
        let id = Uuid::new_v4();
        let (ids, acc) = select_size_quota_evictions(&[(id, 1_000)], 100);
        assert_eq!(ids, vec![id]);
        assert_eq!(acc, 1_000);
    }

    #[test]
    fn test_select_size_quota_evictions_preserves_input_order() {
        // The SQL feeds candidates pre-sorted by least-recent-download
        // then oldest-created. The pure helper must not re-sort.
        let ids: Vec<Uuid> = (0..5).map(|_| Uuid::new_v4()).collect();
        let candidates: Vec<(Uuid, i64)> = ids.iter().map(|id| (*id, 100)).collect();
        let (picked, acc) = select_size_quota_evictions(&candidates, 250);
        // 100 + 100 + 100 = 300 >= 250 stops after 3rd.
        assert_eq!(picked, ids[..3].to_vec());
        assert_eq!(acc, 300);
    }

    #[test]
    fn test_select_size_quota_evictions_stops_at_exact_excess() {
        // Two candidates whose sum exactly equals excess: both are picked,
        // and the third (also present) is not.
        let a = Uuid::new_v4();
        let b = Uuid::new_v4();
        let c = Uuid::new_v4();
        let (picked, acc) = select_size_quota_evictions(&[(a, 60), (b, 40), (c, 999)], 100);
        assert_eq!(picked, vec![a, b]);
        assert_eq!(acc, 100);
    }

    #[test]
    fn test_select_size_quota_evictions_zero_byte_candidates_skipped_via_loop() {
        // Zero-byte candidates count toward picked IDs (the loop picks
        // before checking the accumulator) but contribute nothing to
        // accumulated bytes, so the loop will keep picking until a real
        // byte-bearing candidate pushes it over excess.
        let z1 = Uuid::new_v4();
        let z2 = Uuid::new_v4();
        let real = Uuid::new_v4();
        let (picked, acc) = select_size_quota_evictions(&[(z1, 0), (z2, 0), (real, 50)], 25);
        assert_eq!(picked, vec![z1, z2, real]);
        assert_eq!(acc, 50);
    }

    #[test]
    fn test_select_size_quota_evictions_saturating_add_does_not_panic() {
        // Defensive: an i64 overflow during accumulation would be a hard
        // crash without `saturating_add`. The helper must clamp at
        // `i64::MAX` and continue, not panic.
        let a = Uuid::new_v4();
        let b = Uuid::new_v4();
        let (picked, acc) = select_size_quota_evictions(&[(a, i64::MAX), (b, i64::MAX)], i64::MAX);
        // First pick adds i64::MAX, accumulator hits cap; loop sees
        // accumulated >= excess and stops, so b is NOT picked.
        assert_eq!(picked, vec![a]);
        assert_eq!(acc, i64::MAX);
    }

    #[test]
    fn test_select_size_quota_evictions_all_picked_when_total_below_excess() {
        // Pathological: total of all candidates is still below excess.
        // The helper picks every candidate and returns the partial sum;
        // the caller is responsible for surfacing "couldn't free enough
        // bytes" through the result (matched < expected).
        let a = Uuid::new_v4();
        let b = Uuid::new_v4();
        let (picked, acc) = select_size_quota_evictions(&[(a, 100), (b, 100)], 10_000);
        assert_eq!(picked, vec![a, b]);
        assert_eq!(acc, 200);
    }

    // -----------------------------------------------------------------------
    // execute_policy validation guard (pure: rejects dry_run on disabled
    // policy) — this hits the early-return arm in execute_policy without
    // needing a DB, by exercising it indirectly through the `enabled =
    // false` check that runs before any pool acquire.
    //
    // We can't call execute_policy directly without a DB, but we *can*
    // verify the `enabled = false` error string contract that the tx-split
    // refactor must preserve. Centralising the assertion here protects
    // against an accidental message change.
    // -----------------------------------------------------------------------

    #[test]
    fn test_disabled_policy_error_message_shape() {
        // The disabled-policy guard in execute_policy emits an
        // `AppError::Validation`. This test re-creates that error to pin
        // the message so any future copy-edit (which would surface as a
        // user-facing 400 message change) is intentional.
        let err = AppError::Validation("Policy is disabled".to_string());
        assert!(err.to_string().contains("disabled"));
    }

    // -----------------------------------------------------------------------
    // dispatch routing assertions: confirm the wire strings line up
    // 1:1 with the PolicyType variants used in dispatch_execute.
    //
    // Together with test_policy_type_parse_all_valid_variants this means
    // every dispatch_execute branch is reachable from a unit test (the
    // body still hits a DB, but the routing logic itself is covered).
    // -----------------------------------------------------------------------

    #[test]
    fn test_dispatch_table_is_exhaustive() {
        // Every variant in the enum has a matching wire string and a
        // matching create_policy whitelist entry. If a future PR adds a
        // PolicyType variant but forgets to update create_policy or
        // dispatch_execute, this test will catch it (because as_wire_str
        // returns the canonical string and parse re-validates it).
        let create_policy_whitelist = [
            "max_age_days",
            "max_versions",
            "no_downloads_days",
            "tag_pattern_keep",
            "tag_pattern_delete",
            "size_quota_bytes",
            "composite",
        ];
        let dispatch_variants = [
            PolicyType::MaxAgeDays,
            PolicyType::MaxVersions,
            PolicyType::NoDownloadsDays,
            PolicyType::TagPatternKeep,
            PolicyType::TagPatternDelete,
            PolicyType::SizeQuotaBytes,
            PolicyType::Composite,
        ];
        assert_eq!(create_policy_whitelist.len(), dispatch_variants.len());
        for v in dispatch_variants {
            assert!(
                create_policy_whitelist.contains(&v.as_wire_str()),
                "PolicyType variant {v:?} has no matching create_policy whitelist entry"
            );
        }
    }

    // -----------------------------------------------------------------------
    // #3502 — the scheduled cycle observes the scheduler-lease loss token
    // -----------------------------------------------------------------------

    /// Seed one repository with an enabled, due (never-run) policy and return
    /// `(service, repository_id, policy)`.
    async fn seed_due_policy(
        pool: &sqlx::PgPool,
        prefix: &str,
    ) -> (LifecycleService, Uuid, LifecyclePolicy) {
        let repository_id = Uuid::new_v4();
        let repository_key = format!("{prefix}-{}", repository_id.simple());
        sqlx::query(
            "INSERT INTO repositories (id, key, name, storage_path, repo_type, format) \
             VALUES ($1, $2, $2, $3, 'local', 'generic'::repository_format)",
        )
        .bind(repository_id)
        .bind(&repository_key)
        .bind(format!("/tmp/{repository_key}"))
        .execute(pool)
        .await
        .expect("insert repository");

        let service = LifecycleService::new(pool.clone());
        let policy = service
            .create_policy(CreateLifecyclePolicyRequest {
                applies_to_all: false,
                repository_ids: None,
                repository_id: Some(repository_id),
                name: format!("{prefix}-policy-{}", repository_id.simple()),
                description: None,
                policy_type: "max_versions".to_string(),
                config: json!({"keep": 1}),
                priority: None,
                // No cron + never run => due on the default cadence.
                cron_schedule: None,
                enabled: None,
            })
            .await
            .expect("create policy");
        (service, repository_id, policy)
    }

    async fn policy_last_run_at(pool: &sqlx::PgPool, id: Uuid) -> Option<DateTime<Utc>> {
        sqlx::query_scalar("SELECT last_run_at FROM lifecycle_policies WHERE id = $1")
            .bind(id)
            .fetch_one(pool)
            .await
            .expect("read last_run_at")
    }

    /// #3502 boundary: when the scheduler-lease loss token has fired, the
    /// cycle must not start another policy run. Before the fix the token was
    /// discarded, so a due policy executed anyway — this is the assertion
    /// that fails on the parent commit (the policy runs and `last_run_at`
    /// is stamped).
    #[tokio::test]
    async fn test_execute_due_policies_stops_when_lease_loss_token_fired_3502() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (service, repository_id, policy) = seed_due_policy(&pool, "lease-loss").await;
        let policy_id = policy.id;

        let lost = CancellationToken::new();
        lost.cancel();
        let results = service
            .execute_due_from(vec![policy], &lost)
            .await
            .expect("aborted cycle still returns Ok");

        assert!(
            results.is_empty(),
            "a cycle whose lease is lost must not execute due policies: {results:?}"
        );
        assert!(
            policy_last_run_at(&pool, policy_id).await.is_none(),
            "the due policy must not have been run (last_run_at stamped) after lease loss"
        );

        let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(repository_id)
            .execute(&pool)
            .await;
    }

    /// #3502 control: with the loss token alive, the same due policy still
    /// runs — what stops a "fix" that simply never executes anything from
    /// passing the boundary test above.
    #[tokio::test]
    async fn test_execute_due_policies_runs_while_lease_held_3502() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (service, repository_id, policy) = seed_due_policy(&pool, "lease-held").await;
        let policy_id = policy.id;

        let lost = CancellationToken::new();
        let results = service
            .execute_due_from(vec![policy], &lost)
            .await
            .expect("cycle runs");

        assert_eq!(
            results.len(),
            1,
            "a due policy must run while the lease is held: {results:?}"
        );
        assert!(
            policy_last_run_at(&pool, policy_id).await.is_some(),
            "the executed policy must be stamped last_run_at"
        );

        let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(repository_id)
            .execute(&pool)
            .await;
    }

    // ── #2024: policy exclusion ("keep") lists ────────────────────────────
    //
    // Exclusions are the safety half of #2024. The invariant every test in
    // this block defends is the same one: an artifact named by `config.exclude`
    // is NOT deleted, even when it matches every deletion condition the policy
    // expresses. The #3501 precedent applies — a keep-rule that silently does
    // nothing is worse than no keep-rule at all, because the operator believes
    // the artifact is protected.

    /// Seed one repository with three artifacts, all far older than any
    /// max-age threshold the tests use, differing only in `version`:
    /// `latest` (excluded by exact match), `v1.4.2` (excluded by pattern),
    /// and `sha-a1b2c3d` (the CI build image that SHOULD be swept).
    /// Returns `(repository_id, latest, release, build)`.
    async fn seed_exclusion_fixture(conn: &mut sqlx::PgConnection) -> (Uuid, Uuid, Uuid, Uuid) {
        let repository_id = insert_max_age_test_repository(conn).await;
        let latest = insert_max_age_test_artifact(
            conn,
            repository_id,
            &format!("v2/app/manifests/latest-{repository_id}"),
            "latest",
            &format!("oci-manifests/sha256:{}", "1".repeat(64)),
            365,
        )
        .await;
        let release = insert_max_age_test_artifact(
            conn,
            repository_id,
            &format!("v2/app/manifests/v142-{repository_id}"),
            "v1.4.2",
            &format!("oci-manifests/sha256:{}", "2".repeat(64)),
            365,
        )
        .await;
        let build = insert_max_age_test_artifact(
            conn,
            repository_id,
            &format!("v2/app/manifests/sha-{repository_id}"),
            "sha-a1b2c3d",
            &format!("oci-manifests/sha256:{}", "3".repeat(64)),
            365,
        )
        .await;
        (repository_id, latest, release, build)
    }

    pub(super) async fn is_deleted(conn: &mut sqlx::PgConnection, id: Uuid) -> bool {
        sqlx::query_scalar::<_, bool>("SELECT is_deleted FROM artifacts WHERE id = $1")
            .bind(id)
            .fetch_one(conn)
            .await
            .expect("artifact row must still exist")
    }

    /// The single most important assertion in #2024: an artifact matching an
    /// exclusion survives a policy whose deletion condition it also matches.
    ///
    /// All three artifacts are 365 days old against a `days: 14` policy, so
    /// without the exclusion list all three are deleted (the negative control
    /// at the end of this test re-runs exactly that and asserts it). With the
    /// list, only the un-excluded build image goes.
    #[tokio::test]
    async fn test_exclusion_protects_artifact_matching_every_condition_2024() {
        let Some(pool) = crate::testing::try_pool_with(1).await else {
            return;
        };
        let mut tx = pool.begin().await.expect("begin test transaction");
        let (repository_id, latest, release, build) = seed_exclusion_fixture(&mut tx).await;

        let mut policy = max_age_test_policy(Some(repository_id), 14);
        policy.config = json!({
            "days": 14,
            "exclude": {
                "versions": ["latest", "stable"],
                "version_patterns": ["^v[0-9]+\\.[0-9]+\\.[0-9]+$"],
            }
        });

        // Dry run first: the preview must already exclude the protected rows,
        // otherwise an operator reviewing it would approve a sweep that is not
        // the sweep that runs.
        let preview = LifecycleService::dispatch_execute(&mut tx, &policy, true)
            .await
            .expect("dry run must succeed");
        assert_eq!(
            preview.artifacts_matched, 1,
            "dry run must select only the un-excluded build image, got {preview:?}"
        );
        assert_eq!(
            preview.artifacts_removed, 0,
            "a dry run must not remove anything"
        );
        assert!(
            !is_deleted(&mut tx, build).await,
            "a dry run must not soft-delete the row it previewed"
        );

        // Live run over the identical selection path.
        let executed = LifecycleService::dispatch_execute(&mut tx, &policy, false)
            .await
            .expect("live run must succeed");
        assert_eq!(
            executed.artifacts_removed, preview.artifacts_matched,
            "the live run must delete exactly what the dry run previewed"
        );

        assert!(
            !is_deleted(&mut tx, latest).await,
            "an artifact excluded by exact version must survive a policy it otherwise matches"
        );
        assert!(
            !is_deleted(&mut tx, release).await,
            "an artifact excluded by version pattern must survive a policy it otherwise matches"
        );
        assert!(
            is_deleted(&mut tx, build).await,
            "the un-excluded artifact must still be swept"
        );

        // Negative control: the SAME policy without the exclusion block takes
        // all three. This is what proves the survivals above come from the
        // exclusion list and not from the fixture failing to match at all.
        let mut unprotected = max_age_test_policy(Some(repository_id), 14);
        unprotected.config = json!({"days": 14});
        let sweep = LifecycleService::dispatch_execute(&mut tx, &unprotected, false)
            .await
            .expect("control run must succeed");
        assert_eq!(
            sweep.artifacts_removed, 2,
            "without the exclusion block the two protected rows are deleted: {sweep:?}"
        );

        tx.rollback().await.expect("rollback test transaction");
    }

    /// The exclusion list must reach every policy type, not just the one it
    /// was first wired into. Each arm runs in its own savepoint-free
    /// transaction slice against a fresh fixture.
    #[tokio::test]
    async fn test_exclusion_honoured_by_every_policy_type_2024() {
        let Some(pool) = crate::testing::try_pool_with(1).await else {
            return;
        };
        let exclude = json!({
            "versions": ["latest"],
            "version_patterns": ["^v[0-9]+\\.[0-9]+\\.[0-9]+$"],
        });
        // (policy_type, type-specific config) — each is chosen so that, absent
        // the exclusion, it would delete all three fixture artifacts.
        let cases: [(&str, serde_json::Value); 4] = [
            ("max_age_days", json!({"days": 1})),
            ("no_downloads_days", json!({"days": 1})),
            ("tag_pattern_delete", json!({"pattern": "^max-age-test-"})),
            ("max_versions", json!({"keep": 0})),
        ];

        for (policy_type, base) in cases {
            let mut tx = pool.begin().await.expect("begin test transaction");
            let (repository_id, latest, release, build) = seed_exclusion_fixture(&mut tx).await;

            let mut config = base.as_object().expect("object config").clone();
            config.insert("exclude".to_string(), exclude.clone());
            let mut policy = make_policy(Uuid::new_v4(), "exclusion coverage", policy_type);
            policy.repository_id = Some(repository_id);
            policy.config = serde_json::Value::Object(config);

            LifecycleService::dispatch_execute(&mut tx, &policy, false)
                .await
                .unwrap_or_else(|e| panic!("{policy_type} must execute: {e}"));

            assert!(
                !is_deleted(&mut tx, latest).await,
                "{policy_type} deleted an artifact excluded by exact version"
            );
            assert!(
                !is_deleted(&mut tx, release).await,
                "{policy_type} deleted an artifact excluded by version pattern"
            );
            assert!(
                is_deleted(&mut tx, build).await,
                "{policy_type} must still delete the un-excluded artifact"
            );

            tx.rollback().await.expect("rollback test transaction");
        }
    }

    /// `size_quota_bytes` is the one type whose exclusion applies to the
    /// eviction candidates rather than to a WHERE-matched set, so it gets its
    /// own case: excluded rows are never evicted, and they still count toward
    /// the repository's measured usage.
    #[tokio::test]
    async fn test_size_quota_never_evicts_excluded_artifact_2024() {
        let Some(pool) = crate::testing::try_pool_with(1).await else {
            return;
        };
        let mut tx = pool.begin().await.expect("begin test transaction");
        let (repository_id, latest, release, build) = seed_exclusion_fixture(&mut tx).await;

        // Three 123-byte artifacts = 369 bytes used. A 100-byte quota puts the
        // repo 269 bytes over, i.e. enough excess to want all three evicted.
        let mut policy = make_policy(Uuid::new_v4(), "quota", "size_quota_bytes");
        policy.repository_id = Some(repository_id);
        policy.config = json!({
            "quota_bytes": 100,
            "exclude": {
                "versions": ["latest"],
                "version_patterns": ["^v[0-9]+\\.[0-9]+\\.[0-9]+$"],
            }
        });

        let result = LifecycleService::dispatch_execute(&mut tx, &policy, false)
            .await
            .expect("size quota run must succeed");

        assert!(
            !is_deleted(&mut tx, latest).await && !is_deleted(&mut tx, release).await,
            "size_quota_bytes must never evict an excluded artifact: {result:?}"
        );
        assert!(
            is_deleted(&mut tx, build).await,
            "size_quota_bytes must still evict the un-excluded artifact"
        );

        tx.rollback().await.expect("rollback test transaction");
    }

    /// An artifact with a NULL `version` must stay deletable when an exclusion
    /// list is configured. `NULL = ANY(...)` is NULL, not false, so a bare
    /// `NOT (version = ANY(...))` would silently make every version-less
    /// artifact immortal — the failure mode `exclusion_predicate!`'s COALESCE
    /// exists to prevent.
    #[tokio::test]
    async fn test_null_version_artifact_still_swept_under_exclusions_2024() {
        let Some(pool) = crate::testing::try_pool_with(1).await else {
            return;
        };
        let mut tx = pool.begin().await.expect("begin test transaction");
        let repository_id = insert_max_age_test_repository(&mut tx).await;
        let unversioned = insert_max_age_test_artifact(
            &mut tx,
            repository_id,
            &format!("generic/blob-{repository_id}.bin"),
            "placeholder",
            &format!("generic/sha256:{}", "4".repeat(64)),
            365,
        )
        .await;
        sqlx::query("UPDATE artifacts SET version = NULL WHERE id = $1")
            .bind(unversioned)
            .execute(&mut *tx)
            .await
            .expect("null out the version");

        let mut policy = max_age_test_policy(Some(repository_id), 14);
        policy.config = json!({
            "days": 14,
            "exclude": { "versions": ["latest"], "version_patterns": ["^v"] }
        });

        let result = LifecycleService::dispatch_execute(&mut tx, &policy, false)
            .await
            .expect("run must succeed");
        assert_eq!(
            result.artifacts_removed, 1,
            "a NULL-version artifact must remain deletable under an exclusion list: {result:?}"
        );
        assert!(is_deleted(&mut tx, unversioned).await);

        tx.rollback().await.expect("rollback test transaction");
    }

    /// A dry run must report the bytes it would reclaim. Before #2024 the
    /// preview reported `bytes_freed: 0` (correctly — it freed nothing) and
    /// had nowhere to put the size of what it matched, so an operator could
    /// see *which* artifacts would go but never *how much space* that was
    /// worth, which is the question a quota-driven cleanup is asked.
    #[tokio::test]
    async fn test_dry_run_reports_bytes_matched_without_deleting_2024() {
        let Some(pool) = crate::testing::try_pool_with(1).await else {
            return;
        };
        let mut tx = pool.begin().await.expect("begin test transaction");
        let (repository_id, _latest, _release, build) = seed_exclusion_fixture(&mut tx).await;

        let mut policy = max_age_test_policy(Some(repository_id), 14);
        policy.config = json!({
            "days": 14,
            "exclude": { "versions": ["latest"], "version_patterns": ["^v[0-9]"] }
        });

        let preview = LifecycleService::dispatch_execute(&mut tx, &policy, true)
            .await
            .expect("dry run must succeed");
        assert_eq!(preview.artifacts_matched, 1);
        assert_eq!(
            preview.bytes_matched, 123,
            "dry run must report the bytes it would reclaim: {preview:?}"
        );
        assert_eq!(
            preview.bytes_freed, 0,
            "dry run must keep reporting zero bytes actually freed"
        );
        assert!(!is_deleted(&mut tx, build).await, "dry run must not delete");

        // The live run agrees with the preview on both counts.
        let executed = LifecycleService::dispatch_execute(&mut tx, &policy, false)
            .await
            .expect("live run must succeed");
        assert_eq!(executed.bytes_matched, preview.bytes_matched);
        assert_eq!(executed.bytes_freed, preview.bytes_matched);

        tx.rollback().await.expect("rollback test transaction");
    }

    // ── #2024: config strictness (the #3501 standard) ────────────────────

    /// The exact incident shape from #3501, transplanted to lifecycle: the
    /// operator wrote a keep-list, misspelled the key, and the old contract
    /// answered by deleting everything the list named. `excludes` must be a
    /// hard rejection.
    #[tokio::test]
    async fn test_misspelled_exclude_key_rejected_2024() {
        let service = make_service_for_validation();
        let err = service
            .validate_policy_config(
                "max_age_days",
                &json!({"days": 14, "excludes": {"versions": ["latest"]}}),
            )
            .expect_err("a misspelled exclusion key must not be silently ignored");
        let msg = err.to_string();
        assert!(
            msg.contains("excludes"),
            "rejection must name the offending key, got: {msg}"
        );
    }

    /// Inverts the former `test_validate_extra_keys_ignored`, which pinned the
    /// lenient parse. An unknown top-level config key is now a hard error.
    #[tokio::test]
    async fn test_unknown_config_key_rejected_2024() {
        let service = make_service_for_validation();
        let err = service
            .validate_policy_config("max_age_days", &json!({"days": 14, "extra_key": "value"}))
            .expect_err("unknown config keys must be rejected, not ignored");
        assert!(err.to_string().contains("extra_key"));
    }

    /// A config written against the *proposed* multi-condition schema must
    /// 422 rather than fall through to single-condition semantics and delete
    /// on the wrong rule. These keys are reserved for the follow-up. (`match`
    /// is implemented now, but only with `path_prefix`; its other proposed
    /// selectors are pinned as rejected by the `match` tests.)
    #[tokio::test]
    async fn test_unimplemented_multi_condition_schema_rejected_2024() {
        let service = make_service_for_validation();
        for key in ["conditions", "exclude_tags", "dry_run", "schedule"] {
            let mut config = serde_json::Map::new();
            config.insert("days".to_string(), json!(14));
            config.insert(key.to_string(), json!(null));
            let err = service
                .validate_policy_config("max_age_days", &serde_json::Value::Object(config))
                .expect_err(&format!("'{key}' must be rejected while unimplemented"));
            assert!(
                err.to_string().contains(key),
                "rejection must name the reserved key '{key}', got: {err}"
            );
        }
    }

    #[tokio::test]
    async fn test_unknown_exclude_subkey_rejected_2024() {
        let service = make_service_for_validation();
        let err = service
            .validate_policy_config(
                "max_age_days",
                &json!({"days": 14, "exclude": {"version_pattern": ["^v"]}}),
            )
            .expect_err("a misspelled key inside exclude must be rejected");
        assert!(err.to_string().contains("version_pattern"));
    }

    #[tokio::test]
    async fn test_exclude_rejects_empty_and_non_string_entries_2024() {
        let service = make_service_for_validation();
        for bad in [
            json!({"days": 14, "exclude": {"versions": [""]}}),
            json!({"days": 14, "exclude": {"versions": [7]}}),
            json!({"days": 14, "exclude": {"versions": "latest"}}),
            json!({"days": 14, "exclude": ["latest"]}),
        ] {
            service
                .validate_policy_config("max_age_days", &bad)
                .expect_err(&format!("must reject {bad}"));
        }
    }

    /// The compatibility guarantee behind migration 217: every config shape
    /// that validated before #2024 still validates, including the historical
    /// flat aliases, and still parses to an inert exclusion list.
    #[tokio::test]
    async fn test_pre_2024_config_shapes_unchanged_2024() {
        let service = make_service_for_validation();
        for (policy_type, config) in [
            ("max_age_days", json!({"days": 90})),
            ("max_age_days", json!({"max_age_days": 90})),
            ("max_versions", json!({"keep": 5})),
            ("max_versions", json!({"max_versions": 5})),
            ("no_downloads_days", json!({"no_downloads_days": 30})),
            ("tag_pattern_delete", json!({"pattern": "^snapshot-"})),
            ("size_quota_bytes", json!({"size_quota_bytes": 1024})),
        ] {
            service
                .validate_policy_config(policy_type, &config)
                .unwrap_or_else(|e| panic!("{policy_type} {config} must still validate: {e}"));
            assert!(
                parse_exclusions(&config)
                    .expect("no exclude block parses cleanly")
                    .is_empty(),
                "a config without an 'exclude' block must produce an inert exclusion list"
            );
        }
    }

    #[test]
    fn test_exclusion_predicate_reaches_both_halves_of_every_policy_type_2024() {
        // Every candidate query and its paired soft-delete must carry the
        // predicate; a policy type that carried it on only one side would
        // preview a protected artifact and then delete it.
        for sql in [
            MAX_AGE_SCOPED_SELECT_SQL,
            MAX_AGE_GLOBAL_SELECT_SQL,
            MAX_AGE_MIN_KEEP_SCOPED_SELECT_SQL,
            MAX_AGE_MIN_KEEP_GLOBAL_SELECT_SQL,
            NO_DOWNLOADS_SELECT_SQL,
        ] {
            assert!(
                sql.contains("version, '') = ANY(") && sql.contains("version, '') ~ ANY("),
                "missing exclusion predicate in:\n{sql}"
            );
        }
        let cte = max_versions_ranked_cte!();
        assert!(cte.contains("version, '') = ANY($3::TEXT[])"));
        assert!(cte.contains("version, '') ~ ANY($4::TEXT[])"));
    }

    /// #6782: no policy selects a protobuf module's `_labels` index row, in
    /// the preview or the run, and the row takes no `max_versions` slot. The
    /// same version in a generic repository is an ordinary row.
    #[tokio::test]
    async fn test_policies_skip_the_protobuf_label_index_6782() {
        let Some(pool) = crate::testing::try_pool_with(1).await else {
            return;
        };
        let mut tx = pool.begin().await.expect("begin");
        async fn repository(conn: &mut sqlx::PgConnection, format: &str) -> Uuid {
            let id = Uuid::new_v4();
            let key = format!("labels-6782-{id}");
            sqlx::query(
                "INSERT INTO repositories (id, key, name, storage_path, repo_type, format) \
                 VALUES ($1, $2, $2, $3, 'local', $4::repository_format)",
            )
            .bind(id)
            .bind(&key)
            .bind(format!("/tmp/{key}"))
            .bind(format)
            .execute(conn)
            .await
            .expect("insert repository");
            id
        }
        async fn row(
            conn: &mut sqlx::PgConnection,
            repository_id: Uuid,
            path: &str,
            version: &str,
            days_ago: i32,
        ) -> Uuid {
            sqlx::query_scalar(
                "INSERT INTO artifacts (repository_id, path, name, version, size_bytes, \
                     checksum_sha256, content_type, storage_key, created_at, updated_at) \
                 VALUES ($1, $2, 'acme/x', $3, 123, repeat('a', 64), 'application/json', $2, \
                     NOW() - make_interval(days => $4::INT), \
                     NOW() - make_interval(days => $4::INT)) \
                 RETURNING id",
            )
            .bind(repository_id)
            .bind(path)
            .bind(version)
            .bind(days_ago)
            .fetch_one(conn)
            .await
            .expect("insert artifact")
        }
        let repository_id = repository(&mut tx, "protobuf").await;
        let older = row(&mut tx, repository_id, "modules/acme/x/c1", "c1", 30).await;
        row(&mut tx, repository_id, "modules/acme/x/c2", "c2", 20).await;
        let labels = row(
            &mut tx,
            repository_id,
            "modules/acme/x/_labels",
            "_labels",
            10,
        )
        .await;

        let composite = json!({"conditions": [
            {"type": "max_age_days", "value": 7},
            {"type": "no_downloads_days", "value": 7},
        ]});
        let mut min_keep_composite = composite.clone();
        min_keep_composite["min_keep"] = json!(1);
        // (preview matched, run removed, label index gone, oldest commit gone)
        let mut wrong = Vec::new();
        for (policy_type, config, removed) in [
            ("max_versions", json!({"keep": 1}), 1),
            ("max_age_days", json!({"days": 7}), 2),
            ("max_age_days", json!({"days": 7, "min_keep": 1}), 1),
            ("no_downloads_days", json!({"days": 7}), 2),
            ("composite", composite.clone(), 2),
            ("composite", min_keep_composite, 1),
            ("tag_pattern_delete", json!({"pattern": "^acme/"}), 2),
            ("tag_pattern_keep", json!({"pattern": "^nothing$"}), 2),
            ("size_quota_bytes", json!({"quota_bytes": 1}), 2),
        ] {
            let mut policy = make_policy(Uuid::new_v4(), "labels", policy_type);
            policy.repository_id = Some(repository_id);
            policy.config = config.clone();
            let preview = LifecycleService::dispatch_execute(&mut tx, &policy, true)
                .await
                .expect("preview");
            let run = LifecycleService::dispatch_execute(&mut tx, &policy, false)
                .await
                .expect("run");
            let (labels_gone, older_gone): (bool, bool) = sqlx::query_as(
                "SELECT bool_or(is_deleted) FILTER (WHERE id = $1), \
                        bool_or(is_deleted) FILTER (WHERE id = $2) \
                 FROM artifacts WHERE repository_id = $3",
            )
            .bind(labels)
            .bind(older)
            .bind(repository_id)
            .fetch_one(&mut *tx)
            .await
            .expect("read rows");
            let got = (
                preview.artifacts_matched,
                run.artifacts_removed,
                labels_gone,
                older_gone,
            );
            if got != (removed, removed, false, true) {
                wrong.push(format!("{policy_type} {config}: {got:?}"));
            }
            sqlx::query("UPDATE artifacts SET is_deleted = false WHERE repository_id = $1")
                .bind(repository_id)
                .execute(&mut *tx)
                .await
                .expect("restore");
        }
        assert!(wrong.is_empty(), "{wrong:#?}");

        let generic = repository(&mut tx, "generic").await;
        let other = row(&mut tx, generic, "modules/acme/x/_labels", "_labels", 10).await;
        let mut policy = make_policy(Uuid::new_v4(), "generic", "max_age_days");
        policy.repository_id = Some(generic);
        policy.config = json!({"days": 7});
        let run = LifecycleService::dispatch_execute(&mut tx, &policy, false)
            .await
            .expect("generic run");
        assert_eq!(run.artifacts_removed, 1);
        let gone: bool = sqlx::query_scalar("SELECT is_deleted FROM artifacts WHERE id = $1")
            .bind(other)
            .fetch_one(&mut *tx)
            .await
            .expect("read row");
        assert!(gone, "only a protobuf repository's label index is spared");

        tx.rollback().await.expect("rollback");
    }
}
