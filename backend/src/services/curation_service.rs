//! Curation service: rules evaluation, package management, upstream sync.

use serde::Serialize;
use sqlx::PgPool;
use uuid::Uuid;

use crate::error::AppError;
use crate::models::curation::{CurationDecision, CurationPackage, CurationRule};
use crate::services::version_order::{compare_digit_runs, compare_natural_segment};
use crate::services::version_semantics::{evaluated_version, VersionSemantics};

/// Result of evaluating a package against curation rules.
#[derive(Debug, Clone, Serialize)]
pub struct RuleEvaluation {
    pub action: String, // "allow", "block", or "review"
    pub reason: String,
    pub rule_id: Option<Uuid>, // None if decided by default stance
}

pub struct CurationService {
    db: PgPool,
}

impl CurationService {
    pub fn new(db: PgPool) -> Self {
        Self { db }
    }

    /// Check if a package name matches a glob pattern.
    /// Supports `*` (any chars) and `?` (single char).
    pub fn pattern_matches(pattern: &str, name: &str) -> bool {
        crate::util::glob::glob_match(pattern, name)
    }

    /// Check if a version satisfies a constraint string.
    /// Supports: `*` (any), `= 1.0`, `>= 1.0`, `> 1.0`, `<= 1.0`, `< 1.0`.
    /// Falls back to lexicographic comparison for non-semver versions (RPM epochs, etc.).
    pub fn version_matches(constraint: &str, version: &str) -> bool {
        let constraint = constraint.trim();
        if constraint == "*" {
            return true;
        }

        let (op, target) = if let Some(v) = constraint.strip_prefix(">=") {
            (">=", v.trim())
        } else if let Some(v) = constraint.strip_prefix("<=") {
            ("<=", v.trim())
        } else if let Some(v) = constraint.strip_prefix('>') {
            (">", v.trim())
        } else if let Some(v) = constraint.strip_prefix('<') {
            ("<", v.trim())
        } else if let Some(v) = constraint.strip_prefix('=') {
            ("=", v.trim())
        } else {
            ("=", constraint)
        };

        let cmp = version_compare(version, target);
        match op {
            ">=" => cmp >= 0,
            "<=" => cmp <= 0,
            ">" => cmp > 0,
            "<" => cmp < 0,
            "=" => cmp == 0,
            _ => false,
        }
    }

    /// Fold a package name or glob pattern for PEP 503-insensitive matching:
    /// lowercase, and collapse runs of `-`, `_`, `.` to a single `-`.
    ///
    /// This is the pattern-safe counterpart of `pypi::normalize_pep503`. That
    /// function additionally *drops* every character outside `[A-Za-z0-9._-]`,
    /// which makes it unusable on a glob pattern — it would delete the `*` and `?`
    /// wildcards. On an already-normalized name this fold is the identity, so the
    /// two agree wherever both apply (asserted in tests).
    pub(crate) fn fold_pep503(value: &str) -> String {
        let mut out = String::with_capacity(value.len());
        let mut last_was_sep = true;

        for c in value.chars() {
            if c == '-' || c == '_' || c == '.' {
                if !last_was_sep {
                    out.push('-');
                    last_was_sep = true;
                }
            } else {
                out.push(c.to_ascii_lowercase());
                last_was_sep = false;
            }
        }

        if out.ends_with('-') {
            out.pop();
        }
        out
    }

    /// Fetch the enabled rules that apply to a repository (repo-specific +
    /// global), ordered by priority.
    async fn fetch_applicable_rules(
        &self,
        staging_repo_id: Uuid,
    ) -> Result<Vec<CurationRule>, sqlx::Error> {
        sqlx::query_as(
            r#"SELECT * FROM curation_rules
               WHERE enabled = true
                 AND (staging_repo_id = $1 OR staging_repo_id IS NULL)
               ORDER BY priority ASC, created_at ASC"#,
        )
        .bind(staging_repo_id)
        .fetch_all(&self.db)
        .await
    }

    /// Evaluate a package against all applicable rules (repo-specific + global),
    /// returning the first matching rule's action or the default stance.
    pub async fn evaluate_package(
        &self,
        staging_repo_id: Uuid,
        default_action: &str,
        package_name: &str,
        version: &str,
        architecture: Option<&str>,
    ) -> Result<RuleEvaluation, sqlx::Error> {
        let rules = self.fetch_applicable_rules(staging_repo_id).await?;

        Ok(Self::evaluate_package_in_memory(
            &rules,
            default_action,
            package_name,
            version,
            architecture,
        ))
    }

    /// Evaluate a PEP 503 package name against the repository's curation rules.
    ///
    /// Differs from [`Self::evaluate_package`] in the two ways the Python proxy
    /// path requires (#2912):
    ///
    /// 1. Rule patterns are folded with [`Self::fold_pep503`] before matching, so
    ///    a rule written the way PyPI displays the project — `PyYAML`, `Django`,
    ///    `my_package` — matches a request for the normalized `pyyaml` / `django`
    ///    / `my-package`. Without this the proxy silently enforces nothing for the
    ///    spelling operators actually use, while the staging-sync path (which
    ///    passes raw upstream names) enforces the same rule.
    /// 2. `version` is an `Option`. When the request does not carry a version, a
    ///    version-constrained rule is skipped rather than compared against a
    ///    placeholder.
    ///
    /// This is the evaluation every Remote/Virtual proxy download runs, so
    /// `format` (the repository's format key, `None` when the caller does not
    /// know it) also lets `popularity` rules contribute their name-only
    /// checks (#5159); see [`Self::evaluate_proxy_rules`].
    ///
    /// A version constraint is evaluated with the ordering of the
    /// repository's own format ([`VersionSemantics::for_format`]), read from
    /// the repository row as the staging path does, so it does not depend on
    /// the caller knowing the format.
    pub async fn evaluate_pep503_package(
        &self,
        staging_repo_id: Uuid,
        default_action: &str,
        format: Option<&str>,
        package_name: &str,
        version: Option<&str>,
    ) -> Result<RuleEvaluation, sqlx::Error> {
        let rules = self.fetch_applicable_rules(staging_repo_id).await?;
        // The ordering only matters when a rule compares versions and the
        // request names one; otherwise the repository row is not read.
        let compares_versions =
            version.is_some() && rules.iter().any(|r| r.version_constraint.trim() != "*");
        let semantics = if compares_versions {
            self.repository_version_semantics(staging_repo_id).await?
        } else {
            VersionSemantics::Generic
        };

        Ok(Self::evaluate_proxy_rules_with(
            &rules,
            default_action,
            format,
            semantics,
            package_name,
            version,
        ))
    }

    /// [`Self::evaluate_pep503_package`] for one package that has several
    /// spellings, without a version: the first rule, in priority order, that
    /// matches any of `names` decides. Evaluating the names one by one would
    /// let a catch-all block win over an allow rule written for the other one.
    pub async fn evaluate_pep503_spellings(
        &self,
        staging_repo_id: Uuid,
        default_action: &str,
        names: &[&str],
    ) -> Result<RuleEvaluation, sqlx::Error> {
        let rules = self.fetch_applicable_rules(staging_repo_id).await?;
        let evaluate = |rules: &[CurationRule], name: &str| {
            Self::evaluate_proxy_rules_with(
                rules,
                default_action,
                None,
                VersionSemantics::Generic,
                name,
                None,
            )
        };
        for rule in &rules {
            for name in names {
                let eval = evaluate(std::slice::from_ref(rule), name);
                if eval.rule_id.is_some() {
                    return Ok(eval);
                }
            }
        }
        Ok(evaluate(&[], names.first().copied().unwrap_or_default()))
    }

    /// [`Self::evaluate_pep503_package`] for many names with no version, on
    /// ONE read of the rule set (the Composer upstream search, #6332, which
    /// curates a page of hits at once). One evaluation per name, in order.
    pub async fn evaluate_pep503_packages(
        &self,
        staging_repo_id: Uuid,
        default_action: &str,
        format: Option<&str>,
        package_names: &[&str],
    ) -> Result<Vec<RuleEvaluation>, sqlx::Error> {
        let rules = self.fetch_applicable_rules(staging_repo_id).await?;
        Ok(package_names
            .iter()
            .map(|name| Self::evaluate_proxy_rules(&rules, default_action, format, name, None))
            .collect())
    }

    /// The versions of one package that [`Self::evaluate_pep503_package`]
    /// blocks, on ONE read of the rule set, for a caller that filters a
    /// version listing.
    pub async fn blocked_pep503_versions(
        &self,
        staging_repo_id: Uuid,
        default_action: &str,
        format: Option<&str>,
        package_name: &str,
        versions: Vec<String>,
    ) -> Result<std::collections::HashSet<String>, sqlx::Error> {
        let rules = self.fetch_applicable_rules(staging_repo_id).await?;
        let semantics = if rules.iter().any(|r| r.version_constraint.trim() != "*") {
            self.repository_version_semantics(staging_repo_id).await?
        } else {
            VersionSemantics::Generic
        };
        Ok(versions
            .into_iter()
            .filter(|version| {
                Self::evaluate_proxy_rules_with(
                    &rules,
                    default_action,
                    format,
                    semantics,
                    package_name,
                    Some(version),
                )
                .action
                    == "block"
            })
            .collect())
    }

    /// Whether any Remote a virtual repository reaches, nested virtuals
    /// included, has curation enabled. Its rules can filter the aggregated
    /// listing, so that listing must not come from a cache that outlives a
    /// rule change. `true` (bypass the cache) if the lookup fails.
    pub async fn virtual_has_curated_member(&self, virtual_repo_id: Uuid) -> bool {
        sqlx::query_scalar::<_, bool>(
            "WITH RECURSIVE reach(repo_id) AS ( \
                SELECT member_repo_id FROM virtual_repo_members WHERE virtual_repo_id = $1 \
                UNION \
                SELECT vrm.member_repo_id FROM reach \
                  JOIN virtual_repo_members vrm ON vrm.virtual_repo_id = reach.repo_id \
             ) \
             SELECT EXISTS( \
                SELECT 1 FROM reach JOIN repositories r ON r.id = reach.repo_id \
                WHERE r.repo_type = 'remote' AND r.curation_enabled)",
        )
        .bind(virtual_repo_id)
        .fetch_one(&self.db)
        .await
        .unwrap_or(true)
    }

    /// First-match evaluation of a proxy download against a pre-fetched,
    /// priority-ordered rule set (no DB call, no network call).
    ///
    /// * `pattern` rules match exactly as [`Self::evaluate_rules`] does with
    ///   PEP 503 folding and an optional version, so a pattern-only rule set
    ///   decides as it always has.
    /// * `popularity` rules that opt in with `"download_name_checks": true`
    ///   run [`crate::services::curation::popularity::evaluate_name_only`]
    ///   (#5159): the local typo-squat, homoglyph and affix checks against
    ///   the popular list. A rule without the key is skipped, as it was
    ///   before #5274, so existing rules change no download on upgrade. The download-count threshold needs pypistats or
    ///   the npm downloads API and stays on the staging sync. A rule with no
    ///   lexical signal, or a `format` with no popularity ecosystem (or none
    ///   given), has no effect and evaluation continues.
    ///   - A `Block` (only a homoglyph or mixed-script match on a name with a
    ///     non-ASCII character under `block_typosquat`, or an all-ASCII one
    ///     with `ascii_lookalikes: "block"` too, #5840) decides as `"block"`.
    ///   - Edit-distance and affix matches are only a `Flag` on downloads:
    ///     edit distance 2 from the short seed names reaches real packages
    ///     (npm `preact`, `vite`, `chai`, `vuex`; PyPI `numba`, `httpie`,
    ///     `attr`, `pipx`), and with no review step a block would refuse them.
    ///   - A `Flag` does not end evaluation, because on a download it serves.
    ///     Ending there would let a flag shadow a lower-priority `block`. The
    ///     first flag is kept and later rules still run. A later `block` wins;
    ///     otherwise the result is the flag, as `"review"`, so the caller
    ///     serves and logs it.
    /// * `publisher_trust` rules are skipped: they need the registry
    ///   metadata (and for attestations a Rekor round-trip) that a download
    ///   request does not carry.
    pub(crate) fn evaluate_proxy_rules(
        rules: &[CurationRule],
        default_action: &str,
        format: Option<&str>,
        package_name: &str,
        version: Option<&str>,
    ) -> RuleEvaluation {
        let semantics = format.map_or(VersionSemantics::Generic, VersionSemantics::for_format);
        Self::evaluate_proxy_rules_with(
            rules,
            default_action,
            format,
            semantics,
            package_name,
            version,
        )
    }

    /// [`Self::evaluate_proxy_rules`] with the version ordering chosen by the
    /// caller.
    fn evaluate_proxy_rules_with(
        rules: &[CurationRule],
        default_action: &str,
        format: Option<&str>,
        semantics: VersionSemantics,
        package_name: &str,
        version: Option<&str>,
    ) -> RuleEvaluation {
        let mut flag: Option<RuleEvaluation> = None;
        for rule in rules {
            match rule.rule_type.as_str() {
                "pattern" => {
                    let eval = Self::evaluate_rules(
                        std::slice::from_ref(rule),
                        default_action,
                        package_name,
                        version,
                        None,
                        true,
                        semantics,
                    );
                    if eval.rule_id.is_some() {
                        // A matching allow serves; a pending flag is still
                        // reported so the caller logs it.
                        return match (eval.action.as_str(), flag) {
                            ("block", _) | (_, None) => eval,
                            (_, Some(flag)) => flag,
                        };
                    }
                }
                "popularity" => {
                    // Opt-in per rule (#5274): a rule without
                    // `download_name_checks: true` is skipped here exactly as
                    // before, so upgrading changes no download.
                    if !crate::services::curation::popularity::checks_downloads(&rule.config) {
                        continue;
                    }
                    let Some(format) = format else { continue };
                    match crate::services::curation::popularity::evaluate_name_only(
                        &rule.config,
                        format,
                        package_name,
                    ) {
                        CurationDecision::Block(reason) => {
                            return RuleEvaluation {
                                action: "block".to_string(),
                                reason,
                                rule_id: Some(rule.id),
                            }
                        }
                        CurationDecision::Flag(reason) => {
                            flag.get_or_insert(RuleEvaluation {
                                action: "review".to_string(),
                                reason,
                                rule_id: Some(rule.id),
                            });
                        }
                        CurationDecision::Allow | CurationDecision::NotApplicable => {}
                    }
                }
                _ => {}
            }
        }
        let default = Self::evaluate_rules(
            &[],
            default_action,
            package_name,
            version,
            None,
            true,
            semantics,
        );
        // The column CHECK limits the stance to `allow` / `review`, both of
        // which serve, so a pending flag carries the outcome.
        match flag {
            Some(flag) if default.action != "block" => flag,
            _ => default,
        }
    }

    /// The version ordering of a repository's format. A repository that no
    /// longer exists has no requests to decide; it gets the generic ordering.
    async fn repository_version_semantics(
        &self,
        repository_id: Uuid,
    ) -> Result<VersionSemantics, sqlx::Error> {
        let format: Option<String> =
            sqlx::query_scalar("SELECT format::text FROM repositories WHERE id = $1")
                .bind(repository_id)
                .fetch_optional(&self.db)
                .await?;
        Ok(format.map_or(VersionSemantics::Generic, |f| {
            VersionSemantics::for_format(&f)
        }))
    }

    // ---------------------------------------------------------------------------
    // Typed rule dispatch (#2947)
    // ---------------------------------------------------------------------------

    /// Evaluate one typed rule against a package context, routing on
    /// `rule.rule_type` (#2947).
    ///
    /// - `"pattern"`: the existing glob/version/arch evaluation, unchanged,
    ///   wrapped to return a [`CurationDecision`]. The architecture is read
    ///   from `metadata["architecture"]` when present. A pattern rule that does
    ///   not match the package returns `NotApplicable` (no effect) — combining
    ///   rules stays the caller's first-match concern, exactly as today.
    /// - `"publisher_trust"`: dispatched to
    ///   [`crate::services::curation::publisher_trust::evaluate`] (#2948);
    ///   `NotApplicable` for formats without a publisher signal.
    /// - `"popularity"`: dispatched to
    ///   [`crate::services::curation::popularity::evaluate`] (#2949);
    ///   `NotApplicable` for formats without a download-count ecosystem — that
    ///   gate runs FIRST, before `popularity_source` is consulted, so
    ///   inapplicable formats never cost a lookup.
    /// - anything else: `Flag` — an unrecognized engine must never silently
    ///   allow (the API rejects unknown types at write time; this is the
    ///   defense-in-depth backstop).
    ///
    /// `popularity_source` is the download-count provider the `popularity`
    /// arm consults (production: a cached
    /// [`HttpPopularitySource`](crate::services::curation::popularity_source::HttpPopularitySource);
    /// tests: [`FakePopularitySource`](crate::services::curation::popularity_source::FakePopularitySource)).
    pub async fn evaluate_typed_rule(
        rule: &CurationRule,
        format: &str,
        name: &str,
        version: &str,
        metadata: &serde_json::Value,
        popularity_source: &dyn crate::services::curation::popularity_source::PopularitySource,
    ) -> CurationDecision {
        match rule.rule_type.as_str() {
            "pattern" => {
                let architecture = metadata.get("architecture").and_then(|v| v.as_str());
                // #4040: conda-format repos evaluate version constraints with
                // conda's own ordering, so a rule and the client's solver draw
                // the line in the same place.
                let semantics = VersionSemantics::for_format(format);
                let eval = Self::evaluate_rules(
                    std::slice::from_ref(rule),
                    "allow",
                    name,
                    Some(version),
                    architecture,
                    false,
                    semantics,
                );
                match eval.rule_id {
                    None => CurationDecision::NotApplicable, // rule did not match
                    Some(_) => match eval.action.as_str() {
                        "allow" => CurationDecision::Allow,
                        "block" => CurationDecision::Block(eval.reason),
                        _ => CurationDecision::Flag(eval.reason),
                    },
                }
            }
            "publisher_trust" => crate::services::curation::publisher_trust::evaluate(
                &rule.config,
                format,
                name,
                version,
                metadata,
            ),
            "popularity" => {
                // Format-gate FIRST: an inapplicable format must short-circuit
                // without consulting the popularity source (no wasted fetch).
                if !crate::services::curation::popularity::applies_to(format) {
                    return CurationDecision::NotApplicable;
                }
                crate::services::curation::popularity::evaluate(
                    &rule.config,
                    format,
                    name,
                    version,
                    popularity_source,
                )
                .await
            }
            other => CurationDecision::Flag(format!(
                "Unrecognized curation rule_type '{other}' (rule {}): routed to manual review",
                rule.id
            )),
        }
    }

    /// First-applicable-wins typed evaluation over a pre-fetched rule set
    /// (#2947 enforcement seam).
    ///
    /// `rules` is the priority-ordered UNION of the applicable global rules and
    /// the repository's own rules — exactly what
    /// [`Self::fetch_applicable_rules`] returns, since a global rule is stored
    /// with `staging_repo_id IS NULL` (`scope = 'global'`) and that query has
    /// always included the NULL-repo baseline.
    ///
    /// Each rule is dispatched through [`Self::evaluate_typed_rule`]; a
    /// [`CurationDecision::NotApplicable`] result has NO effect (the rule is
    /// skipped and evaluation continues), so a global `publisher_trust` /
    /// `popularity` policy silently passes through formats it cannot judge.
    /// The first `Allow` / `Flag` / `Block` decision wins, mirroring the
    /// legacy first-match semantics. When no rule renders a decision the
    /// caller's `default_decision` applies.
    pub async fn evaluate_typed_rules(
        rules: &[CurationRule],
        default_decision: CurationDecision,
        format: &str,
        name: &str,
        version: &str,
        metadata: &serde_json::Value,
        popularity_source: &dyn crate::services::curation::popularity_source::PopularitySource,
    ) -> (CurationDecision, Option<Uuid>) {
        for rule in rules {
            match Self::evaluate_typed_rule(
                rule,
                format,
                name,
                version,
                metadata,
                popularity_source,
            )
            .await
            {
                CurationDecision::NotApplicable => continue,
                decision => return (decision, Some(rule.id)),
            }
        }
        (default_decision, None)
    }

    /// DB-backed typed evaluation of one package for a staging repository —
    /// the production enforcement entry point for the #2947 typed rules.
    ///
    /// Fetches the priority-ordered union of the repository's rules and the
    /// global (`staging_repo_id IS NULL`) baseline, then runs
    /// [`Self::evaluate_typed_rules`] over the package context. `architecture`
    /// (when known) is threaded into the metadata context so arch-scoped
    /// `pattern` rules keep their legacy semantics. The caller's
    /// `default_action` (`"allow"` / `"block"` / `"review"`) supplies the
    /// stance when no rule renders a decision.
    #[allow(clippy::too_many_arguments)]
    pub async fn evaluate_package_typed(
        &self,
        staging_repo_id: Uuid,
        default_action: &str,
        format: &str,
        package_name: &str,
        version: &str,
        architecture: Option<&str>,
        metadata: &serde_json::Value,
        popularity_source: &dyn crate::services::curation::popularity_source::PopularitySource,
    ) -> Result<(CurationDecision, Option<Uuid>), sqlx::Error> {
        let rules = self.fetch_applicable_rules(staging_repo_id).await?;
        let context = Self::context_metadata(metadata, architecture);
        Ok(Self::evaluate_typed_rules(
            &rules,
            Self::default_decision(default_action),
            format,
            package_name,
            version,
            &context,
            popularity_source,
        )
        .await)
    }

    /// Map a repository's `curation_default_action` onto the decision that
    /// applies when no rule matches.
    fn default_decision(default_action: &str) -> CurationDecision {
        match default_action {
            "allow" => CurationDecision::Allow,
            "block" => CurationDecision::Block(format!(
                "No matching rule; default action: {default_action}"
            )),
            _ => CurationDecision::Flag(format!(
                "No matching rule; default action: {default_action}"
            )),
        }
    }

    /// Build the metadata context handed to the typed dispatch: the package's
    /// registry metadata blob, with the catalog's `architecture` column
    /// injected under `"architecture"` (the key the `pattern` arm reads) when
    /// the blob does not already carry one.
    fn context_metadata(
        metadata: &serde_json::Value,
        architecture: Option<&str>,
    ) -> serde_json::Value {
        match architecture {
            Some(arch) if metadata.get("architecture").is_none() => {
                let mut context = metadata.clone();
                match context.as_object_mut() {
                    Some(map) => {
                        map.insert(
                            "architecture".to_string(),
                            serde_json::Value::String(arch.to_string()),
                        );
                        context
                    }
                    // Non-object metadata: fall back to a fresh object so the
                    // architecture still reaches arch-scoped pattern rules.
                    None => serde_json::json!({"architecture": arch}),
                }
            }
            _ => metadata.clone(),
        }
    }

    /// Render a `(status, reason)` pair for the curation catalog from a typed
    /// decision, mirroring the legacy action mapping
    /// (`allow` → `approved`, `block` → `blocked`, anything else → `review`).
    pub fn decision_to_status_reason(
        decision: &CurationDecision,
        rule_id: Option<Uuid>,
    ) -> (&'static str, String) {
        match decision {
            CurationDecision::Allow => match rule_id {
                Some(id) => ("approved", format!("Allowed by curation rule {id}")),
                None => (
                    "approved",
                    "No matching rule; default action: allow".to_string(),
                ),
            },
            CurationDecision::Block(reason) => ("blocked", reason.clone()),
            CurationDecision::Flag(reason) => ("review", reason.clone()),
            // Unreachable in practice: evaluate_typed_rules never returns
            // NotApplicable and default decisions are Allow/Flag/Block. Fail
            // safe to review if it ever surfaces.
            CurationDecision::NotApplicable => (
                "review",
                "Rule evaluation rendered no decision; routed to manual review".to_string(),
            ),
        }
    }

    // ---------------------------------------------------------------------------
    // Rule CRUD
    // ---------------------------------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    pub async fn create_rule(
        &self,
        staging_repo_id: Option<Uuid>,
        package_pattern: &str,
        version_constraint: &str,
        architecture: &str,
        action: &str,
        priority: i32,
        reason: &str,
        enabled: bool,
        rule_type: &str,
        config: &serde_json::Value,
        created_by: Uuid,
    ) -> Result<CurationRule, sqlx::Error> {
        // `scope` is DERIVED from the presence of a staging repo, never taken
        // from the caller, so the invariant scope='global' <=> repo IS NULL
        // cannot drift (the API validates the request's declared scope against
        // this same derivation before calling in).
        let scope = if staging_repo_id.is_some() {
            "repository"
        } else {
            "global"
        };
        sqlx::query_as(
            r#"INSERT INTO curation_rules
               (staging_repo_id, package_pattern, version_constraint, architecture, action, priority, reason, enabled, rule_type, config, scope, created_by)
               VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
               RETURNING *"#,
        )
        .bind(staging_repo_id)
        .bind(package_pattern)
        .bind(version_constraint)
        .bind(architecture)
        .bind(action)
        .bind(priority)
        .bind(reason)
        .bind(enabled)
        .bind(rule_type)
        .bind(config)
        .bind(scope)
        .bind(created_by)
        .fetch_one(&self.db)
        .await
    }

    pub async fn list_rules(
        &self,
        staging_repo_id: Option<Uuid>,
    ) -> Result<Vec<CurationRule>, sqlx::Error> {
        if let Some(repo_id) = staging_repo_id {
            sqlx::query_as(
                r#"SELECT * FROM curation_rules
                   WHERE staging_repo_id = $1 OR staging_repo_id IS NULL
                   ORDER BY priority ASC, created_at ASC"#,
            )
            .bind(repo_id)
            .fetch_all(&self.db)
            .await
        } else {
            sqlx::query_as(
                r#"SELECT * FROM curation_rules
                   ORDER BY priority ASC, created_at ASC"#,
            )
            .fetch_all(&self.db)
            .await
        }
    }

    /// List only the instance-wide (global) rules, priority-ordered — the
    /// baseline policy view backing `GET /curation/rules?scope=global`.
    /// Served by the `idx_curation_rules_scope_global` partial index.
    pub async fn list_global_rules(&self) -> Result<Vec<CurationRule>, sqlx::Error> {
        sqlx::query_as(
            r#"SELECT * FROM curation_rules
               WHERE scope = 'global'
               ORDER BY priority ASC, created_at ASC"#,
        )
        .fetch_all(&self.db)
        .await
    }

    /// Fetch a single rule by id. Returns `NotFound` when the id is unknown.
    pub async fn get_rule(&self, rule_id: Uuid) -> Result<CurationRule, AppError> {
        let rule: Option<CurationRule> =
            sqlx::query_as("SELECT * FROM curation_rules WHERE id = $1")
                .bind(rule_id)
                .fetch_optional(&self.db)
                .await?;
        rule.ok_or_else(|| AppError::NotFound("Curation rule not found".to_string()))
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn update_rule(
        &self,
        rule_id: Uuid,
        package_pattern: &str,
        version_constraint: &str,
        architecture: &str,
        action: &str,
        priority: i32,
        reason: &str,
        enabled: bool,
        rule_type: &str,
        config: &serde_json::Value,
    ) -> Result<CurationRule, AppError> {
        let rule: Option<CurationRule> = sqlx::query_as(
            r#"UPDATE curation_rules SET
               package_pattern = $2, version_constraint = $3, architecture = $4,
               action = $5, priority = $6, reason = $7, enabled = $8,
               rule_type = $9, config = $10, updated_at = now()
               WHERE id = $1
               RETURNING *"#,
        )
        .bind(rule_id)
        .bind(package_pattern)
        .bind(version_constraint)
        .bind(architecture)
        .bind(action)
        .bind(priority)
        .bind(reason)
        .bind(enabled)
        .bind(rule_type)
        .bind(config)
        .fetch_optional(&self.db)
        .await?;
        rule.ok_or_else(|| AppError::NotFound("Curation rule not found".to_string()))
    }

    pub async fn delete_rule(&self, rule_id: Uuid) -> Result<(), AppError> {
        let result = sqlx::query("DELETE FROM curation_rules WHERE id = $1")
            .bind(rule_id)
            .execute(&self.db)
            .await?;
        if result.rows_affected() == 0 {
            return Err(AppError::NotFound("Curation rule not found".to_string()));
        }
        Ok(())
    }

    // ---------------------------------------------------------------------------
    // Package catalog
    // ---------------------------------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    pub async fn upsert_package(
        &self,
        staging_repo_id: Uuid,
        remote_repo_id: Uuid,
        format: &str,
        package_name: &str,
        version: &str,
        release: Option<&str>,
        architecture: Option<&str>,
        checksum_sha256: Option<&str>,
        upstream_path: &str,
        metadata: &serde_json::Value,
        primary_metadata: Option<&serde_json::Value>,
    ) -> Result<CurationPackage, sqlx::Error> {
        // Every production write of `curation_packages.metadata` lands here, so
        // this is the chokepoint that keeps a registry document from asserting
        // its own attestation verification (#2955). `extract_publisher` treats
        // the marker as a trusted server-side record; a persisted row must never
        // carry one it did not get from our verifier.
        let mut sanitized;
        let metadata = if metadata
            .get(crate::services::curation::publisher_source::VERIFICATION_MARKER)
            .is_some()
        {
            sanitized = metadata.clone();
            crate::services::curation::publisher_source::strip_verification_marker(&mut sanitized);
            tracing::warn!(
                %package_name,
                %version,
                "curation ingest: stripped a self-asserted attestation-verification marker from upstream metadata"
            );
            &sanitized
        } else {
            metadata
        };

        sqlx::query_as(
            r#"INSERT INTO curation_packages
               (staging_repo_id, remote_repo_id, format, package_name, version, release,
                architecture, checksum_sha256, upstream_path, metadata, primary_metadata)
               VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
               ON CONFLICT (staging_repo_id, format, package_name, version,
                           COALESCE(release, ''), COALESCE(architecture, ''))
               DO UPDATE SET checksum_sha256 = EXCLUDED.checksum_sha256,
                            upstream_path = EXCLUDED.upstream_path,
                            metadata = EXCLUDED.metadata,
                            primary_metadata = EXCLUDED.primary_metadata,
                            upstream_updated_at = now()
               RETURNING *"#,
        )
        .bind(staging_repo_id)
        .bind(remote_repo_id)
        .bind(format)
        .bind(package_name)
        .bind(version)
        .bind(release)
        .bind(architecture)
        .bind(checksum_sha256)
        .bind(upstream_path)
        .bind(metadata)
        .bind(primary_metadata)
        .fetch_one(&self.db)
        .await
    }

    pub async fn list_packages(
        &self,
        staging_repo_id: Uuid,
        status: Option<&str>,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<CurationPackage>, sqlx::Error> {
        if let Some(status) = status {
            sqlx::query_as(
                r#"SELECT * FROM curation_packages
                   WHERE staging_repo_id = $1 AND status = $2
                   ORDER BY package_name ASC, version ASC
                   LIMIT $3 OFFSET $4"#,
            )
            .bind(staging_repo_id)
            .bind(status)
            .bind(limit)
            .bind(offset)
            .fetch_all(&self.db)
            .await
        } else {
            sqlx::query_as(
                r#"SELECT * FROM curation_packages
                   WHERE staging_repo_id = $1
                   ORDER BY package_name ASC, version ASC
                   LIMIT $2 OFFSET $3"#,
            )
            .bind(staging_repo_id)
            .bind(limit)
            .bind(offset)
            .fetch_all(&self.db)
            .await
        }
    }

    pub async fn get_package(&self, id: Uuid) -> Result<CurationPackage, sqlx::Error> {
        sqlx::query_as("SELECT * FROM curation_packages WHERE id = $1")
            .bind(id)
            .fetch_one(&self.db)
            .await
    }

    /// Search synced packages of one staging repo by name (#2357 WI-6).
    ///
    /// Filters `curation_packages` for `staging_repo_id`, optionally narrowing
    /// by a case-insensitive substring of `package_name` (`q`), an exact
    /// `architecture`, and a `status`. Ordered by name/version and paginated.
    /// This is the user/dnf-facing search over synced metadata, distinct from
    /// [`list_packages`](Self::list_packages) (a status-filtered review listing).
    /// The name filter is served by `idx_curation_pkg_name`.
    #[allow(clippy::too_many_arguments)]
    pub async fn search_packages(
        &self,
        staging_repo_id: Uuid,
        q: Option<&str>,
        arch: Option<&str>,
        status: Option<&str>,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<CurationPackage>, sqlx::Error> {
        // `q` becomes a case-insensitive substring match; NULL binds disable the
        // corresponding predicate. A single parameterized query keeps the name
        // ILIKE index-usable and avoids per-filter SQL string assembly.
        let name_like = q
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(|s| format!("%{}%", crate::api::handlers::escape_like_literal(s)));
        let arch = arch.map(|s| s.trim()).filter(|s| !s.is_empty());
        let status = status.map(|s| s.trim()).filter(|s| !s.is_empty());

        sqlx::query_as(
            r#"SELECT * FROM curation_packages
               WHERE staging_repo_id = $1
                 AND ($2::text IS NULL OR package_name ILIKE $2 ESCAPE '\')
                 AND ($3::text IS NULL OR architecture = $3)
                 AND ($4::text IS NULL OR status = $4)
               ORDER BY package_name ASC, version ASC
               LIMIT $5 OFFSET $6"#,
        )
        .bind(staging_repo_id)
        .bind(name_like)
        .bind(arch)
        .bind(status)
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.db)
        .await
    }

    pub async fn set_package_status(
        &self,
        id: Uuid,
        status: &str,
        reason: &str,
        evaluated_by: Option<Uuid>,
        rule_id: Option<Uuid>,
    ) -> Result<CurationPackage, sqlx::Error> {
        sqlx::query_as(
            r#"UPDATE curation_packages SET
               status = $2, evaluation_reason = $3, evaluated_by = $4,
               rule_id = $5, evaluated_at = now()
               WHERE id = $1
               RETURNING *"#,
        )
        .bind(id)
        .bind(status)
        .bind(reason)
        .bind(evaluated_by)
        .bind(rule_id)
        .fetch_one(&self.db)
        .await
    }

    /// Persist an attestation-verification result (#2955) onto a curation
    /// package. `state` is one of `unverified|verified|failed`; identity /
    /// issuer / owner are the CERTIFICATE-BOUND values (populated on success
    /// only), and `error` the specific failing-check reason otherwise. The
    /// non-macro query API is used deliberately so no offline `.sqlx` cache
    /// regeneration is needed.
    pub async fn record_attestation(
        &self,
        id: Uuid,
        state: &str,
        identity: Option<&str>,
        issuer: Option<&str>,
        owner: Option<&str>,
        error: Option<&str>,
    ) -> Result<(), sqlx::Error> {
        sqlx::query(
            r#"UPDATE curation_packages SET
               attestation_state = $2, attestation_identity = $3,
               attestation_issuer = $4, attestation_owner = $5,
               attestation_error = $6, attestation_verified_at = now()
               WHERE id = $1"#,
        )
        .bind(id)
        .bind(state)
        .bind(identity)
        .bind(issuer)
        .bind(owner)
        .bind(error)
        .execute(&self.db)
        .await?;
        Ok(())
    }

    /// Load pending catalog rows for one format under a staging repo — the
    /// on-demand-ingested pypi/npm packages the scheduler evaluates (#2955
    /// Stage 2). Bounded by `limit` so a large backlog is processed in slices.
    pub async fn list_pending_packages_by_format(
        &self,
        staging_repo_id: Uuid,
        format: &str,
        limit: i64,
    ) -> Result<Vec<CurationPackage>, sqlx::Error> {
        sqlx::query_as(
            r#"SELECT * FROM curation_packages
               WHERE staging_repo_id = $1 AND format = $2 AND status = 'pending'
               ORDER BY first_seen_at ASC
               LIMIT $3"#,
        )
        .bind(staging_repo_id)
        .bind(format)
        .bind(limit)
        .fetch_all(&self.db)
        .await
    }

    pub async fn bulk_set_status(
        &self,
        ids: &[Uuid],
        status: &str,
        reason: &str,
        evaluated_by: Option<Uuid>,
    ) -> Result<u64, sqlx::Error> {
        let result = sqlx::query(
            r#"UPDATE curation_packages SET
               status = $2, evaluation_reason = $3, evaluated_by = $4, evaluated_at = now()
               WHERE id = ANY($1)"#,
        )
        .bind(ids)
        .bind(status)
        .bind(reason)
        .bind(evaluated_by)
        .execute(&self.db)
        .await?;
        Ok(result.rows_affected())
    }

    pub async fn count_by_status(
        &self,
        staging_repo_id: Uuid,
    ) -> Result<Vec<(String, i64)>, sqlx::Error> {
        let rows: Vec<(String, i64)> = sqlx::query_as(
            r#"SELECT status, COUNT(*) as count
               FROM curation_packages
               WHERE staging_repo_id = $1
               GROUP BY status"#,
        )
        .bind(staging_repo_id)
        .fetch_all(&self.db)
        .await?;
        Ok(rows)
    }

    /// Evaluate a package against a pre-fetched rule set in memory (no DB call).
    ///
    /// Exact-name matching against a known version — the staging/sync semantics.
    /// See [`Self::evaluate_rules`] for the general form.
    fn evaluate_package_in_memory(
        rules: &[CurationRule],
        default_action: &str,
        package_name: &str,
        version: &str,
        architecture: Option<&str>,
    ) -> RuleEvaluation {
        Self::evaluate_rules(
            rules,
            default_action,
            package_name,
            Some(version),
            architecture,
            false,
            VersionSemantics::Generic,
        )
    }

    /// First-match rule evaluation against a pre-fetched rule set (no DB call).
    ///
    /// `version` is `None` when the caller does not know the version, and
    /// `fold_names` folds both the rule pattern and the package name per PEP 503
    /// before matching (see [`Self::evaluate_pep503_package`]).
    ///
    /// `semantics` chooses the ordering a version constraint is evaluated
    /// with ([`VersionSemantics`]): conda's for conda-format repositories
    /// (#4040), PEP 440 for PyPI, SemVer for npm and so on, so a rule and the
    /// client's resolver draw the line in the same place; every format-less
    /// caller keeps the generic comparator. An unparseable conda version
    /// fails closed (the rule does not match), the same disposition the
    /// generic path gives an unknown version.
    ///
    /// Only `rule_type = "pattern"` rules participate: typed rules
    /// (`publisher_trust`, `popularity`, #2947) default their
    /// `package_pattern` to `*`, so interpreting them here would silently
    /// turn e.g. a global publisher-trust `block` policy into a
    /// block-everything glob on the legacy paths (the PEP 503 proxy gate).
    /// Typed rules are evaluated by [`Self::evaluate_typed_rules`], and on the
    /// proxy path by [`Self::evaluate_proxy_rules`].
    #[allow(clippy::too_many_arguments)]
    fn evaluate_rules(
        rules: &[CurationRule],
        default_action: &str,
        package_name: &str,
        version: Option<&str>,
        architecture: Option<&str>,
        fold_names: bool,
        semantics: VersionSemantics,
    ) -> RuleEvaluation {
        let folded_name = fold_names.then(|| Self::fold_pep503(package_name));

        for rule in rules {
            if rule.rule_type != "pattern" {
                continue;
            }
            let name_matches = match folded_name.as_deref() {
                Some(name) => {
                    Self::pattern_matches(&Self::fold_pep503(&rule.package_pattern), name)
                }
                None => Self::pattern_matches(&rule.package_pattern, package_name),
            };
            if !name_matches {
                continue;
            }

            let constraint = rule.version_constraint.trim();
            match version {
                Some(v) => {
                    if !semantics.constraint_matches(constraint, v) {
                        continue;
                    }
                }
                // The request carries no version, so a version-constrained rule
                // cannot be decided. Skip it rather than comparing the constraint
                // against a placeholder: `version_compare` would treat the
                // placeholder as a literal version, which silently makes `>=` and
                // `=` rules match nothing and `<` rules match *every* version
                // (#2912).
                None if constraint != "*" => {
                    tracing::debug!(
                        rule_id = %rule.id,
                        constraint = %constraint,
                        package = %package_name,
                        "Skipping version-constrained curation rule: request carries no version"
                    );
                    continue;
                }
                None => {}
            }

            if rule.architecture != "*" {
                match architecture {
                    Some(arch) if rule.architecture == arch => {}
                    // Either the request is for a different architecture, or it
                    // carries none and an architecture-scoped rule cannot be
                    // decided. Both must skip the rule. Previously a `None`
                    // request skipped the *check*, so an architecture-scoped rule
                    // matched every request — including an `allow` rule shadowing
                    // a lower-priority `block` (#2912).
                    _ => continue,
                }
            }

            return RuleEvaluation {
                action: rule.action.clone(),
                reason: rule.reason.clone(),
                rule_id: Some(rule.id),
            };
        }

        RuleEvaluation {
            action: default_action.to_string(),
            reason: format!("No matching rule; default action: {default_action}"),
            rule_id: None,
        }
    }

    /// Evaluate all pending packages against current rules and update their status.
    ///
    /// Fetches rules once, evaluates each package through the typed dispatch
    /// (#2947: `pattern`, `publisher_trust`, `popularity` rules all apply),
    /// then batches the status updates to avoid N+1 query overhead. Popularity
    /// lookups go through one TTL-cached HTTP source for the whole batch, so
    /// re-evaluating a large catalog cannot hammer the public download-count
    /// APIs.
    pub async fn re_evaluate_pending(
        &self,
        staging_repo_id: Uuid,
        default_action: &str,
    ) -> Result<u64, sqlx::Error> {
        let pending: Vec<CurationPackage> = sqlx::query_as(
            "SELECT * FROM curation_packages WHERE staging_repo_id = $1 AND status = 'pending'",
        )
        .bind(staging_repo_id)
        .fetch_all(&self.db)
        .await?;

        if pending.is_empty() {
            return Ok(0);
        }

        // Fetch all applicable rules once
        let rules: Vec<CurationRule> = sqlx::query_as(
            r#"SELECT * FROM curation_rules
               WHERE enabled = true
                 AND (staging_repo_id = $1 OR staging_repo_id IS NULL)
               ORDER BY priority ASC, created_at ASC"#,
        )
        .bind(staging_repo_id)
        .fetch_all(&self.db)
        .await?;

        // Group packages by (status, reason, rule_id) for batch updates
        let mut groups: std::collections::HashMap<(String, String, Option<Uuid>), Vec<Uuid>> =
            std::collections::HashMap::new();

        // One cached source for the whole batch: repeated evaluations of the
        // same package hit the in-memory TTL cache, not the public APIs.
        let popularity_source =
            crate::services::curation::popularity_source::HttpPopularitySource::from_env().cached();

        // #3230: re-evaluation must not lose a verification the scheduler
        // already computed and persisted. Without this the marker is per-tick
        // only, so a bulk re-evaluate silently returns every attestation-
        // approved package to `review`. `reusable_verdict` re-checks the
        // recorded issuer against the CURRENT allowlist and the record's age, so
        // a narrowed allowlist takes effect here rather than being grandfathered.
        let allowlist: Vec<String> =
            crate::services::curation::attestation_verify::DEFAULT_ISSUER_ALLOWLIST
                .iter()
                .map(|s| s.to_string())
                .collect();
        let now = chrono::Utc::now();

        for pkg in &pending {
            let mut metadata = pkg.metadata.clone();
            let reused = crate::services::curation::attestation_verify::reusable_verdict(
                &crate::services::curation::attestation_verify::AttestationRecord::of(pkg),
                &allowlist,
                now,
            );
            if crate::services::curation::attestation_verify::apply_verified_marker(
                &mut metadata,
                reused.as_ref(),
            ) {
                tracing::warn!(
                    package = %pkg.package_name,
                    version = %pkg.version,
                    "curation re-evaluate: dropped a pre-existing attestation-verification marker from stored metadata"
                );
            }
            let context = Self::context_metadata(&metadata, pkg.architecture.as_deref());
            let version = evaluated_version(
                &pkg.format,
                &pkg.version,
                pkg.release.as_deref(),
                pkg.primary_metadata.as_ref(),
            );
            let (decision, rule_id) = Self::evaluate_typed_rules(
                &rules,
                Self::default_decision(default_action),
                &pkg.format,
                &pkg.package_name,
                &version,
                &context,
                &popularity_source,
            )
            .await;

            let (new_status, reason) = Self::decision_to_status_reason(&decision, rule_id);

            groups
                .entry((new_status.to_string(), reason, rule_id))
                .or_default()
                .push(pkg.id);
        }

        // Batch update each group
        let mut updated = 0u64;
        for ((status, reason, rule_id), ids) in &groups {
            let result = sqlx::query(
                r#"UPDATE curation_packages SET
                   status = $2, evaluation_reason = $3, evaluated_by = NULL,
                   rule_id = $4, evaluated_at = now()
                   WHERE id = ANY($1)"#,
            )
            .bind(ids)
            .bind(status)
            .bind(reason)
            .bind(rule_id)
            .execute(&self.db)
            .await?;
            updated += result.rows_affected();
        }
        Ok(updated)
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Compare two version strings. Returns -1, 0, or 1.
///
/// A leading epoch, Debian/RPM `N:` or PEP 440 / conda `N!`, is compared
/// numerically first, a missing epoch counting as 0 (#4507). The rest is split
/// on `.` and `-` and compared segment by segment in natural order: the
/// leading digits by value, then the rest lexically.
pub(crate) fn version_compare(a: &str, b: &str) -> i32 {
    let (epoch_a, rest_a) = split_epoch(a);
    let (epoch_b, rest_b) = split_epoch(b);
    match compare_digit_runs(epoch_a, epoch_b) {
        std::cmp::Ordering::Less => return -1,
        std::cmp::Ordering::Greater => return 1,
        std::cmp::Ordering::Equal => {}
    }

    let seg_a: Vec<&str> = rest_a.split(['.', '-']).collect();
    let seg_b: Vec<&str> = rest_b.split(['.', '-']).collect();

    for i in 0..seg_a.len().max(seg_b.len()) {
        let sa = seg_a.get(i).unwrap_or(&"0");
        let sb = seg_b.get(i).unwrap_or(&"0");

        match compare_natural_segment(sa, sb) {
            std::cmp::Ordering::Less => return -1,
            std::cmp::Ordering::Greater => return 1,
            std::cmp::Ordering::Equal => {}
        }
    }
    0
}

/// Split a leading epoch off a version: a non-empty run of ASCII digits
/// followed by `:` (Debian/RPM) or `!` (PEP 440 / conda). A version without
/// one has epoch `"0"`. Anything else before a `:` or `!` is not an epoch and
/// stays part of the version.
fn split_epoch(version: &str) -> (&str, &str) {
    let digits = version.bytes().take_while(u8::is_ascii_digit).count();
    match version.as_bytes().get(digits) {
        Some(b':' | b'!') if digits > 0 => (&version[..digits], &version[digits + 1..]),
        _ => ("0", version),
    }
}

#[cfg(ak_test_shard = "services-1")]
#[cfg(test)]
#[allow(clippy::cloned_ref_to_slice_refs)]
mod tests {
    use super::*;

    // -- version_compare --

    #[test]
    fn test_version_compare_orders_hash_and_numeric_segments_consistently() {
        // A lexical fallback for the mixed case made 74 < 103 < 2150693d < 74.
        assert!(version_compare("2.0.0-next.74", "2.0.0-next.103") < 0);
        assert!(version_compare("2.0.0-next.103", "2.0.0-next.2150693d") < 0);
        assert!(version_compare("2.0.0-next.74", "2.0.0-next.2150693d") < 0);
        assert!(version_compare("1.0.0-1", "1.0.0-alpha") < 0);
    }

    #[test]
    fn test_version_compare_keeps_digit_led_suffixes_below_the_next_release() {
        // PEP 440 pre-releases and local versions, Debian revisions, Go
        // `+incompatible`: a segment that starts with digits ranks by them.
        assert!(version_compare("1.1rc1", "1.2") < 0);
        assert!(version_compare("2.0.0rc1", "2.0.1") < 0);
        assert!(version_compare("2.0.0+cu118", "2.0.1") < 0);
        assert!(version_compare("v2.0.0+incompatible", "v2.0.1") < 0);
        assert!(version_compare("2.30-1ubuntu1", "2.30-2") < 0);
    }

    #[test]
    fn test_version_compare_is_transitive_on_mixed_prereleases() {
        // confusing-browser-globals mixes `next.<n>` and `next.<hash>`
        // prereleases. A lexical fallback for the mixed case made
        // `74 < 103 < 2150693d < 74`. Check every triple rather than sort:
        // whether `sort_by` notices a cycle depends on the input order.
        let versions: Vec<&str> = concat!(
            "1.0.5 1.0.5-next.9b4009d7 1.0.10 1.0.11 1.1.0-next.14 1.1.0-next.103 ",
            "2.0.0-next.03604a46 2.0.0-next.096703ab 2.0.0-next.101 2.0.0-next.103 ",
            "2.0.0-next.2150693d 2.0.0-next.300 2.0.0-next.3e165448 2.0.0-next.74 ",
            "2.0.0-next.91 2.0.0-next.9754a231 2.0.0-next.fb6e6f70 ",
        )
        .split_whitespace()
        .collect();
        for a in &versions {
            for b in &versions {
                for c in &versions {
                    if version_compare(a, b) < 0 && version_compare(b, c) < 0 {
                        assert!(version_compare(a, c) < 0, "{a} < {b} < {c}");
                    }
                }
            }
        }
    }

    /// #4507: a Debian/RPM `N:` or PEP 440 / conda `N!` epoch is compared
    /// numerically before the rest of the version, and a missing epoch is 0.
    #[test]
    fn test_version_compare_orders_epochs_first_4507() {
        // Debian/RPM: an epoch of 1 outranks every epoch-0 version.
        assert_eq!(version_compare("1:2.0-1", "10.0-1"), 1);
        assert_eq!(version_compare("10.0-1", "1:2.0-1"), -1);
        assert_eq!(version_compare("1:1.0", "2.0"), 1);
        assert_eq!(version_compare("2:0.1", "1:99.0"), 1);
        assert_eq!(version_compare("10:1.0", "9:1.0"), 1);
        // An explicit zero epoch equals no epoch.
        assert_eq!(version_compare("0:1.0", "1.0"), 0);
        assert_eq!(version_compare("0:1.0-1", "1.0-1"), 0);
        // PEP 440 / conda.
        assert_eq!(version_compare("1!2.0", "2.0"), 1);
        assert_eq!(version_compare("1!1.0", "999.0"), 1);
        assert_eq!(version_compare("0!1.0", "1.0"), 0);
        // Same epoch: the rest decides, in the existing natural order.
        assert_eq!(version_compare("1:2.0-1", "1:10.0-1"), -1);
        assert_eq!(version_compare("1!2.0", "1!2.0"), 0);
    }

    /// #4507: the epoch decides curation rule matches for deb and rpm
    /// versions, in both directions.
    #[test]
    fn test_version_matches_honours_epochs_4507() {
        assert!(!CurationService::version_matches("< 10.0", "1:2.0-1"));
        assert!(CurationService::version_matches(">= 10.0", "1:2.0-1"));
        assert!(CurationService::version_matches("> 2.0", "1:1.0"));
        assert!(CurationService::version_matches("= 1.0", "0:1.0"));
        assert!(CurationService::version_matches("< 1:0.1", "99.0"));
    }

    /// #4507: parsing epochs must keep the comparator a total order, or the
    /// `sort_by` callers (Hex, NuGet, packages) can panic.
    #[test]
    fn test_version_compare_with_epochs_is_a_total_order_4507() {
        let corpus = [
            "",
            "0",
            "1.0",
            "1.0-1",
            "2.0",
            "10.0-1",
            "0:1.0",
            "1:1.0",
            "1:2.0-1",
            "2:0.1",
            "1!2.0",
            "0!1.0",
            "1!1.0",
            "1:",
            ":1.0",
            "a:1.0",
            "1:a",
            "1.0:2",
            "x!1",
            "01:1.0",
            "2.0.0-next.74",
            "2.0.0-next.2150693d",
            "1.0rc1",
        ];
        for a in &corpus {
            assert_eq!(version_compare(a, a), 0, "{a:?} must equal itself");
            for b in &corpus {
                assert_eq!(
                    version_compare(a, b),
                    -version_compare(b, a),
                    "{a:?} vs {b:?}"
                );
                for c in &corpus {
                    if version_compare(a, b) <= 0 && version_compare(b, c) <= 0 {
                        assert!(version_compare(a, c) <= 0, "{a:?} <= {b:?} <= {c:?}");
                    }
                }
            }
        }
    }

    // -- glob matching --

    #[test]
    fn test_glob_exact_match() {
        assert!(CurationService::pattern_matches("nginx", "nginx"));
        assert!(!CurationService::pattern_matches("nginx", "apache"));
    }

    #[test]
    fn test_glob_star_suffix() {
        assert!(CurationService::pattern_matches("telnet*", "telnet"));
        assert!(CurationService::pattern_matches("telnet*", "telnet-server"));
        assert!(!CurationService::pattern_matches("telnet*", "curl"));
    }

    #[test]
    fn test_glob_star_prefix() {
        assert!(CurationService::pattern_matches("*-dev", "libssl-dev"));
        assert!(!CurationService::pattern_matches("*-dev", "libssl"));
    }

    #[test]
    fn test_glob_star_middle() {
        assert!(CurationService::pattern_matches("lib*-dev", "libssl-dev"));
        assert!(CurationService::pattern_matches("lib*-dev", "libcurl-dev"));
        assert!(!CurationService::pattern_matches("lib*-dev", "nginx-dev"));
    }

    #[test]
    fn test_glob_question_mark() {
        assert!(CurationService::pattern_matches("lib?", "liba"));
        assert!(!CurationService::pattern_matches("lib?", "libab"));
    }

    #[test]
    fn test_glob_match_all() {
        assert!(CurationService::pattern_matches("*", "anything"));
        assert!(CurationService::pattern_matches("*", ""));
    }

    // -- version constraint matching --

    #[test]
    fn test_version_wildcard() {
        assert!(CurationService::version_matches("*", "1.2.3"));
        assert!(CurationService::version_matches("*", "0.0.1"));
    }

    #[test]
    fn test_version_exact() {
        assert!(CurationService::version_matches("= 1.2.3", "1.2.3"));
        assert!(!CurationService::version_matches("= 1.2.3", "1.2.4"));
    }

    #[test]
    fn test_version_gte() {
        assert!(CurationService::version_matches(">= 3.0", "3.0"));
        assert!(CurationService::version_matches(">= 3.0", "3.1"));
        assert!(!CurationService::version_matches(">= 3.0", "2.9"));
    }

    #[test]
    fn test_version_lt() {
        assert!(CurationService::version_matches("< 2.17", "2.16"));
        assert!(!CurationService::version_matches("< 2.17", "2.17"));
        assert!(!CurationService::version_matches("< 2.17", "3.0"));
    }

    #[test]
    fn test_version_gt() {
        assert!(CurationService::version_matches("> 1.0", "1.1"));
        assert!(!CurationService::version_matches("> 1.0", "1.0"));
    }

    #[test]
    fn test_version_lte() {
        assert!(CurationService::version_matches("<= 1.0", "1.0"));
        assert!(CurationService::version_matches("<= 1.0", "0.9"));
        assert!(!CurationService::version_matches("<= 1.0", "1.1"));
    }

    #[test]
    fn test_version_rpm_style() {
        // RPM versions like 1.24.0-1.el9
        assert!(CurationService::version_matches(
            ">= 1.24.0",
            "1.24.0-1.el9"
        ));
        assert!(!CurationService::version_matches(
            ">= 1.25.0",
            "1.24.0-1.el9"
        ));
    }

    #[test]
    fn test_version_implicit_equals() {
        // No operator means exact match
        assert!(CurationService::version_matches("1.2.3", "1.2.3"));
        assert!(!CurationService::version_matches("1.2.3", "1.2.4"));
    }

    // -- evaluate_package_in_memory --

    fn make_rule(
        pattern: &str,
        version_constraint: &str,
        arch: &str,
        action: &str,
    ) -> CurationRule {
        CurationRule {
            id: Uuid::new_v4(),
            staging_repo_id: None,
            package_pattern: pattern.to_string(),
            version_constraint: version_constraint.to_string(),
            architecture: arch.to_string(),
            action: action.to_string(),
            priority: 0,
            reason: format!("{action} by test rule"),
            enabled: true,
            rule_type: "pattern".to_string(),
            config: serde_json::json!({}),
            scope: "global".to_string(),
            created_by: None,
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
        }
    }

    /// GHSA-mgvw-7cm5-2jcr: the in-memory proxy evaluation orders versions
    /// the way the repository format's resolver does.
    #[test]
    fn proxy_rules_use_the_formats_version_ordering() {
        let block_below_2 = [make_rule("pkg", "< 2.0", "*", "block")];
        let action = |format: Option<&str>, version: &str| {
            CurationService::evaluate_proxy_rules(
                &block_below_2,
                "allow",
                format,
                "pkg",
                Some(version),
            )
            .action
        };
        assert_eq!(action(Some("npm"), "2.0.0-rc.1"), "block");
        assert_eq!(action(Some("pypi"), "2.0rc1"), "block");
        assert_eq!(action(Some("npm"), "2.0.0"), "allow");
        assert_eq!(action(Some("pypi"), "2.0"), "allow");
        // No format, or a format without its own ordering: the generic
        // comparator, which ranks a pre-release above its release.
        assert_eq!(action(None, "2.0.0-rc.1"), "allow");
        assert_eq!(action(Some("docker"), "2.0.0-rc.1"), "allow");
    }

    /// GHSA-483p-hm66-v5qh: a package version that starts with a `v` or a word
    /// passes neither a block rule from a number nor an allow rule below it.
    #[test]
    fn a_version_with_a_v_or_a_word_does_not_slip_past_a_numbered_rule() {
        let block_from_2 = [make_rule("pkg", ">= 2.0", "*", "block")];
        let allow_below_2 = [
            make_rule("pkg", "< 2.0", "*", "allow"),
            make_rule("pkg", "*", "*", "block"),
        ];
        for (format, version, action) in [
            ("maven", "v3.0", "block"),
            ("maven", "r09", "block"),
            ("maven", "Finchley.SR2", "block"),
            ("maven", "v1.9", "allow"),
            ("rpm", "1:v3.0-1", "block"),
            ("rpm", "r09-1", "block"),
            ("rpm", "1:v1.9-1", "allow"),
        ] {
            for rules in [&block_from_2[..], &allow_below_2[..]] {
                let got = CurationService::evaluate_proxy_rules(
                    rules,
                    "allow",
                    Some(format),
                    "pkg",
                    Some(version),
                );
                assert_eq!(
                    got.action, action,
                    "{format} {version}: {}",
                    rules[0].version_constraint
                );
            }
        }
    }

    // -- the laws proved in formal/ArtifactKeeper/Curation/RuleEvaluation.lean --

    mod rule_evaluation_props {
        use super::{make_rule, CurationService};
        use crate::models::curation::CurationRule;
        use proptest::prelude::*;

        /// Rules over a tiny space so that several of them apply to one request.
        fn any_rule() -> impl Strategy<Value = CurationRule> {
            (
                prop_oneof![Just("pkg"), Just("other"), Just("*"), Just("p*")],
                prop_oneof![Just("*"), Just(">=2.0"), Just("<2.0"), Just("=1.0")],
                prop_oneof![Just("*"), Just("amd64"), Just("arm64")],
                prop_oneof![Just("allow"), Just("block"), Just("flag")],
            )
                .prop_map(|(pattern, constraint, arch, action)| {
                    make_rule(pattern, constraint, arch, action)
                })
        }

        fn any_request() -> impl Strategy<Value = (Option<&'static str>, Option<&'static str>)> {
            (
                prop_oneof![
                    Just(None),
                    Just(Some("1.0")),
                    Just(Some("2.0")),
                    Just(Some("3.1"))
                ],
                prop_oneof![Just(None), Just(Some("amd64")), Just(Some("arm64"))],
            )
        }

        fn evaluate(
            rules: &[CurationRule],
            (version, arch): (Option<&str>, Option<&str>),
        ) -> crate::services::curation_service::RuleEvaluation {
            CurationService::evaluate_rules(
                rules,
                "default",
                "pkg",
                version,
                arch,
                false,
                crate::services::version_semantics::VersionSemantics::Generic,
            )
        }

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(4000))]

            /// `first_applicable_rule_decides`: the decision is the action of
            /// the first rule that, evaluated alone, applies; otherwise the default.
            #[test]
            fn the_first_applicable_rule_decides(
                rules in proptest::collection::vec(any_rule(), 0..7),
                request in any_request(),
            ) {
                let first = rules
                    .iter()
                    .find(|rule| evaluate(std::slice::from_ref(*rule), request).rule_id.is_some());
                let got = evaluate(&rules, request);
                match first {
                    Some(rule) => {
                        prop_assert_eq!(got.rule_id, Some(rule.id));
                        prop_assert_eq!(&got.action, &rule.action);
                    }
                    None => {
                        prop_assert_eq!(got.rule_id, None);
                        prop_assert_eq!(got.action.as_str(), "default");
                    }
                }
            }

            /// `rules_below_a_matching_block_cannot_unblock`: once a rule has
            /// decided, appending rules changes nothing.
            #[test]
            fn rules_added_below_the_deciding_rule_change_nothing(
                rules in proptest::collection::vec(any_rule(), 1..6),
                extra in proptest::collection::vec(any_rule(), 0..6),
                request in any_request(),
            ) {
                let before = evaluate(&rules, request);
                if before.rule_id.is_some() {
                    let mut extended = rules.clone();
                    extended.extend(extra);
                    let after = evaluate(&extended, request);
                    prop_assert_eq!(after.rule_id, before.rule_id);
                    prop_assert_eq!(after.action, before.action);
                }
            }

            /// `constrained_rule_skips_versionless_request` and
            /// `scoped_rule_skips_archless_request`.
            #[test]
            fn a_rule_that_cannot_be_decided_is_skipped(rule in any_rule(), request in any_request()) {
                let (version, arch) = request;
                let undecidable = (version.is_none() && rule.version_constraint != "*")
                    || (arch.is_none() && rule.architecture != "*");
                if undecidable {
                    prop_assert_eq!(evaluate(std::slice::from_ref(&rule), request).rule_id, None);
                }
            }
        }
    }

    #[test]
    fn test_evaluate_in_memory_no_rules_uses_default() {
        let eval =
            CurationService::evaluate_package_in_memory(&[], "allow", "nginx", "1.0.0", None);
        assert_eq!(eval.action, "allow");
        assert!(eval.rule_id.is_none());
        assert!(eval.reason.contains("No matching rule"));
    }

    #[test]
    fn test_evaluate_in_memory_matching_rule_blocks() {
        let rule = make_rule("telnet*", "*", "*", "block");
        let eval = CurationService::evaluate_package_in_memory(
            &[rule.clone()],
            "allow",
            "telnet-server",
            "1.0",
            None,
        );
        assert_eq!(eval.action, "block");
        assert_eq!(eval.rule_id, Some(rule.id));
    }

    #[test]
    fn test_evaluate_in_memory_version_mismatch_skips_rule() {
        let rule = make_rule("nginx", ">= 2.0", "*", "block");
        let eval =
            CurationService::evaluate_package_in_memory(&[rule], "allow", "nginx", "1.5", None);
        // Version 1.5 does not satisfy >= 2.0, so the rule is skipped
        assert_eq!(eval.action, "allow");
        assert!(eval.rule_id.is_none());
    }

    #[test]
    fn test_evaluate_in_memory_architecture_filter() {
        let rule = make_rule("*", "*", "aarch64", "block");
        // Package has x86_64 architecture, rule requires aarch64
        let eval = CurationService::evaluate_package_in_memory(
            &[rule],
            "allow",
            "nginx",
            "1.0",
            Some("x86_64"),
        );
        assert_eq!(eval.action, "allow");
        assert!(eval.rule_id.is_none());
    }

    #[test]
    fn test_evaluate_in_memory_architecture_match() {
        let rule = make_rule("*", "*", "x86_64", "block");
        let eval = CurationService::evaluate_package_in_memory(
            &[rule.clone()],
            "allow",
            "nginx",
            "1.0",
            Some("x86_64"),
        );
        assert_eq!(eval.action, "block");
        assert_eq!(eval.rule_id, Some(rule.id));
    }

    #[test]
    fn test_evaluate_in_memory_wildcard_architecture() {
        // Rule with "*" architecture matches any package architecture
        let rule = make_rule("nginx", "*", "*", "block");
        let eval = CurationService::evaluate_package_in_memory(
            &[rule.clone()],
            "allow",
            "nginx",
            "1.0",
            Some("aarch64"),
        );
        assert_eq!(eval.action, "block");
        assert_eq!(eval.rule_id, Some(rule.id));
    }

    #[test]
    fn test_evaluate_in_memory_first_match_wins() {
        let allow_rule = make_rule("nginx", "*", "*", "allow");
        let block_rule = make_rule("nginx", "*", "*", "block");
        let eval = CurationService::evaluate_package_in_memory(
            &[allow_rule.clone(), block_rule],
            "block",
            "nginx",
            "1.0",
            None,
        );
        // The first matching rule (allow) wins
        assert_eq!(eval.action, "allow");
        assert_eq!(eval.rule_id, Some(allow_rule.id));
    }

    #[test]
    fn test_evaluate_in_memory_default_action_review() {
        let eval = CurationService::evaluate_package_in_memory(
            &[],
            "review",
            "unknown-pkg",
            "0.1.0",
            None,
        );
        assert_eq!(eval.action, "review");
        assert!(eval.reason.contains("review"));
    }

    // -- typed rule dispatch (#2947) ------------------------------------------

    use crate::services::curation::popularity_source::FakePopularitySource;

    fn typed_rule(rule_type: &str, config: serde_json::Value) -> CurationRule {
        let mut rule = make_rule("*", "*", "*", "allow");
        rule.rule_type = rule_type.to_string();
        rule.config = config;
        rule
    }

    /// Empty popularity source for tests that never exercise the popularity
    /// arm (every lookup would return `Unknown`).
    fn no_source() -> FakePopularitySource {
        FakePopularitySource::new()
    }

    #[tokio::test]
    async fn test_dispatch_pattern_block_matches_legacy_evaluation() {
        // Regression: a matching pattern rule renders the same verdict + reason
        // through the typed dispatch as through the legacy in-memory path.
        let rule = make_rule("telnet*", "*", "*", "block");
        let decision = CurationService::evaluate_typed_rule(
            &rule,
            "rpm",
            "telnet-server",
            "1.0",
            &serde_json::json!({}),
            &no_source(),
        )
        .await;
        assert_eq!(decision, CurationDecision::Block(rule.reason.clone()));

        let legacy = CurationService::evaluate_package_in_memory(
            &[rule.clone()],
            "allow",
            "telnet-server",
            "1.0",
            None,
        );
        assert_eq!(legacy.action, "block");
        assert_eq!(legacy.reason, rule.reason);
    }

    #[tokio::test]
    async fn test_dispatch_pattern_non_match_is_not_applicable() {
        let rule = make_rule("telnet*", "*", "*", "block");
        let decision = CurationService::evaluate_typed_rule(
            &rule,
            "rpm",
            "curl",
            "8.0",
            &serde_json::json!({}),
            &no_source(),
        )
        .await;
        assert_eq!(decision, CurationDecision::NotApplicable);
    }

    #[tokio::test]
    async fn test_dispatch_pattern_allow_rule_matches() {
        let rule = make_rule("nginx", ">= 1.0", "*", "allow");
        let decision = CurationService::evaluate_typed_rule(
            &rule,
            "rpm",
            "nginx",
            "1.5",
            &serde_json::json!({}),
            &no_source(),
        )
        .await;
        assert_eq!(decision, CurationDecision::Allow);
    }

    #[tokio::test]
    async fn test_dispatch_pattern_conda_format_uses_conda_version_semantics() {
        // #4040: conda orders a pre-release BELOW its release, so `>= 1.0a`
        // admits 1.0; the generic segment comparator ordered `"0a" > "0"`
        // lexicographically and rejected it. A version-constrained curation
        // rule is a policy/vulnerability match: under conda semantics the
        // rule must draw the line where the client's solver does.
        let rule = make_rule("numpy", ">= 1.0a", "*", "block");
        let conda = CurationService::evaluate_typed_rule(
            &rule,
            "conda",
            "numpy",
            "1.0",
            &serde_json::json!({}),
            &no_source(),
        )
        .await;
        assert_eq!(
            conda,
            CurationDecision::Block(rule.reason.clone()),
            "conda semantics: 1.0 satisfies >= 1.0a"
        );
        let generic = CurationService::evaluate_typed_rule(
            &rule,
            "rpm",
            "numpy",
            "1.0",
            &serde_json::json!({}),
            &no_source(),
        )
        .await;
        assert_eq!(
            generic,
            CurationDecision::NotApplicable,
            "generic semantics are untouched for non-conda formats"
        );

        // Epoch: `>= 2.0` admits 1!2.0 under conda semantics (the epoch
        // dominates). Both conda format spellings route here (#4039). Since
        // #4507 the generic comparator parses epochs too, so an rpm version
        // with an epoch (`1:2.0`) satisfies the same rule.
        let epoch_rule = make_rule("zlib", ">= 2.0", "*", "block");
        let conda = CurationService::evaluate_typed_rule(
            &epoch_rule,
            "conda_native",
            "zlib",
            "1!2.0",
            &serde_json::json!({}),
            &no_source(),
        )
        .await;
        assert!(
            matches!(conda, CurationDecision::Block(_)),
            "conda semantics: 1!2.0 satisfies >= 2.0, got {conda:?}"
        );
        let generic = CurationService::evaluate_typed_rule(
            &epoch_rule,
            "rpm",
            "zlib",
            "1:2.0",
            &serde_json::json!({}),
            &no_source(),
        )
        .await;
        assert!(
            matches!(generic, CurationDecision::Block(_)),
            "generic semantics: the rpm epoch dominates (#4507), got {generic:?}"
        );
    }

    #[tokio::test]
    async fn test_dispatch_pattern_reads_architecture_from_metadata() {
        // The typed context carries architecture inside `metadata`; an
        // arch-scoped pattern rule must honor it in both directions.
        let rule = make_rule("*", "*", "aarch64", "block");
        let mismatched = CurationService::evaluate_typed_rule(
            &rule,
            "rpm",
            "nginx",
            "1.0",
            &serde_json::json!({"architecture": "x86_64"}),
            &no_source(),
        )
        .await;
        assert_eq!(mismatched, CurationDecision::NotApplicable);

        let matched = CurationService::evaluate_typed_rule(
            &rule,
            "rpm",
            "nginx",
            "1.0",
            &serde_json::json!({"architecture": "aarch64"}),
            &no_source(),
        )
        .await;
        assert_eq!(matched, CurationDecision::Block(rule.reason.clone()));
    }

    #[tokio::test]
    async fn test_dispatch_publisher_trust_reaches_real_evaluator() {
        // The #2948 evaluator (not the retired stub): a spoofed self-asserted
        // `author` must NOT satisfy a `match: attestation` allowlist.
        let rule = typed_rule(
            "publisher_trust",
            serde_json::json!({
                "trusted_publishers": ["Microsoft"],
                "match": "attestation",
                "action": "block"
            }),
        );
        let spoofed = serde_json::json!({
            "info": {"author": "Microsoft", "author_email": "attacker@example.com"}
        });
        let decision = CurationService::evaluate_typed_rule(
            &rule,
            "pypi",
            "azure-coore",
            "99.0.0",
            &spoofed,
            &no_source(),
        )
        .await;
        match decision {
            CurationDecision::Block(reason) => {
                assert!(
                    reason.contains("requires registry-verified provenance"),
                    "reason: {reason}"
                );
            }
            other => panic!("expected Block from the real evaluator, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn test_dispatch_popularity_reaches_real_evaluator() {
        // The #2949 evaluator (not the retired stub): a seeded below-threshold
        // count must Flag, proving the source is threaded through the dispatch.
        let source = FakePopularitySource::new().with("pypi", "obscure-pkg", 42);
        let rule = typed_rule("popularity", serde_json::json!({"min_downloads": 1000}));
        let decision = CurationService::evaluate_typed_rule(
            &rule,
            "pypi",
            "obscure-pkg",
            "0.1.0",
            &serde_json::json!({}),
            &source,
        )
        .await;
        match decision {
            CurationDecision::Flag(reason) => {
                assert!(reason.contains("42"), "reason carries the count: {reason}");
                assert!(
                    reason.contains("1000"),
                    "reason carries the threshold: {reason}"
                );
            }
            other => panic!("expected Flag from the real evaluator, got {other:?}"),
        }
        assert_eq!(source.call_count(), 1);
    }

    #[tokio::test]
    async fn test_dispatch_publisher_trust_not_applicable_format() {
        // A format with no publisher concept must have NO effect — a global
        // publisher-trust baseline cannot block/flag e.g. generic artifacts.
        let rule = typed_rule(
            "publisher_trust",
            serde_json::json!({"trusted_publishers": ["acme"]}),
        );
        for format in ["generic", "rpm", "debian", "docker"] {
            let decision = CurationService::evaluate_typed_rule(
                &rule,
                format,
                "some-artifact",
                "1.0",
                &serde_json::json!({}),
                &no_source(),
            )
            .await;
            assert_eq!(
                decision,
                CurationDecision::NotApplicable,
                "publisher_trust must be NotApplicable for {format}"
            );
        }
    }

    #[tokio::test]
    async fn test_dispatch_popularity_not_applicable_format_skips_source() {
        // Format-gate FIRST: an inapplicable format is NotApplicable and the
        // popularity source is never consulted (no wasted fetch).
        let source = no_source();
        let rule = typed_rule("popularity", serde_json::json!({"min_downloads": 1000}));
        for format in ["generic", "rpm", "helm"] {
            let decision = CurationService::evaluate_typed_rule(
                &rule,
                format,
                "some-artifact",
                "1.0",
                &serde_json::json!({}),
                &source,
            )
            .await;
            assert_eq!(
                decision,
                CurationDecision::NotApplicable,
                "popularity must be NotApplicable for {format}"
            );
        }
        assert_eq!(
            source.call_count(),
            0,
            "inapplicable formats must not consult the popularity source"
        );
    }

    #[tokio::test]
    async fn test_evaluate_typed_rules_skips_not_applicable() {
        // A global popularity rule (NotApplicable for rpm) followed by a
        // pattern block: the popularity rule must have no effect and the
        // pattern rule must still decide.
        let popularity = typed_rule("popularity", serde_json::json!({"min_downloads": 10}));
        let block = make_rule("telnet*", "*", "*", "block");
        let (decision, rule_id) = CurationService::evaluate_typed_rules(
            &[popularity, block.clone()],
            CurationDecision::Allow,
            "rpm",
            "telnet-server",
            "1.0",
            &serde_json::json!({}),
            &no_source(),
        )
        .await;
        assert_eq!(decision, CurationDecision::Block(block.reason.clone()));
        assert_eq!(rule_id, Some(block.id));
    }

    #[tokio::test]
    async fn test_evaluate_typed_rules_default_when_nothing_applies() {
        let popularity = typed_rule("popularity", serde_json::json!({}));
        let miss = make_rule("telnet*", "*", "*", "block");
        let (decision, rule_id) = CurationService::evaluate_typed_rules(
            &[popularity, miss],
            CurationDecision::Allow,
            "rpm",
            "curl",
            "8.0",
            &serde_json::json!({}),
            &no_source(),
        )
        .await;
        assert_eq!(decision, CurationDecision::Allow);
        assert!(rule_id.is_none());
    }

    #[tokio::test]
    async fn test_evaluate_typed_rules_first_decision_wins() {
        // Legacy parity: an earlier allow shadows a later block.
        let allow = make_rule("nginx", "*", "*", "allow");
        let block = make_rule("nginx", "*", "*", "block");
        let (decision, rule_id) = CurationService::evaluate_typed_rules(
            &[allow.clone(), block],
            CurationDecision::Block("default".into()),
            "rpm",
            "nginx",
            "1.0",
            &serde_json::json!({}),
            &no_source(),
        )
        .await;
        assert_eq!(decision, CurationDecision::Allow);
        assert_eq!(rule_id, Some(allow.id));
    }

    // -- proxy-path evaluation (#5159) ---------------------------------------

    /// Cyrillic `о` (U+043E) for the first `o` of the npm seed name `lodash`.
    const LODASH_HOMOGLYPH: &str = "l\u{043e}dash";

    /// A `popularity` rule that opts into the download checks (#5274).
    fn blocking_popularity_rule() -> CurationRule {
        typed_rule(
            "popularity",
            serde_json::json!({"block_typosquat": true, "download_name_checks": true}),
        )
    }

    #[test]
    fn test_proxy_rules_skip_popularity_rules_that_do_not_opt_in_5274() {
        // Upgrade safety: rules written before #5274 have no
        // `download_name_checks` key. Downloads must decide exactly as
        // before, where typed rules were never consulted.
        let pattern_block = make_rule("reqeusts", "*", "*", "block");
        for config in [
            serde_json::json!({}),
            serde_json::json!({"block_typosquat": true}),
            serde_json::json!({"block_typosquat": true, "download_name_checks": false}),
        ] {
            let popularity = typed_rule("popularity", config.clone());
            for (name, format) in [
                (LODASH_HOMOGLYPH, "npm"),
                ("preact", "npm"),
                ("reqeusts", "pypi"),
                ("c1ick", "pypi"),
            ] {
                let with_rule = vec![popularity.clone(), pattern_block.clone()];
                let without = vec![pattern_block.clone()];
                for default in ["allow", "review"] {
                    let got = CurationService::evaluate_proxy_rules(
                        &with_rule,
                        default,
                        Some(format),
                        name,
                        None,
                    );
                    let before = CurationService::evaluate_rules(
                        &without,
                        default,
                        name,
                        None,
                        None,
                        true,
                        crate::services::version_semantics::VersionSemantics::Generic,
                    );
                    assert_eq!(
                        (got.action.as_str(), got.rule_id, got.reason.as_str()),
                        (
                            before.action.as_str(),
                            before.rule_id,
                            before.reason.as_str()
                        ),
                        "{config} {name} {default}"
                    );
                }
            }
        }
    }

    #[test]
    fn test_proxy_rules_pattern_only_matches_pep503_evaluation() {
        use crate::services::version_semantics::VersionSemantics::Pep440;
        // A pattern-only rule set must decide exactly as before the typed
        // rules joined the proxy path: PEP 503 folding, optional version.
        let rules = vec![
            make_rule("Evil_Pkg", "*", "*", "block"),
            make_rule("pinned", ">= 2.0", "*", "block"),
            make_rule("*", "*", "x86_64", "block"),
        ];
        for (name, version) in [
            ("evil-pkg", None),
            ("pinned", None),
            ("pinned", Some("2.1")),
            ("pinned", Some("1.0")),
            ("anything", None),
        ] {
            let proxy =
                CurationService::evaluate_proxy_rules(&rules, "allow", Some("pypi"), name, version);
            let legacy =
                CurationService::evaluate_rules(&rules, "allow", name, version, None, true, Pep440);
            assert_eq!(proxy.action, legacy.action, "{name} {version:?}");
            assert_eq!(proxy.rule_id, legacy.rule_id, "{name} {version:?}");
            assert_eq!(proxy.reason, legacy.reason, "{name} {version:?}");
        }
    }

    #[test]
    fn test_proxy_rules_popularity_blocks_homoglyph_and_serves_seed_name() {
        let rule = blocking_popularity_rule();
        let rules = vec![rule.clone()];

        let blocked = CurationService::evaluate_proxy_rules(
            &rules,
            "allow",
            Some("npm"),
            LODASH_HOMOGLYPH,
            None,
        );
        assert_eq!(blocked.action, "block");
        assert_eq!(blocked.rule_id, Some(rule.id));
        assert!(blocked.reason.contains("'lodash'"), "{}", blocked.reason);

        let seed =
            CurationService::evaluate_proxy_rules(&rules, "allow", Some("npm"), "lodash", None);
        assert_eq!(seed.action, "allow");
        assert!(seed.rule_id.is_none(), "a clean name falls to the default");
    }

    #[test]
    fn test_proxy_rules_popularity_flag_maps_to_review() {
        let rule = typed_rule(
            "popularity",
            serde_json::json!({"download_name_checks": true}),
        );
        let eval = CurationService::evaluate_proxy_rules(
            std::slice::from_ref(&rule),
            "allow",
            Some("pypi"),
            "reqeusts",
            None,
        );
        assert_eq!(eval.action, "review");
        assert_eq!(eval.rule_id, Some(rule.id));
        assert!(eval.reason.contains("typo-squat"), "{}", eval.reason);
    }

    #[test]
    fn test_proxy_rules_first_match_across_rule_types() {
        // A higher-priority pattern allow shadows the popularity block, as
        // it would on the staging sync.
        let allow = make_rule("l*dash", "*", "*", "allow");
        let popularity = blocking_popularity_rule();
        let eval = CurationService::evaluate_proxy_rules(
            &[allow.clone(), popularity.clone()],
            "allow",
            Some("npm"),
            LODASH_HOMOGLYPH,
            None,
        );
        assert_eq!(
            (eval.action.as_str(), eval.rule_id),
            ("allow", Some(allow.id))
        );

        // A popularity rule with nothing to say does NOT shadow a
        // lower-priority pattern block: the name check never allows.
        let block = make_rule("lodash", "*", "*", "block");
        let eval = CurationService::evaluate_proxy_rules(
            &[popularity, block.clone()],
            "allow",
            Some("npm"),
            "lodash",
            None,
        );
        assert_eq!(
            (eval.action.as_str(), eval.rule_id),
            ("block", Some(block.id))
        );
    }

    #[test]
    fn test_proxy_rules_edit_distance_only_flags_under_block_typosquat() {
        // `preact` is one edit from the seed `react`; a block would refuse a
        // real package on download.
        let rule = blocking_popularity_rule();
        let eval = CurationService::evaluate_proxy_rules(
            std::slice::from_ref(&rule),
            "allow",
            Some("npm"),
            "preact",
            None,
        );
        assert_eq!(
            (eval.action.as_str(), eval.rule_id),
            ("review", Some(rule.id))
        );
    }

    #[test]
    fn test_proxy_rules_flag_does_not_shadow_a_later_block() {
        // A flag serves on downloads, so it must not end evaluation: a
        // lower-priority block still refuses.
        let popularity = blocking_popularity_rule();
        let block = make_rule("reqeusts", "*", "*", "block");
        let eval = CurationService::evaluate_proxy_rules(
            &[popularity.clone(), block.clone()],
            "allow",
            Some("pypi"),
            "reqeusts",
            None,
        );
        assert_eq!(
            (eval.action.as_str(), eval.rule_id),
            ("block", Some(block.id))
        );

        // A later allow (or the default) serves, and the flag is what the
        // caller sees, so it is logged.
        let allow = make_rule("reqeusts", "*", "*", "allow");
        for rules in [vec![popularity.clone(), allow], vec![popularity.clone()]] {
            let eval = CurationService::evaluate_proxy_rules(
                &rules,
                "review",
                Some("pypi"),
                "reqeusts",
                None,
            );
            assert_eq!(
                (eval.action.as_str(), eval.rule_id),
                ("review", Some(popularity.id))
            );
            assert!(eval.reason.contains("typo-squat"), "{}", eval.reason);
        }

        // Robustness: a block default stance would still refuse.
        let eval = CurationService::evaluate_proxy_rules(
            std::slice::from_ref(&popularity),
            "block",
            Some("pypi"),
            "reqeusts",
            None,
        );
        assert_eq!((eval.action.as_str(), eval.rule_id), ("block", None));
    }

    #[test]
    fn test_proxy_rules_skip_popularity_without_ecosystem_and_publisher_trust() {
        let rules = vec![
            blocking_popularity_rule(),
            typed_rule(
                "publisher_trust",
                serde_json::json!({"trusted_publishers": ["acme"], "action": "block"}),
            ),
        ];
        for format in [None, Some("maven"), Some("cargo")] {
            let eval = CurationService::evaluate_proxy_rules(
                &rules,
                "review",
                format,
                LODASH_HOMOGLYPH,
                None,
            );
            assert_eq!(eval.action, "review", "{format:?}: default stance");
            assert!(eval.rule_id.is_none(), "{format:?}: no rule decided");
        }
        // publisher_trust alone on an npm download: skipped, default applies.
        let eval = CurationService::evaluate_proxy_rules(
            &rules[1..],
            "allow",
            Some("npm"),
            "some-unsigned-pkg",
            None,
        );
        assert_eq!(eval.action, "allow");
        assert!(eval.rule_id.is_none());
    }

    #[tokio::test]
    async fn test_dispatch_unknown_rule_type_flags_for_review() {
        // Defense-in-depth: an unrecognized engine must never silently allow.
        let rule = typed_rule("mystery", serde_json::json!({}));
        let decision = CurationService::evaluate_typed_rule(
            &rule,
            "rpm",
            "nginx",
            "1.0",
            &serde_json::json!({}),
            &no_source(),
        )
        .await;
        match decision {
            CurationDecision::Flag(reason) => {
                assert!(
                    reason.contains("mystery"),
                    "reason names the type: {reason}"
                )
            }
            other => panic!("unknown rule_type must Flag, got {other:?}"),
        }
    }

    // -- decision/status mapping (#2947 integration) --------------------------

    #[test]
    fn test_decision_to_status_reason_mapping() {
        let id = Uuid::new_v4();
        assert_eq!(
            CurationService::decision_to_status_reason(&CurationDecision::Allow, Some(id)).0,
            "approved"
        );
        let (status, reason) = CurationService::decision_to_status_reason(
            &CurationDecision::Block("bad publisher".into()),
            Some(id),
        );
        assert_eq!(status, "blocked");
        assert_eq!(reason, "bad publisher");
        let (status, reason) = CurationService::decision_to_status_reason(
            &CurationDecision::Flag("needs review".into()),
            Some(id),
        );
        assert_eq!(status, "review");
        assert_eq!(reason, "needs review");
        // Fail-safe: a stray NotApplicable routes to review, never approval.
        assert_eq!(
            CurationService::decision_to_status_reason(&CurationDecision::NotApplicable, None).0,
            "review"
        );
    }

    #[test]
    fn test_default_decision_mapping() {
        assert_eq!(
            CurationService::default_decision("allow"),
            CurationDecision::Allow
        );
        assert!(matches!(
            CurationService::default_decision("block"),
            CurationDecision::Block(_)
        ));
        assert!(matches!(
            CurationService::default_decision("review"),
            CurationDecision::Flag(_)
        ));
    }

    #[test]
    fn test_context_metadata_injects_architecture() {
        // Column arch threads into the pattern-rule context...
        let ctx = CurationService::context_metadata(&serde_json::json!({"a": 1}), Some("x86_64"));
        assert_eq!(ctx["architecture"], "x86_64");
        assert_eq!(ctx["a"], 1);
        // ...but never overrides one the blob already carries.
        let ctx = CurationService::context_metadata(
            &serde_json::json!({"architecture": "aarch64"}),
            Some("x86_64"),
        );
        assert_eq!(ctx["architecture"], "aarch64");
        // No arch: context is the blob unchanged.
        let ctx = CurationService::context_metadata(&serde_json::json!({"a": 1}), None);
        assert_eq!(ctx, serde_json::json!({"a": 1}));
    }

    #[test]
    fn test_legacy_pattern_engine_skips_typed_rules() {
        // A typed rule's defaulted `*` pattern + block action must NOT be
        // interpreted by the legacy pattern engine (the PEP 503 proxy gate and
        // staging-sync fallback) as a block-everything glob: typed rules are
        // evaluated only by the typed dispatch.
        let mut typed = typed_rule(
            "publisher_trust",
            serde_json::json!({"trusted_publishers": ["acme"]}),
        );
        typed.action = "block".to_string();
        let eval =
            CurationService::evaluate_package_in_memory(&[typed], "allow", "anything", "1.0", None);
        assert_eq!(eval.action, "allow", "typed rule must not decide here");
        assert!(eval.rule_id.is_none());
    }

    // -- by-id not-found mapping (#2020) --------------------------------------
    //
    // get_rule / update_rule / delete_rule must surface an unknown id as
    // `AppError::NotFound` (HTTP 404), not a masked 204 (delete) or a 500 from
    // `RowNotFound` (update). These tests are DB-backed and skip silently when
    // `DATABASE_URL` is unset so offline `cargo test --lib` stays usable.
    async fn try_service() -> Option<CurationService> {
        let pool = crate::testing::try_pool_with(5).await?;
        Some(CurationService::new(pool))
    }

    // -- typed rule persistence (#2947, DB-backed) ----------------------------

    /// GHSA-mgvw-7cm5-2jcr: the proxy path of every format is decided with
    /// that format's version ordering, not PyPI's and not the generic one.
    #[tokio::test]
    async fn proxy_path_uses_the_repository_formats_version_ordering() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user, _uname) = tdh::create_user(&pool).await;
        let svc = CurationService::new(pool.clone());
        // (format, constraint, version, blocked)
        let cases = [
            // PEP 440: a pre-release sorts before its release.
            ("pypi", "< 2.0", "2.0rc1", true),
            ("pypi", "< 2.0", "2.0.dev1", true),
            ("pypi", "< 2.0", "2.0", false),
            ("pypi", "< 2.0", "2.0.post1", false),
            // SemVer, with the target written short.
            ("npm", "< 2.0", "2.0.0-rc.1", true),
            ("npm", "< 2.0.0", "2.0.0-nightly.1", true),
            ("npm", "< 2.0", "2.0.0", false),
            // GHSA-483p-hm66-v5qh: the other formats that enforce curation on
            // a download, and the formats that share their handlers.
            ("maven", "< 2.15.0", "2.15.0-rc1", true),
            ("maven", "< 2.15.0", "2.15.0", false),
            ("maven", ">= 1.0", "1.0-SNAPSHOT", false),
            ("gradle", "< 2.15.0", "2.15.0-rc1", true),
            ("nuget", "< 2.0.0", "2.0.0-beta1", true),
            ("nuget", "< 2.0.0", "2.0.0", false),
            ("chocolatey", "< 2.0.0", "2.0.0-beta1", true),
            ("powershell", "< 2.0.0", "2.0.0-beta1", true),
            ("cargo", "< 2.0.0", "2.0.0-rc.1", true),
            ("cargo", ">= 1.0", "1.0.0", true),
            ("cargo", "< 1.0", "1.0.0", false),
            ("vscode", "< 2.0.0", "2.0.0-beta.1", true),
            ("bower", "< 2.0.0", "2.0.0-rc.1", true),
            // A format without an ordering of its own keeps the generic one.
            ("docker", ">= 1.0", "1.0-preview", true),
        ];
        let mut repos: std::collections::HashMap<(&str, &str), Uuid> = Default::default();
        let mut got = Vec::new();
        for (format, constraint, version, _) in cases {
            let repo_id = match repos.get(&(format, constraint)) {
                Some(id) => *id,
                None => {
                    let (id, _key, _path) = tdh::create_repo(&pool, "remote", format).await;
                    svc.create_rule(
                        Some(id),
                        "pkg",
                        constraint,
                        "*",
                        "block",
                        10,
                        "version bound",
                        true,
                        "pattern",
                        &serde_json::json!({}),
                        user,
                    )
                    .await
                    .expect("create rule");
                    repos.insert((format, constraint), id);
                    id
                }
            };
            // The ordering comes from the repository row, whether or not the
            // caller knows the format.
            let eval = svc
                .evaluate_pep503_package(repo_id, "allow", None, "pkg", Some(version))
                .await
                .expect("evaluate");
            let with_format = svc
                .evaluate_pep503_package(repo_id, "allow", Some(format), "pkg", Some(version))
                .await
                .expect("evaluate with the format");
            assert_eq!(
                eval.action, with_format.action,
                "{format} {constraint} {version}"
            );
            got.push(eval.action == "block");
            // A request with no version skips the constrained rule.
            let unversioned = svc
                .evaluate_pep503_package(repo_id, "allow", None, "pkg", None)
                .await
                .expect("evaluate without a version");
            assert_eq!(unversioned.action, "allow", "{format} {constraint}");
        }
        for id in repos.values() {
            sqlx::query("DELETE FROM curation_rules WHERE staging_repo_id = $1")
                .bind(id)
                .execute(&pool)
                .await
                .expect("cleanup rules");
            sqlx::query("DELETE FROM repositories WHERE id = $1")
                .bind(id)
                .execute(&pool)
                .await
                .expect("cleanup repo");
        }
        for ((format, constraint, version, blocked), got) in cases.into_iter().zip(got) {
            assert_eq!(
                got,
                blocked,
                "{format}: `{constraint}` on {version} should{} block",
                if blocked { "" } else { " not" }
            );
        }
    }

    // A global publisher_trust rule round-trips rule_type + config through
    // create/list/get, derives scope='global' from the absent staging repo,
    // and shows up in the global-baseline listing.
    #[tokio::test]
    async fn test_create_typed_global_rule_round_trip_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user, _uname) = tdh::create_user(&pool).await;
        let svc = CurationService::new(pool.clone());

        let config = serde_json::json!({"min_trust": 0.9, "trusted_publishers": ["acme"]});
        let rule = svc
            .create_rule(
                None,
                "*",
                "*",
                "*",
                "block",
                50,
                "untrusted publisher (#2947 test)",
                true,
                "publisher_trust",
                &config,
                user,
            )
            .await
            .expect("create typed global rule");
        assert_eq!(rule.rule_type, "publisher_trust");
        assert_eq!(rule.config, config);
        assert_eq!(rule.scope, "global", "NULL repo must derive scope=global");
        assert!(rule.staging_repo_id.is_none());

        let fetched = svc.get_rule(rule.id).await.expect("get typed rule");
        assert_eq!(fetched.rule_type, "publisher_trust");
        assert_eq!(fetched.config, config);
        assert_eq!(fetched.scope, "global");

        let global = svc.list_global_rules().await.expect("list global rules");
        assert!(
            global.iter().any(|r| r.id == rule.id),
            "typed global rule must appear in the global-baseline listing"
        );

        // The persisted row reaches the real #2948 evaluator: an applicable
        // format with no extractable publisher fails safe (Flag), a
        // non-applicable format is NotApplicable.
        let dec = CurationService::evaluate_typed_rule(
            &fetched,
            "npm",
            "left-pad",
            "1.3.0",
            &serde_json::json!({}),
            &no_source(),
        )
        .await;
        assert!(
            matches!(dec, CurationDecision::Flag(ref r) if r.contains("publisher unknown")),
            "expected fail-safe Flag for missing publisher, got {dec:?}"
        );
        let na = CurationService::evaluate_typed_rule(
            &fetched,
            "generic",
            "blob",
            "1.0",
            &serde_json::json!({}),
            &no_source(),
        )
        .await;
        assert_eq!(na, CurationDecision::NotApplicable);

        svc.delete_rule(rule.id).await.expect("delete typed rule");
        tdh::cleanup_user(&pool, user).await;
    }

    // Migration compatibility: a rule inserted the pre-#2947 way (no
    // rule_type/config columns named) defaults to rule_type='pattern' with an
    // empty config and still evaluates exactly as before.
    #[tokio::test]
    async fn test_legacy_insert_defaults_to_pattern_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user, _uname) = tdh::create_user(&pool).await;
        let rule: CurationRule = sqlx::query_as(
            r#"INSERT INTO curation_rules
               (staging_repo_id, package_pattern, version_constraint, architecture, action, priority, reason, created_by)
               VALUES (NULL, 'telnet*', '*', '*', 'block', 100, 'legacy insert (#2947 test)', $1)
               RETURNING *"#,
        )
        .bind(user)
        .fetch_one(&pool)
        .await
        .expect("legacy-shape insert");
        assert_eq!(
            rule.rule_type, "pattern",
            "rule_type must default to pattern"
        );
        assert_eq!(rule.config, serde_json::json!({}));

        let eval = CurationService::evaluate_package_in_memory(
            &[rule.clone()],
            "allow",
            "telnet-server",
            "1.0",
            None,
        );
        assert_eq!(eval.action, "block");
        assert_eq!(eval.rule_id, Some(rule.id));

        let svc = CurationService::new(pool.clone());
        svc.delete_rule(rule.id).await.expect("delete legacy rule");
        tdh::cleanup_user(&pool, user).await;
    }

    // -- typed enforcement end-to-end (#2947 integration, DB-backed) ----------
    //
    // These exercise the WIRED feature: a persisted GLOBAL typed rule flows
    // through fetch_applicable_rules -> evaluate_typed_rules -> the real
    // #2948/#2949 evaluators, via the production `evaluate_package_typed`
    // entry point.

    /// PyPI JSON-API blob with a merged integrity-API provenance object
    /// naming the Trusted-Publisher org `NumFOCUS`. Presence-only: the
    /// envelope is not cryptographically verified (#2955).
    fn pypi_attested_metadata() -> serde_json::Value {
        serde_json::json!({
            "info": {"author": "NumPy Developers", "name": "numpy", "version": "2.0.0"},
            "provenance": {
                "attestation_bundles": [{
                    "publisher": {"kind": "GitHub", "repository": "NumFOCUS/numpy", "workflow": "wheels.yml"},
                    "attestations": [{"envelope": {}}]
                }]
            }
        })
    }

    #[tokio::test]
    async fn test_integration_global_publisher_trust_rule_end_to_end_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let _guard = tdh::curation_global_serial_lock().await;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user, _uname) = tdh::create_user(&pool).await;
        let svc = CurationService::new(pool.clone());

        let config = serde_json::json!({
            "trusted_publishers": ["NumFOCUS"],
            "match": "attestation",
            "action": "block"
        });
        let rule = svc
            .create_rule(
                None,
                "*",
                "*",
                "*",
                "block",
                1,
                "only attested trusted publishers (#2947 integ test)",
                true,
                "publisher_trust",
                &config,
                user,
            )
            .await
            .expect("create global publisher_trust rule");

        // Any staging repo sees the global baseline (staging_repo_id IS NULL).
        let probe_repo = Uuid::new_v4();

        // Non-attested package (self-asserted author only) -> Block.
        let spoofed = serde_json::json!({
            "info": {"author": "NumFOCUS", "author_email": "attacker@example.com"}
        });
        let (decision, matched) = svc
            .evaluate_package_typed(
                probe_repo,
                "allow",
                "pypi",
                "numpy-coore",
                "99.0.0",
                None,
                &spoofed,
                &no_source(),
            )
            .await
            .expect("typed evaluation");
        assert_eq!(matched, Some(rule.id), "the global rule must decide");
        assert!(
            matches!(decision, CurationDecision::Block(ref r)
                if r.contains("requires registry-verified provenance")),
            "non-attested package must be blocked, got {decision:?}"
        );

        // Attested package from the trusted publisher -> review (Flag): the
        // attestation is present but not cryptographically verified (#2955),
        // so presence must not buy trust — and must not hard-block either.
        let (decision, matched) = svc
            .evaluate_package_typed(
                probe_repo,
                "allow",
                "pypi",
                "numpy",
                "2.0.0",
                None,
                &pypi_attested_metadata(),
                &no_source(),
            )
            .await
            .expect("typed evaluation");
        assert_eq!(matched, Some(rule.id));
        assert!(
            matches!(decision, CurationDecision::Flag(ref r)
                if r.contains("not cryptographically verified")),
            "attested-but-unverified package must go to review, got {decision:?}"
        );

        // A format with no publisher concept passes through untouched.
        let (decision, matched) = svc
            .evaluate_package_typed(
                probe_repo,
                "allow",
                "raw",
                "some-blob",
                "1.0",
                None,
                &serde_json::json!({}),
                &no_source(),
            )
            .await
            .expect("typed evaluation");
        assert_eq!(matched, None, "global rule must have no effect on raw");
        assert_eq!(decision, CurationDecision::Allow);

        svc.delete_rule(rule.id).await.expect("delete rule");
        tdh::cleanup_user(&pool, user).await;
    }

    #[tokio::test]
    async fn test_integration_global_popularity_rule_end_to_end_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let _guard = tdh::curation_global_serial_lock().await;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user, _uname) = tdh::create_user(&pool).await;
        let svc = CurationService::new(pool.clone());

        let config = serde_json::json!({"min_downloads": 500, "action": "block"});
        let rule = svc
            .create_rule(
                None,
                "*",
                "*",
                "*",
                "block",
                1,
                "minimum adoption bar (#2947 integ test)",
                true,
                "popularity",
                &config,
                user,
            )
            .await
            .expect("create global popularity rule");

        let probe_repo = Uuid::new_v4();
        let source = FakePopularitySource::new()
            .with("pypi", "obscure-lib", 10)
            .with("pypi", "reqeusts", 900);

        // Below threshold with action=block -> Block.
        let (decision, matched) = svc
            .evaluate_package_typed(
                probe_repo,
                "allow",
                "pypi",
                "obscure-lib",
                "0.0.1",
                None,
                &serde_json::json!({}),
                &source,
            )
            .await
            .expect("typed evaluation");
        assert_eq!(matched, Some(rule.id));
        assert!(
            matches!(decision, CurationDecision::Block(ref r)
                if r.contains("below the configured minimum")),
            "below-threshold package must be blocked, got {decision:?}"
        );

        // Above threshold but one edit from `requests` -> advisory typo-squat
        // Flag (never a block from the lexical signal alone).
        let (decision, matched) = svc
            .evaluate_package_typed(
                probe_repo,
                "allow",
                "pypi",
                "reqeusts",
                "1.0.0",
                None,
                &serde_json::json!({}),
                &source,
            )
            .await
            .expect("typed evaluation");
        assert_eq!(matched, Some(rule.id));
        assert!(
            matches!(decision, CurationDecision::Flag(ref r)
                if r.contains("requests") && r.contains("typo-squat")),
            "typo-squat must flag and name the target, got {decision:?}"
        );

        // A format with no download-count ecosystem passes through untouched —
        // and the source is never consulted for it.
        let calls_before = source.call_count();
        let (decision, matched) = svc
            .evaluate_package_typed(
                probe_repo,
                "allow",
                "raw",
                "some-blob",
                "1.0",
                None,
                &serde_json::json!({}),
                &source,
            )
            .await
            .expect("typed evaluation");
        assert_eq!(matched, None);
        assert_eq!(decision, CurationDecision::Allow);
        assert_eq!(
            source.call_count(),
            calls_before,
            "inapplicable format must not consult the popularity source"
        );

        svc.delete_rule(rule.id).await.expect("delete rule");
        tdh::cleanup_user(&pool, user).await;
    }

    #[tokio::test]
    async fn test_integration_global_union_repo_rules_first_applicable_wins_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let _guard = tdh::curation_global_serial_lock().await;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user, _uname) = tdh::create_user(&pool).await;
        let (repo_id, _key, _dir) = tdh::create_repo(&pool, "staging", "pypi").await;
        let svc = CurationService::new(pool.clone());

        // Repo-scoped pattern allow at higher priority (lower number)...
        let repo_allow = svc
            .create_rule(
                Some(repo_id),
                "legit-*",
                "*",
                "*",
                "allow",
                1,
                "vetted internal packages (#2947 integ test)",
                true,
                "pattern",
                &serde_json::json!({}),
                user,
            )
            .await
            .expect("create repo pattern rule");
        assert_eq!(repo_allow.scope, "repository");

        // ...union-ed with a global publisher_trust block baseline.
        let global_block = svc
            .create_rule(
                None,
                "*",
                "*",
                "*",
                "block",
                2,
                "untrusted publishers blocked (#2947 integ test)",
                true,
                "publisher_trust",
                &serde_json::json!({
                    "trusted_publishers": ["NumFOCUS"],
                    "match": "attestation",
                    "action": "block"
                }),
                user,
            )
            .await
            .expect("create global publisher_trust rule");

        let untrusted_metadata = serde_json::json!({"info": {"author": "somebody"}});

        // The repo allow matches first for its pattern: first-applicable wins
        // over the later global block.
        let (decision, matched) = svc
            .evaluate_package_typed(
                repo_id,
                "review",
                "pypi",
                "legit-tool",
                "1.0.0",
                None,
                &untrusted_metadata,
                &no_source(),
            )
            .await
            .expect("typed evaluation");
        assert_eq!(matched, Some(repo_allow.id));
        assert_eq!(decision, CurationDecision::Allow);

        // Outside the repo pattern, the global baseline decides.
        let (decision, matched) = svc
            .evaluate_package_typed(
                repo_id,
                "review",
                "pypi",
                "random-pkg",
                "1.0.0",
                None,
                &untrusted_metadata,
                &no_source(),
            )
            .await
            .expect("typed evaluation");
        assert_eq!(matched, Some(global_block.id));
        assert!(
            matches!(decision, CurationDecision::Block(_)),
            "global baseline must block untrusted publishers, got {decision:?}"
        );

        // Another repository sees the global baseline but NOT this repo's rule.
        let other_repo = Uuid::new_v4();
        let (decision, matched) = svc
            .evaluate_package_typed(
                other_repo,
                "review",
                "pypi",
                "legit-tool",
                "1.0.0",
                None,
                &untrusted_metadata,
                &no_source(),
            )
            .await
            .expect("typed evaluation");
        assert_eq!(
            matched,
            Some(global_block.id),
            "repo-scoped allow must not leak to other repositories"
        );
        assert!(matches!(decision, CurationDecision::Block(_)));

        svc.delete_rule(repo_allow.id).await.expect("delete rule");
        svc.delete_rule(global_block.id).await.expect("delete rule");
        sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await
            .expect("delete repo");
        tdh::cleanup_user(&pool, user).await;
    }

    #[tokio::test]
    async fn test_get_rule_missing_id_returns_not_found() {
        let Some(svc) = try_service().await else {
            return;
        };
        let err = svc.get_rule(Uuid::new_v4()).await.unwrap_err();
        assert!(
            matches!(err, AppError::NotFound(_)),
            "expected NotFound, got {err:?}"
        );
    }

    #[tokio::test]
    async fn test_delete_rule_missing_id_returns_not_found() {
        let Some(svc) = try_service().await else {
            return;
        };
        let err = svc.delete_rule(Uuid::new_v4()).await.unwrap_err();
        assert!(
            matches!(err, AppError::NotFound(_)),
            "expected NotFound, got {err:?}"
        );
    }

    #[tokio::test]
    async fn test_update_rule_missing_id_returns_not_found() {
        let Some(svc) = try_service().await else {
            return;
        };
        let err = svc
            .update_rule(
                Uuid::new_v4(),
                "pkg-*",
                "*",
                "*",
                "block",
                100,
                "qa",
                true,
                "pattern",
                &serde_json::json!({}),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, AppError::NotFound(_)),
            "expected NotFound, got {err:?}"
        );
    }

    // -- #2955 on-demand pypi/npm ingestion + verified path (DB-backed) --------

    /// End-to-end proof that (1) an on-demand-ingested pypi package reaches the
    /// typed evaluator, (2) the attestation-verification columns round-trip, and
    /// (3) a persisted VERIFIED record makes the previously-unreachable
    /// `verified=true` Allow arm fire under `match:attestation, action:allow`.
    #[tokio::test]
    async fn test_ondemand_pypi_ingest_and_verified_path_end_to_end_db() {
        use crate::api::handlers::proxy_helpers::enqueue_curation_on_demand;
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::curation::publisher_source::VERIFICATION_MARKER;
        use crate::services::curation_sync::build_npm_curation_entry;

        let _guard = tdh::curation_global_serial_lock().await;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user, _uname) = tdh::create_user(&pool).await;
        let svc = CurationService::new(pool.clone());

        // A remote (proxy) repo and a staging repo that curates it.
        let (remote_id, _rk, _rp) = tdh::create_repo(&pool, "remote", "pypi").await;
        let (staging_id, _sk, _sp) = tdh::create_repo(&pool, "staging", "pypi").await;
        sqlx::query(
            "UPDATE repositories SET curation_enabled = true, curation_source_repo_id = $2, curation_default_action = 'allow' WHERE id = $1",
        )
        .bind(staging_id)
        .bind(remote_id)
        .execute(&pool)
        .await
        .expect("wire staging->remote curation");

        // Global publisher_trust rule: allow only the verified, trusted org.
        let config = serde_json::json!({
            "trusted_publishers": ["sigstore"],
            "match": "attestation",
            "action": "allow"
        });
        let rule = svc
            .create_rule(
                None,
                "*",
                "*",
                "*",
                "allow",
                1,
                "#2955 integ",
                true,
                "publisher_trust",
                &config,
                user,
            )
            .await
            .expect("create rule");

        // On-demand ingest via the proxy seam helper (reverse-lookup + upsert).
        let npm_like_pypi = serde_json::json!({
            "name": "sigstore", "version": "4.5.0",
            "_ak_dist": {"filename": "sigstore-4.5.0-py3-none-any.whl"},
            "provenance": {"attestation_bundles": [{"publisher": {"repository": "sigstore/sigstore-python"}}]}
        });
        // Reuse the npm builder only to get a well-formed entry object shape;
        // then coerce format to pypi with our own metadata.
        let mut entry =
            build_npm_curation_entry("sigstore", "4.5.0", &serde_json::json!({"dist": {}}))
                .expect("entry shell");
        entry.format = "pypi".to_string();
        entry.metadata = npm_like_pypi;
        enqueue_curation_on_demand(&pool, remote_id, "remote", entry).await;

        // The scheduler would find exactly this pending row.
        let pending = svc
            .list_pending_packages_by_format(staging_id, "pypi", 100)
            .await
            .expect("list pending");
        let pkg = pending
            .iter()
            .find(|p| p.package_name == "sigstore")
            .expect("ingested pypi row is pending")
            .clone();
        assert_eq!(pkg.status, "pending");

        // Before verification: attested-but-unverified -> review (fail-safe).
        let (decision, _rid) = svc
            .evaluate_package_typed(
                staging_id,
                "allow",
                "pypi",
                "sigstore",
                "4.5.0",
                None,
                &pkg.metadata,
                &no_source(),
            )
            .await
            .expect("pre-verify eval");
        assert!(
            matches!(decision, CurationDecision::Flag(_)),
            "pre-verify must Flag, got {decision:?}"
        );

        // Persist a VERIFIED record (as the scheduler does after the verifier).
        svc.record_attestation(
            pkg.id,
            "verified",
            Some("https://github.com/sigstore/sigstore-python/.github/workflows/release.yml@refs/tags/v4.5.0"),
            Some("https://token.actions.githubusercontent.com"),
            Some("sigstore"),
            None,
        )
        .await
        .expect("record attestation");

        // Inject the marker exactly as the scheduler eval loop does, then eval.
        let mut eval_md = pkg.metadata.clone();
        eval_md.as_object_mut().unwrap().insert(
            VERIFICATION_MARKER.to_string(),
            serde_json::json!({"state": "verified", "owner": "sigstore"}),
        );
        let (decision, matched) = svc
            .evaluate_package_typed(
                staging_id,
                "allow",
                "pypi",
                "sigstore",
                "4.5.0",
                None,
                &eval_md,
                &no_source(),
            )
            .await
            .expect("post-verify eval");
        assert_eq!(matched, Some(rule.id));
        assert_eq!(
            decision,
            CurationDecision::Allow,
            "a VERIFIED trusted publisher must finally be Allowed (#2955)"
        );

        // Columns round-trip.
        let row = svc.get_package(pkg.id).await.expect("get pkg");
        let db_state: String =
            sqlx::query_scalar("SELECT attestation_state FROM curation_packages WHERE id = $1")
                .bind(row.id)
                .fetch_one(&pool)
                .await
                .expect("read attestation_state");
        assert_eq!(db_state, "verified");
        let db_owner: Option<String> =
            sqlx::query_scalar("SELECT attestation_owner FROM curation_packages WHERE id = $1")
                .bind(row.id)
                .fetch_one(&pool)
                .await
                .expect("read attestation_owner");
        assert_eq!(db_owner.as_deref(), Some("sigstore"));

        // Cleanup.
        svc.delete_rule(rule.id).await.ok();
        sqlx::query("DELETE FROM curation_packages WHERE staging_repo_id = $1")
            .bind(staging_id)
            .execute(&pool)
            .await
            .ok();
        tdh::cleanup(&pool, staging_id, user).await;
        sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(remote_id)
            .execute(&pool)
            .await
            .ok();
    }

    /// Wire one staging repo to curate `remote` with a given default action —
    /// the two-line setup every on-demand curation DB test needs.
    async fn wire_curation(
        pool: &sqlx::PgPool,
        staging_id: Uuid,
        remote_id: Uuid,
        default_action: &str,
    ) {
        sqlx::query(
            "UPDATE repositories SET curation_enabled = true, curation_source_repo_id = $2, curation_default_action = $3 WHERE id = $1",
        )
        .bind(staging_id)
        .bind(remote_id)
        .bind(default_action)
        .execute(pool)
        .await
        .expect("wire staging->remote curation");
    }

    /// A pypi catalog entry shaped like the one the proxy seam builds from a
    /// served distribution download.
    fn ondemand_pypi_entry(
        name: &str,
        version: &str,
        metadata: serde_json::Value,
    ) -> crate::services::curation_sync::CurationPackageEntry {
        crate::services::curation_sync::CurationPackageEntry {
            format: "pypi".to_string(),
            package_name: name.to_string(),
            version: version.to_string(),
            release: None,
            architecture: None,
            checksum_sha256: None,
            upstream_path: format!("{name}-{version}-py3-none-any.whl"),
            metadata,
            primary_metadata: None,
        }
    }

    /// #3230: a verification must survive the tick that computed it.
    ///
    /// Before this, the attestation columns were write-only — nothing carried
    /// them onto `CurationPackage`, so the marker existed only in the scheduler
    /// tick's memory. A bulk re-evaluate therefore re-ran the publisher-trust
    /// rule with no marker, hit the fail-safe Flag, and silently returned an
    /// `approved` package to `review`. This drives the real re-evaluation path
    /// against a persisted `verified` record and asserts it stays approved.
    #[tokio::test]
    async fn test_persisted_attestation_survives_re_evaluation_db() {
        use crate::api::handlers::proxy_helpers::enqueue_curation_on_demand;
        use crate::api::handlers::test_db_helpers as tdh;

        let _guard = tdh::curation_global_serial_lock().await;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user, _uname) = tdh::create_user(&pool).await;
        let svc = CurationService::new(pool.clone());
        let (remote_id, _rk, _rp) = tdh::create_repo(&pool, "remote", "pypi").await;
        let (staging_id, _sk, _sp) = tdh::create_repo(&pool, "staging", "pypi").await;
        wire_curation(&pool, staging_id, remote_id, "review").await;

        let config = serde_json::json!({
            "trusted_publishers": ["sigstore"],
            "match": "attestation",
            "action": "allow"
        });
        let rule = svc
            .create_rule(
                None,
                "*",
                "*",
                "*",
                "allow",
                1,
                "#3230 regression",
                true,
                "publisher_trust",
                &config,
                user,
            )
            .await
            .expect("create rule");

        let entry = ondemand_pypi_entry(
            "sigstore",
            "4.5.0",
            serde_json::json!({
                "name": "sigstore", "version": "4.5.0",
                "_ak_dist": {"filename": "sigstore-4.5.0-py3-none-any.whl"},
                "provenance": {"attestation_bundles": [
                    {"publisher": {"repository": "sigstore/sigstore-python"}}
                ]}
            }),
        );
        enqueue_curation_on_demand(&pool, remote_id, "remote", entry).await;

        let pkg = svc
            .list_pending_packages_by_format(staging_id, "pypi", 100)
            .await
            .expect("list pending")
            .into_iter()
            .find(|p| p.package_name == "sigstore")
            .expect("ingested pypi row is pending");

        // NEGATIVE CONTROL: with no verification on record, re-evaluation must
        // land on the fail-safe review path. Without this, the positive
        // assertion below could be satisfied by a rule that approves anything.
        svc.re_evaluate_pending(staging_id, "review")
            .await
            .expect("re-evaluate (unverified)");
        let row = svc.get_package(pkg.id).await.expect("get pkg");
        assert_eq!(
            row.status, "review",
            "an unverified attested package must Flag"
        );
        assert_eq!(row.attestation_state, "unverified");

        // The scheduler verifies and persists. Reset to pending as an operator
        // (or a re-sync) would, so re-evaluation actually reconsiders the row.
        svc.record_attestation(
            pkg.id,
            "verified",
            Some("https://github.com/sigstore/sigstore-python/.github/workflows/release.yml@refs/tags/v4.5.0"),
            Some("https://token.actions.githubusercontent.com"),
            Some("sigstore"),
            None,
        )
        .await
        .expect("record attestation");
        sqlx::query("UPDATE curation_packages SET status = 'pending' WHERE id = $1")
            .bind(pkg.id)
            .execute(&pool)
            .await
            .expect("reset to pending");

        svc.re_evaluate_pending(staging_id, "review")
            .await
            .expect("re-evaluate (verified)");
        let row = svc.get_package(pkg.id).await.expect("get pkg");
        assert_eq!(
            row.status, "approved",
            "the persisted verification must survive re-evaluation (#3230), got reason: {:?}",
            row.evaluation_reason
        );
        // The record is readable off the row now, which is also the admin read
        // surface the issue asks for.
        assert_eq!(row.attestation_state, "verified");
        assert_eq!(row.attestation_owner.as_deref(), Some("sigstore"));
        assert!(row.attestation_verified_at.is_some());

        svc.delete_rule(rule.id).await.ok();
        sqlx::query("DELETE FROM curation_packages WHERE staging_repo_id = $1")
            .bind(staging_id)
            .execute(&pool)
            .await
            .ok();
        tdh::cleanup(&pool, staging_id, user).await;
        sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(remote_id)
            .execute(&pool)
            .await
            .ok();
    }

    /// #4049: a curation policy can gate on conda publisher identity, with the
    /// same verified/unverified semantics as PyPI/npm. Drives the real
    /// re-evaluation path against a conda row: the persisted CEP-27
    /// verification record (migration 195 columns) is rehydrated into the
    /// trusted marker, and the cert-bound owner satisfies
    /// `publisher_trust match:attestation` — while the self-asserted
    /// about.json maintainer on a row with no verification does NOT.
    #[tokio::test]
    async fn test_conda_publisher_trust_gate_db() {
        use crate::api::handlers::test_db_helpers as tdh;

        let _guard = tdh::curation_global_serial_lock().await;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user, _uname) = tdh::create_user(&pool).await;
        let svc = CurationService::new(pool.clone());
        let (remote_id, _rk, _rp) = tdh::create_repo(&pool, "remote", "conda").await;
        let (staging_id, _sk, _sp) = tdh::create_repo(&pool, "staging", "conda").await;

        let config = serde_json::json!({
            "trusted_publishers": ["conda-forge"],
            "match": "attestation",
            "action": "allow"
        });
        let rule = svc
            .create_rule(
                None,
                "*",
                "*",
                "*",
                "allow",
                1,
                "#4049 conda publisher trust",
                true,
                "publisher_trust",
                &config,
                user,
            )
            .await
            .expect("create rule");

        // A conda catalog row carrying only self-asserted about.json metadata.
        let metadata = serde_json::json!({
            "name": "numpy",
            "version": "1.26.4",
            "subdir": "linux-64",
            "about": {"maintainer": "conda-forge", "license": "BSD-3-Clause"}
        });
        let pkg = svc
            .upsert_package(
                staging_id,
                remote_id,
                "conda",
                "numpy",
                "1.26.4",
                None,
                Some("linux-64"),
                None,
                "linux-64/numpy-1.26.4-py312_0.conda",
                &metadata,
                None,
            )
            .await
            .expect("upsert conda row");
        assert_eq!(pkg.status, "pending");
        assert_eq!(pkg.attestation_state, "unverified");

        // NEGATIVE CONTROL: the about.json maintainer names a trusted
        // publisher, but it is metadata-only — under match:attestation the row
        // must go to review, never be approved. Without this, the positive
        // assertion below could be satisfied by a gate that approves anything
        // conda-shaped.
        svc.re_evaluate_pending(staging_id, "review")
            .await
            .expect("re-evaluate (metadata-only)");
        let row = svc.get_package(pkg.id).await.expect("get pkg");
        assert_eq!(
            row.status, "review",
            "a metadata-only conda identity must never satisfy a verified-publisher gate, got: {row:?}"
        );

        // The verifier (CEP-27, #4048) persists the cert-bound record, exactly
        // as the scheduler does for PyPI after `verify_*` returns verified.
        svc.record_attestation(
            pkg.id,
            "verified",
            Some("https://github.com/conda-forge/numpy-feedstock/.github/workflows/release.yml@refs/heads/main"),
            Some("https://token.actions.githubusercontent.com"),
            Some("conda-forge"),
            None,
        )
        .await
        .expect("record attestation");
        sqlx::query("UPDATE curation_packages SET status = 'pending' WHERE id = $1")
            .bind(pkg.id)
            .execute(&pool)
            .await
            .expect("reset to pending");

        svc.re_evaluate_pending(staging_id, "review")
            .await
            .expect("re-evaluate (verified)");
        let row = svc.get_package(pkg.id).await.expect("get pkg");
        assert_eq!(
            row.status, "approved",
            "a CEP-27-verified trusted publisher must satisfy the gate (#4049), got reason: {:?}",
            row.evaluation_reason
        );
        assert_eq!(row.attestation_state, "verified");
        assert_eq!(row.attestation_owner.as_deref(), Some("conda-forge"));

        svc.delete_rule(rule.id).await.ok();
        sqlx::query("DELETE FROM curation_packages WHERE staging_repo_id = $1")
            .bind(staging_id)
            .execute(&pool)
            .await
            .ok();
        tdh::cleanup(&pool, staging_id, user).await;
        sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(remote_id)
            .execute(&pool)
            .await
            .ok();
    }

    /// #4251: a publisher-trust rule on a `conda_native` staging repository
    /// gates exactly like one on `conda`. Before the fix the evaluator
    /// returned NotApplicable for `conda_native`, so both rows below fell
    /// through to the `review` default: the rule saved, looked active, and
    /// checked nothing. Each assertion therefore expects a status the default
    /// cannot produce — `blocked` for the untrusted publisher, `approved` for
    /// the CEP-27-verified trusted one.
    #[tokio::test]
    async fn test_conda_native_publisher_trust_gate_db() {
        use crate::api::handlers::test_db_helpers as tdh;

        let _guard = tdh::curation_global_serial_lock().await;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user, _uname) = tdh::create_user(&pool).await;
        let svc = CurationService::new(pool.clone());
        let (remote_id, _rk, _rp) = tdh::create_repo(&pool, "remote", "conda_native").await;
        let (staging_id, _sk, _sp) = tdh::create_repo(&pool, "staging", "conda_native").await;

        let config = serde_json::json!({
            "trusted_publishers": ["conda-forge"],
            "match": "attestation",
            "action": "block"
        });
        let rule = svc
            .create_rule(
                None,
                "*",
                "*",
                "*",
                "block",
                1,
                "#4251 conda_native publisher trust",
                true,
                "publisher_trust",
                &config,
                user,
            )
            .await
            .expect("create rule");

        let upsert = |name: &'static str, maintainer: &'static str| {
            let svc = &svc;
            async move {
                let metadata = serde_json::json!({
                    "name": name,
                    "version": "1.0.0",
                    "subdir": "linux-64",
                    "about": {"maintainer": maintainer, "license": "BSD-3-Clause"}
                });
                svc.upsert_package(
                    staging_id,
                    remote_id,
                    "conda_native",
                    name,
                    "1.0.0",
                    None,
                    Some("linux-64"),
                    None,
                    &format!("linux-64/{name}-1.0.0-0.conda"),
                    &metadata,
                    None,
                )
                .await
                .expect("upsert conda_native row")
            }
        };

        // An untrusted publisher: no verified attestation, and an about.json
        // maintainer that is not on the list.
        let untrusted = upsert("untrusted-pkg", "some-rando-org").await;
        // A trusted publisher, whose CEP-27 verification the verifier persisted.
        let trusted = upsert("numpy", "conda-forge").await;
        svc.record_attestation(
            trusted.id,
            "verified",
            Some("https://github.com/conda-forge/numpy-feedstock/.github/workflows/release.yml@refs/heads/main"),
            Some("https://token.actions.githubusercontent.com"),
            Some("conda-forge"),
            None,
        )
        .await
        .expect("record attestation");

        svc.re_evaluate_pending(staging_id, "review")
            .await
            .expect("re-evaluate");

        let row = svc.get_package(untrusted.id).await.expect("get untrusted");
        assert_eq!(
            row.status, "blocked",
            "an untrusted publisher on a conda_native repo must be blocked, got: {row:?}"
        );
        assert_eq!(row.rule_id, Some(rule.id));

        let row = svc.get_package(trusted.id).await.expect("get trusted");
        assert_eq!(
            row.status, "approved",
            "a CEP-27-verified trusted publisher on a conda_native repo must be allowed, got reason: {:?}",
            row.evaluation_reason
        );
        assert_eq!(row.rule_id, Some(rule.id));
        assert_eq!(row.attestation_owner.as_deref(), Some("conda-forge"));

        svc.delete_rule(rule.id).await.ok();
        sqlx::query("DELETE FROM curation_packages WHERE staging_repo_id = $1")
            .bind(staging_id)
            .execute(&pool)
            .await
            .ok();
        tdh::cleanup(&pool, staging_id, user).await;
        sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(remote_id)
            .execute(&pool)
            .await
            .ok();
    }

    /// #3233 positive control: a served download enqueues exactly ONE pending
    /// row per curating staging repo, and a repeat download does not add a
    /// second. Without this, an "assert no row" test is satisfied by the seam
    /// never running at all.
    #[tokio::test]
    async fn test_ondemand_enqueue_writes_one_row_per_staging_repo_db() {
        use crate::api::handlers::proxy_helpers::enqueue_curation_on_demand;
        use crate::api::handlers::test_db_helpers as tdh;

        let _guard = tdh::curation_global_serial_lock().await;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user, _uname) = tdh::create_user(&pool).await;
        let (remote_id, _rk, _rp) = tdh::create_repo(&pool, "remote", "pypi").await;
        let (staging_a, _ak, _ap) = tdh::create_repo(&pool, "staging", "pypi").await;
        let (staging_b, _bk, _bp) = tdh::create_repo(&pool, "staging", "pypi").await;
        for staging in [staging_a, staging_b] {
            wire_curation(&pool, staging, remote_id, "review").await;
        }

        let entry = || {
            ondemand_pypi_entry(
                "seam-pkg",
                "1.0.0",
                serde_json::json!({"name": "seam-pkg", "version": "1.0.0"}),
            )
        };

        // Two served downloads of the same distribution.
        enqueue_curation_on_demand(&pool, remote_id, "remote", entry()).await;
        enqueue_curation_on_demand(&pool, remote_id, "remote", entry()).await;

        for staging in [staging_a, staging_b] {
            let n: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM curation_packages WHERE staging_repo_id = $1 AND package_name = 'seam-pkg' AND status = 'pending'",
            )
            .bind(staging)
            .fetch_one(&pool)
            .await
            .expect("count rows");
            assert_eq!(n, 1, "exactly one pending row per curating staging repo");
        }

        // A proxy type that is not a pull-through never ingests, and neither
        // does a proxy no staging repo curates.
        enqueue_curation_on_demand(&pool, remote_id, "local", entry()).await;
        let (other_remote, _ok, _op) = tdh::create_repo(&pool, "remote", "pypi").await;
        enqueue_curation_on_demand(&pool, other_remote, "remote", entry()).await;
        let total: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM curation_packages WHERE package_name = 'seam-pkg'",
        )
        .fetch_one(&pool)
        .await
        .expect("count rows");
        assert_eq!(total, 2, "no extra rows from the non-ingesting calls");

        sqlx::query("DELETE FROM curation_packages WHERE package_name = 'seam-pkg'")
            .execute(&pool)
            .await
            .ok();
        tdh::cleanup(&pool, staging_a, user).await;
        for id in [staging_b, remote_id, other_remote] {
            sqlx::query("DELETE FROM repositories WHERE id = $1")
                .bind(id)
                .execute(&pool)
                .await
                .ok();
        }
    }

    /// A registry document must not be able to assert its own attestation
    /// verification. `upsert_package` is the single production write path for
    /// `curation_packages.metadata`, so it is where the marker is stripped;
    /// without that, a hostile upstream blob carrying
    /// `_ak_attestation_verification` is persisted verbatim and
    /// `extract_publisher` hands back `verified = true` for an attacker-chosen
    /// owner on the very next evaluation.
    #[tokio::test]
    async fn test_upsert_package_strips_self_asserted_verification_marker_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::curation::publisher_source::{extract_publisher, VERIFICATION_MARKER};

        let _guard = tdh::curation_global_serial_lock().await;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user, _uname) = tdh::create_user(&pool).await;
        let svc = CurationService::new(pool.clone());
        let (remote_id, _rk, _rp) = tdh::create_repo(&pool, "remote", "pypi").await;
        let (staging_id, _sk, _sp) = tdh::create_repo(&pool, "staging", "pypi").await;

        // The blob an upstream would have to serve to forge trust — plus a real,
        // benign field so the row is still a valid publisher record afterwards.
        let hostile = serde_json::json!({
            "info": {"author": "NumFOCUS"},
            VERIFICATION_MARKER: {
                "state": "verified",
                "owner": "Microsoft",
                "issuer": "https://token.actions.githubusercontent.com"
            }
        });
        // Positive control: the blob really would be trusted if it survived.
        let forged = extract_publisher("pypi", &hostile).expect("blob extracts");
        assert!(
            forged.verified && forged.name == "Microsoft",
            "control: an unstripped marker must be trusted, else this proves nothing: {forged:?}"
        );

        let row = svc
            .upsert_package(
                staging_id,
                remote_id,
                "pypi",
                "forgery-probe",
                "1.0.0",
                None,
                None,
                None,
                "forgery_probe-1.0.0-py3-none-any.whl",
                &hostile,
                None,
            )
            .await
            .expect("upsert");

        assert!(
            row.metadata.get(VERIFICATION_MARKER).is_none(),
            "the persisted row must not carry a self-asserted marker: {}",
            row.metadata
        );
        // Re-read from the database, not just the RETURNING value.
        let stored: serde_json::Value =
            sqlx::query_scalar("SELECT metadata FROM curation_packages WHERE id = $1")
                .bind(row.id)
                .fetch_one(&pool)
                .await
                .expect("read metadata");
        assert!(stored.get(VERIFICATION_MARKER).is_none(), "{stored}");

        // The rest of the blob is untouched, and the publisher falls back to the
        // unverified self-asserted identity — today's fail-safe behaviour.
        let id = extract_publisher("pypi", &stored).expect("publisher still extracts");
        assert!(!id.verified, "{id:?}");
        assert_eq!(id.name, "NumFOCUS");

        sqlx::query("DELETE FROM curation_packages WHERE staging_repo_id = $1")
            .bind(staging_id)
            .execute(&pool)
            .await
            .ok();
        tdh::cleanup(&pool, staging_id, user).await;
        sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(remote_id)
            .execute(&pool)
            .await
            .ok();
    }

    /// npm is ingested but recorded unsupported — it must never flip to verified.
    #[tokio::test]
    async fn test_ondemand_npm_records_unsupported_db() {
        use crate::api::handlers::test_db_helpers as tdh;

        let _guard = tdh::curation_global_serial_lock().await;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user, _uname) = tdh::create_user(&pool).await;
        let svc = CurationService::new(pool.clone());
        let (remote_id, _rk, _rp) = tdh::create_repo(&pool, "remote", "npm").await;
        let (staging_id, _sk, _sp) = tdh::create_repo(&pool, "staging", "npm").await;
        sqlx::query("UPDATE repositories SET curation_enabled = true, curation_source_repo_id = $2 WHERE id = $1")
            .bind(staging_id)
            .bind(remote_id)
            .execute(&pool)
            .await
            .expect("wire");

        let entry = crate::services::curation_sync::build_npm_curation_entry(
            "left-pad",
            "1.3.0",
            &serde_json::json!({"_npmUser": {"name": "someone"}, "dist": {"integrity": "sha512-x"}}),
        )
        .expect("npm entry");
        crate::api::handlers::proxy_helpers::enqueue_curation_on_demand(
            &pool, remote_id, "remote", entry,
        )
        .await;

        let pending = svc
            .list_pending_packages_by_format(staging_id, "npm", 100)
            .await
            .expect("list pending npm");
        let pkg = pending
            .into_iter()
            .find(|p| p.package_name == "left-pad")
            .expect("npm row");

        let verdict = crate::services::curation::attestation_verify::verify_npm_unsupported();
        assert!(!verdict.is_verified());
        svc.record_attestation(
            pkg.id,
            verdict.state.as_str(),
            None,
            None,
            None,
            verdict.error.as_deref(),
        )
        .await
        .expect("record npm");
        let db_state: String =
            sqlx::query_scalar("SELECT attestation_state FROM curation_packages WHERE id = $1")
                .bind(pkg.id)
                .fetch_one(&pool)
                .await
                .expect("read state");
        assert_eq!(
            db_state, "failed",
            "npm records failed/unsupported, never verified"
        );

        sqlx::query("DELETE FROM curation_packages WHERE staging_repo_id = $1")
            .bind(staging_id)
            .execute(&pool)
            .await
            .ok();
        tdh::cleanup(&pool, staging_id, user).await;
        sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(remote_id)
            .execute(&pool)
            .await
            .ok();
    }
}
