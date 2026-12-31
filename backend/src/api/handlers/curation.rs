//! Curation API handler: manage curation rules and package approvals.

use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    routing::{get, post},
    Extension, Json, Router,
};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, OpenApi, ToSchema};
use uuid::Uuid;

use crate::api::handlers::repositories::{require_repo_id_config_visible, require_repo_id_visible};
use crate::api::middleware::auth::AuthExtension;
use crate::api::SharedState;
use crate::error::AppError;
use crate::services::audit_service::{AuditAction, AuditEntry, AuditService, ResourceType};
use crate::services::curation_service::CurationService;
use crate::services::repository_service::RepositoryService;
use crate::services::signing_service::SigningService;

#[derive(OpenApi)]
#[openapi(
    paths(
        list_rules,
        create_rule,
        get_rule,
        update_rule,
        delete_rule,
        list_packages,
        get_package,
        approve_package,
        block_package,
        bulk_approve,
        bulk_block,
        re_evaluate,
        trigger_sync,
        search_packages,
        create_version,
        publish_version,
        stats,
    ),
    components(schemas(
        CreateRuleRequest,
        UpdateRuleRequest,
        RuleResponse,
        CurationPackageResponse,
        BulkStatusRequest,
        PackageListQuery,
        PackageSearchQuery,
        SyncTriggerResponse,
        VersionResponse,
        ReEvaluateRequest,
        StatsResponse,
        StatusCount,
        StatsQuery,
    ))
)]
pub struct CurationApiDoc;

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

pub fn router() -> Router<SharedState> {
    Router::new()
        // Rules
        .route("/rules", get(list_rules).post(create_rule))
        .route(
            "/rules/:id",
            get(get_rule).put(update_rule).delete(delete_rule),
        )
        // Packages
        .route("/packages", get(list_packages))
        .route("/packages/:id", get(get_package))
        .route("/packages/:id/approve", post(approve_package))
        .route("/packages/:id/block", post(block_package))
        .route("/packages/bulk-approve", post(bulk_approve))
        .route("/packages/bulk-block", post(bulk_block))
        .route("/packages/re-evaluate", post(re_evaluate))
        // Per-repo manual sync trigger (#2357 WI-5) + package search (WI-6)
        .route("/repos/:repo_key/sync", post(trigger_sync))
        .route("/repos/:repo_key/packages/search", get(search_packages))
        // Curated snapshot versions + signed immutable @N publication (#2358)
        .route("/repos/:repo_key/versions", post(create_version))
        .route(
            "/repos/:repo_key/versions/:n/publish",
            post(publish_version),
        )
        // Stats
        .route("/stats", get(stats))
}

// ---------------------------------------------------------------------------
// DTOs
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, ToSchema)]
#[schema(as = CurationCreateRuleRequest)]
pub struct CreateRuleRequest {
    /// Omit (with `scope: "global"` or no `scope`) to create an instance-wide
    /// baseline rule; set to attach the rule to one staging repository.
    pub staging_repo_id: Option<Uuid>,
    /// Only meaningful for `rule_type = "pattern"`; defaults to `*` so typed
    /// rules (`publisher_trust`, `popularity`) can omit it.
    #[serde(default = "default_wildcard")]
    pub package_pattern: String,
    #[serde(default = "default_wildcard")]
    pub version_constraint: String,
    #[serde(default = "default_wildcard")]
    pub architecture: String,
    pub action: String,
    #[serde(default = "default_priority")]
    pub priority: i32,
    pub reason: String,
    /// `false` stores the rule without applying it until it is enabled.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Evaluation engine: `pattern` (default), `publisher_trust`, `popularity`.
    #[serde(default = "default_rule_type")]
    pub rule_type: String,
    /// Engine-specific parameters (JSON object). `{}` for `pattern` rules.
    ///
    /// `popularity` keys used on Remote and Virtual downloads (#5274, #5840):
    /// `download_name_checks` (bool, default `false`) opts the rule into the
    /// download-path name checks; `block_typosquat` (bool) refuses a
    /// lookalike of a popular name; `ascii_lookalikes` (`"block"` or `"flag"`,
    /// default `"flag"`; any other value is a 400) decides an all-ASCII
    /// lookalike such as `paypa1` under `block_typosquat`. A lookalike with a
    /// non-ASCII character is refused either way. On update, a config that
    /// leaves out `ascii_lookalikes` keeps the rule's stored value.
    #[serde(default = "default_config")]
    #[schema(value_type = Object, example = json!({
        "download_name_checks": true,
        "block_typosquat": true,
        "ascii_lookalikes": "block",
        "popular_packages": ["paypal", "click"]
    }))]
    pub config: serde_json::Value,
    /// `repository` (default when `staging_repo_id` is set) or `global`.
    /// When present it must be consistent with `staging_repo_id`: `global`
    /// forbids a repo id, `repository` requires one.
    #[serde(default)]
    pub scope: Option<String>,
}

fn default_wildcard() -> String {
    "*".to_string()
}

fn default_priority() -> i32 {
    100
}

fn default_rule_type() -> String {
    "pattern".to_string()
}

fn default_config() -> serde_json::Value {
    serde_json::json!({})
}

#[derive(Debug, Deserialize, ToSchema)]
#[schema(as = CurationUpdateRuleRequest)]
pub struct UpdateRuleRequest {
    pub package_pattern: String,
    #[serde(default = "default_wildcard")]
    pub version_constraint: String,
    #[serde(default = "default_wildcard")]
    pub architecture: String,
    pub action: String,
    #[serde(default = "default_priority")]
    pub priority: i32,
    pub reason: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Evaluation engine: `pattern` (default), `publisher_trust`, `popularity`.
    #[serde(default = "default_rule_type")]
    pub rule_type: String,
    /// Engine-specific parameters (JSON object). `{}` for `pattern` rules.
    ///
    /// `popularity` keys used on Remote and Virtual downloads (#5274, #5840):
    /// `download_name_checks` (bool, default `false`) opts the rule into the
    /// download-path name checks; `block_typosquat` (bool) refuses a
    /// lookalike of a popular name; `ascii_lookalikes` (`"block"` or `"flag"`,
    /// default `"flag"`; any other value is a 400) decides an all-ASCII
    /// lookalike such as `paypa1` under `block_typosquat`. A lookalike with a
    /// non-ASCII character is refused either way. On update, a config that
    /// leaves out `ascii_lookalikes` keeps the rule's stored value.
    #[serde(default = "default_config")]
    #[schema(value_type = Object, example = json!({
        "download_name_checks": true,
        "block_typosquat": true,
        "ascii_lookalikes": "block",
        "popular_packages": ["paypal", "click"]
    }))]
    pub config: serde_json::Value,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Serialize, ToSchema)]
pub struct RuleResponse {
    pub id: Uuid,
    pub staging_repo_id: Option<Uuid>,
    pub package_pattern: String,
    pub version_constraint: String,
    pub architecture: String,
    pub action: String,
    pub priority: i32,
    pub reason: String,
    pub enabled: bool,
    pub rule_type: String,
    #[schema(value_type = Object)]
    pub config: serde_json::Value,
    pub scope: String,
    pub created_by: Option<Uuid>,
    pub created_at: String,
    pub updated_at: String,
    /// Notes about the rule as written that do not stop it from being saved.
    /// Only create and update return them, and the field is omitted when
    /// empty. Today the only warning is that part of a typed rule does
    /// nothing on Remote and Virtual downloads (#5159): a `publisher_trust`
    /// rule, a `popularity` rule without `download_name_checks: true`, or
    /// the `min_downloads` threshold of a `popularity` rule, when the rule
    /// is global or attached to a Remote or Virtual repository.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// Copy the stored `ascii_lookalikes` into an updated `popularity` config
/// that leaves the key out (#5840). An explicit value in the update wins.
fn keep_ascii_lookalikes(new: &mut serde_json::Value, stored: &serde_json::Value) {
    use crate::services::curation::popularity::ASCII_LOOKALIKES_KEY;
    let Some(stored_value) = stored.get(ASCII_LOOKALIKES_KEY) else {
        return;
    };
    if let Some(obj) = new.as_object_mut() {
        obj.entry(ASCII_LOOKALIKES_KEY)
            .or_insert_with(|| stored_value.clone());
    }
}

/// Where a curation rule applies, as far as the proxy-download warning is
/// concerned (#5159).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RuleReach {
    /// `scope = 'global'`: the staging sync AND every curated Remote/Virtual.
    Global,
    /// Attached to a Remote or Virtual repository: downloads only.
    ProxyRepo,
    /// Attached to any other repository (a staging repository's sync).
    OtherRepo,
}

/// The part of a typed rule that Remote and Virtual downloads never
/// evaluate, or `None` when the whole rule runs there (#5159).
///
/// The proxy path runs `pattern` rules and the name checks of `popularity`
/// rules that opt in with `download_name_checks: true` (#5274). A
/// `popularity` rule without that key is not evaluated on downloads at all.
/// A `publisher_trust` rule needs the registry metadata (and for
/// attestations a Rekor round-trip), and the `min_downloads` threshold
/// needs a download-count lookup, so both run only in the staging sync.
/// `min_downloads` is read the way the evaluator reads it: anything but a
/// positive integer leaves the threshold off.
fn proxy_inert_part(rule_type: &str, config: &serde_json::Value) -> Option<&'static str> {
    match rule_type {
        "publisher_trust" => {
            Some("publisher_trust rules are not evaluated on Remote or Virtual downloads")
        }
        "popularity" if !crate::services::curation::popularity::checks_downloads(config) => Some(
            "a popularity rule runs its name checks on Remote or Virtual downloads only with \
                 \"download_name_checks\": true; without it the rule is not evaluated there",
        ),
        "popularity"
            if config
                .get("min_downloads")
                .and_then(serde_json::Value::as_u64)
                .is_some_and(|n| n > 0) =>
        {
            Some(
                "the min_downloads threshold of a popularity rule is not evaluated on Remote or \
                 Virtual downloads; only its typo-squat, homoglyph and affix name checks run there",
            )
        }
        _ => None,
    }
}

/// The create/update warning for a rule that is partly inert on downloads,
/// worded for where the rule applies. A disabled rule, a rule for another
/// repository type, and a rule that runs fully on downloads get none.
fn proxy_inert_warning(
    rule_type: &str,
    config: &serde_json::Value,
    enabled: bool,
    reach: RuleReach,
) -> Option<String> {
    if !enabled {
        return None;
    }
    let part = proxy_inert_part(rule_type, config)?;
    let consequence = match reach {
        RuleReach::Global => {
            "as a global rule it is enforced only by the staging-repository curation sync"
        }
        RuleReach::ProxyRepo => {
            "this rule is attached to a Remote or Virtual repository, so that part has no effect"
        }
        RuleReach::OtherRepo => return None,
    };
    Some(format!("{part}; {consequence} (#5159)"))
}

/// Compute the [`proxy_inert_warning`] for a saved rule and log it, so an
/// operator who scripts the API without reading responses still sees it.
///
/// The repository type is looked up only when the rule could warn, and a
/// lookup failure yields no warning: the warning is advice, so it never
/// fails the request.
async fn inert_rule_warnings(
    state: &SharedState,
    rule: &crate::models::curation::CurationRule,
) -> Vec<String> {
    if !rule.enabled || proxy_inert_part(&rule.rule_type, &rule.config).is_none() {
        return Vec::new();
    }
    let reach = match rule.staging_repo_id {
        None => RuleReach::Global,
        Some(repo_id) => match RepositoryService::new(state.db.clone())
            .get_by_id(repo_id)
            .await
        {
            Ok(repo) => match repo.repo_type {
                crate::models::repository::RepositoryType::Remote
                | crate::models::repository::RepositoryType::Virtual => RuleReach::ProxyRepo,
                _ => RuleReach::OtherRepo,
            },
            Err(err) => {
                tracing::debug!(rule_id = %rule.id, %repo_id, error = %err, "curation rule repository lookup failed; no warning");
                RuleReach::OtherRepo
            }
        },
    };
    let warning = proxy_inert_warning(&rule.rule_type, &rule.config, rule.enabled, reach);
    if let Some(warning) = &warning {
        tracing::warn!(
            rule_id = %rule.id,
            rule_type = %rule.rule_type,
            scope = %rule.scope,
            staging_repo_id = ?rule.staging_repo_id,
            "{warning}"
        );
    }
    warning.into_iter().collect()
}

/// Validate the #2947 typed-rule fields shared by create/update.
///
/// `declared_scope`/`staging_repo_id` are only checked on create (update never
/// moves a rule between repos, so its scope is immutable).
fn validate_typed_rule_fields(
    action: &str,
    rule_type: &str,
    config: &serde_json::Value,
    declared_scope: Option<&str>,
    staging_repo_id: Option<Uuid>,
) -> Result<(), AppError> {
    // #4245: the column's CHECK constraint only admits these; reject anything
    // else here as a 400 instead of letting the insert fail with a 500.
    if !crate::models::curation::CURATION_RULE_ACTIONS.contains(&action) {
        return Err(AppError::Validation(format!(
            "Invalid action '{action}': expected one of {:?}",
            crate::models::curation::CURATION_RULE_ACTIONS
        )));
    }
    if !crate::models::curation::CURATION_RULE_TYPES.contains(&rule_type) {
        return Err(AppError::Validation(format!(
            "Invalid rule_type '{rule_type}': expected one of {:?}",
            crate::models::curation::CURATION_RULE_TYPES
        )));
    }
    if !config.is_object() {
        return Err(AppError::Validation(
            "config must be a JSON object".to_string(),
        ));
    }
    // #4246: the same parser the evaluator uses, so a config the evaluator
    // would flag as misconfigured is rejected at write time instead.
    if rule_type == "publisher_trust" {
        crate::services::curation::publisher_trust::parse_config(config).map_err(|err| {
            AppError::Validation(format!("Invalid publisher_trust config: {err}"))
        })?;
    }
    // #5840: a typo of the value must not silently mean "flag".
    if rule_type == "popularity"
        && crate::services::curation::popularity::invalid_ascii_lookalikes(config)
    {
        return Err(AppError::Validation(format!(
            "Invalid popularity config: \"{}\" must be one of {:?}",
            crate::services::curation::popularity::ASCII_LOOKALIKES_KEY,
            crate::services::curation::popularity::ASCII_LOOKALIKES_VALUES
        )));
    }
    if let Some(scope) = declared_scope {
        if !crate::models::curation::CURATION_RULE_SCOPES.contains(&scope) {
            return Err(AppError::Validation(format!(
                "Invalid scope '{scope}': expected one of {:?}",
                crate::models::curation::CURATION_RULE_SCOPES
            )));
        }
        match (scope, staging_repo_id) {
            ("global", Some(_)) => {
                return Err(AppError::Validation(
                    "scope 'global' is incompatible with staging_repo_id".to_string(),
                ))
            }
            ("repository", None) => {
                return Err(AppError::Validation(
                    "scope 'repository' requires staging_repo_id".to_string(),
                ))
            }
            _ => {}
        }
    }
    Ok(())
}

#[derive(Debug, Serialize, ToSchema)]
pub struct CurationPackageResponse {
    pub id: Uuid,
    pub staging_repo_id: Uuid,
    pub remote_repo_id: Uuid,
    pub format: String,
    pub package_name: String,
    pub version: String,
    pub release: Option<String>,
    pub architecture: Option<String>,
    pub checksum_sha256: Option<String>,
    pub upstream_path: String,
    pub status: String,
    pub evaluated_at: Option<String>,
    pub evaluated_by: Option<Uuid>,
    pub evaluation_reason: Option<String>,
    pub rule_id: Option<Uuid>,
    #[schema(value_type = Object)]
    pub metadata: serde_json::Value,
    pub first_seen_at: String,
    /// Attestation verification record (#2955, surfaced by #3230):
    /// `unverified` | `verified` | `failed`, with the certificate-bound identity
    /// on success and the specific failing check otherwise. Without these an
    /// operator cannot answer "which packages verified, and against which
    /// certificate identity" without querying the database directly.
    pub attestation_state: String,
    pub attestation_identity: Option<String>,
    pub attestation_issuer: Option<String>,
    pub attestation_owner: Option<String>,
    pub attestation_verified_at: Option<String>,
    pub attestation_error: Option<String>,
}

#[derive(Debug, Deserialize, IntoParams, ToSchema)]
pub struct PackageListQuery {
    pub staging_repo_id: Uuid,
    pub status: Option<String>,
    #[serde(default = "default_limit")]
    pub limit: i64,
    #[serde(default)]
    pub offset: i64,
}

fn default_limit() -> i64 {
    50
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct BulkStatusRequest {
    pub ids: Vec<Uuid>,
    pub reason: String,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct ReEvaluateRequest {
    pub staging_repo_id: Uuid,
    pub default_action: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct StatsResponse {
    pub staging_repo_id: Uuid,
    pub counts: Vec<StatusCount>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct StatusCount {
    pub status: String,
    pub count: i64,
}

#[derive(Debug, Deserialize, IntoParams, ToSchema)]
pub struct StatsQuery {
    pub staging_repo_id: Uuid,
}

#[derive(Debug, Deserialize, IntoParams, ToSchema)]
pub struct PackageSearchQuery {
    /// Case-insensitive substring match on the package name.
    pub q: Option<String>,
    /// Exact architecture filter (e.g. `x86_64`, `noarch`).
    pub arch: Option<String>,
    /// Curation status filter (e.g. `approved`, `pending`, `blocked`, `review`).
    pub status: Option<String>,
    #[serde(default = "default_limit")]
    pub limit: i64,
    #[serde(default)]
    pub offset: i64,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SyncTriggerResponse {
    /// The repository key the sync was triggered for.
    pub repository: String,
    /// Always true when the trigger was accepted.
    pub triggered: bool,
    /// Staging repository (`200`): whether the sync pass completed without
    /// error; `false` means the pass ran but an upstream fetch/verify step
    /// failed (details are in the server logs, not this response).
    ///
    /// Remote MCP registry (`202`, #5422): the pass runs in the background,
    /// so this only says it STARTED (always `true` on a `202`). Its outcome
    /// is read from `status_url` (`lastError`, `lastSummary` once `running`
    /// is `false`).
    pub succeeded: bool,
    /// Remote MCP registry only: where to poll the background pass
    /// (`GET /api/v1/repositories/{key}/mcp/sync`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status_url: Option<String>,
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

#[utoipa::path(
    get,
    path = "/api/v1/curation/rules",
    operation_id = "list_curation_rules",
    params(
        ("staging_repo_id" = Option<Uuid>, Query, description = "Filter by staging repo"),
        ("scope" = Option<String>, Query, description = "Filter by rule scope: `global` lists only the instance-wide baseline rules (admin-only)"),
    ),
    responses((status = 200, body = Vec<RuleResponse>)),
    tag = "Curation"
)]
async fn list_rules(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Query(params): Query<std::collections::HashMap<String, String>>,
) -> Result<Json<Vec<RuleResponse>>, AppError> {
    let svc = CurationService::new(state.db.clone());
    let repo_id = params.get("staging_repo_id").and_then(|s| s.parse().ok());
    let scope = params.get("scope").map(|s| s.as_str());
    // Cross-repo authorization (#2443): curation rules expose the private
    // staging repo's package-gating policy. Filtered by staging repo → gate on
    // that repo's visibility; unfiltered or global-baseline listings span
    // instance-wide policy → admin-only.
    let rules = match (scope, repo_id) {
        // Instance-wide baseline view (#2947): only the global rules.
        (Some("global"), None) => {
            auth.require_unscoped_admin("curation rules and packages")?;
            svc.list_global_rules().await?
        }
        (Some("global"), Some(_)) => {
            return Err(AppError::Validation(
                "scope=global is incompatible with staging_repo_id".to_string(),
            ))
        }
        (Some("repository"), None) => {
            return Err(AppError::Validation(
                "scope=repository requires staging_repo_id".to_string(),
            ))
        }
        (Some(other), _) if other != "repository" => {
            return Err(AppError::Validation(format!(
                "Invalid scope '{other}': expected one of {:?}",
                crate::models::curation::CURATION_RULE_SCOPES
            )))
        }
        // Repo-filtered view (global baseline included, as always).
        (_, Some(id)) => {
            require_repo_id_config_visible(&state.db, &auth, id, "Repository not found").await?;
            svc.list_rules(Some(id)).await?
        }
        (_, None) => {
            auth.require_unscoped_admin("curation rules and packages")?;
            svc.list_rules(None).await?
        }
    };
    Ok(Json(rules.into_iter().map(rule_to_response).collect()))
}

#[utoipa::path(
    post,
    path = "/api/v1/curation/rules",
    operation_id = "create_curation_rule",
    request_body = CreateRuleRequest,
    responses(
        (status = 201, body = RuleResponse),
        (status = 400, description = "Invalid action, rule_type, scope or config")
    ),
    tag = "Curation"
)]
async fn create_rule(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Json(req): Json<CreateRuleRequest>,
) -> Result<(StatusCode, Json<RuleResponse>), AppError> {
    auth.require_unscoped_admin("curation rules and packages")?;
    validate_typed_rule_fields(
        &req.action,
        &req.rule_type,
        &req.config,
        req.scope.as_deref(),
        req.staging_repo_id,
    )?;
    let svc = CurationService::new(state.db.clone());
    let rule = svc
        .create_rule(
            req.staging_repo_id,
            &req.package_pattern,
            &req.version_constraint,
            &req.architecture,
            &req.action,
            req.priority,
            &req.reason,
            req.enabled,
            &req.rule_type,
            &req.config,
            auth.user_id,
        )
        .await?;
    let warnings = inert_rule_warnings(&state, &rule).await;
    Ok((
        StatusCode::CREATED,
        Json(RuleResponse {
            warnings,
            ..rule_to_response(rule)
        }),
    ))
}

#[utoipa::path(
    get,
    path = "/api/v1/curation/rules/{id}",
    operation_id = "get_curation_rule",
    params(("id" = Uuid, Path, description = "Rule ID")),
    responses(
        (status = 200, body = RuleResponse),
        (status = 404, description = "Rule not found")
    ),
    tag = "Curation"
)]
async fn get_rule(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(id): Path<Uuid>,
) -> Result<Json<RuleResponse>, AppError> {
    let svc = CurationService::new(state.db.clone());
    let rule = svc.get_rule(id).await?;
    // Cross-repo authorization (#2443): a curation rule discloses its staging
    // repo id plus the package/version/arch patterns, action, priority, reason
    // and author. Resolve the rule's staging repo and gate before returning it.
    // A caller who cannot see the staging repo gets the SAME 404 as a missing
    // rule so the id is not a cross-tenant existence oracle. A global rule
    // (NULL staging repo) is org-wide config, so it is admin-only — mirroring
    // the unfiltered `list_rules` aggregate.
    match rule.staging_repo_id {
        Some(repo_id) => {
            require_repo_id_config_visible(&state.db, &auth, repo_id, "Curation rule not found")
                .await?
        }
        None => auth.require_unscoped_admin("curation rules and packages")?,
    }
    Ok(Json(rule_to_response(rule)))
}

#[utoipa::path(
    put,
    path = "/api/v1/curation/rules/{id}",
    operation_id = "update_curation_rule",
    request_body = UpdateRuleRequest,
    params(("id" = Uuid, Path, description = "Rule ID")),
    responses(
        (status = 200, body = RuleResponse),
        (status = 400, description = "Invalid action, rule_type or config")
    ),
    tag = "Curation"
)]
async fn update_rule(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(id): Path<Uuid>,
    Json(req): Json<UpdateRuleRequest>,
) -> Result<Json<RuleResponse>, AppError> {
    auth.require_unscoped_admin("curation rules and packages")?;
    validate_typed_rule_fields(&req.action, &req.rule_type, &req.config, None, None)?;
    let svc = CurationService::new(state.db.clone());
    let mut req = req;
    // #5840: an update that leaves `ascii_lookalikes` out keeps the stored
    // value, so a rule migration 421 stamped "block" does not silently fall
    // back to the "flag" default (fail closed on a partial config).
    if req.rule_type == "popularity" {
        let existing = svc.get_rule(id).await?;
        keep_ascii_lookalikes(&mut req.config, &existing.config);
    }
    let rule = svc
        .update_rule(
            id,
            &req.package_pattern,
            &req.version_constraint,
            &req.architecture,
            &req.action,
            req.priority,
            &req.reason,
            req.enabled,
            &req.rule_type,
            &req.config,
        )
        .await?;
    let warnings = inert_rule_warnings(&state, &rule).await;
    Ok(Json(RuleResponse {
        warnings,
        ..rule_to_response(rule)
    }))
}

#[utoipa::path(
    delete,
    path = "/api/v1/curation/rules/{id}",
    operation_id = "delete_curation_rule",
    params(("id" = Uuid, Path, description = "Rule ID")),
    responses((status = 204)),
    tag = "Curation"
)]
async fn delete_rule(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, AppError> {
    auth.require_unscoped_admin("curation rules and packages")?;
    let svc = CurationService::new(state.db.clone());
    svc.delete_rule(id).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(
    get,
    path = "/api/v1/curation/packages",
    operation_id = "list_curation_packages",
    params(PackageListQuery),
    responses((status = 200, body = Vec<CurationPackageResponse>)),
    tag = "Curation"
)]
async fn list_packages(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Query(query): Query<PackageListQuery>,
) -> Result<Json<Vec<CurationPackageResponse>>, AppError> {
    // Cross-repo authorization (#2443): staged packages awaiting curation belong
    // to a private staging repo. Gate on that repo's visibility before listing.
    require_repo_id_visible(
        &state.db,
        &auth,
        query.staging_repo_id,
        "Repository not found",
    )
    .await?;
    let svc = CurationService::new(state.db.clone());
    let packages = svc
        .list_packages(
            query.staging_repo_id,
            query.status.as_deref(),
            query.limit,
            query.offset,
        )
        .await?;
    Ok(Json(packages.into_iter().map(pkg_to_response).collect()))
}

#[utoipa::path(
    get,
    path = "/api/v1/curation/packages/{id}",
    operation_id = "get_curation_package",
    params(("id" = Uuid, Path, description = "Package ID")),
    responses((status = 200, body = CurationPackageResponse)),
    tag = "Curation"
)]
async fn get_package(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(id): Path<Uuid>,
) -> Result<Json<CurationPackageResponse>, AppError> {
    let svc = CurationService::new(state.db.clone());
    // Normalize the missing-package case to an existence-hiding 404 (the raw
    // `fetch_one` RowNotFound would otherwise surface as a 500) so it is
    // indistinguishable from the not-visible case gated below.
    let pkg = svc.get_package(id).await.map_err(|e| match e {
        sqlx::Error::RowNotFound => AppError::NotFound("Curation package not found".to_string()),
        other => AppError::from(other),
    })?;
    // Cross-repo authorization (#2443): resolve the package's staging repo and
    // gate before returning it. A caller who cannot see the staging repo gets
    // the SAME 404 as a missing package so the id is not an existence oracle.
    require_repo_id_visible(
        &state.db,
        &auth,
        pkg.staging_repo_id,
        "Curation package not found",
    )
    .await?;
    Ok(Json(pkg_to_response(pkg)))
}

#[utoipa::path(
    post,
    path = "/api/v1/curation/packages/{id}/approve",
    params(("id" = Uuid, Path, description = "Package ID")),
    responses((status = 200, body = CurationPackageResponse)),
    tag = "Curation"
)]
async fn approve_package(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(id): Path<Uuid>,
) -> Result<Json<CurationPackageResponse>, AppError> {
    auth.require_unscoped_admin("curation rules and packages")?;
    let svc = CurationService::new(state.db.clone());
    let pkg = svc
        .set_package_status(
            id,
            "approved",
            "Manually approved",
            Some(auth.user_id),
            None,
        )
        .await?;
    // #5253: an MCP row's approval is audited and ingests the name.
    crate::services::mcp_catalog::after_generic_status(
        &state,
        &[pkg.id],
        &pkg.status,
        auth.user_id,
        false,
    )
    .await;
    Ok(Json(pkg_to_response(pkg)))
}

#[utoipa::path(
    post,
    path = "/api/v1/curation/packages/{id}/block",
    params(("id" = Uuid, Path, description = "Package ID")),
    responses((status = 200, body = CurationPackageResponse)),
    tag = "Curation"
)]
async fn block_package(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(id): Path<Uuid>,
) -> Result<Json<CurationPackageResponse>, AppError> {
    auth.require_unscoped_admin("curation rules and packages")?;
    let svc = CurationService::new(state.db.clone());
    let pkg = svc
        .set_package_status(id, "blocked", "Manually blocked", Some(auth.user_id), None)
        .await?;
    crate::services::mcp_catalog::after_generic_status(
        &state,
        &[pkg.id],
        &pkg.status,
        auth.user_id,
        false,
    )
    .await;
    Ok(Json(pkg_to_response(pkg)))
}

#[utoipa::path(
    post,
    path = "/api/v1/curation/packages/bulk-approve",
    request_body = BulkStatusRequest,
    responses((status = 200, body = u64)),
    tag = "Curation"
)]
async fn bulk_approve(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Json(req): Json<BulkStatusRequest>,
) -> Result<Json<u64>, AppError> {
    auth.require_unscoped_admin("curation rules and packages")?;
    let svc = CurationService::new(state.db.clone());
    let count = svc
        .bulk_set_status(&req.ids, "approved", &req.reason, Some(auth.user_id))
        .await?;
    crate::services::mcp_catalog::after_generic_status(
        &state,
        &req.ids,
        "approved",
        auth.user_id,
        true,
    )
    .await;
    Ok(Json(count))
}

#[utoipa::path(
    post,
    path = "/api/v1/curation/packages/bulk-block",
    request_body = BulkStatusRequest,
    responses((status = 200, body = u64)),
    tag = "Curation"
)]
async fn bulk_block(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Json(req): Json<BulkStatusRequest>,
) -> Result<Json<u64>, AppError> {
    auth.require_unscoped_admin("curation rules and packages")?;
    let svc = CurationService::new(state.db.clone());
    let count = svc
        .bulk_set_status(&req.ids, "blocked", &req.reason, Some(auth.user_id))
        .await?;
    crate::services::mcp_catalog::after_generic_status(
        &state,
        &req.ids,
        "blocked",
        auth.user_id,
        true,
    )
    .await;
    Ok(Json(count))
}

#[utoipa::path(
    post,
    path = "/api/v1/curation/packages/re-evaluate",
    request_body = ReEvaluateRequest,
    responses((status = 200, body = u64)),
    tag = "Curation"
)]
async fn re_evaluate(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Json(req): Json<ReEvaluateRequest>,
) -> Result<Json<u64>, AppError> {
    auth.require_unscoped_admin("curation rules and packages")?;
    let svc = CurationService::new(state.db.clone());
    let count = svc
        .re_evaluate_pending(req.staging_repo_id, &req.default_action)
        .await?;
    Ok(Json(count))
}

// ---------------------------------------------------------------------------
// Manual sync trigger + package search (#2357)
// ---------------------------------------------------------------------------

/// Pure global-capability gate for the manual sync trigger (#2357 WI-5),
/// mirroring promotion's `ensure_promotion_authorized`: authorized when the
/// caller is an admin OR presents an API token carrying the admin-mintable
/// `trigger:sync` scope. Split out as a pure boolean so the decision is
/// unit-testable without a DB, and so a JWT/session user cannot acquire the
/// capability through the scope (the call site guards on `is_api_token`).
fn ensure_sync_authorized(is_admin: bool, has_sync_scope: bool) -> Result<(), AppError> {
    if !is_admin && !has_sync_scope {
        return Err(AppError::Authorization(
            "Only admins or tokens with the 'trigger:sync' scope can trigger a sync".to_string(),
        ));
    }
    Ok(())
}

/// Pure tenant-ownership decision for the manual sync trigger and curated
/// versions, mirroring promotion's `promotion_tenant_access_allowed`: the admin
/// capability flag does NOT blanket-bypass tenancy. A genuine super-admin
/// passes via a NULL-scoped grant; a tenant-scoped admin is rejected for a
/// repository in a tenant they do not own. Public repositories carry no tenant
/// boundary.
///
/// `token_allows` is `AuthExtension::can_access_repo` and binds first, public
/// repository and admin included: token scope binds ahead of admin (#3901).
/// This is a mutation, so a public repository is no baseline here (#3704 is a
/// read exemption). Without it a `trigger:sync` token restricted to one
/// repository synced and published into any other (GHSA-8jr5-m466-gr96).
fn sync_tenant_access_allowed(
    token_allows: bool,
    repo_is_public: bool,
    has_repo_grant: bool,
) -> bool {
    token_allows && (repo_is_public || has_repo_grant)
}

/// Why `run_curation_sync_cycle` would skip this repository without doing
/// anything (#5207), or `None` when a pass can run. Pure. Mirrors the sync's
/// repository query (staging, curation enabled, a source with an upstream
/// URL) and its format dispatch.
fn curation_sync_unconfigured(
    repo: &crate::models::repository::Repository,
    source: Option<&crate::models::repository::Repository>,
) -> Option<String> {
    sync_refusal(
        &repo.key,
        repo.repo_type == crate::models::repository::RepositoryType::Staging,
        repo.format.as_key(),
        repo.curation_enabled,
        source.map(|s| (s.key.as_str(), s.upstream_url.as_deref())),
    )
}

/// [`curation_sync_unconfigured`] over the fields it reads. `source` is the
/// linked repository's key and upstream URL.
fn sync_refusal(
    key: &str,
    is_staging: bool,
    format: &str,
    curation_enabled: bool,
    source: Option<(&str, Option<&str>)>,
) -> Option<String> {
    if !is_staging {
        return Some(format!(
            "'{key}' is not a staging repository; curation sync runs on staging repositories"
        ));
    }
    if !crate::services::scheduler_service::curation_sync_supported(format) {
        return Some(format!(
            "curation sync is not available for {format} repositories"
        ));
    }
    if !curation_enabled {
        return Some(format!(
            "curation is not enabled on '{key}'; set curation_enabled with \
             PATCH /api/v1/repositories/{key}"
        ));
    }
    let Some((source_key, upstream_url)) = source else {
        return Some(format!(
            "'{key}' has no curation source; set curation_source_repository_key with \
             PATCH /api/v1/repositories/{key}"
        ));
    };
    if upstream_url.is_none_or(str::is_empty) {
        return Some(format!(
            "curation source '{source_key}' has no upstream URL"
        ));
    }
    None
}

/// Why the sync would skip `source` because its upstream URL is refused by
/// the upstream URL validation (#5207), the same check the sync's client
/// builder (`curation_client_for`) applies before any request.
async fn source_upstream_url_refusal(
    source: Option<&crate::models::repository::Repository>,
) -> Result<Option<String>, AppError> {
    let Some((key, url)) =
        source.and_then(|s| s.upstream_url.as_ref().map(|u| (s.key.clone(), u.clone())))
    else {
        return Ok(None);
    };
    // Off the async worker: the validation may resolve the host.
    let validation = tokio::task::spawn_blocking(move || {
        crate::api::validation::validate_outbound_url(&url, "Upstream URL")
    })
    .await
    .map_err(|e| AppError::Internal(format!("upstream URL validation task failed: {e}")))?;
    Ok(validation
        .err()
        .map(|e| format!("the upstream URL of curation source '{key}' is not allowed: {e}")))
}

#[utoipa::path(
    post,
    path = "/api/v1/curation/repos/{repo_key}/sync",
    operation_id = "trigger_curation_sync",
    params(("repo_key" = String, Path, description = "Staging repository key")),
    responses(
        (status = 200, body = SyncTriggerResponse, description = "Staging repository: the pass ran"),
        (status = 202, body = SyncTriggerResponse, description = "Remote MCP registry: the pass started in the background; poll `status_url` (#5422)"),
        (status = 409, description = "Nothing to sync (#5207): not a staging repository, a format without a curation sync, curation not enabled, no curation source with an upstream URL, or an upstream URL the upstream URL validation refuses; the message says which. Remote MCP registry: a pass is already running, or scheduled upstream jobs are paused"),
        (status = 403, description = "Not authorized to trigger a sync for this repo"),
        (status = 404, description = "Repository not found"),
    ),
    tag = "Curation"
)]
async fn trigger_sync(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(repo_key): Path<String>,
) -> Result<(StatusCode, Json<SyncTriggerResponse>), AppError> {
    // Global capability (#2357 S5): admin, or an API token carrying the
    // admin-mintable `trigger:sync` scope. `has_scope` is true for JWT sessions,
    // so the `is_api_token` guard keeps a session user from gaining the
    // capability they were never granted — mirroring the promotion gate.
    let has_sync_scope = auth.is_api_token && auth.has_scope("trigger:sync");
    ensure_sync_authorized(auth.is_admin, has_sync_scope)?;

    let repo_service = RepositoryService::new(state.db.clone());
    let repo = repo_service
        .get_by_key(&repo_key)
        .await
        .map_err(|e| match e {
            AppError::NotFound(_) => AppError::NotFound("Repository not found".to_string()),
            other => other,
        })?;

    // Tenant-ownership gate (campaign-#4 systemic authz), enforced independently
    // of the admin flag. A repo-scoped admin cannot trigger a sync for a repo in
    // another tenant; a genuine super-admin passes via their NULL-scoped grant.
    // Deliberately NOT `require_repo_access` (weaker, see systemic-artifact-authz-gap).
    // TENANT-GATE-ONLY (#3331). Tenant ownership, not a capability: the
    // capability to trigger a sync at all is the global admin / `trigger:sync`
    // check immediately above, and this second gate exists only to stop a
    // tenant-scoped admin reaching another tenant's repository. `read` would be
    // wrong (this is a mutation) and `write` would be a new policy for
    // curation, decided here as a side effect of a read fix — out of scope.
    let has_grant = repo_service
        .user_can_access_repo(
            repo.id,
            auth.user_id,
            crate::services::repository_service::RepoAccess::TenantOnly,
        )
        .await?;
    if !sync_tenant_access_allowed(auth.can_access_repo(repo.id), repo.is_public, has_grant) {
        // #5458: a caller who cannot read the repository gets the unknown-key
        // 404, not a 403 that names the key.
        let denied = Err(AppError::Authorization(format!(
            "You are not authorized to trigger a sync for the '{}' repository's tenant",
            repo.key
        )));
        crate::api::handlers::repositories::hide_write_denial_from_non_readers(
            denied,
            &auth,
            &repo,
            &repo_service,
        )
        .await?;
    }

    // #5253 / #5422: a Remote MCP registry syncs its upstream catalog, in the
    // background like `POST .../mcp/sync` (#5405): a pass of a large registry
    // outlasts the request timeout. A refusal to start (a pass already runs,
    // upstream jobs paused) is the MCP route's error; a started pass answers
    // `202` with `succeeded: true` meaning "started".
    if repo.format == crate::models::repository::RepositoryFormat::Mcp {
        let info = crate::api::handlers::proxy_helpers::resolve_repo_by_key(
            &state.db,
            &repo.key,
            &["mcp"],
            "an MCP registry",
        )
        .await
        .map_err(|_| AppError::Validation("not an MCP registry".into()))?;
        let started = crate::services::mcp_remote::start_sync(&state, info).await;
        audit_sync_trigger(&state, &auth, &repo, started.is_ok(), true).await;
        started.map_err(crate::api::handlers::mcp_remote::sync_error)?;
        return Ok((
            StatusCode::ACCEPTED,
            Json(SyncTriggerResponse {
                status_url: Some(format!("/api/v1/repositories/{}/mcp/sync", repo.key)),
                repository: repo.key,
                triggered: true,
                succeeded: true,
            }),
        ));
    }

    // #5207: a repository the sync would skip is refused (409) with the
    // reason, instead of answering `succeeded: true` for a pass that did
    // nothing. The same conditions as the sync's own repository query.
    let source = match repo.curation_source_repo_id {
        Some(id) => match repo_service.get_by_id(id).await {
            Ok(source) => Some(source),
            Err(AppError::NotFound(_)) => None,
            Err(e) => return Err(e),
        },
        None => None,
    };
    if let Some(reason) = curation_sync_unconfigured(&repo, source.as_ref()) {
        return Err(AppError::Conflict(reason));
    }
    // The sync skips a source whose upstream URL the upstream URL validation
    // refuses, without a request, so that is a pass with nothing to do too.
    if let Some(reason) = source_upstream_url_refusal(source.as_ref()).await? {
        return Err(AppError::Conflict(reason));
    }

    // Run one sync pass for this repo. The pass applies the bounded-decompress
    // (#2556) and GPG-verify-before-ingest (#2357 S4) hardening. Upstream errors
    // are logged and surfaced as `succeeded = false`, not propagated, so the
    // trigger's own outcome (accepted + audited) is deterministic.
    // `abort: None` — this operator-invoked single-repo pass is not guarded
    // by the `curation_sync` scheduler lease, so there is no lease-loss token
    // to observe (#3502).
    let sync_result =
        crate::services::scheduler_service::run_curation_sync_cycle(&state.db, Some(repo.id), None)
            .await;
    let succeeded = sync_result.is_ok();
    if let Err(ref e) = sync_result {
        tracing::warn!("Manual curation sync for repo {} failed: {}", repo.key, e);
    }

    audit_sync_trigger(&state, &auth, &repo, succeeded, false).await;

    Ok((
        StatusCode::OK,
        Json(SyncTriggerResponse {
            repository: repo.key,
            triggered: true,
            succeeded,
            status_url: None,
        }),
    ))
}

/// Audit a sync trigger (#2357 S7). Details carry only the repo key and the
/// outcome, never upstream credentials or response text (WI-7). For a
/// background pass (`background: true`, #5422) `succeeded` says whether the
/// pass started. Fire-and-forget: an audit write failure must not mask a
/// completed sync trigger.
async fn audit_sync_trigger(
    state: &SharedState,
    auth: &AuthExtension,
    repo: &crate::models::repository::Repository,
    succeeded: bool,
    background: bool,
) {
    let _ = AuditService::new(state.db.clone())
        .log(
            AuditEntry::new(AuditAction::CurationSyncTriggered, ResourceType::Repository)
                .user(auth.user_id)
                .resource(repo.id)
                .actor_name(auth.username.clone())
                .resource_name(repo.key.clone())
                .details(serde_json::json!({
                    "repo_key": repo.key,
                    "succeeded": succeeded,
                    "background": background,
                })),
        )
        .await;
}

#[utoipa::path(
    get,
    path = "/api/v1/curation/repos/{repo_key}/packages/search",
    operation_id = "search_curation_packages",
    params(
        ("repo_key" = String, Path, description = "Staging repository key"),
        PackageSearchQuery,
    ),
    responses(
        (status = 200, body = Vec<CurationPackageResponse>),
        (status = 404, description = "Repository not found or not visible"),
    ),
    tag = "Curation"
)]
async fn search_packages(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(repo_key): Path<String>,
    Query(query): Query<PackageSearchQuery>,
) -> Result<Json<Vec<CurationPackageResponse>>, AppError> {
    let repo_service = RepositoryService::new(state.db.clone());
    let repo = repo_service
        .get_by_key(&repo_key)
        .await
        .map_err(|e| match e {
            AppError::NotFound(_) => AppError::NotFound("Repository not found".to_string()),
            other => other,
        })?;
    // Tenant-scoped read gate (mirrors `list_packages`): a caller who cannot see
    // the staging repo gets an existence-hiding 404 (#2443), so the repo key is
    // not an existence oracle and cross-tenant search is refused.
    require_repo_id_visible(&state.db, &auth, repo.id, "Repository not found").await?;

    let limit = query.limit.clamp(1, 500);
    let offset = query.offset.max(0);
    let svc = CurationService::new(state.db.clone());
    let packages = svc
        .search_packages(
            repo.id,
            query.q.as_deref(),
            query.arch.as_deref(),
            query.status.as_deref(),
            limit,
            offset,
        )
        .await?;
    Ok(Json(packages.into_iter().map(pkg_to_response).collect()))
}

// ---------------------------------------------------------------------------
// Curated snapshot versions + signed immutable @N publication (#2358)
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize, ToSchema)]
pub struct VersionResponse {
    /// The repository key the version belongs to.
    pub repository: String,
    /// The monotonic snapshot number (published/served under `/rpm/{key}/@N/`).
    pub version_number: i64,
    /// The number of approved packages frozen into the snapshot.
    pub package_count: i64,
    /// Whether this version's signed repodata has been published yet.
    pub published: bool,
}

/// Resolve the target repo and enforce #2567's DUAL curation gate: the global
/// capability (admin OR an API token carrying `trigger:sync`) AND, independently
/// of the admin flag, the tenant-ownership gate. Returns the resolved repo on
/// success. Shared by the version-create and publish handlers so both apply the
/// exact same authorization the sync trigger does (never `require_repo_access`).
async fn authorize_version_action(
    state: &SharedState,
    auth: &AuthExtension,
    repo_key: &str,
) -> Result<crate::models::repository::Repository, AppError> {
    let has_sync_scope = auth.is_api_token && auth.has_scope("trigger:sync");
    ensure_sync_authorized(auth.is_admin, has_sync_scope)?;

    let repo_service = RepositoryService::new(state.db.clone());
    let repo = repo_service
        .get_by_key(repo_key)
        .await
        .map_err(|e| match e {
            AppError::NotFound(_) => AppError::NotFound("Repository not found".to_string()),
            other => other,
        })?;

    // TENANT-GATE-ONLY (#3331). Same reasoning as `trigger_sync`: the global
    // capability (admin or `trigger:sync`) is checked above, and this is purely
    // the tenant-ownership half, enforced independently of the admin flag.
    // Curation's config READS do not come through here — they use
    // `require_repo_id_visible` → `require_visible`, which now requires `read`.
    let has_grant = repo_service
        .user_can_access_repo(
            repo.id,
            auth.user_id,
            crate::services::repository_service::RepoAccess::TenantOnly,
        )
        .await?;
    if !sync_tenant_access_allowed(auth.can_access_repo(repo.id), repo.is_public, has_grant) {
        // #5458: a caller who cannot read the repository gets the unknown-key
        // 404, not a 403 that names the key (as in `trigger_sync`).
        let denied = Err(AppError::Authorization(format!(
            "You are not authorized to manage curated versions for the '{}' repository's tenant",
            repo.key
        )));
        crate::api::handlers::repositories::hide_write_denial_from_non_readers(
            denied,
            auth,
            &repo,
            &repo_service,
        )
        .await?;
    }
    Ok(repo)
}

#[utoipa::path(
    post,
    path = "/api/v1/curation/repos/{repo_key}/versions",
    operation_id = "create_curation_version",
    params(("repo_key" = String, Path, description = "Staging repository key")),
    responses(
        (status = 201, body = VersionResponse),
        (status = 400, description = "No approved packages / packages need re-sync"),
        (status = 403, description = "Not authorized for this repo"),
        (status = 404, description = "Repository not found"),
    ),
    tag = "Curation"
)]
async fn create_version(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(repo_key): Path<String>,
) -> Result<(StatusCode, Json<VersionResponse>), AppError> {
    let repo = authorize_version_action(&state, &auth, &repo_key).await?;

    let summary =
        crate::services::rpm_publish_service::create_version(&state.db, repo.id, auth.user_id)
            .await?;

    // Audit (#2358): repo key + version number + package count only.
    let _ = AuditService::new(state.db.clone())
        .log(
            AuditEntry::new(
                AuditAction::CurationVersionCreated,
                ResourceType::Repository,
            )
            .user(auth.user_id)
            .resource(repo.id)
            .actor_name(auth.username.clone())
            .resource_name(repo.key.clone())
            .details(serde_json::json!({
                "repo_key": repo.key,
                "version_number": summary.version_number,
                "package_count": summary.package_count,
            })),
        )
        .await;

    Ok((
        StatusCode::CREATED,
        Json(VersionResponse {
            repository: repo.key,
            version_number: summary.version_number,
            package_count: summary.package_count,
            published: false,
        }),
    ))
}

#[utoipa::path(
    post,
    path = "/api/v1/curation/repos/{repo_key}/versions/{n}/publish",
    operation_id = "publish_curation_version",
    params(
        ("repo_key" = String, Path, description = "Staging repository key"),
        ("n" = i64, Path, description = "Version number to publish"),
    ),
    responses(
        (status = 200, body = VersionResponse),
        (status = 400, description = "Empty version / missing snippet / no signing key"),
        (status = 403, description = "Not authorized for this repo"),
        (status = 404, description = "Repository or version not found"),
        (status = 409, description = "Version already published (immutable)"),
    ),
    tag = "Curation"
)]
async fn publish_version(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path((repo_key, n)): Path<(String, i64)>,
) -> Result<Json<VersionResponse>, AppError> {
    let repo = authorize_version_action(&state, &auth, &repo_key).await?;

    let storage = state
        .storage_for_repo(&crate::storage::StorageLocation {
            backend: repo.storage_backend.clone(),
            path: repo.storage_path.clone(),
        })
        .map_err(|e| AppError::Storage(format!("Storage backend unavailable: {e}")))?;
    let signing = SigningService::new(state.db.clone(), &state.config.jwt_secret);

    let summary = crate::services::rpm_publish_service::publish(
        &state.db,
        storage.as_ref(),
        &signing,
        repo.id,
        n,
    )
    .await?;

    // Audit (#2358): repo key + version number + package count only.
    let _ = AuditService::new(state.db.clone())
        .log(
            AuditEntry::new(
                AuditAction::CurationVersionPublished,
                ResourceType::Repository,
            )
            .user(auth.user_id)
            .resource(repo.id)
            .actor_name(auth.username.clone())
            .resource_name(repo.key.clone())
            .details(serde_json::json!({
                "repo_key": repo.key,
                "version_number": summary.version_number,
                "package_count": summary.package_count,
            })),
        )
        .await;

    Ok(Json(VersionResponse {
        repository: repo.key,
        version_number: summary.version_number,
        package_count: summary.package_count,
        published: true,
    }))
}

#[utoipa::path(
    get,
    path = "/api/v1/curation/stats",
    params(StatsQuery),
    responses((status = 200, body = StatsResponse)),
    tag = "Curation"
)]
async fn stats(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Query(query): Query<StatsQuery>,
) -> Result<Json<StatsResponse>, AppError> {
    // Cross-repo authorization (#2443): curation stats aggregate a private
    // staging repo's package pipeline. Gate on that repo's visibility first.
    require_repo_id_visible(
        &state.db,
        &auth,
        query.staging_repo_id,
        "Repository not found",
    )
    .await?;
    let svc = CurationService::new(state.db.clone());
    let counts = svc.count_by_status(query.staging_repo_id).await?;
    Ok(Json(StatsResponse {
        staging_repo_id: query.staging_repo_id,
        counts: counts
            .into_iter()
            .map(|(status, count)| StatusCount { status, count })
            .collect(),
    }))
}

// ---------------------------------------------------------------------------
// Converters
// ---------------------------------------------------------------------------

fn rule_to_response(rule: crate::models::curation::CurationRule) -> RuleResponse {
    RuleResponse {
        id: rule.id,
        staging_repo_id: rule.staging_repo_id,
        package_pattern: rule.package_pattern,
        version_constraint: rule.version_constraint,
        architecture: rule.architecture,
        action: rule.action,
        priority: rule.priority,
        reason: rule.reason,
        enabled: rule.enabled,
        rule_type: rule.rule_type,
        config: rule.config,
        scope: rule.scope,
        created_by: rule.created_by,
        created_at: rule.created_at.to_rfc3339(),
        updated_at: rule.updated_at.to_rfc3339(),
        warnings: Vec::new(),
    }
}

fn pkg_to_response(pkg: crate::models::curation::CurationPackage) -> CurationPackageResponse {
    CurationPackageResponse {
        id: pkg.id,
        staging_repo_id: pkg.staging_repo_id,
        remote_repo_id: pkg.remote_repo_id,
        format: pkg.format,
        package_name: pkg.package_name,
        version: pkg.version,
        release: pkg.release,
        architecture: pkg.architecture,
        checksum_sha256: pkg.checksum_sha256,
        upstream_path: pkg.upstream_path,
        status: pkg.status,
        evaluated_at: pkg.evaluated_at.map(|t| t.to_rfc3339()),
        evaluated_by: pkg.evaluated_by,
        evaluation_reason: pkg.evaluation_reason,
        rule_id: pkg.rule_id,
        metadata: pkg.metadata,
        first_seen_at: pkg.first_seen_at.to_rfc3339(),
        attestation_state: pkg.attestation_state,
        attestation_identity: pkg.attestation_identity,
        attestation_issuer: pkg.attestation_issuer,
        attestation_owner: pkg.attestation_owner,
        attestation_verified_at: pkg.attestation_verified_at.map(|t| t.to_rfc3339()),
        attestation_error: pkg.attestation_error,
    }
}

#[cfg(ak_test_shard = "handlers-1")]
#[cfg(test)]
mod tests {
    use super::*;

    fn admin_auth() -> AuthExtension {
        AuthExtension {
            user_id: Uuid::new_v4(),
            username: "admin".to_string(),
            email: "admin@example.com".to_string(),
            is_admin: true,
            is_api_token: false,
            is_service_account: false,
            scopes: None,
            allowed_repo_ids: crate::models::access_scope::AccessScope::Admin,
            iat_ms: None,
        }
    }

    fn non_admin_auth() -> AuthExtension {
        AuthExtension {
            user_id: Uuid::new_v4(),
            username: "user".to_string(),
            email: "user@example.com".to_string(),
            is_admin: false,
            is_api_token: false,
            is_service_account: false,
            scopes: None,
            allowed_repo_ids: crate::models::access_scope::AccessScope::Admin,
            iat_ms: None,
        }
    }

    // The curation write handlers (create/update/delete rule, approve/block,
    // bulk-approve/bulk-block, re-evaluate) gate on `auth.require_admin()` so a
    // non-admin cannot reach the allow/deny curation gate the security team
    // relies on. These tests pin that gate so the write path stays admin-only.

    #[test]
    fn test_curation_write_allows_admin() {
        assert!(admin_auth().require_admin().is_ok());
    }

    #[test]
    fn test_curation_write_rejects_non_admin() {
        let err = non_admin_auth().require_admin().unwrap_err();
        match err {
            AppError::Authorization(msg) => assert_eq!(msg, "Admin access required"),
            other => panic!("Expected Authorization error, got: {:?}", other),
        }
    }

    // -- OpenAPI contract (#2020) --------------------------------------------
    //
    // The curation create/update DTOs must export distinct component names so
    // they no longer collide with promotion_rules' bare `CreateRuleRequest`
    // (which the merged spec previously let win). Each curation endpoint must
    // document its own struct with the genuinely-required curation fields.

    fn curation_spec_json() -> serde_json::Value {
        serde_json::to_value(CurationApiDoc::openapi()).expect("serialize curation openapi")
    }

    #[test]
    fn test_openapi_curation_schema_has_distinct_component_names() {
        let spec = curation_spec_json();
        let schemas = &spec["components"]["schemas"];
        assert!(
            schemas.get("CurationCreateRuleRequest").is_some(),
            "expected CurationCreateRuleRequest component"
        );
        assert!(
            schemas.get("CurationUpdateRuleRequest").is_some(),
            "expected CurationUpdateRuleRequest component"
        );
        // The bare collision names must NOT be emitted by the curation doc.
        assert!(
            schemas.get("CreateRuleRequest").is_none(),
            "curation doc must not emit bare CreateRuleRequest"
        );
        assert!(
            schemas.get("UpdateRuleRequest").is_none(),
            "curation doc must not emit bare UpdateRuleRequest"
        );
    }

    #[test]
    fn test_openapi_curation_create_required_fields() {
        let spec = curation_spec_json();
        let required = spec["components"]["schemas"]["CurationCreateRuleRequest"]["required"]
            .as_array()
            .expect("CurationCreateRuleRequest.required array")
            .iter()
            .filter_map(|v| v.as_str())
            .collect::<Vec<_>>();
        for field in ["action", "reason"] {
            assert!(
                required.contains(&field),
                "expected {field} in required, got {required:?}"
            );
        }
        // Defaulted/optional fields must not be required. `package_pattern`
        // joined this set with #2947: typed rules (publisher_trust,
        // popularity) have no pattern, so it defaults to `*`.
        for field in [
            "staging_repo_id",
            "package_pattern",
            "version_constraint",
            "architecture",
            "priority",
            "enabled",
            "rule_type",
            "config",
            "scope",
        ] {
            assert!(
                !required.contains(&field),
                "{field} must not be required, got {required:?}"
            );
        }
        // `name` belongs to promotion rules, not curation.
        assert!(
            !required.contains(&"name"),
            "curation create must not require name"
        );
    }

    #[test]
    fn test_openapi_curation_create_request_body_refs_curation_schema() {
        let spec = curation_spec_json();
        let schema_ref = spec["paths"]["/api/v1/curation/rules"]["post"]["requestBody"]["content"]
            ["application/json"]["schema"]["$ref"]
            .as_str()
            .expect("curation create requestBody $ref");
        assert!(
            schema_ref.ends_with("CurationCreateRuleRequest"),
            "expected $ref to CurationCreateRuleRequest, got {schema_ref}"
        );
    }

    #[test]
    fn test_openapi_curation_get_by_id_route_present() {
        let spec = curation_spec_json();
        assert!(
            spec["paths"]["/api/v1/curation/rules/{id}"]
                .get("get")
                .is_some(),
            "expected GET /api/v1/curation/rules/{{id}} in spec"
        );
    }

    #[test]
    fn test_create_rule_request_serde_round_trip() {
        // The 3-field body the corrected contract documents must deserialize and
        // apply the documented defaults for the omitted optional fields.
        let body = serde_json::json!({
            "package_pattern": "evil-*",
            "action": "block",
            "reason": "qa"
        });
        let req: CreateRuleRequest =
            serde_json::from_value(body).expect("deserialize 3-field curation create body");
        assert_eq!(req.package_pattern, "evil-*");
        assert_eq!(req.action, "block");
        assert_eq!(req.reason, "qa");
        assert_eq!(req.version_constraint, "*");
        assert_eq!(req.architecture, "*");
        assert_eq!(req.priority, 100);
        assert!(req.enabled, "a rule is enabled unless asked otherwise");
        assert!(req.staging_repo_id.is_none());
        // #2947 defaults: an untyped body is a pattern rule with empty config.
        assert_eq!(req.rule_type, "pattern");
        assert_eq!(req.config, serde_json::json!({}));
        assert!(req.scope.is_none());
    }

    // -- #2947 typed rules: request shape + validation ------------------------

    #[test]
    fn test_create_rule_request_typed_global_deserializes() {
        // A global publisher_trust rule needs no pattern and no repo.
        let body = serde_json::json!({
            "action": "block",
            "reason": "untrusted publisher",
            "rule_type": "publisher_trust",
            "config": {"min_trust": 0.8, "trusted_publishers": ["acme"]},
            "scope": "global"
        });
        let req: CreateRuleRequest =
            serde_json::from_value(body).expect("deserialize typed global create body");
        assert_eq!(req.rule_type, "publisher_trust");
        assert_eq!(
            req.config,
            serde_json::json!({"min_trust": 0.8, "trusted_publishers": ["acme"]})
        );
        assert_eq!(req.scope.as_deref(), Some("global"));
        assert_eq!(req.package_pattern, "*", "pattern defaults for typed rules");
        assert!(req.staging_repo_id.is_none());
        assert!(validate_typed_rule_fields(
            &req.action,
            &req.rule_type,
            &req.config,
            req.scope.as_deref(),
            req.staging_repo_id
        )
        .is_ok());
    }

    #[test]
    fn test_validate_typed_rule_fields_accepts_all_known_types() {
        for rule_type in crate::models::curation::CURATION_RULE_TYPES {
            // publisher_trust needs a non-empty allowlist (#4246).
            let cfg = serde_json::json!({"trusted_publishers": ["acme"]});
            assert!(
                validate_typed_rule_fields("block", rule_type, &cfg, None, None).is_ok(),
                "{rule_type} must validate"
            );
        }
    }

    #[test]
    fn test_validate_typed_rule_fields_rejects_unknown_type() {
        let err =
            validate_typed_rule_fields("block", "mystery", &serde_json::json!({}), None, None)
                .unwrap_err();
        assert!(
            matches!(err, AppError::Validation(ref m) if m.contains("mystery")),
            "unknown rule_type must be a Validation error: {err:?}"
        );
    }

    /// #5840: an update without `ascii_lookalikes` keeps the stored value (a
    /// stamped "block" is not lost); an explicit value wins; a rule that never
    /// had one stays without it.
    #[test]
    fn test_update_keeps_stored_ascii_lookalikes_5840() {
        let stored = serde_json::json!({"block_typosquat": true, "ascii_lookalikes": "block"});
        let mut partial =
            serde_json::json!({"block_typosquat": true, "download_name_checks": true});
        keep_ascii_lookalikes(&mut partial, &stored);
        assert_eq!(partial["ascii_lookalikes"], "block", "{partial}");
        assert_eq!(partial["download_name_checks"], true);

        let mut explicit = serde_json::json!({"block_typosquat": true, "ascii_lookalikes": "flag"});
        keep_ascii_lookalikes(&mut explicit, &stored);
        assert_eq!(
            explicit["ascii_lookalikes"], "flag",
            "an explicit value wins"
        );

        let mut never = serde_json::json!({"block_typosquat": true});
        keep_ascii_lookalikes(&mut never, &serde_json::json!({"block_typosquat": true}));
        assert!(never.get("ascii_lookalikes").is_none(), "{never}");
    }

    /// #5840: `ascii_lookalikes` takes "block" or "flag"; anything else is a
    /// 400, so a typo never silently means "flag".
    #[test]
    fn test_validate_typed_rule_fields_checks_ascii_lookalikes_5840() {
        for ok in [
            serde_json::json!({}),
            serde_json::json!({"ascii_lookalikes": "block"}),
            serde_json::json!({"ascii_lookalikes": "flag"}),
        ] {
            validate_typed_rule_fields("block", "popularity", &ok, None, None)
                .unwrap_or_else(|e| panic!("{ok} must be accepted: {e:?}"));
        }
        for bad in [
            serde_json::json!({"ascii_lookalikes": "Block"}),
            serde_json::json!({"ascii_lookalikes": true}),
            serde_json::json!({"ascii_lookalikes": null}),
        ] {
            let err =
                validate_typed_rule_fields("block", "popularity", &bad, None, None).unwrap_err();
            assert!(
                matches!(err, AppError::Validation(ref m) if m.contains("ascii_lookalikes")),
                "{bad} must be rejected: {err:?}"
            );
        }
    }

    #[test]
    fn test_validate_typed_rule_fields_rejects_non_object_config() {
        for bad in [
            serde_json::json!([1, 2]),
            serde_json::json!("s"),
            serde_json::json!(3),
            serde_json::json!(null),
        ] {
            let err =
                validate_typed_rule_fields("block", "popularity", &bad, None, None).unwrap_err();
            assert!(
                matches!(err, AppError::Validation(_)),
                "non-object config {bad} must be rejected: {err:?}"
            );
        }
    }

    #[test]
    fn test_validate_typed_rule_fields_scope_consistency() {
        let cfg = serde_json::json!({});
        let repo = Some(Uuid::new_v4());
        // Consistent combinations pass.
        assert!(validate_typed_rule_fields("block", "pattern", &cfg, Some("global"), None).is_ok());
        assert!(
            validate_typed_rule_fields("block", "pattern", &cfg, Some("repository"), repo).is_ok()
        );
        assert!(validate_typed_rule_fields("block", "pattern", &cfg, None, repo).is_ok());
        // Inconsistent or unknown scopes are rejected.
        for (scope, repo_id) in [("global", repo), ("repository", None), ("everywhere", None)] {
            let err = validate_typed_rule_fields("block", "pattern", &cfg, Some(scope), repo_id)
                .unwrap_err();
            assert!(
                matches!(err, AppError::Validation(_)),
                "scope={scope} repo={repo_id:?} must be rejected: {err:?}"
            );
        }
    }

    // -- #4245 / #4246: write-time validation of action and publisher_trust ---

    /// The publisher_trust configs the evaluator would flag as misconfigured,
    /// each paired with the field its 400 message must name.
    fn invalid_publisher_trust_configs() -> Vec<(serde_json::Value, &'static str)> {
        vec![
            (serde_json::json!({}), "trusted_publishers"),
            (
                serde_json::json!({"trusted_publishers": []}),
                "trusted_publishers",
            ),
            (
                serde_json::json!({"trusted_publishers": "acme"}),
                "trusted_publishers",
            ),
            (
                serde_json::json!({"trusted_publishers": ["  ", ""]}),
                "trusted_publishers",
            ),
            (
                serde_json::json!({"trusted_publishers": ["acme"], "match": "vibes"}),
                "match",
            ),
            (
                serde_json::json!({"trusted_publishers": ["acme"], "action": "yolo"}),
                "action",
            ),
        ]
    }

    fn assert_bad_request(err: AppError, needles: &[&str]) {
        use axum::response::IntoResponse;
        let msg = match &err {
            AppError::Validation(m) => m.clone(),
            other => panic!("expected a Validation error, got {other:?}"),
        };
        for needle in needles {
            assert!(
                msg.contains(needle),
                "message {msg:?} must mention {needle:?}"
            );
        }
        assert_eq!(err.into_response().status(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn test_validate_typed_rule_fields_rejects_unknown_action() {
        for bad in ["flag", "Block", "", "deny"] {
            let err =
                validate_typed_rule_fields(bad, "pattern", &serde_json::json!({}), None, None)
                    .unwrap_err();
            assert_bad_request(err, &["action", "allow", "block"]);
        }
        for good in crate::models::curation::CURATION_RULE_ACTIONS {
            assert!(
                validate_typed_rule_fields(good, "pattern", &serde_json::json!({}), None, None)
                    .is_ok(),
                "action {good} must validate"
            );
        }
    }

    #[test]
    fn test_validate_typed_rule_fields_rejects_invalid_publisher_trust_config() {
        for (cfg, field) in invalid_publisher_trust_configs() {
            let err = validate_typed_rule_fields("block", "publisher_trust", &cfg, None, None)
                .unwrap_err();
            assert_bad_request(err, &[field]);
        }
        // The accepted values are listed for the enum-valued fields.
        let err = validate_typed_rule_fields(
            "block",
            "publisher_trust",
            &serde_json::json!({"trusted_publishers": ["acme"], "match": "vibes"}),
            None,
            None,
        )
        .unwrap_err();
        assert_bad_request(err, &["vibes", "attestation", "metadata"]);
        let err = validate_typed_rule_fields(
            "block",
            "publisher_trust",
            &serde_json::json!({"trusted_publishers": ["acme"], "action": "yolo"}),
            None,
            None,
        )
        .unwrap_err();
        assert_bad_request(err, &["yolo", "allow", "flag", "block"]);
    }

    #[test]
    fn test_validate_typed_rule_fields_accepts_valid_publisher_trust_configs() {
        for cfg in [
            serde_json::json!({"trusted_publishers": ["acme"]}),
            serde_json::json!({"trusted_publishers": ["", "acme"]}),
            serde_json::json!({"trusted_publishers": ["acme"], "match": "attestation", "action": "allow"}),
            serde_json::json!({"trusted_publishers": ["acme"], "match": "metadata", "action": "flag"}),
            serde_json::json!({"trusted_publishers": ["acme"], "action": "block"}),
        ] {
            assert!(
                validate_typed_rule_fields("allow", "publisher_trust", &cfg, None, None).is_ok(),
                "{cfg} must validate"
            );
        }
        // The publisher_trust shape is not imposed on other rule types.
        assert!(validate_typed_rule_fields(
            "block",
            "popularity",
            &serde_json::json!({}),
            None,
            None
        )
        .is_ok());
    }

    #[test]
    fn test_openapi_curation_rule_response_has_typed_fields() {
        let spec = curation_spec_json();
        let props = &spec["components"]["schemas"]["RuleResponse"]["properties"];
        for field in ["rule_type", "config", "scope", "warnings"] {
            assert!(
                props.get(field).is_some(),
                "RuleResponse must document {field}"
            );
        }
        // #5159: omitted when empty, so it must not be listed as required.
        let required = spec["components"]["schemas"]["RuleResponse"]["required"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        assert!(
            !required.iter().any(|f| f == "warnings"),
            "warnings is optional: {required:?}"
        );
    }

    // -- proxy-download warnings (#5159) ------------------------------------

    #[test]
    fn test_proxy_inert_part_matches_what_downloads_skip() {
        assert!(proxy_inert_part("publisher_trust", &serde_json::json!({})).is_some());
        assert!(
            proxy_inert_part("popularity", &serde_json::json!({"min_downloads": 500})).is_some()
        );
        // Name checks only (or a threshold the evaluator reads as off): the
        // whole rule runs on downloads.
        for config in [
            serde_json::json!({"download_name_checks": true}),
            serde_json::json!({"min_downloads": 0, "block_typosquat": true, "download_name_checks": true}),
            serde_json::json!({"min_downloads": "500", "download_name_checks": true}),
        ] {
            assert!(
                proxy_inert_part("popularity", &config).is_none(),
                "{config}"
            );
        }
        // #5274: without the opt-in the whole rule is inert on downloads.
        for config in [
            serde_json::json!({}),
            serde_json::json!({"block_typosquat": true}),
            serde_json::json!({"download_name_checks": false}),
        ] {
            let part = proxy_inert_part("popularity", &config).expect("not opted in");
            assert!(part.contains("download_name_checks"), "{config}: {part}");
        }
        assert!(proxy_inert_part("pattern", &serde_json::json!({})).is_none());
    }

    #[test]
    fn test_proxy_inert_warning_by_reach_and_enabled() {
        let pt = serde_json::json!({"trusted_publishers": ["acme"]});
        let global = proxy_inert_warning("publisher_trust", &pt, true, RuleReach::Global)
            .expect("a global publisher_trust rule warns");
        assert!(global.contains("publisher_trust"), "{global}");
        assert!(
            global.contains("staging-repository curation sync"),
            "{global}"
        );
        assert!(global.contains("#5159"), "{global}");

        let threshold = serde_json::json!({"min_downloads": 500, "download_name_checks": true});
        let proxy = proxy_inert_warning("popularity", &threshold, true, RuleReach::ProxyRepo)
            .expect("a threshold on a Remote/Virtual rule warns");
        assert!(proxy.contains("min_downloads"), "{proxy}");
        assert!(proxy.contains("has no effect"), "{proxy}");

        assert_eq!(
            proxy_inert_warning("popularity", &threshold, true, RuleReach::OtherRepo),
            None,
            "a staging repository's rule runs in full on its sync"
        );
        assert_eq!(
            proxy_inert_warning("publisher_trust", &pt, false, RuleReach::Global),
            None,
            "a disabled rule does nothing anywhere"
        );
        assert_eq!(
            proxy_inert_warning(
                "popularity",
                &serde_json::json!({"block_typosquat": true, "download_name_checks": true}),
                true,
                RuleReach::ProxyRepo
            ),
            None
        );
    }

    #[test]
    fn test_rule_response_omits_empty_warnings() {
        let rule = crate::models::curation::CurationRule {
            id: Uuid::new_v4(),
            staging_repo_id: None,
            package_pattern: "*".to_string(),
            version_constraint: "*".to_string(),
            architecture: "*".to_string(),
            action: "allow".to_string(),
            priority: 1,
            reason: "r".to_string(),
            enabled: true,
            rule_type: "pattern".to_string(),
            config: serde_json::json!({}),
            scope: "global".to_string(),
            created_by: None,
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
        };
        let plain = serde_json::to_value(rule_to_response(rule.clone())).unwrap();
        assert!(plain.get("warnings").is_none(), "{plain}");
        let warned = serde_json::to_value(RuleResponse {
            warnings: vec!["w".to_string()],
            ..rule_to_response(rule)
        })
        .unwrap();
        assert_eq!(warned["warnings"], serde_json::json!(["w"]));
    }

    // #5159 through the HANDLERS: create and update return the warning for a
    // rule whose download-side part is inert, and nothing otherwise.
    #[tokio::test]
    async fn test_create_update_rule_warn_when_inert_on_downloads_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        // One case below creates a global rule: hold the global-rule lock so
        // it cannot decide a peer test's evaluation.
        let _guard = tdh::curation_global_serial_lock().await;
        let (admin, aname) = tdh::create_user(&pool).await;
        let (remote, _rk, _rd) = tdh::create_repo(&pool, "remote", "npm").await;
        let (staging, _sk, _sd) = tdh::create_repo(&pool, "staging", "npm").await;
        let state = tdh::build_state(pool.clone(), "/tmp");
        let reason = format!("qa5159-{}", Uuid::new_v4());

        let create = |repo: Option<Uuid>, rule_type: &str, config: serde_json::Value| {
            let state = state.clone();
            let auth = tdh::admin_auth(admin, &aname);
            let req = CreateRuleRequest {
                staging_repo_id: repo,
                package_pattern: "*".to_string(),
                version_constraint: "*".to_string(),
                architecture: "*".to_string(),
                action: "block".to_string(),
                priority: 42,
                reason: reason.clone(),
                enabled: true,
                rule_type: rule_type.to_string(),
                config,
                scope: None,
            };
            async move {
                super::create_rule(State(state), Extension(auth), Json(req))
                    .await
                    .expect("create succeeds; a warning never rejects")
                    .1
                     .0
            }
        };
        let threshold = serde_json::json!({"min_downloads": 500, "download_name_checks": true});
        let name_only = serde_json::json!({"block_typosquat": true, "download_name_checks": true});

        let on_remote = create(Some(remote), "popularity", threshold.clone()).await;
        let name_checks = create(Some(remote), "popularity", name_only.clone()).await;
        let on_staging = create(Some(staging), "popularity", threshold.clone()).await;
        let not_opted_in = create(
            Some(remote),
            "popularity",
            serde_json::json!({"block_typosquat": true}),
        )
        .await;
        let global_pt = create(
            None,
            "publisher_trust",
            serde_json::json!({"trusted_publishers": ["acme"], "action": "flag"}),
        )
        .await;
        // Delete the global rule straight away; only its response matters.
        CurationService::new(pool.clone())
            .delete_rule(global_pt.id)
            .await
            .expect("delete global rule");

        assert_eq!(on_remote.warnings.len(), 1, "{:?}", on_remote.warnings);
        assert!(on_remote.warnings[0].contains("min_downloads"));
        assert!(
            name_checks.warnings.is_empty(),
            "{:?}",
            name_checks.warnings
        );
        assert!(on_staging.warnings.is_empty(), "{:?}", on_staging.warnings);
        assert_eq!(
            not_opted_in.warnings.len(),
            1,
            "{:?}",
            not_opted_in.warnings
        );
        assert!(not_opted_in.warnings[0].contains("download_name_checks"));
        assert_eq!(global_pt.warnings.len(), 1, "{:?}", global_pt.warnings);
        assert!(global_pt.warnings[0].contains("publisher_trust"));

        // Update: adding a threshold to the name-only rule warns; disabling
        // the rule clears it.
        let update = |enabled: bool, config: serde_json::Value| UpdateRuleRequest {
            package_pattern: "*".to_string(),
            version_constraint: "*".to_string(),
            architecture: "*".to_string(),
            action: "block".to_string(),
            priority: 42,
            reason: reason.clone(),
            enabled,
            rule_type: "popularity".to_string(),
            config,
        };
        let updated = super::update_rule(
            State(state.clone()),
            Extension(tdh::admin_auth(admin, &aname)),
            Path(name_checks.id),
            Json(update(true, threshold.clone())),
        )
        .await
        .expect("update succeeds")
        .0;
        assert_eq!(updated.warnings.len(), 1, "{:?}", updated.warnings);
        let disabled = super::update_rule(
            State(state.clone()),
            Extension(tdh::admin_auth(admin, &aname)),
            Path(name_checks.id),
            Json(update(false, threshold)),
        )
        .await
        .expect("update succeeds")
        .0;
        assert!(disabled.warnings.is_empty(), "{:?}", disabled.warnings);

        // A read never carries warnings.
        let read = super::get_rule(
            State(state),
            Extension(tdh::admin_auth(admin, &aname)),
            Path(on_remote.id),
        )
        .await
        .expect("get rule")
        .0;
        assert!(read.warnings.is_empty());

        tdh::cleanup(&pool, remote, admin).await;
        tdh::cleanup(&pool, staging, admin).await;
    }

    // #7665: a rule created with `enabled: false` is stored disabled; without
    // the field it is enabled.
    #[tokio::test]
    async fn test_create_rule_honours_enabled_db_7665() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (admin, aname) = tdh::create_user(&pool).await;
        let (staging, _sk, _sd) = tdh::create_repo(&pool, "staging", "npm").await;
        let state = tdh::build_state(pool.clone(), "/tmp");

        let mut stored = Vec::new();
        for enabled in [Some(false), Some(true), None] {
            let mut body = serde_json::json!({
                "staging_repo_id": staging,
                "package_pattern": "example-*",
                "action": "block",
                "reason": "test"
            });
            if let Some(enabled) = enabled {
                body["enabled"] = enabled.into();
            }
            let req: CreateRuleRequest = serde_json::from_value(body).expect("create body");
            let created = super::create_rule(
                State(state.clone()),
                Extension(tdh::admin_auth(admin, &aname)),
                Json(req),
            )
            .await
            .expect("create rule")
            .1
             .0;
            let row: bool = sqlx::query_scalar("SELECT enabled FROM curation_rules WHERE id = $1")
                .bind(created.id)
                .fetch_one(&pool)
                .await
                .expect("read rule");
            stored.push((created.enabled, row));
        }
        tdh::cleanup(&pool, staging, admin).await;

        assert_eq!(stored, [(false, false), (true, true), (true, true)]);
    }

    // #2947 DB round-trip through the HANDLERS: an admin creates a global
    // publisher_trust rule (no repo), it persists with rule_type/config/scope,
    // shows up in the scope=global listing, and deletes cleanly.
    #[tokio::test]
    async fn test_create_list_delete_global_typed_rule_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        // The rule is global and now has a valid (so decisive) config: hold
        // the global-rule lock so it cannot leak into a peer's evaluation.
        let _guard = tdh::curation_global_serial_lock().await;
        let (admin, aname) = tdh::create_user(&pool).await;
        let state = tdh::build_state(pool.clone(), "/tmp");

        let created = super::create_rule(
            State(state.clone()),
            Extension(tdh::admin_auth(admin, &aname)),
            Json(CreateRuleRequest {
                staging_repo_id: None,
                package_pattern: "*".to_string(),
                version_constraint: "*".to_string(),
                architecture: "*".to_string(),
                action: "block".to_string(),
                priority: 42,
                reason: "publisher below trust floor (#2947 test)".to_string(),
                enabled: true,
                rule_type: "publisher_trust".to_string(),
                config: serde_json::json!({"min_trust": 0.9, "trusted_publishers": ["acme"]}),
                scope: Some("global".to_string()),
            }),
        )
        .await
        .expect("admin creates a global typed rule");
        let rule = created.1 .0;
        assert_eq!(rule.rule_type, "publisher_trust");
        assert_eq!(
            rule.config,
            serde_json::json!({"min_trust": 0.9, "trusted_publishers": ["acme"]})
        );
        assert_eq!(rule.scope, "global");
        assert!(rule.staging_repo_id.is_none());

        // scope=global listing (admin-only) contains it.
        let mut params = std::collections::HashMap::new();
        params.insert("scope".to_string(), "global".to_string());
        let listed = super::list_rules(
            State(state.clone()),
            Extension(tdh::admin_auth(admin, &aname)),
            Query(params.clone()),
        )
        .await
        .expect("admin lists global rules");
        assert!(
            listed.0.iter().any(|r| r.id == rule.id),
            "global listing must contain the created rule"
        );

        // Non-admin cannot read the instance-wide baseline.
        let denied = super::list_rules(
            State(state.clone()),
            Extension(tdh::make_auth(admin, &aname)),
            Query(params),
        )
        .await;
        assert!(
            matches!(denied, Err(AppError::Authorization(_))),
            "scope=global listing must be admin-only: {denied:?}"
        );

        // A bad rule_type is rejected before touching the DB.
        let invalid = super::create_rule(
            State(state.clone()),
            Extension(tdh::admin_auth(admin, &aname)),
            Json(CreateRuleRequest {
                staging_repo_id: None,
                package_pattern: "*".to_string(),
                version_constraint: "*".to_string(),
                architecture: "*".to_string(),
                action: "block".to_string(),
                priority: 42,
                reason: "bad".to_string(),
                enabled: true,
                rule_type: "mystery".to_string(),
                config: serde_json::json!({}),
                scope: None,
            }),
        )
        .await;
        assert!(
            matches!(invalid, Err(AppError::Validation(_))),
            "unknown rule_type must be rejected: {invalid:?}"
        );

        let deleted = super::delete_rule(
            State(state),
            Extension(tdh::admin_auth(admin, &aname)),
            Path(rule.id),
        )
        .await
        .expect("admin deletes the typed rule");
        assert_eq!(deleted, StatusCode::NO_CONTENT);

        tdh::cleanup_user(&pool, admin).await;
    }

    // #4245 / #4246 through the HANDLERS against a real DB: every invalid
    // shape is a 400 on both create and update (never the constraint-violation
    // 500), nothing is written, and valid shapes still succeed.
    #[tokio::test]
    async fn test_create_update_rule_reject_invalid_action_and_config_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (admin, aname) = tdh::create_user(&pool).await;
        // Repo-scoped, not global: a global rule would leak into concurrent
        // tests that evaluate curation for their own repos.
        let (staging, _sk, _sd) = tdh::create_repo(&pool, "local", "rpm").await;
        let state = tdh::build_state(pool.clone(), "/tmp");
        let reason = format!("qa4245-{}", Uuid::new_v4());

        let create_req =
            |action: &str, rule_type: &str, config: serde_json::Value| CreateRuleRequest {
                staging_repo_id: Some(staging),
                package_pattern: "*".to_string(),
                version_constraint: "*".to_string(),
                architecture: "*".to_string(),
                action: action.to_string(),
                priority: 42,
                reason: reason.clone(),
                enabled: true,
                rule_type: rule_type.to_string(),
                config,
                scope: Some("repository".to_string()),
            };
        let update_req =
            |action: &str, rule_type: &str, config: serde_json::Value| UpdateRuleRequest {
                package_pattern: "*".to_string(),
                version_constraint: "*".to_string(),
                architecture: "*".to_string(),
                action: action.to_string(),
                priority: 42,
                reason: reason.clone(),
                enabled: true,
                rule_type: rule_type.to_string(),
                config,
            };
        let valid_pt = serde_json::json!({
            "trusted_publishers": ["acme"],
            "match": "metadata",
            "action": "block"
        });

        // Valid shapes still succeed: a pattern rule and a publisher_trust rule.
        let pattern_rule = super::create_rule(
            State(state.clone()),
            Extension(tdh::admin_auth(admin, &aname)),
            Json(create_req("allow", "pattern", serde_json::json!({}))),
        )
        .await
        .expect("valid pattern rule is created")
        .1
         .0;
        let pt_rule = super::create_rule(
            State(state.clone()),
            Extension(tdh::admin_auth(admin, &aname)),
            Json(create_req("block", "publisher_trust", valid_pt.clone())),
        )
        .await
        .expect("valid publisher_trust rule is created")
        .1
         .0;
        assert_eq!(pt_rule.config, valid_pt);

        // (action, rule_type, config, what the message must name)
        let mut invalid: Vec<(&str, &str, serde_json::Value, Vec<&str>)> = vec![
            (
                "flag",
                "pattern",
                serde_json::json!({}),
                vec!["action", "allow", "block"],
            ),
            (
                "flag",
                "publisher_trust",
                valid_pt.clone(),
                vec!["action", "allow", "block"],
            ),
        ];
        for (cfg, field) in invalid_publisher_trust_configs() {
            invalid.push(("block", "publisher_trust", cfg, vec![field]));
        }

        for (action, rule_type, cfg, needles) in &invalid {
            let err = super::create_rule(
                State(state.clone()),
                Extension(tdh::admin_auth(admin, &aname)),
                Json(create_req(action, rule_type, cfg.clone())),
            )
            .await
            .expect_err("invalid create must be rejected");
            assert_bad_request(err, needles);

            let target = if *rule_type == "pattern" {
                pattern_rule.id
            } else {
                pt_rule.id
            };
            let err = super::update_rule(
                State(state.clone()),
                Extension(tdh::admin_auth(admin, &aname)),
                Path(target),
                Json(update_req(action, rule_type, cfg.clone())),
            )
            .await
            .expect_err("invalid update must be rejected");
            assert_bad_request(err, needles);
        }

        // No invalid create was written, and no invalid update changed a row.
        let stored: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM curation_rules WHERE reason = $1")
                .bind(&reason)
                .fetch_one(&pool)
                .await
                .expect("count rules");
        assert_eq!(stored, 2, "only the two valid rules may exist");
        let after = CurationService::new(pool.clone())
            .get_rule(pt_rule.id)
            .await
            .expect("reload publisher_trust rule");
        assert_eq!(after.config, valid_pt);
        assert_eq!(after.action, "block");

        // A valid update still succeeds.
        let updated_cfg =
            serde_json::json!({"trusted_publishers": ["acme", "other"], "action": "flag"});
        let updated = super::update_rule(
            State(state.clone()),
            Extension(tdh::admin_auth(admin, &aname)),
            Path(pt_rule.id),
            Json(update_req("allow", "publisher_trust", updated_cfg.clone())),
        )
        .await
        .expect("valid update succeeds")
        .0;
        assert_eq!(updated.action, "allow");
        assert_eq!(updated.config, updated_cfg);

        // Deleting the staging repo cascades to its rules.
        tdh::cleanup(&pool, staging, admin).await;
    }

    // ----------------------------------------------------------------------
    // #2443 cross-repo authorization for the curation read routes.
    // ----------------------------------------------------------------------

    #[cfg(test)]
    async fn seed_rule(pool: &sqlx::PgPool, staging: Uuid) -> Uuid {
        sqlx::query_scalar(
            "INSERT INTO curation_rules \
             (staging_repo_id, package_pattern, version_constraint, architecture, action, \
              priority, reason, enabled) \
             VALUES ($1, 'evil-*', '*', '*', 'block', 100, 'qa2443', true) RETURNING id",
        )
        .bind(staging)
        .fetch_one(pool)
        .await
        .expect("seed curation rule")
    }

    // get_rule: non-member -> existence-hiding 404; member -> 200; public -> 200.
    #[tokio::test]
    async fn test_get_rule_cross_tenant_authz_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (staging, _sk, _sd) = tdh::create_repo(&pool, "local", "rpm").await;
        let rule = seed_rule(&pool, staging).await;
        let (member, mname) = tdh::create_user(&pool).await;
        let (outsider, oname) = tdh::create_user(&pool).await;
        tdh::grant_repo_access(&pool, staging, member).await;
        let state = tdh::build_state(pool.clone(), "/tmp");

        let denied = super::get_rule(
            State(state.clone()),
            Extension(tdh::make_auth(outsider, &oname)),
            Path(rule),
        )
        .await;
        assert!(
            matches!(denied, Err(AppError::NotFound(_))),
            "non-member must 404: {denied:?}"
        );

        // hidden vs absent rule id -> same 404 body (no existence oracle).
        let absent = super::get_rule(
            State(state.clone()),
            Extension(tdh::make_auth(outsider, &oname)),
            Path(Uuid::new_v4()),
        )
        .await;
        match (&denied, &absent) {
            (Err(AppError::NotFound(a)), Err(AppError::NotFound(b))) => {
                assert_eq!(a, b, "hidden vs absent rule 404 bodies must match")
            }
            _ => panic!("both hidden and absent must be NotFound: {denied:?} {absent:?}"),
        }

        let seen = super::get_rule(
            State(state.clone()),
            Extension(tdh::make_auth(member, &mname)),
            Path(rule),
        )
        .await;
        assert!(
            seen.is_ok(),
            "member of staging repo must see rule: {seen:?}"
        );

        // admin sees it too.
        let admin = super::get_rule(
            State(state.clone()),
            Extension(tdh::admin_auth(outsider, &oname)),
            Path(rule),
        )
        .await;
        assert!(admin.is_ok(), "admin must see rule: {admin:?}");

        // public flip -> non-member passes.
        sqlx::query("UPDATE repositories SET is_public = true WHERE id = $1")
            .bind(staging)
            .execute(&pool)
            .await
            .unwrap();
        let public = super::get_rule(
            State(state),
            Extension(tdh::make_auth(outsider, &oname)),
            Path(rule),
        )
        .await;
        assert!(public.is_ok(), "public repo rule is visible: {public:?}");

        tdh::cleanup(&pool, staging, member).await;
        tdh::cleanup_user(&pool, outsider).await;
    }

    #[cfg(test)]
    async fn seed_package(pool: &sqlx::PgPool, staging: Uuid, remote: Uuid) -> Uuid {
        sqlx::query_scalar(
            "INSERT INTO curation_packages \
             (staging_repo_id, remote_repo_id, format, package_name, version, upstream_path) \
             VALUES ($1, $2, 'rpm', 'pkg2443', '1.0', '/pkg2443') RETURNING id",
        )
        .bind(staging)
        .bind(remote)
        .fetch_one(pool)
        .await
        .expect("seed curation package")
    }

    // get_package: non-member -> existence-hiding 404; member -> 200.
    #[tokio::test]
    async fn test_get_package_cross_tenant_authz_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (staging, _sk, _sd) = tdh::create_repo(&pool, "local", "rpm").await;
        let (remote, _rk, _rd) = tdh::create_repo(&pool, "remote", "rpm").await;
        let pkg = seed_package(&pool, staging, remote).await;
        let (member, mname) = tdh::create_user(&pool).await;
        let (outsider, oname) = tdh::create_user(&pool).await;
        tdh::grant_repo_access(&pool, staging, member).await;
        let state = tdh::build_state(pool.clone(), "/tmp");

        let denied = super::get_package(
            State(state.clone()),
            Extension(tdh::make_auth(outsider, &oname)),
            Path(pkg),
        )
        .await;
        assert!(
            matches!(denied, Err(AppError::NotFound(_))),
            "non-member must 404: {denied:?}"
        );

        let seen = super::get_package(
            State(state),
            Extension(tdh::make_auth(member, &mname)),
            Path(pkg),
        )
        .await;
        assert!(
            seen.is_ok(),
            "member of staging repo must see package: {seen:?}"
        );

        tdh::cleanup(&pool, staging, member).await;
        tdh::cleanup(&pool, remote, outsider).await;
    }

    // stats: non-member of the staging repo -> 404.
    #[tokio::test]
    async fn test_stats_non_member_404_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (staging, _sk, _sd) = tdh::create_repo(&pool, "local", "rpm").await;
        let (outsider, oname) = tdh::create_user(&pool).await;
        let state = tdh::build_state(pool.clone(), "/tmp");
        let denied = super::stats(
            State(state),
            Extension(tdh::make_auth(outsider, &oname)),
            Query(StatsQuery {
                staging_repo_id: staging,
            }),
        )
        .await;
        assert!(
            matches!(denied, Err(AppError::NotFound(_))),
            "non-member must 404 on stats: {denied:?}"
        );
        tdh::cleanup(&pool, staging, outsider).await;
    }

    // list_rules: unfiltered aggregate is admin-only.
    #[tokio::test]
    async fn test_list_rules_unfiltered_admin_only_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user, uname) = tdh::create_user(&pool).await;
        let state = tdh::build_state(pool.clone(), "/tmp");
        let denied = super::list_rules(
            State(state.clone()),
            Extension(tdh::make_auth(user, &uname)),
            Query(std::collections::HashMap::new()),
        )
        .await;
        assert!(
            matches!(denied, Err(AppError::Authorization(_))),
            "unfiltered curation rules list must be admin-only: {denied:?}"
        );
        let admin_ok = super::list_rules(
            State(state),
            Extension(tdh::admin_auth(user, &uname)),
            Query(std::collections::HashMap::new()),
        )
        .await;
        assert!(admin_ok.is_ok(), "admin sees the aggregate: {admin_ok:?}");
        tdh::cleanup_user(&pool, user).await;
    }

    // ----------------------------------------------------------------------
    // #2447 router-level (oneshot) coverage for the `/packages/:id` routes.
    //
    // The existing curation tests invoke the handler functions directly with a
    // synthetic `Path(uuid)`, so a broken route *registration* is invisible to
    // them. These tests drive the real `router()` through `tower::oneshot`, so
    // a route that does not match (e.g. an axum-0.8 `{id}` string on this
    // axum-0.7 router) surfaces as a router-layer 404 and fails the assertion.
    // ----------------------------------------------------------------------

    // GET /packages/:id must reach the handler and, for a real package viewed by
    // an admin, return 200 with the id echoed back — proving both that the route
    // matches and that the positional `Path<Uuid>` binds the right segment. On
    // the pre-fix `{id}` registration this is a router 404.
    #[tokio::test]
    async fn test_get_package_route_resolves_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        use axum::body::Body;
        use axum::http::Request;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (staging, _sk, _sd) = tdh::create_repo(&pool, "local", "rpm").await;
        let (remote, _rk, _rd) = tdh::create_repo(&pool, "remote", "rpm").await;
        let pkg = seed_package(&pool, staging, remote).await;
        let (admin, aname) = tdh::create_user(&pool).await;
        let state = tdh::build_state(pool.clone(), "/tmp");
        let router =
            tdh::router_with_auth_ext(super::router(), state, tdh::admin_auth(admin, &aname));

        let req = Request::builder()
            .method("GET")
            .uri(format!("/packages/{pkg}"))
            .body(Body::empty())
            .expect("build GET request");
        let (status, body) = tdh::send(router, req).await;

        assert_ne!(
            status.as_u16(),
            404,
            "GET /packages/:id must match a route, not a router 404; body: {}",
            String::from_utf8_lossy(&body)
        );
        assert_eq!(status.as_u16(), 200, "admin GET of a seeded package is 200");
        let json: serde_json::Value = serde_json::from_slice(&body).expect("parse body json");
        assert_eq!(
            json["id"].as_str(),
            Some(pkg.to_string().as_str()),
            "response id must echo the path uuid"
        );

        tdh::cleanup(&pool, staging, admin).await;
        tdh::cleanup(&pool, remote, admin).await;
    }

    // POST /packages/:id/approve and /packages/:id/block must resolve to their
    // handlers. A non-admin caller hits `require_admin()` first and gets a 403 —
    // never a router 404 — which proves the routes match without depending on any
    // seeded package. On the pre-fix `{id}` registration both are router 404s.
    #[tokio::test]
    async fn test_approve_block_routes_resolve_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        use axum::body::Body;
        use axum::http::Request;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user, uname) = tdh::create_user(&pool).await;
        let state = tdh::build_state(pool.clone(), "/tmp");
        let id = Uuid::new_v4();

        for suffix in ["approve", "block"] {
            let router = tdh::router_with_auth_ext(
                super::router(),
                state.clone(),
                tdh::make_auth(user, &uname),
            );
            let req = Request::builder()
                .method("POST")
                .uri(format!("/packages/{id}/{suffix}"))
                .body(Body::empty())
                .expect("build POST request");
            let (status, body) = tdh::send(router, req).await;

            assert_ne!(
                status.as_u16(),
                404,
                "POST /packages/:id/{suffix} must match a route, not a router 404; body: {}",
                String::from_utf8_lossy(&body)
            );
            assert_eq!(
                status.as_u16(),
                403,
                "non-admin POST /packages/:id/{suffix} is rejected by require_admin (403)"
            );
        }

        tdh::cleanup_user(&pool, user).await;
    }

    // ----------------------------------------------------------------------
    // #2357 — manual sync trigger authz (pure) + search / trigger (DB).
    // ----------------------------------------------------------------------

    #[test]
    fn test_ensure_sync_authorized_pure() {
        // admin passes; scoped token passes; neither is rejected.
        assert!(super::ensure_sync_authorized(true, false).is_ok());
        assert!(super::ensure_sync_authorized(false, true).is_ok());
        let denied = super::ensure_sync_authorized(false, false);
        assert!(
            matches!(denied, Err(AppError::Authorization(_))),
            "no admin + no scope must be rejected: {denied:?}"
        );
    }

    #[test]
    fn test_sync_tenant_access_allowed_pure() {
        // Admin flag does NOT bypass: only a grant or a public repo allows.
        assert!(super::sync_tenant_access_allowed(true, false, true));
        assert!(super::sync_tenant_access_allowed(true, true, false)); // public repo
        assert!(!super::sync_tenant_access_allowed(true, false, false));
        // GHSA-8jr5-m466-gr96: outside the token's repository scope nothing
        // passes, public repository and grant included.
        for (public, grant) in [(true, true), (true, false), (false, true), (false, false)] {
            assert!(!super::sync_tenant_access_allowed(false, public, grant));
        }
    }

    #[test]
    fn test_sync_refusal_pure() {
        let remote = Some(("src", Some("https://u")));
        assert_eq!(super::sync_refusal("k", true, "rpm", true, remote), None);
        assert_eq!(super::sync_refusal("k", true, "yarn", true, remote), None);
        let cases = [
            ((true, "rpm", true, None), "no curation source"),
            (
                (true, "rpm", true, Some(("src", None))),
                "has no upstream URL",
            ),
            ((true, "rpm", false, remote), "curation is not enabled"),
            ((true, "maven", true, remote), "not available for maven"),
            ((false, "rpm", true, remote), "is not a staging repository"),
        ];
        for ((staging, format, enabled, source), want) in cases {
            let reason = super::sync_refusal("k", staging, format, enabled, source)
                .unwrap_or_else(|| panic!("{want}: expected a refusal"));
            assert!(reason.contains(want), "{reason}");
        }
    }

    // #5207: a staging repository with no curation source answered 200
    // `succeeded: true` for a pass that did nothing. It is a 409 naming the
    // missing source now, and linking the source through PATCH (the field
    // #5207 adds) makes the same trigger run.
    #[tokio::test]
    async fn test_trigger_sync_without_source_refused_until_linked_db() {
        use crate::api::handlers::repositories::{update_repository, UpdateRepositoryRequest};
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        // PyPI: an on-demand family, so a linked pass evaluates the (empty)
        // queue the proxy filled and sends no request.
        let (staging, skey, _sd) = tdh::create_repo(&pool, "staging", "pypi").await;
        let (remote, rkey, _rd) = tdh::create_repo(&pool, "remote", "pypi").await;
        sqlx::query("UPDATE repositories SET curation_enabled = true WHERE id = $1")
            .bind(staging)
            .execute(&pool)
            .await
            .unwrap();
        // Loopback upstream, which the upstream URL validation refuses.
        sqlx::query("UPDATE repositories SET upstream_url = 'http://127.0.0.1:1' WHERE id = $1")
            .bind(remote)
            .execute(&pool)
            .await
            .unwrap();
        let (admin, aname) = tdh::create_user(&pool).await;
        tdh::grant_repo_access(&pool, staging, admin).await;
        let state = tdh::build_state(pool.clone(), "/tmp");
        let trigger = || {
            super::trigger_sync(
                State(state.clone()),
                Extension(tdh::admin_auth(admin, &aname)),
                Path(skey.clone()),
            )
        };

        match trigger().await {
            Err(AppError::Conflict(reason)) => {
                assert!(reason.contains("no curation source"), "{reason}")
            }
            other => panic!("a sync with no curation source must be a 409: {other:?}"),
        }
        assert_eq!(
            tdh::audit_count(&pool, staging, "CURATION_SYNC_TRIGGERED").await,
            0,
            "a refused trigger ran nothing"
        );

        let patch: UpdateRepositoryRequest =
            serde_json::from_value(serde_json::json!({ "curation_source_repository_key": rkey }))
                .unwrap();
        let crate::api::extractors::Json(updated) = update_repository(
            State(state.clone()),
            Extension(Some(tdh::admin_auth(admin, &aname))),
            Path(skey.clone()),
            crate::api::extractors::Json(patch),
        )
        .await
        .expect("link the curation source");
        assert_eq!(updated.curation_source_repo_id, Some(remote));

        // The sync would skip a source whose upstream URL is refused, so that
        // is a 409 too, not a pass that did nothing and succeeded.
        match trigger().await {
            Err(AppError::Conflict(reason)) => {
                assert!(reason.contains("is not allowed"), "{reason}")
            }
            other => panic!("a refused upstream URL must be a 409: {other:?}"),
        }

        let (server, _allowlisted) = tdh::non_loopback_mock_server().await;
        sqlx::query("UPDATE repositories SET upstream_url = $2 WHERE id = $1")
            .bind(remote)
            .bind(server.uri())
            .execute(&pool)
            .await
            .unwrap();
        let (status, Json(ran)) = trigger().await.expect("a linked sync runs");
        assert_eq!(status, StatusCode::OK);
        assert!(ran.triggered && ran.succeeded, "{ran:?}");

        tdh::cleanup(&pool, staging, admin).await;
        tdh::cleanup(&pool, remote, admin).await;
    }

    /// An API-token principal carrying the admin-mintable `trigger:sync` scope.
    fn sync_scope_token(user_id: Uuid, username: &str) -> AuthExtension {
        AuthExtension {
            user_id,
            username: username.to_string(),
            email: format!("{username}@test.local"),
            is_admin: false,
            is_api_token: true,
            is_service_account: false,
            scopes: Some(vec!["trigger:sync".to_string()]),
            allowed_repo_ids: crate::models::access_scope::AccessScope::Admin,
            iat_ms: None,
        }
    }

    // POST /repos/{key}/sync: anon-ish non-admin (no scope) -> 403;
    // authorized admin -> 200 and exactly one CURATION_SYNC_TRIGGERED audit row.
    #[tokio::test]
    async fn test_trigger_sync_authz_and_audit_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        // A PyPI curation staging repo (an on-demand family): the sync pass
        // evaluates the empty queue and sends no request — the trigger's
        // authz + audit behavior is what we assert.
        let (staging, skey, _sd) = tdh::create_repo(&pool, "staging", "pypi").await;
        let (remote, _rk, _rd) = tdh::create_repo(&pool, "remote", "pypi").await;
        sqlx::query(
            "UPDATE repositories SET curation_enabled = true, curation_source_repo_id = $2 WHERE id = $1",
        )
        .bind(staging)
        .bind(remote)
        .execute(&pool)
        .await
        .unwrap();
        // An allowlisted upstream the trigger accepts (#5207 refuses one the
        // upstream URL validation would skip); nothing is fetched from it.
        let (server, _allowlisted) = tdh::non_loopback_mock_server().await;
        sqlx::query("UPDATE repositories SET upstream_url = $2 WHERE id = $1")
            .bind(remote)
            .bind(server.uri())
            .execute(&pool)
            .await
            .unwrap();

        let (user, uname) = tdh::create_user(&pool).await;
        let (admin, aname) = tdh::create_user(&pool).await;
        // The admin genuinely owns this tenant: grant a repo-scoped assignment so
        // the (admin-flag-independent) tenant gate passes. This models a real
        // super-admin/tenant owner, not a foreign-tenant admin (which the
        // cross-tenant test asserts is refused).
        tdh::grant_repo_access(&pool, staging, admin).await;
        let state = tdh::build_state(pool.clone(), "/tmp");

        // Non-admin, no scope -> 403 (no sync, no audit).
        let denied = super::trigger_sync(
            State(state.clone()),
            Extension(tdh::make_auth(user, &uname)),
            Path(skey.clone()),
        )
        .await;
        assert!(
            matches!(denied, Err(AppError::Authorization(_))),
            "non-admin without trigger:sync must be 403: {denied:?}"
        );

        // Authorized admin -> 200, triggered, and one audit row for the repo.
        let ok = super::trigger_sync(
            State(state.clone()),
            Extension(tdh::admin_auth(admin, &aname)),
            Path(skey.clone()),
        )
        .await;
        assert!(ok.is_ok(), "admin trigger must succeed: {ok:?}");
        assert!(ok.unwrap().1.triggered);

        let audits = tdh::audit_count(&pool, staging, "CURATION_SYNC_TRIGGERED").await;
        assert_eq!(
            audits, 1,
            "an authorized sync trigger must write exactly one audit_log row"
        );

        // A scoped API token also passes the global gate (tenant check applies).
        let scoped = super::trigger_sync(
            State(state),
            Extension(sync_scope_token(admin, &aname)),
            Path(skey),
        )
        .await;
        assert!(
            scoped.is_ok(),
            "trigger:sync-scoped token passes the global gate: {scoped:?}"
        );

        tdh::cleanup(&pool, staging, user).await;
        tdh::cleanup(&pool, remote, admin).await;
    }

    /// GHSA-8jr5-m466-gr96. Formal model
    /// `formal/ArtifactKeeper/Auth/RepoMutationGates.lean`,
    /// `curation_scope_confined`: the curation sync, version-create and
    /// publish routes are confined to the token's repository restriction
    /// (#3901). A `trigger:sync` token restricted to another repository is
    /// refused on a public staging repository, and so is a repository-scoped
    /// admin token whose owner holds a grant on it. The same token restricted
    /// to the staging repository gets past the gates.
    #[tokio::test]
    async fn scoped_token_cannot_curate_outside_scope_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::models::access_scope::AccessScope;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (staging, skey, _sd) = tdh::create_repo(&pool, "staging", "rpm").await;
        let (other, _ok, _od) = tdh::create_repo(&pool, "local", "generic").await;
        sqlx::query("UPDATE repositories SET visibility = 'public' WHERE id = $1")
            .bind(staging)
            .execute(&pool)
            .await
            .unwrap();
        let (user, uname) = tdh::create_user(&pool).await;
        let (admin, aname) = tdh::create_user(&pool).await;
        tdh::grant_repo_access(&pool, staging, admin).await;
        let state = tdh::build_state(pool.clone(), "/tmp");

        let restricted = |mut a: AuthExtension, ids: Vec<Uuid>| {
            a.allowed_repo_ids = AccessScope::Restricted(ids);
            a
        };
        let sync_token_elsewhere = restricted(sync_scope_token(user, &uname), vec![other]);
        let scoped_admin_elsewhere = restricted(
            AuthExtension {
                is_admin: true,
                is_api_token: true,
                scopes: Some(vec!["admin".to_string()]),
                ..tdh::make_auth(admin, &aname)
            },
            vec![other],
        );
        let sync_token_in_scope = restricted(sync_scope_token(user, &uname), vec![staging]);

        let mut outcomes = Vec::new();
        for (who, auth) in [
            ("trigger:sync token", &sync_token_elsewhere),
            ("scoped admin token", &scoped_admin_elsewhere),
        ] {
            let sync = super::trigger_sync(
                State(state.clone()),
                Extension(auth.clone()),
                Path(skey.clone()),
            )
            .await
            .map(|_| ());
            let create = super::create_version(
                State(state.clone()),
                Extension(auth.clone()),
                Path(skey.clone()),
            )
            .await
            .map(|_| ());
            let publish = super::publish_version(
                State(state.clone()),
                Extension(auth.clone()),
                Path((skey.clone(), 1)),
            )
            .await
            .map(|_| ());
            outcomes.push((who, sync, create, publish));
        }
        let in_scope_sync = super::trigger_sync(
            State(state.clone()),
            Extension(sync_token_in_scope.clone()),
            Path(skey.clone()),
        )
        .await
        .map(|_| ());
        let in_scope_create = super::create_version(
            State(state),
            Extension(sync_token_in_scope),
            Path(skey.clone()),
        )
        .await
        .map(|_| ());

        tdh::cleanup(&pool, staging, user).await;
        tdh::cleanup(&pool, other, admin).await;

        for (who, sync, create, publish) in outcomes {
            for (route, result) in [
                ("sync", sync),
                ("create version", create),
                ("publish", publish),
            ] {
                assert!(
                    matches!(result, Err(AppError::Authorization(_))),
                    "{who} restricted to another repository must be refused {route} \
                     on public staging repo: {result:?}"
                );
            }
        }
        for (route, result) in [("sync", in_scope_sync), ("create version", in_scope_create)] {
            assert!(
                !matches!(
                    result,
                    Err(AppError::Authorization(_)) | Err(AppError::NotFound(_))
                ),
                "a token restricted to the staging repo passes the {route} gates: {result:?}"
            );
        }
    }

    // Wrong-tenant admin-capable principal (repo-scoped admin, no grant on a
    // PRIVATE repo) must be refused by the tenant gate even though is_admin.
    #[tokio::test]
    async fn test_trigger_sync_cross_tenant_admin_rejected_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (staging, skey, _sd) = tdh::create_repo(&pool, "staging", "rpm").await;
        let (other_user, ouname) = tdh::create_user(&pool).await;
        let state = tdh::build_state(pool.clone(), "/tmp");

        // A tenant-scoped admin (is_admin=true) with NO grant on this private
        // repo. `admin_auth` uses AccessScope::Admin, but the tenant gate keys
        // off `user_can_access_repo`, which this user does not have.
        let denied = super::trigger_sync(
            State(state),
            Extension(tdh::admin_auth(other_user, &ouname)),
            Path(skey),
        )
        .await;
        assert!(
            matches!(denied, Err(AppError::Authorization(_))),
            "admin-capable principal without a tenant grant must be 403: {denied:?}"
        );

        tdh::cleanup(&pool, staging, other_user).await;
    }

    // GET /repos/{key}/packages/search: non-member -> existence-hiding 404;
    // member -> 200 with the NEVRA rows filtered by the name query.
    #[tokio::test]
    async fn test_search_packages_tenant_and_filter_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (staging, skey, _sd) = tdh::create_repo(&pool, "staging", "rpm").await;
        let (remote, _rk, _rd) = tdh::create_repo(&pool, "remote", "rpm").await;
        // Seed two RPM packages so the name filter is exercised.
        for (name, arch) in [("bash", "x86_64"), ("curl", "x86_64")] {
            sqlx::query(
                "INSERT INTO curation_packages \
                 (staging_repo_id, remote_repo_id, format, package_name, version, release, architecture, upstream_path, status) \
                 VALUES ($1, $2, 'rpm', $3, '5.1.8', '1.el9', $4, $5, 'approved')",
            )
            .bind(staging)
            .bind(remote)
            .bind(name)
            .bind(arch)
            .bind(format!("Packages/{name}.rpm"))
            .execute(&pool)
            .await
            .expect("seed curation package");
        }

        let (member, mname) = tdh::create_user(&pool).await;
        let (outsider, oname) = tdh::create_user(&pool).await;
        tdh::grant_repo_access(&pool, staging, member).await;
        let state = tdh::build_state(pool.clone(), "/tmp");

        // Non-member -> 404 (existence-hiding).
        let denied = super::search_packages(
            State(state.clone()),
            Extension(tdh::make_auth(outsider, &oname)),
            Path(skey.clone()),
            Query(PackageSearchQuery {
                q: Some("bash".to_string()),
                arch: None,
                status: None,
                limit: 50,
                offset: 0,
            }),
        )
        .await;
        assert!(
            matches!(denied, Err(AppError::NotFound(_))),
            "non-member search must 404: {denied:?}"
        );

        // Member -> 200, name filter returns only bash.
        let seen = super::search_packages(
            State(state),
            Extension(tdh::make_auth(member, &mname)),
            Path(skey),
            Query(PackageSearchQuery {
                q: Some("bash".to_string()),
                arch: Some("x86_64".to_string()),
                status: Some("approved".to_string()),
                limit: 50,
                offset: 0,
            }),
        )
        .await
        .expect("member search must succeed");
        let rows = seen.0;
        assert_eq!(
            rows.len(),
            1,
            "name filter must return only the bash package"
        );
        assert_eq!(rows[0].package_name, "bash");
        assert_eq!(rows[0].architecture.as_deref(), Some("x86_64"));

        tdh::cleanup(&pool, staging, member).await;
        tdh::cleanup(&pool, remote, outsider).await;
    }
}

#[cfg(ak_test_shard = "handlers-1")]
#[cfg(test)]
mod scoped_admin_gate_tests {
    use super::*;
    use crate::api::handlers::test_db_helpers as tdh;

    /// An admin principal whose credential is restricted to another
    /// repository (as if `with_scope_gated_admin` had kept `is_admin`): the
    /// handler gate must refuse it on its own (#3901, GHSA-8jr5-m466-gr96).
    fn scoped_admin() -> crate::api::middleware::auth::AuthExtension {
        let mut a =
            crate::api::handlers::test_db_helpers::admin_auth(uuid::Uuid::new_v4(), "scoped-admin");
        a.is_api_token = true;
        a.scopes = Some(vec!["admin".to_string()]);
        a.allowed_repo_ids =
            crate::models::access_scope::AccessScope::Restricted(vec![uuid::Uuid::new_v4()]);
        a
    }

    fn forbidden<T: std::fmt::Debug>(r: &crate::error::Result<T>) -> bool {
        matches!(r, Err(crate::error::AppError::Authorization(_)))
    }

    #[tokio::test]
    async fn scoped_admin_cannot_approve_or_create_rules_outside_scope() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_b, _kb, _db) = tdh::create_repo(&pool, "staging", "pypi").await;
        let (owner, _) = tdh::create_user(&pool).await;
        let state = tdh::build_state(pool.clone(), "/tmp");
        let rule: CreateRuleRequest = serde_json::from_value(serde_json::json!({
            "staging_repo_id": repo_b,
            "action": "block",
            "reason": "scoped admin",
        }))
        .expect("rule body");
        let create = create_rule(State(state.clone()), Extension(scoped_admin()), Json(rule))
            .await
            .map(|_| ());
        let approve = approve_package(
            State(state.clone()),
            Extension(scoped_admin()),
            Path(Uuid::new_v4()),
        )
        .await
        .map(|_| ());
        let reeval: ReEvaluateRequest = serde_json::from_value(serde_json::json!({
            "staging_repo_id": repo_b,
            "default_action": "allow",
        }))
        .expect("re-evaluate body");
        let re_eval = re_evaluate(State(state), Extension(scoped_admin()), Json(reeval))
            .await
            .map(|_| ());
        let _ = sqlx::query("DELETE FROM curation_rules WHERE staging_repo_id = $1")
            .bind(repo_b)
            .execute(&pool)
            .await;
        tdh::cleanup(&pool, repo_b, owner).await;
        assert!(forbidden(&create), "rule create on B: {create:?}");
        assert!(forbidden(&approve), "approve: {approve:?}");
        assert!(forbidden(&re_eval), "re-evaluate on B: {re_eval:?}");
    }
}
