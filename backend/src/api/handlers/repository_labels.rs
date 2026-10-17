//! Repository label management handlers.

use axum::{
    extract::{Extension, Path, State},
    routing::{get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use utoipa::{OpenApi, ToSchema};
use uuid::Uuid;

use crate::api::handlers::repositories::{
    hide_write_denial_from_non_readers, require_config_visible, require_repo_action,
    require_repo_write_access,
};
use crate::api::middleware::auth::AuthExtension;
use crate::api::SharedState;
use crate::error::{AppError, Result};
use crate::services::repository_label_service::{
    LabelEntry, RepositoryLabel, RepositoryLabelService,
};
use crate::services::repository_service::RepositoryService;
use crate::services::sync_policy_service::SyncPolicyService;

#[derive(OpenApi)]
#[openapi(
    paths(list_labels, set_labels, add_label, delete_label),
    components(schemas(LabelResponse, SetLabelsRequest, LabelEntrySchema, AddLabelRequest, LabelsListResponse)),
    tags((name = "repository-labels", description = "Repository label management"))
)]
pub struct RepositoryLabelsApiDoc;

/// Create repository label routes (nested under /api/v1/repositories/:key/labels).
pub fn repo_labels_router() -> Router<SharedState> {
    Router::new()
        .route("/:key/labels", get(list_labels).put(set_labels))
        .route(
            "/:key/labels/:label_key",
            post(add_label).delete(delete_label),
        )
}

// ---------------------------------------------------------------------------
// Request / Response types
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize, ToSchema)]
pub struct LabelResponse {
    pub id: Uuid,
    pub repository_id: Uuid,
    pub key: String,
    pub value: String,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct LabelsListResponse {
    pub items: Vec<LabelResponse>,
    pub total: usize,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct SetLabelsRequest {
    pub labels: Vec<LabelEntrySchema>,
}

#[derive(Debug, Deserialize, Serialize, ToSchema, Clone)]
pub struct LabelEntrySchema {
    pub key: String,
    #[serde(default)]
    pub value: String,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct AddLabelRequest {
    #[serde(default)]
    pub value: String,
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn require_auth(auth: Option<AuthExtension>) -> Result<AuthExtension> {
    auth.ok_or_else(|| AppError::Authentication("Authentication required".to_string()))
}

/// Resolve `key` and authorize a label WRITE on it.
///
/// Repository labels select repositories into sync policies, and therefore
/// into replication to peers, so changing them is a repository
/// configuration write (GHSA-mvmh-g8wm-r3cp). The caller needs the
/// `write:repositories` token scope, the tenant gate (the /repositories nest
/// bypasses repo_visibility_middleware, see #xtenant) and the deny-by-default
/// repository `write` action. The tenant gate alone is a no-op on a public
/// repository and admits a read-only member of a private one.
async fn authorize_label_write(
    state: &SharedState,
    auth: Option<AuthExtension>,
    key: &str,
) -> Result<crate::models::repository::Repository> {
    let auth = require_auth(auth)?;
    auth.require_scope("write:repositories")?;
    let repo_service = RepositoryService::new(state.db.clone());
    let repo = repo_service.get_by_key(key).await?;
    require_repo_write_access(&auth, &repo, &repo_service).await?;
    // #5645: refused to a caller who cannot read the repository (a
    // publish-only or delete-only grantee), it is the unknown-key 404.
    let write = require_repo_action(&auth, repo.id, "write", &state.permission_service).await;
    hide_write_denial_from_non_readers(write, &auth, &repo, &repo_service).await?;
    Ok(repo)
}

fn label_to_response(label: RepositoryLabel) -> LabelResponse {
    LabelResponse {
        id: label.id,
        repository_id: label.repository_id,
        key: label.label_key,
        value: label.label_value,
        created_at: label.created_at,
    }
}

fn labels_list_response(labels: Vec<RepositoryLabel>) -> LabelsListResponse {
    let items: Vec<LabelResponse> = labels.into_iter().map(label_to_response).collect();
    let total = items.len();
    LabelsListResponse { items, total }
}

/// Re-evaluate sync policies after a label mutation. A failure here is logged at
/// `warn!` and swallowed so a sync-policy hiccup never turns a successful label
/// write into a 5xx. Factored out of the three mutating handlers (they shared an
/// identical block).
async fn reevaluate_sync_policies(db: &sqlx::PgPool, repo_id: Uuid) {
    let sync_svc = SyncPolicyService::new(db.clone());
    if let Err(e) = sync_svc.evaluate_for_repository(repo_id).await {
        tracing::warn!(
            "Sync policy re-evaluation failed for repo {}: {}",
            repo_id,
            e
        );
    }
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

/// List all labels on a repository
#[utoipa::path(
    get,
    operation_id = "list_repo_labels",
    extensions(("x-required-permission" = json!("repository.read")), ("x-resource" = json!("repo:key"))),
    path = "/{key}/labels",
    context_path = "/api/v1/repositories",
    tag = "repository-labels",
    params(
        ("key" = String, Path, description = "Repository key")
    ),
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Labels retrieved", body = LabelsListResponse),
        (status = 404, description = "Repository not found")
    )
)]
async fn list_labels(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path(key): Path<String>,
) -> Result<Json<LabelsListResponse>> {
    let auth = require_auth(auth)?;

    let repo_service = RepositoryService::new(state.db.clone());
    let repo = repo_service.get_by_key(&key).await?;
    // The /repositories nest is not gated by repo_visibility_middleware, so the
    // read must enforce the canonical visibility gate (is_public + per-repo
    // role-assignment membership) itself to avoid leaking a private repo's labels.
    require_config_visible(&repo, &Some(auth), &repo_service).await?;

    let label_service = RepositoryLabelService::new(state.db.clone());
    let labels = label_service.get_labels(repo.id).await?;

    Ok(Json(labels_list_response(labels)))
}

/// Set all labels on a repository (replaces existing)
#[utoipa::path(
    put,
    operation_id = "set_repo_labels",
    extensions(("x-required-permission" = json!("repository.update")), ("x-resource" = json!("repo:key"))),
    path = "/{key}/labels",
    context_path = "/api/v1/repositories",
    tag = "repository-labels",
    params(
        ("key" = String, Path, description = "Repository key")
    ),
    request_body = SetLabelsRequest,
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Labels updated", body = LabelsListResponse),
        (status = 403, description = "Caller lacks the repository write action, or the token lacks write:repositories"),
        (status = 404, description = "Repository not found")
    )
)]
async fn set_labels(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path(key): Path<String>,
    Json(payload): Json<SetLabelsRequest>,
) -> Result<Json<LabelsListResponse>> {
    let repo = authorize_label_write(&state, auth, &key).await?;

    let entries: Vec<LabelEntry> = payload
        .labels
        .into_iter()
        .map(|l| LabelEntry {
            key: l.key,
            value: l.value,
        })
        .collect();

    let label_service = RepositoryLabelService::new(state.db.clone());
    let labels = label_service.set_labels(repo.id, &entries).await?;

    reevaluate_sync_policies(&state.db, repo.id).await;

    Ok(Json(labels_list_response(labels)))
}

/// Add or update a single label
#[utoipa::path(
    post,
    operation_id = "add_repo_label",
    extensions(("x-required-permission" = json!("repository.update")), ("x-resource" = json!("repo:key"))),
    path = "/{key}/labels/{label_key}",
    context_path = "/api/v1/repositories",
    tag = "repository-labels",
    params(
        ("key" = String, Path, description = "Repository key"),
        ("label_key" = String, Path, description = "Label key to set")
    ),
    request_body = AddLabelRequest,
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Label added/updated", body = LabelResponse),
        (status = 403, description = "Caller lacks the repository write action, or the token lacks write:repositories"),
        (status = 404, description = "Repository not found")
    )
)]
async fn add_label(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path((key, label_key)): Path<(String, String)>,
    Json(payload): Json<AddLabelRequest>,
) -> Result<Json<LabelResponse>> {
    let repo = authorize_label_write(&state, auth, &key).await?;

    let label_service = RepositoryLabelService::new(state.db.clone());
    let label = label_service
        .add_label(repo.id, &label_key, &payload.value)
        .await?;

    reevaluate_sync_policies(&state.db, repo.id).await;

    Ok(Json(label_to_response(label)))
}

/// Delete a label by key
#[utoipa::path(
    delete,
    operation_id = "delete_repo_label",
    extensions(("x-required-permission" = json!("repository.update")), ("x-resource" = json!("repo:key"))),
    path = "/{key}/labels/{label_key}",
    context_path = "/api/v1/repositories",
    tag = "repository-labels",
    params(
        ("key" = String, Path, description = "Repository key"),
        ("label_key" = String, Path, description = "Label key to remove")
    ),
    security(("bearer_auth" = [])),
    responses(
        (status = 204, description = "Label removed"),
        (status = 403, description = "Caller lacks the repository write action, or the token lacks write:repositories"),
        (status = 404, description = "Repository or label not found")
    )
)]
async fn delete_label(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path((key, label_key)): Path<(String, String)>,
) -> Result<axum::http::StatusCode> {
    let repo = authorize_label_write(&state, auth, &key).await?;

    let label_service = RepositoryLabelService::new(state.db.clone());
    label_service.remove_label(repo.id, &label_key).await?;

    reevaluate_sync_policies(&state.db, repo.id).await;

    Ok(axum::http::StatusCode::NO_CONTENT)
}

#[cfg(ak_test_shard = "handlers-2")]
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// Cross-tenant authz guard (xtenant-write-authz-systemic). The labels
    /// surface lives under the /repositories nest, which is NOT covered by
    /// repo_visibility_middleware, so each handler must enforce the tenant gate
    /// itself. Assert the mutating handlers call `require_repo_write_access` and
    /// the read handler calls `require_visible`. String-grep because the handlers
    /// need a full DB-backed `SharedState` to run.
    #[test]
    fn test_label_handlers_enforce_tenant_gate() {
        let source = include_str!("repository_labels.rs");
        for handler in ["set_labels", "add_label", "delete_label"] {
            let marker = format!("async fn {}(", handler);
            let start = source
                .find(&marker)
                .unwrap_or_else(|| panic!("handler `{}` not found", handler));
            let rest = &source[start + marker.len()..];
            let end = rest.find("\nasync fn ").unwrap_or(rest.len());
            assert!(
                rest[..end].contains("authorize_label_write("),
                "handler `{}` must authorize through authorize_label_write",
                handler
            );
        }
        // The shared gate carries the tenant gate AND the action gate
        // (GHSA-mvmh-g8wm-r3cp): the tenant gate alone admits any session on
        // a public repository.
        let start = source
            .find("async fn authorize_label_write(")
            .expect("authorize_label_write");
        let rest = &source[start..];
        let end = rest.find("\n}\n").unwrap_or(rest.len());
        for gate in [
            "require_scope(\"write:repositories\")",
            "require_repo_write_access(",
            r#"require_repo_action(&auth, repo.id, "write", &state.permission_service)"#,
        ] {
            assert!(
                rest[..end].contains(gate),
                "authorize_label_write must call {gate}"
            );
        }
        let start = source.find("async fn list_labels(").expect("list_labels");
        let rest = &source[start..];
        let end = rest.find("\nasync fn ").unwrap_or(rest.len());
        assert!(
            rest[..end].contains("require_config_visible("),
            "list_labels must call require_config_visible (xtenant)"
        );
    }

    #[test]
    fn test_set_labels_request_deserialization() {
        let json =
            r#"{"labels": [{"key": "env", "value": "prod"}, {"key": "tier", "value": "1"}]}"#;
        let req: SetLabelsRequest = serde_json::from_str(json).unwrap();
        assert_eq!(req.labels.len(), 2);
        assert_eq!(req.labels[0].key, "env");
        assert_eq!(req.labels[0].value, "prod");
    }

    #[test]
    fn test_set_labels_request_empty_labels() {
        let json = r#"{"labels": []}"#;
        let req: SetLabelsRequest = serde_json::from_str(json).unwrap();
        assert_eq!(req.labels.len(), 0);
    }

    #[test]
    fn test_add_label_request_with_value() {
        let json = r#"{"value": "production"}"#;
        let req: AddLabelRequest = serde_json::from_str(json).unwrap();
        assert_eq!(req.value, "production");
    }

    #[test]
    fn test_add_label_request_empty_value_default() {
        let json = r#"{}"#;
        let req: AddLabelRequest = serde_json::from_str(json).unwrap();
        assert_eq!(req.value, "");
    }

    #[test]
    fn test_label_response_serialization() {
        let resp = LabelResponse {
            id: uuid::Uuid::nil(),
            repository_id: uuid::Uuid::nil(),
            key: "env".to_string(),
            value: "staging".to_string(),
            created_at: chrono::Utc::now(),
        };
        let json = serde_json::to_string(&resp).unwrap();
        assert!(json.contains("env"));
        assert!(json.contains("staging"));
        assert!(json.contains("repository_id"));
    }

    #[test]
    fn test_labels_list_response_serialization() {
        let resp = LabelsListResponse {
            items: vec![LabelResponse {
                id: uuid::Uuid::nil(),
                repository_id: uuid::Uuid::nil(),
                key: "env".to_string(),
                value: "prod".to_string(),
                created_at: chrono::Utc::now(),
            }],
            total: 1,
        };
        let json = serde_json::to_string(&resp).unwrap();
        assert!(json.contains("\"total\":1"));
        assert!(json.contains("\"items\""));
    }

    #[test]
    fn test_label_entry_schema_with_default_value() {
        let json = r#"{"key": "production"}"#;
        let entry: LabelEntrySchema = serde_json::from_str(json).unwrap();
        assert_eq!(entry.key, "production");
        assert_eq!(entry.value, "");
    }

    #[test]
    fn test_label_entry_schema_roundtrip() {
        let entry = LabelEntrySchema {
            key: "region".to_string(),
            value: "eu-west-1".to_string(),
        };
        let json = serde_json::to_string(&entry).unwrap();
        let deserialized: LabelEntrySchema = serde_json::from_str(&json).unwrap();
        assert_eq!(deserialized.key, "region");
        assert_eq!(deserialized.value, "eu-west-1");
    }

    #[test]
    fn test_label_to_response_mapping() {
        let label = RepositoryLabel {
            id: uuid::Uuid::nil(),
            repository_id: uuid::Uuid::nil(),
            label_key: "env".to_string(),
            label_value: "production".to_string(),
            created_at: chrono::Utc::now(),
        };
        let resp = label_to_response(label);
        assert_eq!(resp.key, "env");
        assert_eq!(resp.value, "production");
        assert_eq!(resp.id, uuid::Uuid::nil());
    }

    #[test]
    fn test_labels_list_response_helper() {
        let labels = vec![
            RepositoryLabel {
                id: uuid::Uuid::nil(),
                repository_id: uuid::Uuid::nil(),
                label_key: "a".to_string(),
                label_value: "1".to_string(),
                created_at: chrono::Utc::now(),
            },
            RepositoryLabel {
                id: uuid::Uuid::nil(),
                repository_id: uuid::Uuid::nil(),
                label_key: "b".to_string(),
                label_value: "2".to_string(),
                created_at: chrono::Utc::now(),
            },
        ];
        let resp = labels_list_response(labels);
        assert_eq!(resp.total, 2);
        assert_eq!(resp.items.len(), 2);
        assert_eq!(resp.items[0].key, "a");
        assert_eq!(resp.items[1].key, "b");
    }

    #[test]
    fn test_labels_list_response_empty() {
        let resp = labels_list_response(vec![]);
        assert_eq!(resp.total, 0);
        assert!(resp.items.is_empty());
    }

    // -----------------------------------------------------------------------
    // JSON contract tests — verify exact field names match API contract
    // -----------------------------------------------------------------------

    #[test]
    fn test_label_response_json_contract() {
        let resp = LabelResponse {
            id: uuid::Uuid::parse_str("550e8400-e29b-41d4-a716-446655440000").unwrap(),
            repository_id: uuid::Uuid::parse_str("660e8400-e29b-41d4-a716-446655440000").unwrap(),
            key: "env".to_string(),
            value: "production".to_string(),
            created_at: chrono::DateTime::parse_from_rfc3339("2026-01-15T10:00:00Z")
                .unwrap()
                .with_timezone(&chrono::Utc),
        };
        let json: serde_json::Value = serde_json::to_value(&resp).unwrap();

        // Verify exact field names (clients depend on these)
        assert!(json.get("id").is_some(), "Missing 'id' field");
        assert!(
            json.get("repository_id").is_some(),
            "Missing 'repository_id' field"
        );
        assert!(json.get("key").is_some(), "Missing 'key' field");
        assert!(json.get("value").is_some(), "Missing 'value' field");
        assert!(
            json.get("created_at").is_some(),
            "Missing 'created_at' field"
        );

        // Verify no unexpected fields
        let obj = json.as_object().unwrap();
        assert_eq!(
            obj.len(),
            5,
            "LabelResponse should have exactly 5 fields, got: {:?}",
            obj.keys().collect::<Vec<_>>()
        );
    }

    #[test]
    fn test_labels_list_response_json_contract() {
        let resp = LabelsListResponse {
            items: vec![],
            total: 0,
        };
        let json: serde_json::Value = serde_json::to_value(&resp).unwrap();

        assert!(json.get("items").is_some(), "Missing 'items' field");
        assert!(json.get("total").is_some(), "Missing 'total' field");
        assert!(json["items"].is_array());
        assert_eq!(json["total"], 0);
    }

    #[test]
    fn test_set_labels_request_rejects_missing_labels_field() {
        let json = r#"{}"#;
        let result = serde_json::from_str::<SetLabelsRequest>(json);
        assert!(
            result.is_err(),
            "SetLabelsRequest should require 'labels' field"
        );
    }

    #[test]
    fn test_set_labels_request_rejects_invalid_label_entry() {
        // Missing required 'key' field
        let json = r#"{"labels": [{"value": "prod"}]}"#;
        let result = serde_json::from_str::<SetLabelsRequest>(json);
        assert!(
            result.is_err(),
            "LabelEntrySchema should require 'key' field"
        );
    }

    #[test]
    fn test_add_label_request_accepts_null_body() {
        // value has #[serde(default)], so an empty object should work
        let req: AddLabelRequest = serde_json::from_str(r#"{}"#).unwrap();
        assert_eq!(req.value, "");
    }

    // -----------------------------------------------------------------------
    // Edge cases
    // -----------------------------------------------------------------------

    #[test]
    fn test_label_entry_schema_unicode_key() {
        let json = r#"{"key": "日本語", "value": "テスト"}"#;
        let entry: LabelEntrySchema = serde_json::from_str(json).unwrap();
        assert_eq!(entry.key, "日本語");
        assert_eq!(entry.value, "テスト");
    }

    #[test]
    fn test_set_labels_large_batch() {
        let labels: Vec<serde_json::Value> = (0..100)
            .map(|i| {
                serde_json::json!({
                    "key": format!("label-{i}"),
                    "value": format!("value-{i}")
                })
            })
            .collect();
        let json = json!({ "labels": labels });
        let req: SetLabelsRequest = serde_json::from_value(json).unwrap();
        assert_eq!(req.labels.len(), 100);
        assert_eq!(req.labels[99].key, "label-99");
    }

    #[test]
    fn test_label_to_response_maps_db_fields_to_api_fields() {
        // Verify the field name mapping: label_key -> key, label_value -> value
        let label = RepositoryLabel {
            id: uuid::Uuid::new_v4(),
            repository_id: uuid::Uuid::new_v4(),
            label_key: "db_field_name".to_string(),
            label_value: "db_field_value".to_string(),
            created_at: chrono::Utc::now(),
        };
        let resp = label_to_response(label.clone());

        // API uses 'key'/'value', DB uses 'label_key'/'label_value'
        assert_eq!(resp.key, label.label_key);
        assert_eq!(resp.value, label.label_value);
        assert_eq!(resp.id, label.id);
        assert_eq!(resp.repository_id, label.repository_id);
    }

    #[test]
    fn test_labels_list_response_total_matches_items_count() {
        let labels = vec![
            RepositoryLabel {
                id: uuid::Uuid::new_v4(),
                repository_id: uuid::Uuid::new_v4(),
                label_key: "x".to_string(),
                label_value: "1".to_string(),
                created_at: chrono::Utc::now(),
            },
            RepositoryLabel {
                id: uuid::Uuid::new_v4(),
                repository_id: uuid::Uuid::new_v4(),
                label_key: "y".to_string(),
                label_value: "2".to_string(),
                created_at: chrono::Utc::now(),
            },
            RepositoryLabel {
                id: uuid::Uuid::new_v4(),
                repository_id: uuid::Uuid::new_v4(),
                label_key: "z".to_string(),
                label_value: "3".to_string(),
                created_at: chrono::Utc::now(),
            },
        ];
        let resp = labels_list_response(labels);
        assert_eq!(resp.total, resp.items.len());
        assert_eq!(resp.total, 3);
    }

    #[test]
    fn test_label_entry_schema_value_with_whitespace() {
        let json = r#"{"key": "description", "value": "  spaces and\ttabs  "}"#;
        let entry: LabelEntrySchema = serde_json::from_str(json).unwrap();
        assert_eq!(entry.value, "  spaces and\ttabs  ");
    }

    #[test]
    fn test_label_entry_schema_long_values() {
        let long_key = "k".repeat(128);
        let long_value = "v".repeat(256);
        let entry = LabelEntrySchema {
            key: long_key.clone(),
            value: long_value.clone(),
        };
        let json = serde_json::to_string(&entry).unwrap();
        let roundtrip: LabelEntrySchema = serde_json::from_str(&json).unwrap();
        assert_eq!(roundtrip.key.len(), 128);
        assert_eq!(roundtrip.value.len(), 256);
    }

    /// GHSA-mvmh-g8wm-r3cp #2: repository labels select repositories into
    /// sync policies, so writing them needs the repository `write` action
    /// (and, for a token, the `write:repositories` scope). On a public
    /// repository a signed-in user with no grant used to pass the tenant
    /// gate alone (200 / 200 / 204); a private repository's read-only member
    /// did too. Both are refused now, and a `developer` member still writes.
    #[tokio::test]
    async fn label_writes_require_the_repository_write_action_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, username) = tdh::create_user(&pool).await;
        let (repo_id, key, dir) = tdh::create_repo(&pool, "local", "generic").await;
        tdh::publish_repo(&pool, repo_id).await;
        let state = || tdh::build_state(pool.clone(), dir.to_string_lossy().as_ref());
        let session = tdh::make_auth(user_id, &username);
        let set = |auth: AuthExtension| {
            set_labels(
                State(state()),
                Extension(Some(auth)),
                Path(key.clone()),
                Json(SetLabelsRequest {
                    labels: vec![LabelEntrySchema {
                        key: "sync".to_string(),
                        value: "peer-a".to_string(),
                    }],
                }),
            )
        };
        let add = |auth: AuthExtension| {
            add_label(
                State(state()),
                Extension(Some(auth)),
                Path((key.clone(), "sync".to_string())),
                Json(AddLabelRequest {
                    value: "peer-b".to_string(),
                }),
            )
        };
        let del = |auth: AuthExtension| {
            delete_label(
                State(state()),
                Extension(Some(auth)),
                Path((key.clone(), "sync".to_string())),
            )
        };
        let count = || async {
            sqlx::query_scalar::<_, i64>(
                "SELECT COUNT(*) FROM repository_labels WHERE repository_id = $1",
            )
            .bind(repo_id)
            .fetch_one(&pool)
            .await
            .expect("count labels")
        };
        fn forbidden<T>(r: &Result<T>) -> bool {
            matches!(r, Err(AppError::Authorization(_)))
        }

        // 1) Public repository, no grant at all.
        let r = set(session.clone()).await;
        assert!(
            forbidden(&r),
            "set_labels without a grant: {:?}",
            r.map(|_| ())
        );
        let r = add(session.clone()).await;
        assert!(
            forbidden(&r),
            "add_label without a grant: {:?}",
            r.map(|_| ())
        );
        let r = del(session.clone()).await;
        assert!(forbidden(&r), "delete_label without a grant: {r:?}");
        assert_eq!(count().await, 0, "a refused write must not store a label");

        // 2) Read-only member.
        tdh::grant_repo_role(&pool, repo_id, user_id, "reader").await;
        let r = set(session.clone()).await;
        assert!(forbidden(&r), "set_labels as a reader: {:?}", r.map(|_| ()));
        assert_eq!(count().await, 0);

        // 3) Write member: allowed for all three.
        tdh::grant_repo_access(&pool, repo_id, user_id).await;
        let r = set(session.clone()).await;
        assert!(r.is_ok(), "set_labels as a developer: {:?}", r.map(|_| ()));
        let r = add(session.clone()).await;
        assert!(r.is_ok(), "add_label as a developer: {:?}", r.map(|_| ()));
        assert_eq!(count().await, 1);

        // 4) The same developer's read-only token is refused at the scope gate.
        let read_token = AuthExtension {
            is_api_token: true,
            scopes: Some(vec!["read:artifacts".to_string()]),
            ..session.clone()
        };
        let r = del(read_token).await;
        assert!(forbidden(&r), "delete_label with a read token: {r:?}");
        assert_eq!(count().await, 1);

        let r = del(session.clone()).await;
        assert!(r.is_ok(), "delete_label as a developer: {r:?}");
        assert_eq!(count().await, 0);

        tdh::cleanup(&pool, repo_id, user_id).await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    // -----------------------------------------------------------------------
    // IAM enforcement spike (#4214). Shadow-only
    // plumbing probes; none of this affects handler responses.
    // -----------------------------------------------------------------------
    mod iam_spike {
        use super::super::*;
        use axum::{
            body::Body,
            extract::{MatchedPath, Request},
            http::{Method, StatusCode},
            middleware::{self, Next},
            response::{IntoResponse, Response},
        };
        use std::collections::{BTreeSet, HashMap};
        use std::sync::{Arc, Mutex};
        use tower::ServiceExt;

        const PREFIX: &str = "/api/v1/repositories";

        #[derive(Debug, Clone, PartialEq, Eq)]
        struct Entry {
            permission: String,
            resource: String,
        }

        type Registry = HashMap<(Method, String), Entry>;

        /// OpenAPI `{key}` -> Axum `:key`.
        fn normalize(template: &str) -> String {
            template
                .split('/')
                .map(
                    |seg| match seg.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
                        Some(name) => format!(":{name}"),
                        None => seg.to_string(),
                    },
                )
                .collect::<Vec<_>>()
                .join("/")
        }

        /// Registry built from the merged `build_openapi()` document, keeping
        /// only operations that declare `x-required-permission`.
        fn build_registry() -> Registry {
            let doc = serde_json::to_value(crate::api::openapi::build_openapi()).unwrap();
            let mut reg = Registry::new();
            for (path, item) in doc["paths"].as_object().unwrap() {
                for (verb, op) in item.as_object().unwrap() {
                    let Some(permission) = op.get("x-required-permission") else {
                        continue;
                    };
                    let method = Method::from_bytes(verb.to_uppercase().as_bytes()).unwrap();
                    reg.insert(
                        (method, normalize(path)),
                        Entry {
                            permission: permission.as_str().unwrap().to_string(),
                            resource: op["x-resource"].as_str().unwrap().to_string(),
                        },
                    );
                }
            }
            reg
        }

        fn label_ops() -> Vec<(Method, &'static str, &'static str)> {
            vec![
                (
                    Method::GET,
                    "/api/v1/repositories/:key/labels",
                    "repository.read",
                ),
                (
                    Method::PUT,
                    "/api/v1/repositories/:key/labels",
                    "repository.update",
                ),
                (
                    Method::POST,
                    "/api/v1/repositories/:key/labels/:label_key",
                    "repository.update",
                ),
                (
                    Method::DELETE,
                    "/api/v1/repositories/:key/labels/:label_key",
                    "repository.update",
                ),
            ]
        }

        fn test_state() -> SharedState {
            let pool = sqlx::PgPool::connect_lazy("postgres://fake:fake@127.0.0.1:1/fake")
                .expect("connect_lazy");
            let storage: Arc<dyn crate::storage::StorageBackend> = Arc::new(
                crate::storage::filesystem::FilesystemStorage::new("/tmp/test-iam-spike"),
            );
            let registry = Arc::new(crate::storage::StorageRegistry::new(
                HashMap::new(),
                "filesystem".to_string(),
            ));
            Arc::new(crate::api::AppState::new(
                crate::config::Config::test_config(),
                pool,
                storage,
                registry,
            ))
        }

        fn spike_router() -> Router {
            Router::new()
                .nest(PREFIX, repo_labels_router())
                .with_state(test_state())
        }

        // -- 1.1 ---------------------------------------------------------

        #[test]
        fn openapi_preserves_authz_extensions() {
            let reg = build_registry();
            for (method, path, perm) in label_ops() {
                let e = reg
                    .get(&(method.clone(), path.to_string()))
                    .unwrap_or_else(|| panic!("missing {method} {path}"));
                assert_eq!(e.permission, perm, "{method} {path}");
                assert_eq!(e.resource, "repo:key", "{method} {path}");
            }
        }

        // -- 1.2 ---------------------------------------------------------

        #[test]
        fn registry_resolves_only_known_operations() {
            let reg = build_registry();
            // Other modules carry no extension yet, so only the four label
            // operations are present.
            assert_eq!(reg.len(), 4, "registry: {reg:?}");
            for (method, path, _) in label_ops() {
                assert!(reg.contains_key(&(method, path.to_string())));
            }
            assert!(!reg.contains_key(&(
                Method::PATCH,
                "/api/v1/repositories/:key/labels".to_string()
            )));
            assert!(
                !reg.contains_key(&(Method::POST, "/api/v1/repositories/:key/labels".to_string()))
            );
            assert!(!reg.contains_key(&(Method::GET, "/api/v1/repositories/:key".to_string())));
            assert!(
                !reg.contains_key(&(Method::GET, "/api/v1/repositories/{key}/labels".to_string()))
            );
        }

        // -- 1.3 / 2.2 / 2.3 --------------------------------------------

        #[derive(Clone)]
        struct AuthzDenied;

        #[derive(Debug, Clone, PartialEq, Eq)]
        struct Observation {
            entry: Option<Entry>,
            denied: bool,
            status: StatusCode,
        }

        // Parent-layer shadow probe: resolves the registry entry from method
        // + MatchedPath, records what it saw, and returns the inner response
        // untouched.
        async fn shadow_probe(
            reg: Arc<Registry>,
            log: Arc<Mutex<Vec<Observation>>>,
            req: Request,
            next: Next,
        ) -> Response {
            let key = req
                .extensions()
                .get::<MatchedPath>()
                .map(|m| (req.method().clone(), m.as_str().to_string()));
            let resp = next.run(req).await;
            log.lock().unwrap().push(Observation {
                entry: key.and_then(|k| reg.get(&k).cloned()),
                denied: resp.extensions().get::<AuthzDenied>().is_some(),
                status: resp.status(),
            });
            resp
        }

        fn with_probe(router: Router, log: Arc<Mutex<Vec<Observation>>>) -> Router {
            let reg = Arc::new(build_registry());
            router.layer(middleware::from_fn(move |req: Request, next: Next| {
                shadow_probe(reg.clone(), log.clone(), req, next)
            }))
        }

        async fn send(router: &Router, method: Method, uri: &str) -> Response {
            router
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri(uri)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap()
        }

        #[tokio::test]
        async fn matched_path_resolves_same_entry_as_direct_lookup() {
            let log = Arc::new(Mutex::new(Vec::new()));
            let router = with_probe(spike_router(), log.clone());
            let reg = build_registry();

            let cases = [
                (
                    Method::GET,
                    "/api/v1/repositories/r1/labels",
                    label_ops()[0].1,
                ),
                (
                    Method::PUT,
                    "/api/v1/repositories/r1/labels",
                    label_ops()[1].1,
                ),
                (
                    Method::POST,
                    "/api/v1/repositories/r1/labels/env",
                    label_ops()[2].1,
                ),
                (
                    Method::DELETE,
                    "/api/v1/repositories/r1/labels/env",
                    label_ops()[3].1,
                ),
            ];
            for (method, uri, template) in cases {
                log.lock().unwrap().clear();
                // Handlers reject/err without auth or DB; only the route match
                // matters here, so the status is deliberately not asserted.
                let _ = send(&router, method.clone(), uri).await;
                let obs = log.lock().unwrap().clone();
                assert_eq!(obs.len(), 1, "{method} {uri}");
                let direct = reg.get(&(method.clone(), template.to_string())).cloned();
                assert!(direct.is_some());
                assert_eq!(obs[0].entry, direct, "{method} {uri}");
            }

            // Method mismatch and unknown path do not resolve.
            for (method, uri) in [
                (Method::PATCH, "/api/v1/repositories/r1/labels"),
                (Method::GET, "/api/v1/repositories/r1/nothing"),
            ] {
                log.lock().unwrap().clear();
                let _ = send(&router, method.clone(), uri).await;
                let obs = log.lock().unwrap().clone();
                assert!(
                    obs.iter().all(|o| o.entry.is_none()),
                    "{method} {uri}: {obs:?}"
                );
            }
        }

        // -- 2.2 ---------------------------------------------------------

        #[tokio::test]
        async fn authz_denied_marker_is_observed_and_unmarked_404_is_not() {
            async fn denied() -> Response {
                let mut r = StatusCode::FORBIDDEN.into_response();
                r.extensions_mut().insert(AuthzDenied);
                r
            }
            async fn plain_404() -> Response {
                StatusCode::NOT_FOUND.into_response()
            }
            let log = Arc::new(Mutex::new(Vec::new()));
            let router = with_probe(
                Router::new()
                    .route("/probe/denied", axum::routing::get(denied))
                    .route("/probe/missing", axum::routing::get(plain_404)),
                log.clone(),
            );

            let r = send(&router, Method::GET, "/probe/denied").await;
            assert_eq!(r.status(), StatusCode::FORBIDDEN);
            let r = send(&router, Method::GET, "/probe/missing").await;
            assert_eq!(r.status(), StatusCode::NOT_FOUND);
            // Router-level fallback 404 (no route at all).
            let r = send(&router, Method::GET, "/probe/unrouted").await;
            assert_eq!(r.status(), StatusCode::NOT_FOUND);

            let obs = log.lock().unwrap().clone();
            assert_eq!(obs.len(), 3);
            assert!(obs[0].denied);
            assert!(!obs[1].denied);
            assert!(!obs[2].denied);
        }

        // -- 2.3 ---------------------------------------------------------

        #[tokio::test]
        #[allow(clippy::disallowed_methods)] // to_bytes on a bounded in-memory test body
        async fn shadow_probe_does_not_alter_responses() {
            let bare = spike_router();
            let log = Arc::new(Mutex::new(Vec::new()));
            let probed = with_probe(spike_router(), log.clone());

            for (method, uri) in [
                (Method::GET, "/api/v1/repositories/r1/labels"),
                (Method::PUT, "/api/v1/repositories/r1/labels"),
                (Method::POST, "/api/v1/repositories/r1/labels/env"),
                (Method::DELETE, "/api/v1/repositories/r1/labels/env"),
                (Method::PATCH, "/api/v1/repositories/r1/labels"),
                (Method::GET, "/api/v1/repositories/r1/nothing"),
            ] {
                let a = send(&bare, method.clone(), uri).await;
                let b = send(&probed, method.clone(), uri).await;
                assert_eq!(a.status(), b.status(), "{method} {uri}");
                assert_eq!(a.headers(), b.headers(), "{method} {uri}");
                let ab = axum::body::to_bytes(a.into_body(), 1 << 20).await.unwrap();
                let bb = axum::body::to_bytes(b.into_body(), 1 << 20).await.unwrap();
                assert_eq!(ab, bb, "{method} {uri}");
            }
        }

        // -- 2.1 ---------------------------------------------------------

        /// Enumerate (method, path) pairs from the Axum 0.7 `Router` Debug
        /// output. Debug output is not a stable API; this is pinned to 0.7.
        fn enumerate_routes(router: &Router) -> BTreeSet<(String, String)> {
            let dbg = format!("{router:?}");
            // Only the primary path_router; the fallback router follows it.
            let primary = &dbg[..dbg.find("fallback_router:").expect("fallback_router")];
            let routes_at = primary.find("routes: {").expect("routes");
            let node_at = primary.find("node: Node { paths: {").expect("node paths");
            let routes = &primary[routes_at..node_at];
            let paths = &primary[node_at..];

            let mut path_by_id = HashMap::new();
            for chunk in paths.split("RouteId(").skip(1) {
                let (id, rest) = chunk.split_once("): \"").expect("id");
                let (path, _) = rest.split_once('"').expect("path");
                path_by_id.insert(id.to_string(), path.to_string());
            }

            let mut out = BTreeSet::new();
            for chunk in routes.split("RouteId(").skip(1) {
                let (id, rest) = chunk.split_once("): MethodRouter(").expect("mr");
                // Stop before `fallback:` so it is not read as a verb.
                let rest = &rest[..rest.find("fallback:").expect("fallback")];
                for verb in [
                    "get", "head", "delete", "options", "patch", "post", "put", "trace", "connect",
                ] {
                    let needle = format!("{verb}: ");
                    let at = rest.find(&needle).unwrap_or_else(|| panic!("verb {verb}"));
                    if !rest[at + needle.len()..].starts_with("None") {
                        out.insert((verb.to_uppercase(), path_by_id[id].clone()));
                    }
                }
            }
            out
        }

        #[tokio::test]
        async fn router_enumeration_matches_registry() {
            let router = spike_router();
            let routes = enumerate_routes(&router);
            let registry: BTreeSet<(String, String)> = build_registry()
                .into_keys()
                .map(|(m, p)| (m.to_string(), p))
                .collect();
            assert_eq!(routes, registry);

            // Negative control: a router with an extra route must diverge,
            // so the comparison is not vacuously true.
            let extra = Router::new()
                .nest(
                    PREFIX,
                    repo_labels_router().route("/:key/extra", get(|| async {})),
                )
                .with_state(test_state());
            assert_ne!(enumerate_routes(&extra), registry);
        }
    }
}
