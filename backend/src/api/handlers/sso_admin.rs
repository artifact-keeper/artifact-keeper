//! SSO administration handlers (OIDC, LDAP, SAML config CRUD).
//!
//! All endpoints require admin privileges.

use axum::{
    extract::{Extension, Path, State},
    routing::{get, patch, post},
    Json, Router,
};
use utoipa::OpenApi;
use uuid::Uuid;

use crate::api::handlers::sso::{
    ensure_federated_group, federated_group_name_rejection, GroupNameRejection,
    MAX_GROUP_NAME_CHARS,
};
use crate::api::middleware::auth::AuthExtension;
use crate::api::SharedState;
use crate::error::{AppError, Result};
use crate::services::audit_service::{
    audit_fire_and_forget, changed_fields, AuditAction, AuditEntry, ResourceType,
};
use crate::services::auth_config_service::without_env_owned_marker;
use crate::services::auth_config_service::{
    AuthConfigService, CreateLdapConfigRequest, CreateOidcConfigRequest, CreateSamlConfigRequest,
    LdapConfigResponse, LdapTestResult, OidcConfigResponse, SamlConfigResponse, SsoProviderInfo,
    ToggleRequest, UpdateLdapConfigRequest, UpdateOidcConfigRequest, UpdateSamlConfigRequest,
};

/// Create SSO admin routes
pub fn router() -> Router<SharedState> {
    Router::new()
        // OIDC config CRUD
        .route("/oidc", get(list_oidc).post(create_oidc))
        .route(
            "/oidc/:id",
            get(get_oidc).put(update_oidc).delete(delete_oidc),
        )
        .route("/oidc/:id/toggle", patch(toggle_oidc))
        .route("/oidc/:provider_id/groups", post(preprovision_oidc_group))
        // LDAP config CRUD
        .route("/ldap", get(list_ldap).post(create_ldap))
        .route(
            "/ldap/:id",
            get(get_ldap).put(update_ldap).delete(delete_ldap),
        )
        .route("/ldap/:id/toggle", patch(toggle_ldap))
        .route("/ldap/:id/test", post(test_ldap))
        // SAML config CRUD
        .route("/saml", get(list_saml).post(create_saml))
        .route(
            "/saml/:id",
            get(get_saml).put(update_saml).delete(delete_saml),
        )
        .route("/saml/:id/toggle", patch(toggle_saml))
        // All enabled providers
        .route("/providers", get(list_providers))
}

// ---------------------------------------------------------------------------
// Audit (#4710)
// ---------------------------------------------------------------------------

/// Records SSO provider changes for one provider type (`oidc`, `ldap`,
/// `saml`). Details carry the provider type and name and the non-secret
/// fields that changed; client secrets, bind passwords and certificates are
/// never recorded (the response shapes this diffs carry only `has_*` flags),
/// only THAT a credential was replaced.
struct SsoAudit<'a> {
    state: &'a SharedState,
    auth: &'a AuthExtension,
    provider_type: &'static str,
}

impl SsoAudit<'_> {
    async fn record(&self, action: AuditAction, id: Uuid, name: &str, extra: serde_json::Value) {
        let mut details = serde_json::json!({
            "provider_type": self.provider_type,
            "name": name,
        });
        if let (Some(map), serde_json::Value::Object(extra)) = (details.as_object_mut(), extra) {
            map.extend(extra);
        }
        audit_fire_and_forget(
            self.state.db.clone(),
            AuditEntry::for_principal(action, ResourceType::SsoProvider, self.auth)
                .resource(id)
                .resource_name(name)
                .details(details),
        )
        .await;
    }

    async fn created(&self, id: Uuid, name: &str, is_enabled: bool) {
        self.record(
            AuditAction::SsoProviderCreated,
            id,
            name,
            serde_json::json!({ "is_enabled": is_enabled }),
        )
        .await;
    }

    async fn updated<T: serde::Serialize>(
        &self,
        id: Uuid,
        name: &str,
        (before, after): (&T, &T),
        credential_replaced: bool,
    ) {
        let before = serde_json::to_value(before).unwrap_or_default();
        let after = serde_json::to_value(after).unwrap_or_default();
        self.record(
            AuditAction::SsoProviderUpdated,
            id,
            name,
            serde_json::json!({
                "changed_fields": changed_fields(&before, &after),
                "credential_replaced": credential_replaced,
            }),
        )
        .await;
    }

    async fn deleted(&self, id: Uuid, name: &str) {
        self.record(
            AuditAction::SsoProviderDeleted,
            id,
            name,
            serde_json::json!({}),
        )
        .await;
    }

    async fn toggled(&self, id: Uuid, name: &str, enabled: bool) {
        let action = if enabled {
            AuditAction::SsoProviderEnabled
        } else {
            AuditAction::SsoProviderDisabled
        };
        self.record(
            action,
            id,
            name,
            serde_json::json!({ "is_enabled": enabled }),
        )
        .await;
    }
}

fn sso_audit<'a>(
    state: &'a SharedState,
    auth: &'a AuthExtension,
    provider_type: &'static str,
) -> SsoAudit<'a> {
    SsoAudit {
        state,
        auth,
        provider_type,
    }
}

// ---------------------------------------------------------------------------
// OIDC
// ---------------------------------------------------------------------------

/// List all OIDC provider configurations
#[utoipa::path(
    get,
    path = "/oidc",
    context_path = "/api/v1/admin/sso",
    tag = "sso",
    responses(
        (status = 200, description = "List of OIDC configurations", body = Vec<OidcConfigResponse>),
        (status = 401, description = "Unauthorized", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_oidc(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
) -> Result<Json<Vec<OidcConfigResponse>>> {
    auth.require_admin()?;
    let result = AuthConfigService::list_oidc(&state.db).await?;
    Ok(Json(result))
}

/// Get OIDC provider configuration by ID
#[utoipa::path(
    get,
    path = "/oidc/{id}",
    context_path = "/api/v1/admin/sso",
    tag = "sso",
    params(
        ("id" = Uuid, Path, description = "OIDC configuration ID")
    ),
    responses(
        (status = 200, description = "OIDC configuration details", body = OidcConfigResponse),
        (status = 401, description = "Unauthorized", body = crate::api::openapi::ErrorResponse),
        (status = 404, description = "Configuration not found", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn get_oidc(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(id): Path<Uuid>,
) -> Result<Json<OidcConfigResponse>> {
    auth.require_admin()?;
    let result = AuthConfigService::get_oidc(&state.db, id).await?;
    Ok(Json(result))
}

/// Create a new OIDC provider configuration
#[utoipa::path(
    post,
    path = "/oidc",
    context_path = "/api/v1/admin/sso",
    tag = "sso",
    request_body = CreateOidcConfigRequest,
    responses(
        (status = 200, description = "OIDC configuration created", body = OidcConfigResponse),
        (status = 400, description = "Invalid issuer URL or attribute_mapping setting", body = crate::api::openapi::ErrorResponse),
        (status = 401, description = "Unauthorized", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn create_oidc(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Json(mut req): Json<CreateOidcConfigRequest>,
) -> Result<Json<OidcConfigResponse>> {
    auth.require_admin()?;
    req.attribute_mapping = req.attribute_mapping.map(without_env_owned_marker);
    let result = AuthConfigService::create_oidc(&state.db, req).await?;
    sso_audit(&state, &auth, "oidc")
        .created(result.id, &result.name, result.is_enabled)
        .await;
    Ok(Json(result))
}

/// Update an OIDC provider configuration
#[utoipa::path(
    put,
    path = "/oidc/{id}",
    context_path = "/api/v1/admin/sso",
    tag = "sso",
    params(
        ("id" = Uuid, Path, description = "OIDC configuration ID")
    ),
    request_body = UpdateOidcConfigRequest,
    responses(
        (status = 200, description = "OIDC configuration updated", body = OidcConfigResponse),
        (status = 400, description = "Invalid issuer URL or attribute_mapping setting", body = crate::api::openapi::ErrorResponse),
        (status = 401, description = "Unauthorized", body = crate::api::openapi::ErrorResponse),
        (status = 404, description = "Configuration not found", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn update_oidc(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(id): Path<Uuid>,
    Json(mut req): Json<UpdateOidcConfigRequest>,
) -> Result<Json<OidcConfigResponse>> {
    auth.require_admin()?;
    req.attribute_mapping = req.attribute_mapping.map(without_env_owned_marker);
    let before = AuthConfigService::get_oidc(&state.db, id).await?;
    let credential_replaced = req.client_secret.is_some();
    let result = AuthConfigService::update_oidc(&state.db, id, req).await?;
    sso_audit(&state, &auth, "oidc")
        .updated(id, &result.name, (&before, &result), credential_replaced)
        .await;
    Ok(Json(result))
}

/// Delete an OIDC provider configuration
#[utoipa::path(
    delete,
    path = "/oidc/{id}",
    context_path = "/api/v1/admin/sso",
    tag = "sso",
    params(
        ("id" = Uuid, Path, description = "OIDC configuration ID")
    ),
    responses(
        (status = 200, description = "OIDC configuration deleted"),
        (status = 401, description = "Unauthorized", body = crate::api::openapi::ErrorResponse),
        (status = 404, description = "Configuration not found", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn delete_oidc(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(id): Path<Uuid>,
) -> Result<()> {
    auth.require_admin()?;
    let before = AuthConfigService::get_oidc(&state.db, id).await?;
    AuthConfigService::delete_oidc(&state.db, id).await?;
    sso_audit(&state, &auth, "oidc")
        .deleted(id, &before.name)
        .await;
    Ok(())
}

/// Toggle an OIDC provider enabled/disabled
#[utoipa::path(
    patch,
    path = "/oidc/{id}/toggle",
    context_path = "/api/v1/admin/sso",
    tag = "sso",
    params(
        ("id" = Uuid, Path, description = "OIDC configuration ID")
    ),
    request_body = ToggleRequest,
    responses(
        (status = 200, description = "OIDC configuration toggled"),
        (status = 401, description = "Unauthorized", body = crate::api::openapi::ErrorResponse),
        (status = 404, description = "Configuration not found", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn toggle_oidc(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(id): Path<Uuid>,
    Json(req): Json<ToggleRequest>,
) -> Result<()> {
    auth.require_admin()?;
    let enabled = req.enabled;
    let result = AuthConfigService::toggle_oidc(&state.db, id, req).await?;
    sso_audit(&state, &auth, "oidc")
        .toggled(id, &result.name, enabled)
        .await;
    Ok(())
}

#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct PreprovisionOidcGroupRequest {
    pub name: String,
}

#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct OidcManagedGroupResponse {
    pub id: Uuid,
    pub name: String,
    pub external_source: String,
    pub external_provider_id: Uuid,
}

/// Pre-provision an OIDC-managed group without creating membership.
#[utoipa::path(
    post,
    path = "/oidc/{provider_id}/groups",
    context_path = "/api/v1/admin/sso",
    tag = "sso",
    params(
        ("provider_id" = Uuid, Path, description = "OIDC configuration ID")
    ),
    request_body = PreprovisionOidcGroupRequest,
    responses(
        (status = 200, description = "OIDC-managed group provisioned", body = OidcManagedGroupResponse),
        (status = 400, description = "Invalid group name or group mapping disabled", body = crate::api::openapi::ErrorResponse),
        (status = 401, description = "Unauthorized", body = crate::api::openapi::ErrorResponse),
        (status = 404, description = "OIDC configuration not found", body = crate::api::openapi::ErrorResponse),
        (status = 409, description = "Group name is owned by another namespace", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn preprovision_oidc_group(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(provider_id): Path<Uuid>,
    Json(req): Json<PreprovisionOidcGroupRequest>,
) -> Result<Json<OidcManagedGroupResponse>> {
    auth.require_admin()?;

    let provider = AuthConfigService::get_oidc(&state.db, provider_id).await?;
    if !provider.map_groups_to_groups {
        return Err(AppError::Validation(
            "OIDC group-to-group mapping is disabled for this provider".to_string(),
        ));
    }

    match federated_group_name_rejection(&req.name) {
        None => {}
        Some(GroupNameRejection::Empty) => {
            return Err(AppError::Validation(
                "OIDC group name must not be empty".to_string(),
            ));
        }
        Some(GroupNameRejection::TooLong { chars }) => {
            return Err(AppError::Validation(format!(
                "OIDC group name is {chars} characters; maximum is {MAX_GROUP_NAME_CHARS}"
            )));
        }
    }

    let mut conn = state
        .db
        .acquire()
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;
    let group_id = ensure_federated_group(&mut conn, provider_id, "oidc", &req.name).await?;
    let Some(group_id) = group_id else {
        return Err(AppError::Conflict(format!(
            "Group name '{}' is already owned outside OIDC provider {provider_id}",
            req.name
        )));
    };

    Ok(Json(OidcManagedGroupResponse {
        id: group_id,
        name: req.name,
        external_source: "oidc".to_string(),
        external_provider_id: provider_id,
    }))
}

// ---------------------------------------------------------------------------
// LDAP
// ---------------------------------------------------------------------------

/// List all LDAP provider configurations
#[utoipa::path(
    get,
    path = "/ldap",
    context_path = "/api/v1/admin/sso",
    tag = "sso",
    responses(
        (status = 200, description = "List of LDAP configurations", body = Vec<LdapConfigResponse>),
        (status = 401, description = "Unauthorized", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_ldap(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
) -> Result<Json<Vec<LdapConfigResponse>>> {
    auth.require_admin()?;
    let result = AuthConfigService::list_ldap(&state.db).await?;
    Ok(Json(result))
}

/// Get LDAP provider configuration by ID
#[utoipa::path(
    get,
    path = "/ldap/{id}",
    context_path = "/api/v1/admin/sso",
    tag = "sso",
    params(
        ("id" = Uuid, Path, description = "LDAP configuration ID")
    ),
    responses(
        (status = 200, description = "LDAP configuration details", body = LdapConfigResponse),
        (status = 401, description = "Unauthorized", body = crate::api::openapi::ErrorResponse),
        (status = 404, description = "Configuration not found", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn get_ldap(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(id): Path<Uuid>,
) -> Result<Json<LdapConfigResponse>> {
    auth.require_admin()?;
    let result = AuthConfigService::get_ldap(&state.db, id).await?;
    Ok(Json(result))
}

/// Create a new LDAP provider configuration
#[utoipa::path(
    post,
    path = "/ldap",
    context_path = "/api/v1/admin/sso",
    tag = "sso",
    request_body = CreateLdapConfigRequest,
    responses(
        (status = 200, description = "LDAP configuration created", body = LdapConfigResponse),
        (status = 401, description = "Unauthorized", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn create_ldap(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Json(req): Json<CreateLdapConfigRequest>,
) -> Result<Json<LdapConfigResponse>> {
    auth.require_admin()?;
    crate::api::validation::validate_outbound_ldap_url(&req.server_url, "LDAP server URL")?;
    let result = AuthConfigService::create_ldap(&state.db, req).await?;
    sso_audit(&state, &auth, "ldap")
        .created(result.id, &result.name, result.is_enabled)
        .await;
    Ok(Json(result))
}

/// Update an LDAP provider configuration
#[utoipa::path(
    put,
    path = "/ldap/{id}",
    context_path = "/api/v1/admin/sso",
    tag = "sso",
    params(
        ("id" = Uuid, Path, description = "LDAP configuration ID")
    ),
    request_body = UpdateLdapConfigRequest,
    responses(
        (status = 200, description = "LDAP configuration updated", body = LdapConfigResponse),
        (status = 401, description = "Unauthorized", body = crate::api::openapi::ErrorResponse),
        (status = 404, description = "Configuration not found", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn update_ldap(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(id): Path<Uuid>,
    Json(req): Json<UpdateLdapConfigRequest>,
) -> Result<Json<LdapConfigResponse>> {
    auth.require_admin()?;
    if let Some(server_url) = &req.server_url {
        crate::api::validation::validate_outbound_ldap_url(server_url, "LDAP server URL")?;
    }
    let before = AuthConfigService::get_ldap(&state.db, id).await?;
    let credential_replaced = req.bind_password.is_some();
    let result = AuthConfigService::update_ldap(&state.db, id, req).await?;
    sso_audit(&state, &auth, "ldap")
        .updated(id, &result.name, (&before, &result), credential_replaced)
        .await;
    Ok(Json(result))
}

/// Delete an LDAP provider configuration
#[utoipa::path(
    delete,
    path = "/ldap/{id}",
    context_path = "/api/v1/admin/sso",
    tag = "sso",
    params(
        ("id" = Uuid, Path, description = "LDAP configuration ID")
    ),
    responses(
        (status = 200, description = "LDAP configuration deleted"),
        (status = 401, description = "Unauthorized", body = crate::api::openapi::ErrorResponse),
        (status = 404, description = "Configuration not found", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn delete_ldap(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(id): Path<Uuid>,
) -> Result<()> {
    auth.require_admin()?;
    let before = AuthConfigService::get_ldap(&state.db, id).await?;
    AuthConfigService::delete_ldap(&state.db, id).await?;
    sso_audit(&state, &auth, "ldap")
        .deleted(id, &before.name)
        .await;
    Ok(())
}

/// Toggle an LDAP provider enabled/disabled
#[utoipa::path(
    patch,
    path = "/ldap/{id}/toggle",
    context_path = "/api/v1/admin/sso",
    tag = "sso",
    params(
        ("id" = Uuid, Path, description = "LDAP configuration ID")
    ),
    request_body = ToggleRequest,
    responses(
        (status = 200, description = "LDAP configuration toggled"),
        (status = 401, description = "Unauthorized", body = crate::api::openapi::ErrorResponse),
        (status = 404, description = "Configuration not found", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn toggle_ldap(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(id): Path<Uuid>,
    Json(req): Json<ToggleRequest>,
) -> Result<()> {
    auth.require_admin()?;
    let enabled = req.enabled;
    let result = AuthConfigService::toggle_ldap(&state.db, id, req).await?;
    sso_audit(&state, &auth, "ldap")
        .toggled(id, &result.name, enabled)
        .await;
    Ok(())
}

/// Test an LDAP provider connection
#[utoipa::path(
    post,
    path = "/ldap/{id}/test",
    context_path = "/api/v1/admin/sso",
    tag = "sso",
    params(
        ("id" = Uuid, Path, description = "LDAP configuration ID")
    ),
    responses(
        (status = 200, description = "LDAP connection test result", body = LdapTestResult),
        (status = 401, description = "Unauthorized", body = crate::api::openapi::ErrorResponse),
        (status = 404, description = "Configuration not found", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn test_ldap(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(id): Path<Uuid>,
) -> Result<Json<LdapTestResult>> {
    auth.require_admin()?;
    let result = AuthConfigService::test_ldap_connection(&state.db, id).await?;
    Ok(Json(result))
}

// ---------------------------------------------------------------------------
// SAML
// ---------------------------------------------------------------------------

/// List all SAML provider configurations
#[utoipa::path(
    get,
    path = "/saml",
    context_path = "/api/v1/admin/sso",
    tag = "sso",
    responses(
        (status = 200, description = "List of SAML configurations", body = Vec<SamlConfigResponse>),
        (status = 401, description = "Unauthorized", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_saml(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
) -> Result<Json<Vec<SamlConfigResponse>>> {
    auth.require_admin()?;
    let result = AuthConfigService::list_saml(&state.db).await?;
    Ok(Json(result))
}

/// Get SAML provider configuration by ID
#[utoipa::path(
    get,
    path = "/saml/{id}",
    context_path = "/api/v1/admin/sso",
    tag = "sso",
    params(
        ("id" = Uuid, Path, description = "SAML configuration ID")
    ),
    responses(
        (status = 200, description = "SAML configuration details", body = SamlConfigResponse),
        (status = 401, description = "Unauthorized", body = crate::api::openapi::ErrorResponse),
        (status = 404, description = "Configuration not found", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn get_saml(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(id): Path<Uuid>,
) -> Result<Json<SamlConfigResponse>> {
    auth.require_admin()?;
    let result = AuthConfigService::get_saml(&state.db, id).await?;
    Ok(Json(result))
}

/// Create a new SAML provider configuration
#[utoipa::path(
    post,
    path = "/saml",
    context_path = "/api/v1/admin/sso",
    tag = "sso",
    request_body = CreateSamlConfigRequest,
    responses(
        (status = 200, description = "SAML configuration created", body = SamlConfigResponse),
        (status = 401, description = "Unauthorized", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn create_saml(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Json(req): Json<CreateSamlConfigRequest>,
) -> Result<Json<SamlConfigResponse>> {
    auth.require_admin()?;
    let result = AuthConfigService::create_saml(&state.db, req).await?;
    sso_audit(&state, &auth, "saml")
        .created(result.id, &result.name, result.is_enabled)
        .await;
    Ok(Json(result))
}

/// Update a SAML provider configuration
#[utoipa::path(
    put,
    path = "/saml/{id}",
    context_path = "/api/v1/admin/sso",
    tag = "sso",
    params(
        ("id" = Uuid, Path, description = "SAML configuration ID")
    ),
    request_body = UpdateSamlConfigRequest,
    responses(
        (status = 200, description = "SAML configuration updated", body = SamlConfigResponse),
        (status = 401, description = "Unauthorized", body = crate::api::openapi::ErrorResponse),
        (status = 404, description = "Configuration not found", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn update_saml(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(id): Path<Uuid>,
    Json(req): Json<UpdateSamlConfigRequest>,
) -> Result<Json<SamlConfigResponse>> {
    auth.require_admin()?;
    let before = AuthConfigService::get_saml(&state.db, id).await?;
    let credential_replaced = false;
    let result = AuthConfigService::update_saml(&state.db, id, req).await?;
    sso_audit(&state, &auth, "saml")
        .updated(id, &result.name, (&before, &result), credential_replaced)
        .await;
    Ok(Json(result))
}

/// Delete a SAML provider configuration
#[utoipa::path(
    delete,
    path = "/saml/{id}",
    context_path = "/api/v1/admin/sso",
    tag = "sso",
    params(
        ("id" = Uuid, Path, description = "SAML configuration ID")
    ),
    responses(
        (status = 200, description = "SAML configuration deleted"),
        (status = 401, description = "Unauthorized", body = crate::api::openapi::ErrorResponse),
        (status = 404, description = "Configuration not found", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn delete_saml(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(id): Path<Uuid>,
) -> Result<()> {
    auth.require_admin()?;
    let before = AuthConfigService::get_saml(&state.db, id).await?;
    AuthConfigService::delete_saml(&state.db, id).await?;
    sso_audit(&state, &auth, "saml")
        .deleted(id, &before.name)
        .await;
    Ok(())
}

/// Toggle a SAML provider enabled/disabled
#[utoipa::path(
    patch,
    path = "/saml/{id}/toggle",
    context_path = "/api/v1/admin/sso",
    tag = "sso",
    params(
        ("id" = Uuid, Path, description = "SAML configuration ID")
    ),
    request_body = ToggleRequest,
    responses(
        (status = 200, description = "SAML configuration toggled"),
        (status = 401, description = "Unauthorized", body = crate::api::openapi::ErrorResponse),
        (status = 404, description = "Configuration not found", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn toggle_saml(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(id): Path<Uuid>,
    Json(req): Json<ToggleRequest>,
) -> Result<()> {
    auth.require_admin()?;
    let enabled = req.enabled;
    let result = AuthConfigService::toggle_saml(&state.db, id, req).await?;
    sso_audit(&state, &auth, "saml")
        .toggled(id, &result.name, enabled)
        .await;
    Ok(())
}

// ---------------------------------------------------------------------------
// All providers
// ---------------------------------------------------------------------------

/// List all enabled SSO providers (admin view)
#[utoipa::path(
    get,
    path = "/providers",
    context_path = "/api/v1/admin/sso",
    tag = "sso",
    operation_id = "list_sso_providers_admin",
    responses(
        (status = 200, description = "List of enabled SSO providers", body = Vec<SsoProviderInfo>),
        (status = 401, description = "Unauthorized", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_providers(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
) -> Result<Json<Vec<SsoProviderInfo>>> {
    auth.require_admin()?;
    let result = AuthConfigService::list_enabled_providers(&state.db).await?;
    Ok(Json(result))
}

#[derive(OpenApi)]
#[openapi(
    paths(
        list_oidc,
        get_oidc,
        create_oidc,
        update_oidc,
        delete_oidc,
        toggle_oidc,
        preprovision_oidc_group,
        list_ldap,
        get_ldap,
        create_ldap,
        update_ldap,
        delete_ldap,
        toggle_ldap,
        test_ldap,
        list_saml,
        get_saml,
        create_saml,
        update_saml,
        delete_saml,
        toggle_saml,
        list_providers,
    ),
    components(schemas(
        OidcConfigResponse,
        LdapConfigResponse,
        SamlConfigResponse,
        CreateOidcConfigRequest,
        UpdateOidcConfigRequest,
        CreateLdapConfigRequest,
        UpdateLdapConfigRequest,
        CreateSamlConfigRequest,
        UpdateSamlConfigRequest,
        ToggleRequest,
        LdapTestResult,
        SsoProviderInfo,
        PreprovisionOidcGroupRequest,
        OidcManagedGroupResponse,
    ))
)]
pub struct SsoAdminApiDoc;

#[cfg(ak_test_shard = "handlers-2")]
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    // -----------------------------------------------------------------------
    // require_admin tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_require_admin_passes_for_admin() {
        let auth = AuthExtension {
            user_id: Uuid::new_v4(),
            username: "admin".to_string(),
            email: "admin@example.com".to_string(),
            is_admin: true,
            is_api_token: false,
            is_service_account: false,
            scopes: None,
            allowed_repo_ids: crate::models::access_scope::AccessScope::Admin,
            iat_ms: None,
        };
        assert!(auth.require_admin().is_ok());
    }

    #[test]
    fn test_require_admin_fails_for_non_admin() {
        let auth = AuthExtension {
            user_id: Uuid::new_v4(),
            username: "user".to_string(),
            email: "user@example.com".to_string(),
            is_admin: false,
            is_api_token: false,
            is_service_account: false,
            scopes: None,
            allowed_repo_ids: crate::models::access_scope::AccessScope::Admin,
            iat_ms: None,
        };
        let err = auth.require_admin().unwrap_err();
        assert!(
            format!("{}", err).contains("Admin access required"),
            "Expected 'Admin access required' in error: {}",
            err
        );
    }

    #[test]
    fn test_require_admin_fails_even_with_api_token() {
        let auth = AuthExtension {
            user_id: Uuid::new_v4(),
            username: "api-user".to_string(),
            email: "api@example.com".to_string(),
            is_admin: false,
            is_api_token: true,
            is_service_account: false,
            scopes: Some(vec!["read".to_string(), "write".to_string()]),
            allowed_repo_ids: crate::models::access_scope::AccessScope::Admin,
            iat_ms: None,
        };
        assert!(auth.require_admin().is_err());
    }

    #[test]
    fn test_require_admin_passes_for_admin_api_token() {
        let auth = AuthExtension {
            user_id: Uuid::new_v4(),
            username: "admin-api".to_string(),
            email: "admin-api@example.com".to_string(),
            is_admin: true,
            is_api_token: true,
            is_service_account: false,
            scopes: Some(vec!["admin".to_string()]),
            allowed_repo_ids: crate::models::access_scope::AccessScope::Admin,
            iat_ms: None,
        };
        assert!(auth.require_admin().is_ok());
    }

    // -----------------------------------------------------------------------
    // Admin gate is enforced at the top of every route handler
    // -----------------------------------------------------------------------

    // Assert that a handler result is the canonical 403 admin-denial. The gate
    // runs before any database access, so these calls short-circuit on a lazy
    // (never-connected) pool.
    fn assert_admin_denied<T>(res: crate::error::Result<T>) {
        match res {
            Err(crate::error::AppError::Authorization(msg)) => {
                assert_eq!(msg, "Admin access required")
            }
            Err(other) => panic!("expected admin denial, got error: {other}"),
            Ok(_) => panic!("expected admin denial, got Ok"),
        }
    }

    #[tokio::test]
    async fn non_admin_denied_on_every_sso_admin_route() {
        use crate::api::handlers::test_db_helpers as tdh;

        let dir = std::env::temp_dir().join(format!("ph-sso-admin-{}", Uuid::new_v4()));
        let state = tdh::build_state(tdh::lazy_pool(), dir.to_str().unwrap());
        let auth = tdh::make_auth(Uuid::new_v4(), "not-admin");
        let id = Uuid::new_v4();

        // OIDC
        assert_admin_denied(list_oidc(State(state.clone()), Extension(auth.clone())).await);
        assert_admin_denied(
            get_oidc(State(state.clone()), Extension(auth.clone()), Path(id)).await,
        );
        assert_admin_denied(
            create_oidc(
                State(state.clone()),
                Extension(auth.clone()),
                Json(
                    serde_json::from_value(json!({
                        "name": "x",
                        "issuer_url": "https://issuer.example.com",
                        "client_id": "c",
                        "client_secret": "s"
                    }))
                    .unwrap(),
                ),
            )
            .await,
        );
        assert_admin_denied(
            update_oidc(
                State(state.clone()),
                Extension(auth.clone()),
                Path(id),
                Json(serde_json::from_value(json!({})).unwrap()),
            )
            .await,
        );
        assert_admin_denied(
            delete_oidc(State(state.clone()), Extension(auth.clone()), Path(id)).await,
        );
        assert_admin_denied(
            toggle_oidc(
                State(state.clone()),
                Extension(auth.clone()),
                Path(id),
                Json(serde_json::from_value(json!({"enabled": true})).unwrap()),
            )
            .await,
        );
        assert_admin_denied(
            preprovision_oidc_group(
                State(state.clone()),
                Extension(auth.clone()),
                Path(id),
                Json(PreprovisionOidcGroupRequest {
                    name: "/code".to_string(),
                }),
            )
            .await,
        );

        // LDAP
        assert_admin_denied(list_ldap(State(state.clone()), Extension(auth.clone())).await);
        assert_admin_denied(
            get_ldap(State(state.clone()), Extension(auth.clone()), Path(id)).await,
        );
        assert_admin_denied(
            create_ldap(
                State(state.clone()),
                Extension(auth.clone()),
                Json(
                    serde_json::from_value(json!({
                        "name": "x",
                        "server_url": "ldaps://ldap.example.com:636",
                        "user_base_dn": "ou=u,dc=example,dc=com"
                    }))
                    .unwrap(),
                ),
            )
            .await,
        );
        assert_admin_denied(
            update_ldap(
                State(state.clone()),
                Extension(auth.clone()),
                Path(id),
                Json(serde_json::from_value(json!({})).unwrap()),
            )
            .await,
        );
        assert_admin_denied(
            delete_ldap(State(state.clone()), Extension(auth.clone()), Path(id)).await,
        );
        assert_admin_denied(
            toggle_ldap(
                State(state.clone()),
                Extension(auth.clone()),
                Path(id),
                Json(serde_json::from_value(json!({"enabled": false})).unwrap()),
            )
            .await,
        );
        assert_admin_denied(
            test_ldap(State(state.clone()), Extension(auth.clone()), Path(id)).await,
        );

        // SAML
        assert_admin_denied(list_saml(State(state.clone()), Extension(auth.clone())).await);
        assert_admin_denied(
            get_saml(State(state.clone()), Extension(auth.clone()), Path(id)).await,
        );
        assert_admin_denied(
            create_saml(
                State(state.clone()),
                Extension(auth.clone()),
                Json(
                    serde_json::from_value(json!({
                        "name": "x",
                        "entity_id": "urn:entity",
                        "sso_url": "https://sso.example.com",
                        "certificate": "cert"
                    }))
                    .unwrap(),
                ),
            )
            .await,
        );
        assert_admin_denied(
            update_saml(
                State(state.clone()),
                Extension(auth.clone()),
                Path(id),
                Json(serde_json::from_value(json!({})).unwrap()),
            )
            .await,
        );
        assert_admin_denied(
            delete_saml(State(state.clone()), Extension(auth.clone()), Path(id)).await,
        );
        assert_admin_denied(
            toggle_saml(
                State(state.clone()),
                Extension(auth.clone()),
                Path(id),
                Json(serde_json::from_value(json!({"enabled": true})).unwrap()),
            )
            .await,
        );

        // Providers
        assert_admin_denied(list_providers(State(state.clone()), Extension(auth.clone())).await);
    }

    // -----------------------------------------------------------------------
    // CreateOidcConfigRequest deserialization
    // -----------------------------------------------------------------------

    #[test]
    fn test_create_oidc_request_deserialize_minimal() {
        let json = json!({
            "name": "Okta",
            "issuer_url": "https://dev-123.okta.com",
            "client_id": "client-id-123",
            "client_secret": "secret-456"
        });
        let req: CreateOidcConfigRequest = serde_json::from_value(json).unwrap();
        assert_eq!(req.name, "Okta");
        assert_eq!(req.issuer_url, "https://dev-123.okta.com");
        assert_eq!(req.client_id, "client-id-123");
        assert_eq!(req.client_secret, "secret-456");
        assert!(req.scopes.is_none());
        assert!(req.attribute_mapping.is_none());
        assert!(req.is_enabled.is_none());
        assert!(req.auto_create_users.is_none());
    }

    #[test]
    fn test_create_oidc_request_deserialize_full() {
        let json = json!({
            "name": "Azure AD",
            "issuer_url": "https://login.microsoftonline.com/tenant-id/v2.0",
            "client_id": "azure-client",
            "client_secret": "azure-secret",
            "scopes": ["openid", "profile", "email"],
            "attribute_mapping": {"email": "preferred_username"},
            "is_enabled": true,
            "auto_create_users": false
        });
        let req: CreateOidcConfigRequest = serde_json::from_value(json).unwrap();
        assert_eq!(req.scopes.as_ref().unwrap().len(), 3);
        assert!(req.is_enabled.unwrap());
        assert!(!req.auto_create_users.unwrap());
    }

    // -----------------------------------------------------------------------
    // UpdateOidcConfigRequest deserialization
    // -----------------------------------------------------------------------

    #[test]
    fn test_update_oidc_request_all_none() {
        let json = json!({});
        let req: UpdateOidcConfigRequest = serde_json::from_value(json).unwrap();
        assert!(req.name.is_none());
        assert!(req.issuer_url.is_none());
        assert!(req.client_id.is_none());
        assert!(req.client_secret.is_none());
        assert!(req.scopes.is_none());
        assert!(req.attribute_mapping.is_none());
        assert!(req.is_enabled.is_none());
        assert!(req.auto_create_users.is_none());
    }

    #[test]
    fn test_update_oidc_request_partial() {
        let json = json!({
            "name": "Updated Name",
            "is_enabled": false
        });
        let req: UpdateOidcConfigRequest = serde_json::from_value(json).unwrap();
        assert_eq!(req.name.as_deref(), Some("Updated Name"));
        assert_eq!(req.is_enabled, Some(false));
        assert!(req.issuer_url.is_none());
    }

    // -----------------------------------------------------------------------
    // CreateLdapConfigRequest deserialization
    // -----------------------------------------------------------------------

    #[test]
    fn test_create_ldap_request_deserialize_minimal() {
        let json = json!({
            "name": "Corporate LDAP",
            "server_url": "ldaps://ldap.example.com:636",
            "user_base_dn": "ou=users,dc=example,dc=com"
        });
        let req: CreateLdapConfigRequest = serde_json::from_value(json).unwrap();
        assert_eq!(req.name, "Corporate LDAP");
        assert_eq!(req.server_url, "ldaps://ldap.example.com:636");
        assert_eq!(req.user_base_dn, "ou=users,dc=example,dc=com");
        assert!(req.bind_dn.is_none());
        assert!(req.bind_password.is_none());
        assert!(req.user_filter.is_none());
        assert!(req.use_starttls.is_none());
        assert!(req.is_enabled.is_none());
    }

    #[test]
    fn test_create_ldap_request_deserialize_full() {
        let json = json!({
            "name": "Corp LDAP",
            "server_url": "ldap://ldap.corp.com",
            "bind_dn": "cn=admin,dc=corp,dc=com",
            "bind_password": "admin-pass",
            "user_base_dn": "ou=people,dc=corp,dc=com",
            "user_filter": "(objectClass=inetOrgPerson)",
            "group_base_dn": "ou=groups,dc=corp,dc=com",
            "group_filter": "(objectClass=groupOfNames)",
            "email_attribute": "mail",
            "display_name_attribute": "cn",
            "username_attribute": "uid",
            "groups_attribute": "memberOf",
            "admin_group_dn": "cn=admins,ou=groups,dc=corp,dc=com",
            "use_starttls": true,
            "is_enabled": true,
            "priority": 10
        });
        let req: CreateLdapConfigRequest = serde_json::from_value(json).unwrap();
        assert_eq!(req.bind_dn.as_deref(), Some("cn=admin,dc=corp,dc=com"));
        assert!(req.use_starttls.unwrap());
        assert_eq!(req.priority, Some(10));
        assert_eq!(req.email_attribute.as_deref(), Some("mail"));
    }

    // -----------------------------------------------------------------------
    // CreateSamlConfigRequest deserialization
    // -----------------------------------------------------------------------

    #[test]
    fn test_create_saml_request_deserialize() {
        let json = json!({
            "name": "Okta SAML",
            "entity_id": "http://www.okta.com/exk1234",
            "sso_url": "https://dev-123.okta.com/app/exk1234/sso/saml",
            "certificate": "MIIDpDCCA...",
            "sp_entity_id": "https://registry.example.com/saml/metadata"
        });
        let req: CreateSamlConfigRequest = serde_json::from_value(json).unwrap();
        assert_eq!(req.name, "Okta SAML");
        assert_eq!(req.entity_id, "http://www.okta.com/exk1234");
        assert_eq!(
            req.sp_entity_id,
            Some("https://registry.example.com/saml/metadata".to_string())
        );
    }

    // -----------------------------------------------------------------------
    // ToggleRequest deserialization
    // -----------------------------------------------------------------------

    #[test]
    fn test_toggle_request_enabled() {
        let json = json!({"enabled": true});
        let req: ToggleRequest = serde_json::from_value(json).unwrap();
        assert!(req.enabled);
    }

    #[test]
    fn test_toggle_request_disabled() {
        let json = json!({"enabled": false});
        let req: ToggleRequest = serde_json::from_value(json).unwrap();
        assert!(!req.enabled);
    }

    // -----------------------------------------------------------------------
    // OidcConfigResponse serialization
    // -----------------------------------------------------------------------

    #[test]
    fn test_oidc_config_response_serialize() {
        let resp = OidcConfigResponse {
            id: Uuid::nil(),
            name: "Test OIDC".to_string(),
            issuer_url: "https://issuer.example.com".to_string(),
            client_id: "client-abc".to_string(),
            has_secret: true,
            scopes: vec!["openid".to_string(), "profile".to_string()],
            attribute_mapping: json!({"email": "email"}),
            is_enabled: true,
            auto_create_users: false,
            pkce_enabled: true,
            map_groups_to_groups: false,
            allow_legacy_rsa_keys: false,
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
        };
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["name"], "Test OIDC");
        assert_eq!(json["has_secret"], true);
        assert_eq!(json["scopes"].as_array().unwrap().len(), 2);
        assert!(json["is_enabled"].as_bool().unwrap());
        assert!(!json["auto_create_users"].as_bool().unwrap());
        assert!(json["pkce_enabled"].as_bool().unwrap());
        assert!(!json["map_groups_to_groups"].as_bool().unwrap());
    }

    #[test]
    fn test_update_oidc_request_pkce_and_group_mapping_fields() {
        let json = json!({
            "pkce_enabled": false,
            "map_groups_to_groups": true,
            "attribute_mapping_replace": true,
        });
        let req: UpdateOidcConfigRequest = serde_json::from_value(json).unwrap();
        assert_eq!(req.pkce_enabled, Some(false));
        assert_eq!(req.map_groups_to_groups, Some(true));
        assert_eq!(req.attribute_mapping_replace, Some(true));
    }

    #[test]
    fn test_create_oidc_request_pkce_default_unset() {
        let json = json!({
            "name": "Okta",
            "issuer_url": "https://example.okta.com",
            "client_id": "c",
            "client_secret": "s"
        });
        let req: CreateOidcConfigRequest = serde_json::from_value(json).unwrap();
        // Default is None at the wire layer; the service applies `true`.
        assert!(req.pkce_enabled.is_none());
        assert!(req.map_groups_to_groups.is_none());
    }

    // -----------------------------------------------------------------------
    // LdapConfigResponse serialization
    // -----------------------------------------------------------------------

    #[test]
    fn test_ldap_config_response_serialize() {
        let resp = LdapConfigResponse {
            id: Uuid::nil(),
            name: "Test LDAP".to_string(),
            server_url: "ldaps://ldap.example.com".to_string(),
            bind_dn: Some("cn=admin,dc=example,dc=com".to_string()),
            has_bind_password: true,
            user_base_dn: "ou=users,dc=example,dc=com".to_string(),
            user_filter: "(objectClass=person)".to_string(),
            group_base_dn: None,
            group_filter: None,
            email_attribute: "mail".to_string(),
            display_name_attribute: "cn".to_string(),
            username_attribute: "uid".to_string(),
            groups_attribute: "memberOf".to_string(),
            admin_group_dn: None,
            use_starttls: false,
            insecure_skip_verify: false,
            has_ca_certificate: false,
            is_enabled: true,
            priority: 1,
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
        };
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["name"], "Test LDAP");
        assert_eq!(json["has_bind_password"], true);
        assert_eq!(json["priority"], 1);
        assert!(json["group_base_dn"].is_null());
        assert_eq!(json["insecure_skip_verify"], false);
        assert_eq!(json["has_ca_certificate"], false);
    }

    // -----------------------------------------------------------------------
    // SamlConfigResponse serialization
    // -----------------------------------------------------------------------

    #[test]
    fn test_saml_config_response_serialize() {
        let resp = SamlConfigResponse {
            id: Uuid::nil(),
            name: "Test SAML".to_string(),
            slug: None,
            entity_id: "http://idp.example.com".to_string(),
            sso_url: "https://idp.example.com/sso".to_string(),
            slo_url: Some("https://idp.example.com/slo".to_string()),
            has_certificate: true,
            name_id_format: "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress".to_string(),
            attribute_mapping: json!({"email": "user.email"}),
            sp_entity_id: "https://sp.example.com/metadata".to_string(),
            sign_requests: true,
            require_signed_assertions: true,
            admin_group: Some("admin-group".to_string()),
            is_enabled: false,
            use_absolute_acs_url: false,
            map_groups_to_groups: false,
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
        };
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["name"], "Test SAML");
        assert!(json["sign_requests"].as_bool().unwrap());
        assert!(json["require_signed_assertions"].as_bool().unwrap());
        assert!(!json["is_enabled"].as_bool().unwrap());
        assert_eq!(json["slo_url"], "https://idp.example.com/slo");
    }

    // -----------------------------------------------------------------------
    // SsoProviderInfo serialization
    // -----------------------------------------------------------------------

    #[test]
    fn test_sso_provider_info_serialize() {
        let info = SsoProviderInfo::new(Uuid::nil(), "My OIDC Provider".to_string(), "oidc");
        let json = serde_json::to_value(&info).unwrap();
        assert_eq!(json["provider_type"], "oidc");
        assert!(json["login_url"].as_str().unwrap().contains("/login"));
    }

    // -----------------------------------------------------------------------
    // LdapTestResult serialization
    // -----------------------------------------------------------------------

    #[test]
    fn test_ldap_test_result_success() {
        let result = LdapTestResult {
            success: true,
            message: "Connection successful".to_string(),
            response_time_ms: 45,
        };
        let json = serde_json::to_value(&result).unwrap();
        assert!(json["success"].as_bool().unwrap());
        assert_eq!(json["response_time_ms"], 45);
    }

    #[test]
    fn test_ldap_test_result_failure() {
        let result = LdapTestResult {
            success: false,
            message: "Connection timed out".to_string(),
            response_time_ms: 30000,
        };
        let json = serde_json::to_value(&result).unwrap();
        assert!(!json["success"].as_bool().unwrap());
        assert!(json["message"].as_str().unwrap().contains("timed out"));
    }

    // -----------------------------------------------------------------------
    // #4710: SSO provider changes are audited
    // -----------------------------------------------------------------------

    /// Create, update, enable, disable and delete of an OIDC provider each
    /// write one audit row naming the admin and the provider, and the update
    /// row lists what changed without ever carrying the client secret.
    #[tokio::test]
    async fn test_oidc_provider_lifecycle_is_audited() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        // The SSO config encryption key comes from SSO_ENCRYPTION_KEY or
        // JWT_SECRET; without either the create cannot run.
        if std::env::var("SSO_ENCRYPTION_KEY").is_err() && std::env::var("JWT_SECRET").is_err() {
            return;
        }
        let _guard = tdh::sso_provider_serial_lock().await;
        let (admin_id, admin_name) = tdh::create_user(&pool).await;
        let state = tdh::build_state(pool.clone(), "/tmp");
        let auth = || Extension(tdh::admin_auth(admin_id, &admin_name));
        let name = format!("audit4710-{}", Uuid::new_v4());
        let create: CreateOidcConfigRequest = serde_json::from_value(json!({
            "name": name,
            "issuer_url": "https://issuer.test.invalid",
            "client_id": "client-4710",
            "client_secret": "first-secret-4710",
            "is_enabled": false
        }))
        .expect("create request");

        let created = create_oidc(State(state.clone()), auth(), Json(create))
            .await
            .expect("create_oidc")
            .0;
        let id = created.id;
        let update: UpdateOidcConfigRequest = serde_json::from_value(json!({
            "issuer_url": "https://issuer2.test.invalid",
            "client_secret": "second-secret-4710"
        }))
        .expect("update request");
        let updated = update_oidc(State(state.clone()), auth(), Path(id), Json(update)).await;
        let enabled = toggle_oidc(
            State(state.clone()),
            auth(),
            Path(id),
            Json(ToggleRequest { enabled: true }),
        )
        .await;
        let disabled = toggle_oidc(
            State(state.clone()),
            auth(),
            Path(id),
            Json(ToggleRequest { enabled: false }),
        )
        .await;
        let deleted = delete_oidc(State(state.clone()), auth(), Path(id)).await;

        let mut rows = Vec::new();
        for action in [
            "SSO_PROVIDER_CREATED",
            "SSO_PROVIDER_UPDATED",
            "SSO_PROVIDER_ENABLED",
            "SSO_PROVIDER_DISABLED",
            "SSO_PROVIDER_DELETED",
        ] {
            rows.push(tdh::audit_row_eventually(&pool, id, action).await);
        }
        let _ = sqlx::query("DELETE FROM oidc_configs WHERE id = $1")
            .bind(id)
            .execute(&pool)
            .await;
        tdh::cleanup_user(&pool, admin_id).await;

        assert!(updated.is_ok() && enabled.is_ok() && disabled.is_ok() && deleted.is_ok());
        for row in &rows {
            assert_eq!(row.user_id, Some(admin_id));
            assert_eq!(row.resource_type, "sso_provider");
            assert_eq!(row.details["provider_type"], "oidc");
            assert_eq!(row.details["name"], name.as_str());
            let text = row.details.to_string();
            assert!(
                !text.contains("first-secret-4710") && !text.contains("second-secret-4710"),
                "an SSO audit row must never carry the client secret: {text}"
            );
        }
        assert_eq!(rows[0].details["is_enabled"], false);
        assert_eq!(rows[1].details["changed_fields"], json!(["issuer_url"]));
        assert_eq!(rows[1].details["credential_replaced"], true);
        assert_eq!(rows[2].details["is_enabled"], true);
        assert_eq!(rows[3].details["is_enabled"], false);
    }

    mod env_owned_marker_db {
        use super::*;
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::oidc_env_bootstrap::{plan_mapping_reconcile, ENV_OWNED_KEYS_MARKER};
        use axum::http::StatusCode;
        use bytes::Bytes;

        fn admin_app(state: &SharedState) -> axum::Router {
            let mut admin = tdh::make_auth(Uuid::new_v4(), "admin-7506");
            admin.is_admin = true;
            tdh::router_with_auth_ext(router(), state.clone(), admin)
        }

        async fn stored_mapping(pool: &sqlx::PgPool, id: Uuid) -> serde_json::Value {
            AuthConfigService::get_oidc_stored_attribute_mapping(pool, id)
                .await
                .expect("stored mapping")
        }

        fn assert_claim_map(mapping: &serde_json::Value, what: &str) {
            let map = mapping.as_object().expect("attribute_mapping is an object");
            assert!(
                !map.contains_key(ENV_OWNED_KEYS_MARKER),
                "{what}: the env ownership marker must not reach the API: {mapping}"
            );
            assert!(
                map.values().all(|v| v.is_string()),
                "{what}: the seeded claim mappings read back as strings: {mapping}"
            );
        }

        async fn put_mapping(
            state: &SharedState,
            id: Uuid,
            body: serde_json::Value,
        ) -> serde_json::Value {
            let (status, body) = tdh::send(
                admin_app(state),
                tdh::put_json(format!("/oidc/{id}"), Bytes::from(body.to_string())),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
            serde_json::from_slice(&body).expect("json body")
        }

        /// #7506: an env-bootstrapped provider reads back as a plain claim
        /// map on list and get, and an admin update that cannot see the
        /// ownership marker (a wholesale replace built from that GET, as the
        /// Terraform provider sends, or a merge carrying a stale stringified
        /// marker or a null) keeps it, so the next boot still removes what
        /// `OIDC_*` set
        #[tokio::test]
        async fn admin_api_hides_and_keeps_the_env_ownership_marker_7506_db() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let _guard = tdh::sso_provider_serial_lock().await;
            let state = tdh::build_state(pool.clone(), "/tmp");
            let id = Uuid::new_v4();
            sqlx::query(
                r#"
                INSERT INTO oidc_configs (
                    id, name, issuer_url, client_id, client_secret_encrypted,
                    scopes, attribute_mapping, is_enabled, env_seeded
                )
                VALUES ($1, $2, 'https://issuer.test.invalid', 'client-7506', '00',
                        ARRAY['openid']::TEXT[], $3, false, true)
                "#,
            )
            .bind(id)
            .bind(format!("env-7506-{id}"))
            .bind(json!({
                "groups_claim": "groups",
                "email_claim": "mail",
                ENV_OWNED_KEYS_MARKER: ["groups_claim"],
            }))
            .execute(&pool)
            .await
            .expect("seed env-bootstrapped provider");

            let (status, body) = tdh::send(admin_app(&state), tdh::get("/oidc".into())).await;
            assert_eq!(status, StatusCode::OK);
            let list: serde_json::Value = serde_json::from_slice(&body).expect("json body");
            let listed = list
                .as_array()
                .expect("list")
                .iter()
                .find(|c| c["id"] == id.to_string())
                .expect("seeded provider listed")
                .clone();
            assert_claim_map(&listed["attribute_mapping"], "list");

            let (status, body) =
                tdh::send(admin_app(&state), tdh::get(format!("/oidc/{id}"))).await;
            assert_eq!(status, StatusCode::OK);
            let got: serde_json::Value = serde_json::from_slice(&body).expect("json body");
            assert_claim_map(&got["attribute_mapping"], "get");
            assert_eq!(
                got["attribute_mapping"],
                json!({"groups_claim": "groups", "email_claim": "mail"})
            );

            let mut round_trip = got["attribute_mapping"].clone();
            round_trip["email_claim"] = json!("email");
            let updated = put_mapping(
                &state,
                id,
                json!({"attribute_mapping": round_trip, "attribute_mapping_replace": true}),
            )
            .await;
            assert_claim_map(&updated["attribute_mapping"], "replace response");
            assert_eq!(
                stored_mapping(&pool, id).await[ENV_OWNED_KEYS_MARKER],
                json!(["groups_claim"]),
                "a wholesale replace from the API keeps the stored marker"
            );

            for forged in [json!("groups_claim"), serde_json::Value::Null] {
                let updated = put_mapping(
                    &state,
                    id,
                    json!({"attribute_mapping": {ENV_OWNED_KEYS_MARKER: forged}}),
                )
                .await;
                assert_claim_map(&updated["attribute_mapping"], "merge response");
            }
            let stored = stored_mapping(&pool, id).await;
            let _ = sqlx::query("DELETE FROM oidc_configs WHERE id = $1")
                .bind(id)
                .execute(&pool)
                .await;
            assert_eq!(
                stored[ENV_OWNED_KEYS_MARKER],
                json!(["groups_claim"]),
                "a marker sent through the API is ignored"
            );

            // The next boot with OIDC_GROUPS_CLAIM unset drops the key the
            // environment set and keeps the admin's email claim
            let plan = plan_mapping_reconcile(&stored, Some(&json!({})));
            assert_eq!(
                plan.desired,
                json!({"email_claim": "email", ENV_OWNED_KEYS_MARKER: []})
            );
        }

        /// #7506: the marker is not writable through the admin API either, a
        /// create that carries one stores only the claim mappings
        #[tokio::test]
        async fn admin_api_create_drops_an_env_ownership_marker_7506_db() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            if std::env::var("SSO_ENCRYPTION_KEY").is_err() && std::env::var("JWT_SECRET").is_err()
            {
                return;
            }
            let _guard = tdh::sso_provider_serial_lock().await;
            let state = tdh::build_state(pool.clone(), "/tmp");
            let body = json!({
                "name": format!("api-7506-{}", Uuid::new_v4()),
                "issuer_url": "https://issuer.test.invalid",
                "client_id": "client-7506",
                "client_secret": "secret-7506",
                "is_enabled": false,
                "attribute_mapping": {
                    "groups_claim": "groups",
                    ENV_OWNED_KEYS_MARKER: ["groups_claim"],
                },
            });
            let (status, body) = tdh::send(
                admin_app(&state),
                tdh::post(
                    "/oidc".into(),
                    "application/json",
                    Bytes::from(body.to_string()),
                ),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
            let created: serde_json::Value = serde_json::from_slice(&body).expect("json body");
            let id: Uuid = created["id"].as_str().expect("id").parse().expect("uuid");
            let stored = stored_mapping(&pool, id).await;
            let _ = sqlx::query("DELETE FROM oidc_configs WHERE id = $1")
                .bind(id)
                .execute(&pool)
                .await;
            assert_claim_map(&created["attribute_mapping"], "create response");
            assert_eq!(stored, json!({"groups_claim": "groups"}));
        }
    }

    mod preprovision_db {
        use super::*;
        use crate::api::handlers::test_db_helpers as tdh;

        async fn insert_oidc_provider(pool: &sqlx::PgPool, map_groups_to_groups: bool) -> Uuid {
            let id = Uuid::new_v4();
            sqlx::query(
                r#"
                INSERT INTO oidc_configs (
                    id, name, issuer_url, client_id, client_secret_encrypted,
                    scopes, attribute_mapping, is_enabled, auto_create_users,
                    pkce_enabled, map_groups_to_groups, allow_legacy_rsa_keys
                )
                VALUES (
                    $1, $2, $3, $4, '00',
                    ARRAY['openid']::TEXT[], '{}'::JSONB, false, true,
                    true, $5, false
                )
                "#,
            )
            .bind(id)
            .bind(format!("preprovision-oidc-{id}"))
            .bind(format!("https://issuer-{id}.example.com"))
            .bind(format!("client-{id}"))
            .bind(map_groups_to_groups)
            .execute(pool)
            .await
            .expect("insert OIDC provider");
            id
        }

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

        async fn provision(
            state: &SharedState,
            auth: &AuthExtension,
            provider_id: Uuid,
            name: &str,
        ) -> crate::error::Result<OidcManagedGroupResponse> {
            let Json(group) = preprovision_oidc_group(
                State(state.clone()),
                Extension(auth.clone()),
                Path(provider_id),
                Json(PreprovisionOidcGroupRequest {
                    name: name.to_string(),
                }),
            )
            .await?;
            Ok(group)
        }

        #[tokio::test]
        async fn preprovision_oidc_group_contract_and_login_reuse() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };

            let provider_a = insert_oidc_provider(&pool, true).await;
            let provider_b = insert_oidc_provider(&pool, true).await;
            let provider_disabled = insert_oidc_provider(&pool, false).await;
            let dir = std::env::temp_dir().join(format!("ph-sso-preprovision-{}", Uuid::new_v4()));
            let state = tdh::build_state(pool.clone(), dir.to_str().unwrap());
            let auth = admin_auth();

            // 1. New OIDC-owned group is materialized with the requested owner.
            let name = format!("/code-{}", Uuid::new_v4());
            let created = provision(&state, &auth, provider_a, &name)
                .await
                .expect("preprovision group");
            assert_eq!(created.name, name);
            assert_eq!(created.external_source, "oidc");
            assert_eq!(created.external_provider_id, provider_a);

            let stored: (Uuid, String, Option<String>, Option<Uuid>) = sqlx::query_as(
                "SELECT id, name, external_source, external_provider_id FROM groups WHERE id = $1",
            )
            .bind(created.id)
            .fetch_one(&pool)
            .await
            .expect("load provisioned group");
            assert_eq!(stored.0, created.id);
            assert_eq!(stored.1, name);
            assert_eq!(stored.2.as_deref(), Some("oidc"));
            assert_eq!(stored.3, Some(provider_a));
            let initial_members: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM user_group_members WHERE group_id = $1")
                    .bind(created.id)
                    .fetch_one(&pool)
                    .await
                    .expect("count initial group membership");
            assert_eq!(initial_members, 0);

            // 2. Repeating the same provider/name is idempotent.
            let repeated = provision(&state, &auth, provider_a, &name)
                .await
                .expect("repeat preprovision");
            assert_eq!(repeated.id, created.id);
            let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM groups WHERE name = $1")
                .bind(&name)
                .fetch_one(&pool)
                .await
                .expect("count provisioned groups");
            assert_eq!(count, 1);

            // 3. A local/operator group is never taken over.
            let (local_id, local_name) = tdh::create_group(&pool).await;
            let err = provision(&state, &auth, provider_a, &local_name)
                .await
                .expect_err("local group must conflict");
            assert!(matches!(err, AppError::Conflict(_)));
            let local_owner: (Uuid, Option<String>, Option<Uuid>) = sqlx::query_as(
                "SELECT id, external_source, external_provider_id FROM groups WHERE name = $1",
            )
            .bind(&local_name)
            .fetch_one(&pool)
            .await
            .expect("load local group");
            assert_eq!(local_owner, (local_id, None, None));

            // 4. A same-named group owned by another OIDC provider is not taken over.
            let foreign_name = format!("/foreign-{}", Uuid::new_v4());
            let foreign = provision(&state, &auth, provider_b, &foreign_name)
                .await
                .expect("preprovision foreign-provider group");
            let err = provision(&state, &auth, provider_a, &foreign_name)
                .await
                .expect_err("foreign provider group must conflict");
            assert!(matches!(err, AppError::Conflict(_)));
            let foreign_owner: (Uuid, Option<String>, Option<Uuid>) = sqlx::query_as(
                "SELECT id, external_source, external_provider_id FROM groups WHERE name = $1",
            )
            .bind(&foreign_name)
            .fetch_one(&pool)
            .await
            .expect("load foreign group");
            assert_eq!(foreign_owner.0, foreign.id);
            assert_eq!(foreign_owner.1.as_deref(), Some("oidc"));
            assert_eq!(foreign_owner.2, Some(provider_b));

            // A same-named group owned by another federated source is not taken over.
            let foreign_source_id = Uuid::new_v4();
            let foreign_source_name = format!("/saml-{}", Uuid::new_v4());
            sqlx::query(
                "INSERT INTO groups (id, name, external_source, external_provider_id) \
     VALUES ($1, $2, 'saml', $3)",
            )
            .bind(foreign_source_id)
            .bind(&foreign_source_name)
            .bind(provider_a)
            .execute(&pool)
            .await
            .expect("insert SAML-owned group");

            let err = provision(&state, &auth, provider_a, &foreign_source_name)
                .await
                .expect_err("different-source group must conflict");
            assert!(matches!(err, AppError::Conflict(_)));

            let foreign_source_owner: (Uuid, Option<String>, Option<Uuid>) = sqlx::query_as(
                "SELECT id, external_source, external_provider_id FROM groups WHERE name = $1",
            )
            .bind(&foreign_source_name)
            .fetch_one(&pool)
            .await
            .expect("load different-source group");

            assert_eq!(foreign_source_owner.0, foreign_source_id);
            assert_eq!(foreign_source_owner.1.as_deref(), Some("saml"));
            assert_eq!(foreign_source_owner.2, Some(provider_a));

            // The path must identify a real OIDC provider.
            let missing_name = format!("/missing-{}", Uuid::new_v4());
            let err = provision(&state, &auth, Uuid::new_v4(), &missing_name)
                .await
                .expect_err("missing provider must be rejected");
            assert!(matches!(err, AppError::NotFound(_)));

            // Mapping-disabled providers refuse pre-provisioning and create nothing.
            let disabled_name = format!("/disabled-{}", Uuid::new_v4());
            let err = provision(&state, &auth, provider_disabled, &disabled_name)
                .await
                .expect_err("mapping-disabled provider must be rejected");
            assert!(matches!(err, AppError::Validation(_)));
            let disabled_count: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM groups WHERE name = $1")
                    .bind(&disabled_name)
                    .fetch_one(&pool)
                    .await
                    .expect("count disabled-provider group");
            assert_eq!(disabled_count, 0);

            // 5. A real later OIDC sync reuses the pre-provisioned row and adds membership.
            let (user_id, _) = tdh::create_user(&pool).await;
            crate::api::handlers::sso::sync_oidc_groups_to_local_groups(
                &pool,
                user_id,
                provider_a,
                std::slice::from_ref(&name),
            )
            .await
            .expect("sync OIDC groups");

            let synced_group_id: Uuid = sqlx::query_scalar("SELECT id FROM groups WHERE name = $1")
                .bind(&name)
                .fetch_one(&pool)
                .await
                .expect("load synced group");
            assert_eq!(synced_group_id, created.id);
            let synced_count: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM groups WHERE name = $1")
                    .bind(&name)
                    .fetch_one(&pool)
                    .await
                    .expect("count synced groups");
            assert_eq!(synced_count, 1);
            let is_member: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM user_group_members WHERE user_id = $1 AND group_id = $2)",
            )
            .bind(user_id)
            .bind(created.id)
            .fetch_one(&pool)
            .await
            .expect("check synced membership");
            assert!(is_member);

            // Keep the shared test database clean for neighboring tests.
            sqlx::query("DELETE FROM user_group_members WHERE user_id = $1")
                .bind(user_id)
                .execute(&pool)
                .await
                .expect("delete test membership");
            sqlx::query("DELETE FROM users WHERE id = $1")
                .bind(user_id)
                .execute(&pool)
                .await
                .expect("delete test user");
            for group_id in [created.id, local_id, foreign.id] {
                sqlx::query("DELETE FROM groups WHERE id = $1")
                    .bind(group_id)
                    .execute(&pool)
                    .await
                    .expect("delete test group");
            }
            for provider_id in [provider_a, provider_b, provider_disabled] {
                sqlx::query("DELETE FROM oidc_configs WHERE id = $1")
                    .bind(provider_id)
                    .execute(&pool)
                    .await
                    .expect("delete test OIDC provider");
            }
        }
    }
}
