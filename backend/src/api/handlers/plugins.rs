//! Plugin management handlers.

use axum::{
    extract::{Extension, Multipart, Path, Query, State},
    routing::{delete, get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, OpenApi, ToSchema};
use uuid::Uuid;

use crate::api::middleware::auth::AuthExtension;
use crate::api::SharedState;
use crate::error::{AppError, Result};
use crate::models::format_handler::{FormatHandlerResponse, FormatHandlerType};
use crate::services::wasm_plugin_service::WasmPluginService;

/// Get the WASM plugin service from shared state, returning an error if unavailable.
/// Tell every replica that plugin `id` changed, so each reconciles its WASM
/// registry with the `plugins` table (#6639). This replica hears it too.
async fn notify_replicas(state: &SharedState, id: Uuid) {
    if let Some(svc) = state.wasm_plugin_service.as_deref() {
        svc.notify_plugins_changed(id).await;
    }
}

fn wasm_service(state: &SharedState) -> Result<&WasmPluginService> {
    state
        .wasm_plugin_service
        .as_deref()
        .ok_or_else(|| AppError::Internal("WASM plugin service not available".to_string()))
}

/// Create plugin read-only routes (list, get, events).
///
/// These are mounted under the standard auth middleware so any authenticated
/// user may inspect installed plugins. Plugin *configuration* (GET/POST
/// `/:id/config`) is intentionally NOT here — it is a global, security-relevant
/// surface (validator rules + external callback URLs) and lives in
/// [`admin_router`] under the admin middleware.
pub fn router() -> Router<SharedState> {
    Router::new()
        .route("/", get(list_plugins))
        .route("/:id", get(get_plugin))
        .route("/:id/events", get(get_plugin_events))
}

/// Create plugin admin routes (install + lifecycle + config).
///
/// Installing a plugin loads arbitrary WASM code and enabling/disabling or
/// uninstalling a plugin changes the running plugin set, so these routes are
/// mounted under the admin middleware (requires `is_admin`). Reading and
/// updating plugin configuration (`/:id/config`) is admin-gated for the same
/// reason: `plugins.config` is global (no owner/repo scope) and historically
/// drove validator rules plus external `webhook_url`/`validator_url`
/// callbacks. The classic `PluginService` dispatcher that consumed those keys
/// was never constructed in production and was removed (#3499); the WASM
/// plugin service is the runtime extension mechanism. Stored callback URLs
/// are still SSRF-validated at save time as defense in depth.
pub fn admin_router() -> Router<SharedState> {
    Router::new()
        .route("/", post(install_plugin))
        .route("/:id", delete(uninstall_plugin))
        .route(
            "/:id/config",
            get(get_plugin_config).post(update_plugin_config),
        )
        .route("/:id/enable", post(enable_plugin))
        .route("/:id/disable", post(disable_plugin))
        // WASM plugin endpoints
        .route("/install/git", post(install_from_git))
        .route("/install/zip", post(install_from_zip))
        .route("/install/local", post(install_from_local))
        .route("/:id/reload", post(reload_plugin))
}

/// Create format handler read-only routes (list, get)
pub fn format_router() -> Router<SharedState> {
    Router::new()
        .route("/", get(list_format_handlers))
        .route("/:format_key", get(get_format_handler))
}

/// Create format handler admin routes (enable, disable, test)
pub fn format_admin_router() -> Router<SharedState> {
    Router::new()
        .route("/:format_key/enable", post(enable_format_handler))
        .route("/:format_key/disable", post(disable_format_handler))
        .route("/:format_key/test", post(test_format_handler))
}

/// Plugin status
#[derive(Debug, Clone, Copy, PartialEq, sqlx::Type, Serialize, Deserialize, ToSchema)]
#[sqlx(type_name = "plugin_status", rename_all = "snake_case")]
#[serde(rename_all = "snake_case")]
pub enum PluginStatus {
    Active,
    Disabled,
    Error,
}

/// Plugin type
#[derive(Debug, Clone, Copy, PartialEq, sqlx::Type, Serialize, Deserialize, ToSchema)]
#[sqlx(type_name = "plugin_type", rename_all = "snake_case")]
#[serde(rename_all = "snake_case")]
pub enum PluginType {
    FormatHandler,
    StorageBackend,
    Authentication,
    Authorization,
    Webhook,
    Custom,
}

#[derive(Debug, Deserialize, IntoParams, ToSchema)]
pub struct ListPluginsQuery {
    pub status: Option<String>,
    #[serde(rename = "type")]
    pub plugin_type: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct PluginResponse {
    pub id: Uuid,
    pub name: String,
    pub version: String,
    pub display_name: String,
    pub description: Option<String>,
    pub author: Option<String>,
    pub homepage: Option<String>,
    pub status: String,
    pub plugin_type: String,
    #[schema(value_type = Object)]
    pub config_schema: Option<serde_json::Value>,
    pub installed_at: chrono::DateTime<chrono::Utc>,
    pub enabled_at: Option<chrono::DateTime<chrono::Utc>>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct PluginListResponse {
    pub items: Vec<PluginResponse>,
}

fn parse_status(s: &str) -> Option<PluginStatus> {
    match s.to_lowercase().as_str() {
        "active" => Some(PluginStatus::Active),
        "disabled" => Some(PluginStatus::Disabled),
        "error" => Some(PluginStatus::Error),
        _ => None,
    }
}

fn parse_type(s: &str) -> Option<PluginType> {
    match s.to_lowercase().as_str() {
        "format_handler" => Some(PluginType::FormatHandler),
        "storage_backend" => Some(PluginType::StorageBackend),
        "authentication" => Some(PluginType::Authentication),
        "authorization" => Some(PluginType::Authorization),
        "webhook" => Some(PluginType::Webhook),
        "custom" => Some(PluginType::Custom),
        _ => None,
    }
}

/// List installed plugins
#[utoipa::path(
    get,
    path = "",
    context_path = "/api/v1/plugins",
    tag = "plugins",
    params(ListPluginsQuery),
    responses(
        (status = 200, description = "List of installed plugins", body = PluginListResponse),
    )
)]
pub async fn list_plugins(
    State(state): State<SharedState>,
    Query(query): Query<ListPluginsQuery>,
) -> Result<Json<PluginListResponse>> {
    let status = query.status.as_ref().and_then(|s| parse_status(s));
    let plugin_type = query.plugin_type.as_ref().and_then(|t| parse_type(t));

    let plugins = sqlx::query!(
        r#"
        SELECT
            id, name, version, display_name, description, author, homepage,
            status as "status: PluginStatus",
            plugin_type as "plugin_type: PluginType",
            config_schema, installed_at, enabled_at
        FROM plugins
        WHERE ($1::plugin_status IS NULL OR status = $1)
          AND ($2::plugin_type IS NULL OR plugin_type = $2)
        ORDER BY display_name
        "#,
        status as Option<PluginStatus>,
        plugin_type as Option<PluginType>
    )
    .fetch_all(&state.db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;

    let items = plugins
        .into_iter()
        .map(|p| PluginResponse {
            id: p.id,
            name: p.name,
            version: p.version,
            display_name: p.display_name,
            description: p.description,
            author: p.author,
            homepage: p.homepage,
            status: format!("{:?}", p.status).to_lowercase(),
            plugin_type: format!("{:?}", p.plugin_type).to_lowercase(),
            config_schema: p.config_schema,
            installed_at: p.installed_at,
            enabled_at: p.enabled_at,
        })
        .collect();

    Ok(Json(PluginListResponse { items }))
}

/// Plugin manifest from package
#[derive(Debug, Deserialize, ToSchema)]
struct PluginManifest {
    name: String,
    version: String,
    display_name: String,
    description: Option<String>,
    author: Option<String>,
    homepage: Option<String>,
    plugin_type: String,
    #[schema(value_type = Object)]
    config_schema: Option<serde_json::Value>,
}

/// Install plugin from uploaded package
#[utoipa::path(
    post,
    path = "",
    context_path = "/api/v1/plugins",
    tag = "plugins",
    security(("bearer_auth" = [])),
    request_body(content_type = "multipart/form-data", description = "Plugin package with manifest"),
    responses(
        (status = 200, description = "Plugin installed successfully", body = PluginResponse),
        (status = 400, description = "Invalid plugin manifest"),
        (status = 409, description = "Plugin already installed"),
    )
)]
pub async fn install_plugin(
    State(state): State<SharedState>,
    Extension(_auth): Extension<AuthExtension>,
    mut multipart: Multipart,
) -> Result<Json<PluginResponse>> {
    // Extract plugin package from multipart
    let mut manifest: Option<PluginManifest> = None;

    while let Some(field) = multipart
        .next_field()
        .await
        .map_err(|e| AppError::Validation(e.to_string()))?
    {
        let name = field.name().unwrap_or("").to_string();

        if name == "package" || name == "manifest" {
            #[allow(clippy::disallowed_methods)]
            // STREAMING-EXEMPT: upload handler buffers one bounded multipart field (capped by DefaultBodyLimit); tracked for incremental-hash put_stream conversion in a later #1608 phase
            let data = field
                .bytes()
                .await
                .map_err(|e| AppError::Validation(e.to_string()))?;

            // Parse as JSON manifest
            manifest =
                Some(serde_json::from_slice(&data).map_err(|e| {
                    AppError::Validation(format!("Invalid plugin manifest: {}", e))
                })?);
        }
    }

    let manifest =
        manifest.ok_or_else(|| AppError::Validation("Missing plugin manifest".to_string()))?;

    let plugin_type = parse_type(&manifest.plugin_type).ok_or_else(|| {
        AppError::Validation(format!("Invalid plugin type: {}", manifest.plugin_type))
    })?;

    // Insert plugin record
    let plugin = sqlx::query!(
        r#"
        INSERT INTO plugins (name, version, display_name, description, author, homepage, plugin_type, config_schema)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
        RETURNING
            id, name, version, display_name, description, author, homepage,
            status as "status: PluginStatus",
            plugin_type as "plugin_type: PluginType",
            config_schema, installed_at, enabled_at
        "#,
        manifest.name,
        manifest.version,
        manifest.display_name,
        manifest.description,
        manifest.author,
        manifest.homepage,
        plugin_type as PluginType,
        manifest.config_schema
    )
    .fetch_one(&state.db)
    .await
    .map_err(|e| {
        let msg = e.to_string();
        if msg.contains("duplicate key") {
            AppError::Conflict(format!("Plugin '{}' already installed", manifest.name))
        } else {
            AppError::Database(msg)
        }
    })?;

    Ok(Json(PluginResponse {
        id: plugin.id,
        name: plugin.name,
        version: plugin.version,
        display_name: plugin.display_name,
        description: plugin.description,
        author: plugin.author,
        homepage: plugin.homepage,
        status: format!("{:?}", plugin.status).to_lowercase(),
        plugin_type: format!("{:?}", plugin.plugin_type).to_lowercase(),
        config_schema: plugin.config_schema,
        installed_at: plugin.installed_at,
        enabled_at: plugin.enabled_at,
    }))
}

/// Get plugin details
#[utoipa::path(
    get,
    path = "/{id}",
    context_path = "/api/v1/plugins",
    tag = "plugins",
    params(
        ("id" = Uuid, Path, description = "Plugin ID")
    ),
    responses(
        (status = 200, description = "Plugin details", body = PluginResponse),
        (status = 404, description = "Plugin not found"),
    )
)]
pub async fn get_plugin(
    State(state): State<SharedState>,
    Path(id): Path<Uuid>,
) -> Result<Json<PluginResponse>> {
    let plugin = sqlx::query!(
        r#"
        SELECT
            id, name, version, display_name, description, author, homepage,
            status as "status: PluginStatus",
            plugin_type as "plugin_type: PluginType",
            config_schema, installed_at, enabled_at
        FROM plugins
        WHERE id = $1
        "#,
        id
    )
    .fetch_optional(&state.db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?
    .ok_or_else(|| AppError::NotFound("Plugin not found".to_string()))?;

    Ok(Json(PluginResponse {
        id: plugin.id,
        name: plugin.name,
        version: plugin.version,
        display_name: plugin.display_name,
        description: plugin.description,
        author: plugin.author,
        homepage: plugin.homepage,
        status: format!("{:?}", plugin.status).to_lowercase(),
        plugin_type: format!("{:?}", plugin.plugin_type).to_lowercase(),
        config_schema: plugin.config_schema,
        installed_at: plugin.installed_at,
        enabled_at: plugin.enabled_at,
    }))
}

/// Uninstall plugin
///
/// A WASM plugin goes with its format key and its module. While repositories
/// use its format this is refused unless `force` is set.
#[utoipa::path(
    delete,
    path = "/{id}",
    context_path = "/api/v1/plugins",
    tag = "plugins",
    params(
        ("id" = Uuid, Path, description = "Plugin ID"),
        UninstallQuery,
    ),
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Plugin uninstalled successfully"),
        (status = 404, description = "Plugin not found"),
        (status = 409, description = "Repositories use the plugin's format"),
    )
)]
pub async fn uninstall_plugin(
    State(state): State<SharedState>,
    Extension(_auth): Extension<AuthExtension>,
    Path(id): Path<Uuid>,
    Query(query): Query<UninstallQuery>,
) -> Result<()> {
    // Records made by `POST /plugins` have source type `core` and no module.
    let is_wasm: bool =
        sqlx::query_scalar("SELECT source_type <> 'core' FROM plugins WHERE id = $1")
            .bind(id)
            .fetch_optional(&state.db)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?
            .ok_or_else(|| AppError::NotFound("Plugin not found".to_string()))?;
    if is_wasm {
        return wasm_service(&state)?
            .uninstall_plugin(id, query.force.unwrap_or(false))
            .await;
    }

    let result = sqlx::query!("DELETE FROM plugins WHERE id = $1", id)
        .execute(&state.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

    if result.rows_affected() == 0 {
        return Err(AppError::NotFound("Plugin not found".to_string()));
    }
    notify_replicas(&state, id).await;

    Ok(())
}

/// Enable plugin
#[utoipa::path(
    post,
    path = "/{id}/enable",
    context_path = "/api/v1/plugins",
    tag = "plugins",
    params(
        ("id" = Uuid, Path, description = "Plugin ID")
    ),
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Plugin enabled successfully"),
        (status = 404, description = "Plugin not found"),
    )
)]
pub async fn enable_plugin(
    State(state): State<SharedState>,
    Extension(_auth): Extension<AuthExtension>,
    Path(id): Path<Uuid>,
) -> Result<()> {
    // Any status but `active`: an earlier version could leave a plugin in
    // `error` (#7711).
    let result = sqlx::query(
        "UPDATE plugins SET status = 'active', enabled_at = NOW(), error_message = NULL \
         WHERE id = $1 AND status <> 'active'",
    )
    .bind(id)
    .execute(&state.db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;

    if result.rows_affected() == 0 {
        // Check if plugin exists
        let exists = sqlx::query_scalar!("SELECT EXISTS(SELECT 1 FROM plugins WHERE id = $1)", id)
            .fetch_one(&state.db)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

        if exists != Some(true) {
            return Err(AppError::NotFound("Plugin not found".to_string()));
        }
        // The plugin is already active
    }
    notify_replicas(&state, id).await;

    Ok(())
}

/// Disable plugin
#[utoipa::path(
    post,
    path = "/{id}/disable",
    context_path = "/api/v1/plugins",
    tag = "plugins",
    params(
        ("id" = Uuid, Path, description = "Plugin ID")
    ),
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Plugin disabled successfully"),
        (status = 404, description = "Plugin not found"),
    )
)]
pub async fn disable_plugin(
    State(state): State<SharedState>,
    Extension(_auth): Extension<AuthExtension>,
    Path(id): Path<Uuid>,
) -> Result<()> {
    let result = sqlx::query(
        "UPDATE plugins SET status = 'disabled' WHERE id = $1 AND status <> 'disabled'",
    )
    .bind(id)
    .execute(&state.db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;

    if result.rows_affected() == 0 {
        let exists = sqlx::query_scalar!("SELECT EXISTS(SELECT 1 FROM plugins WHERE id = $1)", id)
            .fetch_one(&state.db)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

        if exists != Some(true) {
            return Err(AppError::NotFound("Plugin not found".to_string()));
        }
    }
    notify_replicas(&state, id).await;

    Ok(())
}

#[derive(Debug, Serialize, ToSchema)]
pub struct PluginConfigResponse {
    pub plugin_id: Uuid,
    #[schema(value_type = Object)]
    pub config: serde_json::Value,
    #[schema(value_type = Object)]
    pub schema: Option<serde_json::Value>,
}

/// Get plugin configuration
#[utoipa::path(
    get,
    path = "/{id}/config",
    context_path = "/api/v1/plugins",
    tag = "plugins",
    params(
        ("id" = Uuid, Path, description = "Plugin ID")
    ),
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Plugin configuration", body = PluginConfigResponse),
        (status = 403, description = "Admin privileges required"),
        (status = 404, description = "Plugin not found"),
    )
)]
pub async fn get_plugin_config(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(id): Path<Uuid>,
) -> Result<Json<PluginConfigResponse>> {
    // Plugin config is a global, security-relevant surface (validator rules +
    // external callback URLs) with no owner/repo scope to key on, so it is
    // admin-only. Route placement in `admin_router()` already enforces this;
    // this is defense-in-depth, matching the sibling lifecycle/policy handlers.
    auth.require_admin()?;

    let plugin = sqlx::query!(
        r#"
        SELECT config, config_schema
        FROM plugins
        WHERE id = $1
        "#,
        id
    )
    .fetch_optional(&state.db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?
    .ok_or_else(|| AppError::NotFound("Plugin not found".to_string()))?;

    Ok(Json(PluginConfigResponse {
        plugin_id: id,
        config: plugin.config.unwrap_or(serde_json::json!({})),
        schema: plugin.config_schema,
    }))
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdatePluginConfigRequest {
    #[schema(value_type = Object)]
    pub config: serde_json::Value,
}

/// Update plugin configuration
#[utoipa::path(
    post,
    path = "/{id}/config",
    context_path = "/api/v1/plugins",
    tag = "plugins",
    params(
        ("id" = Uuid, Path, description = "Plugin ID")
    ),
    security(("bearer_auth" = [])),
    request_body = UpdatePluginConfigRequest,
    responses(
        (status = 200, description = "Plugin configuration updated", body = PluginConfigResponse),
        (status = 403, description = "Admin privileges required"),
        (status = 404, description = "Plugin not found"),
    )
)]
pub async fn update_plugin_config(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(id): Path<Uuid>,
    Json(payload): Json<UpdatePluginConfigRequest>,
) -> Result<Json<PluginConfigResponse>> {
    // Plugin config drives validator rules and external callback destinations
    // (webhook_url/validator_url = SSRF surface); it is global with no owner/
    // repo scope, so writes are admin-only. Route placement in `admin_router()`
    // enforces this; this in-handler check is defense-in-depth.
    auth.require_admin()?;

    // Reject dangerous callback destinations at write time (anti-SSRF,
    // defense-in-depth). The config is stored as opaque JSON and later drives
    // external webhook/validator callbacks, so validate any URL-bearing fields
    // now — before they are persisted — so file://, gopher:// and internal /
    // cloud-metadata targets never make it into a stored plugin config.
    validate_plugin_config_urls(&payload.config)?;

    let plugin = sqlx::query!(
        r#"
        UPDATE plugins
        SET config = $2
        WHERE id = $1
        RETURNING config_schema
        "#,
        id,
        payload.config
    )
    .fetch_optional(&state.db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?
    .ok_or_else(|| AppError::NotFound("Plugin not found".to_string()))?;

    Ok(Json(PluginConfigResponse {
        plugin_id: id,
        config: payload.config,
        schema: plugin.config_schema,
    }))
}

/// Validate the external-callback URL fields in a plugin config against the
/// outbound-URL SSRF guard, rejecting the write if any is dangerous.
///
/// The plugin config is stored as opaque JSON. The classic `PluginService`
/// dispatcher used to read callback destinations from a fixed set of keys
/// (`webhook_url`, `validator_url`, `url` at the top level, and per-hook
/// `hooks.<name>.{url,validator_url}`); it was removed in #3499 (it was never
/// constructed in production, so those callbacks never fired). The validation
/// is kept as defense in depth for stored config: we validate exactly those
/// keys so that
/// non-http(s) schemes (`file://`, `gopher://`, ...) and internal / cloud-
/// metadata / loopback / RFC1918 targets are rejected at save time. Fields
/// that are absent or not strings are ignored (config remains free-form).
fn validate_plugin_config_urls(config: &serde_json::Value) -> Result<()> {
    // Top-level callback URL fields.
    for key in ["webhook_url", "validator_url", "url"] {
        if let Some(url) = config.get(key).and_then(|v| v.as_str()) {
            crate::api::validation::validate_outbound_url(url, "Plugin callback URL")?;
        }
    }

    // Per-hook callback URL fields: { "hooks": { "<name>": { "url"/"validator_url": ... } } }
    if let Some(hooks) = config.get("hooks").and_then(|h| h.as_object()) {
        for hook in hooks.values() {
            for key in ["url", "validator_url"] {
                if let Some(url) = hook.get(key).and_then(|v| v.as_str()) {
                    crate::api::validation::validate_outbound_url(url, "Plugin callback URL")?;
                }
            }
        }
    }

    Ok(())
}

// =========================================================================
// T021-T027: WASM Plugin Endpoints
// =========================================================================

/// Request to install a plugin from Git
#[derive(Debug, Deserialize, ToSchema)]
pub struct InstallFromGitRequest {
    /// Git repository URL
    pub url: String,
    /// Git ref (tag, branch, or commit)
    #[serde(rename = "ref")]
    pub git_ref: Option<String>,
}

/// Response for plugin installation
#[derive(Debug, Serialize, ToSchema)]
pub struct PluginInstallResponse {
    pub plugin_id: Uuid,
    pub name: String,
    pub version: String,
    pub format_key: String,
    pub message: String,
}

/// Install a plugin from a Git repository (T021)
///
/// When the plugin is installed already and keeps its format key, this
/// version replaces it.
#[utoipa::path(
    post,
    path = "/install/git",
    context_path = "/api/v1/plugins",
    tag = "plugins",
    security(("bearer_auth" = [])),
    request_body = InstallFromGitRequest,
    responses(
        (status = 200, description = "Plugin installed from Git", body = PluginInstallResponse),
    )
)]
pub async fn install_from_git(
    State(state): State<SharedState>,
    Extension(_auth): Extension<AuthExtension>,
    Json(payload): Json<InstallFromGitRequest>,
) -> Result<Json<PluginInstallResponse>> {
    let result = wasm_service(&state)?
        .install_from_git(&payload.url, payload.git_ref.as_deref())
        .await?;

    Ok(Json(PluginInstallResponse {
        plugin_id: result.plugin_id,
        name: result.name,
        version: result.version,
        format_key: result.format_key,
        message: if result.updated {
            "Plugin updated successfully".to_string()
        } else {
            "Plugin installed successfully".to_string()
        },
    }))
}

/// Install a plugin from a ZIP file (T034)
///
/// When the plugin is installed already and keeps its format key, this
/// version replaces it.
#[utoipa::path(
    post,
    path = "/install/zip",
    context_path = "/api/v1/plugins",
    tag = "plugins",
    security(("bearer_auth" = [])),
    request_body(content_type = "multipart/form-data", description = "ZIP file containing plugin package"),
    responses(
        (status = 200, description = "Plugin installed from ZIP", body = PluginInstallResponse),
        (status = 400, description = "Missing or invalid ZIP file"),
    )
)]
#[allow(clippy::disallowed_methods)] // clippy allow is fn-scoped (assignment expr); the exempt call is marked inline below (#1608)
pub async fn install_from_zip(
    State(state): State<SharedState>,
    Extension(_auth): Extension<AuthExtension>,
    mut multipart: Multipart,
) -> Result<Json<PluginInstallResponse>> {
    // Extract ZIP file from multipart upload
    let mut zip_data: Option<Vec<u8>> = None;

    while let Some(field) = multipart
        .next_field()
        .await
        .map_err(|e| AppError::Validation(e.to_string()))?
    {
        let name = field.name().unwrap_or("").to_string();
        if name == "file" || name == "package" || name == "zip" {
            zip_data = Some(
                // STREAMING-EXEMPT: upload handler buffers one bounded multipart field (capped by DefaultBodyLimit); tracked for incremental-hash put_stream conversion in a later #1608 phase
                field
                    .bytes()
                    .await
                    .map_err(|e| AppError::Validation(format!("Failed to read file: {}", e)))?
                    .to_vec(),
            );
        }
    }

    let zip_data = zip_data.ok_or_else(|| AppError::Validation("Missing ZIP file".to_string()))?;

    let result = wasm_service(&state)?.install_from_zip(&zip_data).await?;

    Ok(Json(PluginInstallResponse {
        plugin_id: result.plugin_id,
        name: result.name,
        version: result.version,
        format_key: result.format_key,
        message: if result.updated {
            "Plugin updated successfully from ZIP".to_string()
        } else {
            "Plugin installed successfully from ZIP".to_string()
        },
    }))
}

/// Get plugin events (T026)
#[utoipa::path(
    get,
    path = "/{id}/events",
    context_path = "/api/v1/plugins",
    tag = "plugins",
    params(
        ("id" = Uuid, Path, description = "Plugin ID"),
        EventsQuery,
    ),
    responses(
        (status = 200, description = "Plugin events", body = Vec<serde_json::Value>),
    )
)]
pub async fn get_plugin_events(
    State(state): State<SharedState>,
    Path(id): Path<Uuid>,
    Query(query): Query<EventsQuery>,
) -> Result<Json<Vec<serde_json::Value>>> {
    let events = wasm_service(&state)?
        .get_plugin_events(id, query.limit)
        .await?;

    Ok(Json(events))
}

#[derive(Debug, Deserialize, IntoParams, ToSchema)]
pub struct EventsQuery {
    pub limit: Option<i64>,
}

/// Reload a plugin (hot-reload) (T048)
#[utoipa::path(
    post,
    path = "/{id}/reload",
    context_path = "/api/v1/plugins",
    tag = "plugins",
    params(
        ("id" = Uuid, Path, description = "Plugin ID"),
        ReloadQuery,
    ),
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Plugin reloaded successfully", body = WasmPluginResponse),
        (status = 409, description = "The source holds a lower version and signing is required"),
    )
)]
pub async fn reload_plugin(
    State(state): State<SharedState>,
    Extension(_auth): Extension<AuthExtension>,
    Path(id): Path<Uuid>,
    Query(query): Query<ReloadQuery>,
) -> Result<Json<WasmPluginResponse>> {
    let plugin = wasm_service(&state)?
        .reload_plugin_with(id, query.allow_downgrade.unwrap_or(false))
        .await?;

    Ok(Json(WasmPluginResponse::from(plugin)))
}

/// Options for reloading a plugin
#[derive(Debug, Deserialize, IntoParams, ToSchema)]
pub struct ReloadQuery {
    /// Accept a version lower than the installed one. Without it such a
    /// reload is refused when plugin signing is required.
    pub allow_downgrade: Option<bool>,
}

/// Request for uninstalling a plugin
#[derive(Debug, Deserialize, IntoParams, ToSchema)]
pub struct UninstallQuery {
    pub force: Option<bool>,
}

/// WASM plugin response with extended fields
#[derive(Debug, Serialize, ToSchema)]
pub struct WasmPluginResponse {
    pub id: Uuid,
    pub name: String,
    pub version: String,
    pub display_name: String,
    pub description: Option<String>,
    pub author: Option<String>,
    pub homepage: Option<String>,
    pub license: Option<String>,
    pub status: String,
    pub plugin_type: String,
    pub source_type: String,
    pub source_url: Option<String>,
    pub source_ref: Option<String>,
    #[schema(value_type = Object)]
    pub capabilities: Option<serde_json::Value>,
    #[schema(value_type = Object)]
    pub resource_limits: Option<serde_json::Value>,
    pub installed_at: chrono::DateTime<chrono::Utc>,
    pub enabled_at: Option<chrono::DateTime<chrono::Utc>>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

impl From<crate::models::plugin::Plugin> for WasmPluginResponse {
    fn from(p: crate::models::plugin::Plugin) -> Self {
        Self {
            id: p.id,
            name: p.name,
            version: p.version,
            display_name: p.display_name,
            description: p.description,
            author: p.author,
            homepage: p.homepage,
            license: p.license,
            status: format!("{:?}", p.status).to_lowercase(),
            plugin_type: format!("{:?}", p.plugin_type).to_lowercase(),
            source_type: format!("{:?}", p.source_type).to_lowercase(),
            source_url: p
                .source_url
                .as_deref()
                .map(crate::services::wasm_plugin_service::redact_plugin_source),
            source_ref: p.source_ref,
            capabilities: p.capabilities,
            resource_limits: p.resource_limits,
            installed_at: p.installed_at,
            enabled_at: p.enabled_at,
            updated_at: p.updated_at,
        }
    }
}

// =========================================================================
// T039-T043: Format Handler Endpoints
// =========================================================================

#[derive(Debug, Deserialize, IntoParams, ToSchema)]
pub struct ListFormatsQuery {
    #[serde(rename = "type")]
    pub handler_type: Option<String>,
    pub enabled: Option<bool>,
}

/// List all format handlers (T039)
#[utoipa::path(
    get,
    path = "",
    context_path = "/api/v1/formats",
    tag = "plugins",
    params(ListFormatsQuery),
    responses(
        (status = 200, description = "List of format handlers", body = Vec<FormatHandlerResponse>),
    )
)]
pub async fn list_format_handlers(
    State(state): State<SharedState>,
    Query(query): Query<ListFormatsQuery>,
) -> Result<Json<Vec<FormatHandlerResponse>>> {
    let svc = wasm_service(&state)?;

    let handler_type = query
        .handler_type
        .as_ref()
        .and_then(|t| match t.to_lowercase().as_str() {
            "core" => Some(FormatHandlerType::Core),
            "wasm" => Some(FormatHandlerType::Wasm),
            _ => None,
        });

    let handlers = svc
        .list_format_handlers(handler_type, query.enabled)
        .await?;

    Ok(Json(handlers))
}

/// Get a format handler by key (T040)
#[utoipa::path(
    get,
    path = "/{format_key}",
    context_path = "/api/v1/formats",
    tag = "plugins",
    params(
        ("format_key" = String, Path, description = "Format handler key")
    ),
    responses(
        (status = 200, description = "Format handler details", body = FormatHandlerResponse),
        (status = 404, description = "Format handler not found"),
    )
)]
pub async fn get_format_handler(
    State(state): State<SharedState>,
    Path(format_key): Path<String>,
) -> Result<Json<FormatHandlerResponse>> {
    let handler = wasm_service(&state)?
        .get_format_handler(&format_key)
        .await?;

    Ok(Json(handler))
}

/// Enable a format handler (T041)
#[utoipa::path(
    post,
    path = "/{format_key}/enable",
    context_path = "/api/v1/formats",
    tag = "plugins",
    params(
        ("format_key" = String, Path, description = "Format handler key")
    ),
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Format handler enabled", body = FormatHandlerResponse),
    )
)]
pub async fn enable_format_handler(
    State(state): State<SharedState>,
    Extension(_auth): Extension<AuthExtension>,
    Path(format_key): Path<String>,
) -> Result<Json<FormatHandlerResponse>> {
    let handler = wasm_service(&state)?
        .enable_format_handler(&format_key)
        .await?;

    Ok(Json(handler))
}

/// Disable a format handler (T042)
#[utoipa::path(
    post,
    path = "/{format_key}/disable",
    context_path = "/api/v1/formats",
    tag = "plugins",
    params(
        ("format_key" = String, Path, description = "Format handler key")
    ),
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Format handler disabled", body = FormatHandlerResponse),
    )
)]
pub async fn disable_format_handler(
    State(state): State<SharedState>,
    Extension(_auth): Extension<AuthExtension>,
    Path(format_key): Path<String>,
) -> Result<Json<FormatHandlerResponse>> {
    let handler = wasm_service(&state)?
        .disable_format_handler(&format_key)
        .await?;

    Ok(Json(handler))
}

// =========================================================================
// T062: Test Format Handler Endpoint
// =========================================================================

/// Request for testing a format handler
#[derive(Debug, Deserialize, ToSchema)]
pub struct TestFormatRequest {
    /// Path to simulate for the artifact
    pub path: String,
    /// Base64-encoded content to test, or raw string content
    pub content: String,
    /// Whether content is base64 encoded
    #[serde(default)]
    pub base64: bool,
}

/// Response from format handler test
#[derive(Debug, Serialize, ToSchema)]
pub struct TestFormatResponse {
    /// Whether validation passed
    pub valid: bool,
    /// Validation error message if any
    pub validation_error: Option<String>,
    /// Parsed metadata if parse_metadata succeeded
    pub metadata: Option<TestMetadata>,
    /// Parse error message if any
    pub parse_error: Option<String>,
}

/// Metadata returned from testing
#[derive(Debug, Serialize, ToSchema)]
pub struct TestMetadata {
    pub path: String,
    pub version: Option<String>,
    pub content_type: String,
    pub size_bytes: u64,
}

/// Test a format handler with sample content (T062)
#[utoipa::path(
    post,
    path = "/{format_key}/test",
    context_path = "/api/v1/formats",
    tag = "plugins",
    params(
        ("format_key" = String, Path, description = "Format handler key")
    ),
    security(("bearer_auth" = [])),
    request_body = TestFormatRequest,
    responses(
        (status = 200, description = "Format handler test results", body = TestFormatResponse),
    )
)]
pub async fn test_format_handler(
    State(state): State<SharedState>,
    Extension(_auth): Extension<AuthExtension>,
    Path(format_key): Path<String>,
    Json(request): Json<TestFormatRequest>,
) -> Result<Json<TestFormatResponse>> {
    let svc = wasm_service(&state)?;

    // Decode content
    let content = if request.base64 {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD
            .decode(&request.content)
            .map_err(|e| AppError::Validation(format!("Invalid base64 content: {}", e)))?
    } else {
        request.content.into_bytes()
    };

    let result = svc
        .test_format_handler(&format_key, &request.path, &content)
        .await;

    match result {
        Ok((metadata, validation_result)) => {
            let (valid, validation_error) = match validation_result {
                Ok(()) => (true, None),
                Err(e) => (false, Some(e.to_string())),
            };

            Ok(Json(TestFormatResponse {
                valid,
                validation_error,
                metadata: Some(TestMetadata {
                    path: metadata.path,
                    version: metadata.version,
                    content_type: metadata.content_type,
                    size_bytes: metadata.size_bytes,
                }),
                parse_error: None,
            }))
        }
        Err(e) => {
            // Parse or execution error
            Ok(Json(TestFormatResponse {
                valid: false,
                validation_error: None,
                metadata: None,
                parse_error: Some(e.to_string()),
            }))
        }
    }
}

// =========================================================================
// T063: Install Plugin from Local Path (Development)
// =========================================================================

/// Request for installing from local file path
#[derive(Debug, Deserialize, ToSchema)]
pub struct InstallFromLocalRequest {
    /// Local filesystem path to plugin directory
    pub path: String,
}

/// Message for the unimplemented local-path install (#4671).
pub(crate) const LOCAL_INSTALL_NOT_IMPLEMENTED: &str =
    "Installing a plugin from a local path is not implemented; use /api/v1/plugins/install/git \
     or /api/v1/plugins/install/zip";

/// Install a plugin from local filesystem path (T063).
///
/// **Not implemented** (#4671): always answers 501 `NOT_IMPLEMENTED`. It used
/// to resolve the caller's path on the server's filesystem and then fail with
/// a 500 from a placeholder service method, which both paged operators for a
/// known gap and told the caller whether an arbitrary server path existed.
/// The path is no longer touched.
#[utoipa::path(
    post,
    path = "/install/local",
    context_path = "/api/v1/plugins",
    tag = "plugins",
    security(("bearer_auth" = [])),
    request_body = InstallFromLocalRequest,
    responses(
        (status = 401, description = "Authentication required", body = crate::api::openapi::ErrorResponse),
        (status = 403, description = "Admin privileges required", body = crate::api::openapi::ErrorResponse),
        (status = 501, description = "Local-path installation is not implemented (code `NOT_IMPLEMENTED`); use the Git or ZIP install routes", body = crate::api::openapi::ErrorResponse),
    )
)]
pub async fn install_from_local(
    Extension(_auth): Extension<AuthExtension>,
    Json(_request): Json<InstallFromLocalRequest>,
) -> Result<Json<PluginInstallResponse>> {
    Err(AppError::NotImplemented(
        LOCAL_INSTALL_NOT_IMPLEMENTED.to_string(),
    ))
}

#[derive(OpenApi)]
#[openapi(
    paths(
        list_plugins,
        install_plugin,
        get_plugin,
        uninstall_plugin,
        enable_plugin,
        disable_plugin,
        get_plugin_config,
        update_plugin_config,
        get_plugin_events,
        install_from_git,
        install_from_zip,
        reload_plugin,
        install_from_local,
        list_format_handlers,
        get_format_handler,
        enable_format_handler,
        disable_format_handler,
        test_format_handler,
    ),
    components(schemas(
        PluginStatus,
        PluginType,
        ListPluginsQuery,
        PluginResponse,
        PluginListResponse,
        PluginConfigResponse,
        UpdatePluginConfigRequest,
        InstallFromGitRequest,
        PluginInstallResponse,
        EventsQuery,
        WasmPluginResponse,
        ReloadQuery,
        UninstallQuery,
        ListFormatsQuery,
        TestFormatRequest,
        TestFormatResponse,
        TestMetadata,
        InstallFromLocalRequest,
    ))
)]
pub struct PluginsApiDoc;

#[cfg(ak_test_shard = "handlers-2")]
#[cfg(test)]
mod tests {
    use super::*;

    // -----------------------------------------------------------------------
    // parse_status
    // -----------------------------------------------------------------------

    #[test]
    fn test_parse_status_active() {
        assert_eq!(parse_status("active"), Some(PluginStatus::Active));
    }

    #[test]
    fn test_parse_status_disabled() {
        assert_eq!(parse_status("disabled"), Some(PluginStatus::Disabled));
    }

    #[test]
    fn test_parse_status_error() {
        assert_eq!(parse_status("error"), Some(PluginStatus::Error));
    }

    #[test]
    fn test_parse_status_case_insensitive() {
        assert_eq!(parse_status("ACTIVE"), Some(PluginStatus::Active));
        assert_eq!(parse_status("Disabled"), Some(PluginStatus::Disabled));
        assert_eq!(parse_status("ERROR"), Some(PluginStatus::Error));
    }

    #[test]
    fn test_parse_status_unknown() {
        assert_eq!(parse_status("running"), None);
        assert_eq!(parse_status(""), None);
        assert_eq!(parse_status("inactive"), None);
    }

    // -----------------------------------------------------------------------
    // parse_type
    // -----------------------------------------------------------------------

    #[test]
    fn test_parse_type_format_handler() {
        assert_eq!(
            parse_type("format_handler"),
            Some(PluginType::FormatHandler)
        );
    }

    #[test]
    fn test_parse_type_storage_backend() {
        assert_eq!(
            parse_type("storage_backend"),
            Some(PluginType::StorageBackend)
        );
    }

    #[test]
    fn test_parse_type_authentication() {
        assert_eq!(
            parse_type("authentication"),
            Some(PluginType::Authentication)
        );
    }

    #[test]
    fn test_parse_type_authorization() {
        assert_eq!(parse_type("authorization"), Some(PluginType::Authorization));
    }

    #[test]
    fn test_parse_type_webhook() {
        assert_eq!(parse_type("webhook"), Some(PluginType::Webhook));
    }

    #[test]
    fn test_parse_type_custom() {
        assert_eq!(parse_type("custom"), Some(PluginType::Custom));
    }

    #[test]
    fn test_parse_type_case_insensitive() {
        assert_eq!(
            parse_type("FORMAT_HANDLER"),
            Some(PluginType::FormatHandler)
        );
        assert_eq!(
            parse_type("Storage_Backend"),
            Some(PluginType::StorageBackend)
        );
        assert_eq!(parse_type("WEBHOOK"), Some(PluginType::Webhook));
    }

    #[test]
    fn test_parse_type_unknown() {
        assert_eq!(parse_type("handler"), None);
        assert_eq!(parse_type(""), None);
        assert_eq!(parse_type("formathandler"), None); // no underscore
        assert_eq!(parse_type("plugin"), None);
    }

    // -----------------------------------------------------------------------
    // PluginStatus serde
    // -----------------------------------------------------------------------

    #[test]
    fn test_plugin_status_serialize() {
        let json = serde_json::to_string(&PluginStatus::Active).unwrap();
        assert_eq!(json, "\"active\"");

        let json = serde_json::to_string(&PluginStatus::Disabled).unwrap();
        assert_eq!(json, "\"disabled\"");

        let json = serde_json::to_string(&PluginStatus::Error).unwrap();
        assert_eq!(json, "\"error\"");
    }

    #[test]
    fn test_plugin_status_deserialize() {
        let status: PluginStatus = serde_json::from_str("\"active\"").unwrap();
        assert_eq!(status, PluginStatus::Active);

        let status: PluginStatus = serde_json::from_str("\"disabled\"").unwrap();
        assert_eq!(status, PluginStatus::Disabled);

        let status: PluginStatus = serde_json::from_str("\"error\"").unwrap();
        assert_eq!(status, PluginStatus::Error);
    }

    #[test]
    fn test_plugin_status_deserialize_invalid() {
        let result = serde_json::from_str::<PluginStatus>("\"running\"");
        assert!(result.is_err());
    }

    // -----------------------------------------------------------------------
    // PluginType serde
    // -----------------------------------------------------------------------

    #[test]
    fn test_plugin_type_serialize() {
        assert_eq!(
            serde_json::to_string(&PluginType::FormatHandler).unwrap(),
            "\"format_handler\""
        );
        assert_eq!(
            serde_json::to_string(&PluginType::StorageBackend).unwrap(),
            "\"storage_backend\""
        );
        assert_eq!(
            serde_json::to_string(&PluginType::Authentication).unwrap(),
            "\"authentication\""
        );
        assert_eq!(
            serde_json::to_string(&PluginType::Authorization).unwrap(),
            "\"authorization\""
        );
        assert_eq!(
            serde_json::to_string(&PluginType::Webhook).unwrap(),
            "\"webhook\""
        );
        assert_eq!(
            serde_json::to_string(&PluginType::Custom).unwrap(),
            "\"custom\""
        );
    }

    #[test]
    fn test_plugin_type_deserialize() {
        let t: PluginType = serde_json::from_str("\"format_handler\"").unwrap();
        assert_eq!(t, PluginType::FormatHandler);

        let t: PluginType = serde_json::from_str("\"storage_backend\"").unwrap();
        assert_eq!(t, PluginType::StorageBackend);

        let t: PluginType = serde_json::from_str("\"webhook\"").unwrap();
        assert_eq!(t, PluginType::Webhook);
    }

    #[test]
    fn test_plugin_type_deserialize_invalid() {
        let result = serde_json::from_str::<PluginType>("\"handler\"");
        assert!(result.is_err());
    }

    // -----------------------------------------------------------------------
    // ListPluginsQuery serde
    // -----------------------------------------------------------------------

    #[test]
    fn test_list_plugins_query_deserialize_empty() {
        let q: ListPluginsQuery = serde_json::from_str("{}").unwrap();
        assert!(q.status.is_none());
        assert!(q.plugin_type.is_none());
    }

    #[test]
    fn test_list_plugins_query_deserialize_with_values() {
        let q: ListPluginsQuery =
            serde_json::from_str(r#"{"status": "active", "type": "webhook"}"#).unwrap();
        assert_eq!(q.status.as_deref(), Some("active"));
        assert_eq!(q.plugin_type.as_deref(), Some("webhook"));
    }

    // -----------------------------------------------------------------------
    // PluginManifest serde
    // -----------------------------------------------------------------------

    #[test]
    fn test_plugin_manifest_deserialize_minimal() {
        let json = r#"{
            "name": "my-plugin",
            "version": "1.0.0",
            "display_name": "My Plugin",
            "plugin_type": "webhook"
        }"#;
        let m: PluginManifest = serde_json::from_str(json).unwrap();
        assert_eq!(m.name, "my-plugin");
        assert_eq!(m.version, "1.0.0");
        assert_eq!(m.display_name, "My Plugin");
        assert_eq!(m.plugin_type, "webhook");
        assert!(m.description.is_none());
        assert!(m.author.is_none());
        assert!(m.homepage.is_none());
        assert!(m.config_schema.is_none());
    }

    #[test]
    fn test_plugin_manifest_deserialize_full() {
        let json = r#"{
            "name": "my-plugin",
            "version": "2.0.0",
            "display_name": "My Plugin",
            "description": "A test plugin",
            "author": "Test Author",
            "homepage": "https://example.com",
            "plugin_type": "format_handler",
            "config_schema": {"type": "object"}
        }"#;
        let m: PluginManifest = serde_json::from_str(json).unwrap();
        assert_eq!(m.name, "my-plugin");
        assert_eq!(m.version, "2.0.0");
        assert_eq!(m.description.as_deref(), Some("A test plugin"));
        assert_eq!(m.author.as_deref(), Some("Test Author"));
        assert_eq!(m.homepage.as_deref(), Some("https://example.com"));
        assert_eq!(m.plugin_type, "format_handler");
        assert!(m.config_schema.is_some());
    }

    // -----------------------------------------------------------------------
    // InstallFromGitRequest serde
    // -----------------------------------------------------------------------

    #[test]
    fn test_install_from_git_request_minimal() {
        let json = r#"{"url": "https://github.com/org/repo.git"}"#;
        let r: InstallFromGitRequest = serde_json::from_str(json).unwrap();
        assert_eq!(r.url, "https://github.com/org/repo.git");
        assert!(r.git_ref.is_none());
    }

    #[test]
    fn test_install_from_git_request_with_ref() {
        let json = r#"{"url": "https://github.com/org/repo.git", "ref": "v1.0.0"}"#;
        let r: InstallFromGitRequest = serde_json::from_str(json).unwrap();
        assert_eq!(r.url, "https://github.com/org/repo.git");
        assert_eq!(r.git_ref.as_deref(), Some("v1.0.0"));
    }

    // -----------------------------------------------------------------------
    // TestFormatRequest serde
    // -----------------------------------------------------------------------

    #[test]
    fn test_test_format_request_defaults() {
        let json = r#"{"path": "test.whl", "content": "data"}"#;
        let r: TestFormatRequest = serde_json::from_str(json).unwrap();
        assert_eq!(r.path, "test.whl");
        assert_eq!(r.content, "data");
        assert!(!r.base64); // default is false
    }

    #[test]
    fn test_test_format_request_with_base64() {
        let json = r#"{"path": "test.whl", "content": "aGVsbG8=", "base64": true}"#;
        let r: TestFormatRequest = serde_json::from_str(json).unwrap();
        assert_eq!(r.path, "test.whl");
        assert_eq!(r.content, "aGVsbG8=");
        assert!(r.base64);
    }

    // -----------------------------------------------------------------------
    // UpdatePluginConfigRequest serde
    // -----------------------------------------------------------------------

    #[test]
    fn test_update_plugin_config_request() {
        let json = r#"{"config": {"key": "value", "count": 42}}"#;
        let r: UpdatePluginConfigRequest = serde_json::from_str(json).unwrap();
        assert_eq!(r.config["key"], "value");
        assert_eq!(r.config["count"], 42);
    }

    // -----------------------------------------------------------------------
    // InstallFromLocalRequest serde
    // -----------------------------------------------------------------------

    #[test]
    fn test_install_from_local_request() {
        let json = r#"{"path": "/opt/plugins/my-plugin"}"#;
        let r: InstallFromLocalRequest = serde_json::from_str(json).unwrap();
        assert_eq!(r.path, "/opt/plugins/my-plugin");
    }

    // -----------------------------------------------------------------------
    // EventsQuery serde
    // -----------------------------------------------------------------------

    #[test]
    fn test_events_query_empty() {
        let q: EventsQuery = serde_json::from_str("{}").unwrap();
        assert!(q.limit.is_none());
    }

    #[test]
    fn test_events_query_with_limit() {
        let q: EventsQuery = serde_json::from_str(r#"{"limit": 50}"#).unwrap();
        assert_eq!(q.limit, Some(50));
    }

    // -----------------------------------------------------------------------
    // UninstallQuery serde
    // -----------------------------------------------------------------------

    #[test]
    fn test_uninstall_query_empty() {
        let q: UninstallQuery = serde_json::from_str("{}").unwrap();
        assert!(q.force.is_none());
    }

    #[test]
    fn test_uninstall_query_with_force() {
        let q: UninstallQuery = serde_json::from_str(r#"{"force": true}"#).unwrap();
        assert_eq!(q.force, Some(true));
    }

    // -----------------------------------------------------------------------
    // ListFormatsQuery serde
    // -----------------------------------------------------------------------

    #[test]
    fn test_list_formats_query_empty() {
        let q: ListFormatsQuery = serde_json::from_str("{}").unwrap();
        assert!(q.handler_type.is_none());
        assert!(q.enabled.is_none());
    }

    #[test]
    fn test_list_formats_query_with_values() {
        let q: ListFormatsQuery =
            serde_json::from_str(r#"{"type": "core", "enabled": true}"#).unwrap();
        assert_eq!(q.handler_type.as_deref(), Some("core"));
        assert_eq!(q.enabled, Some(true));
    }

    // -----------------------------------------------------------------------
    // PluginResponse construction
    // -----------------------------------------------------------------------

    #[test]
    fn test_plugin_response_construction() {
        let id = Uuid::new_v4();
        let now = chrono::Utc::now();
        let resp = PluginResponse {
            id,
            name: "test-plugin".to_string(),
            version: "1.0.0".to_string(),
            display_name: "Test Plugin".to_string(),
            description: Some("A test plugin".to_string()),
            author: Some("Author".to_string()),
            homepage: None,
            status: "active".to_string(),
            plugin_type: "webhook".to_string(),
            config_schema: None,
            installed_at: now,
            enabled_at: Some(now),
        };
        assert_eq!(resp.name, "test-plugin");
        assert_eq!(resp.version, "1.0.0");
        assert_eq!(resp.status, "active");
        assert_eq!(resp.plugin_type, "webhook");

        // Verify it serializes to valid JSON
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["name"], "test-plugin");
        assert_eq!(json["version"], "1.0.0");
    }

    // -----------------------------------------------------------------------
    // PluginInstallResponse construction and serialization
    // -----------------------------------------------------------------------

    #[test]
    fn test_plugin_install_response_serialization() {
        let resp = PluginInstallResponse {
            plugin_id: Uuid::new_v4(),
            name: "unity-format".to_string(),
            version: "0.1.0".to_string(),
            format_key: "unity".to_string(),
            message: "Plugin installed successfully".to_string(),
        };

        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["name"], "unity-format");
        assert_eq!(json["version"], "0.1.0");
        assert_eq!(json["format_key"], "unity");
        assert_eq!(json["message"], "Plugin installed successfully");
    }

    // -----------------------------------------------------------------------
    // TestFormatResponse / TestMetadata serialization
    // -----------------------------------------------------------------------

    #[test]
    fn test_test_format_response_valid() {
        let resp = TestFormatResponse {
            valid: true,
            validation_error: None,
            metadata: Some(TestMetadata {
                path: "packages/my-pkg-1.0.0.tar.gz".to_string(),
                version: Some("1.0.0".to_string()),
                content_type: "application/gzip".to_string(),
                size_bytes: 12345,
            }),
            parse_error: None,
        };

        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["valid"], true);
        assert!(json["validation_error"].is_null());
        assert_eq!(json["metadata"]["path"], "packages/my-pkg-1.0.0.tar.gz");
        assert_eq!(json["metadata"]["version"], "1.0.0");
        assert_eq!(json["metadata"]["size_bytes"], 12345);
    }

    #[test]
    fn test_test_format_response_with_error() {
        let resp = TestFormatResponse {
            valid: false,
            validation_error: Some("Invalid format".to_string()),
            metadata: None,
            parse_error: None,
        };

        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["valid"], false);
        assert_eq!(json["validation_error"], "Invalid format");
        assert!(json["metadata"].is_null());
    }

    // -----------------------------------------------------------------------
    // PluginConfigResponse serialization
    // -----------------------------------------------------------------------

    #[test]
    fn test_plugin_config_response_serialization() {
        let resp = PluginConfigResponse {
            plugin_id: Uuid::new_v4(),
            config: serde_json::json!({"max_size": 1024, "enabled": true}),
            schema: Some(serde_json::json!({"type": "object"})),
        };

        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["config"]["max_size"], 1024);
        assert_eq!(json["config"]["enabled"], true);
        assert_eq!(json["schema"]["type"], "object");
    }

    // -----------------------------------------------------------------------
    // WasmPluginResponse serialization
    // -----------------------------------------------------------------------

    #[test]
    fn test_wasm_plugin_response_serialization() {
        let now = chrono::Utc::now();
        let resp = WasmPluginResponse {
            id: Uuid::new_v4(),
            name: "unity-format".to_string(),
            version: "0.1.0".to_string(),
            display_name: "Unity Package Format".to_string(),
            description: Some("Handles Unity .unitypackage files".to_string()),
            author: Some("Test Author".to_string()),
            homepage: None,
            license: Some("MIT".to_string()),
            status: "active".to_string(),
            plugin_type: "formathandler".to_string(),
            source_type: "git".to_string(),
            source_url: Some("https://github.com/example/unity-format".to_string()),
            source_ref: Some("v0.1.0".to_string()),
            capabilities: Some(serde_json::json!(["upload", "download", "search"])),
            resource_limits: Some(serde_json::json!({"max_memory_mb": 256})),
            installed_at: now,
            enabled_at: Some(now),
            updated_at: now,
        };

        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["name"], "unity-format");
        assert_eq!(json["license"], "MIT");
        assert_eq!(json["source_type"], "git");
        assert_eq!(json["source_ref"], "v0.1.0");
    }

    // -----------------------------------------------------------------------
    // PluginListResponse serialization
    // -----------------------------------------------------------------------

    #[test]
    fn test_plugin_list_response_serialization() {
        let now = chrono::Utc::now();
        let resp = PluginListResponse {
            items: vec![
                PluginResponse {
                    id: Uuid::new_v4(),
                    name: "plugin-a".to_string(),
                    version: "1.0.0".to_string(),
                    display_name: "Plugin A".to_string(),
                    description: None,
                    author: None,
                    homepage: None,
                    status: "active".to_string(),
                    plugin_type: "webhook".to_string(),
                    config_schema: None,
                    installed_at: now,
                    enabled_at: None,
                },
                PluginResponse {
                    id: Uuid::new_v4(),
                    name: "plugin-b".to_string(),
                    version: "2.0.0".to_string(),
                    display_name: "Plugin B".to_string(),
                    description: Some("B".to_string()),
                    author: None,
                    homepage: None,
                    status: "disabled".to_string(),
                    plugin_type: "custom".to_string(),
                    config_schema: None,
                    installed_at: now,
                    enabled_at: None,
                },
            ],
        };

        let json = serde_json::to_value(&resp).unwrap();
        let items = json["items"].as_array().unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0]["name"], "plugin-a");
        assert_eq!(items[1]["name"], "plugin-b");
    }

    // -----------------------------------------------------------------------
    // Admin gate: plugin config read (get_plugin_config) and write
    // (update_plugin_config) now call auth.require_admin()? before touching the
    // DB. Plugin config is global (the `plugins` table has no owner/repo
    // column) and drives validator rules + external webhook/validator callback
    // URLs, so both verbs are admin-only. These tests exercise the exact guard
    // expression those handlers run (mirrors the sync_policies gate tests, no
    // DB needed).
    // -----------------------------------------------------------------------

    /// Build an [`AuthExtension`] with the given admin flag.
    fn config_auth(is_admin: bool) -> AuthExtension {
        AuthExtension {
            user_id: Uuid::new_v4(),
            username: if is_admin { "admin" } else { "glen.globex" }.to_string(),
            email: "plugin-config-test@example.com".to_string(),
            is_admin,
            is_api_token: false,
            is_service_account: false,
            scopes: None,
            allowed_repo_ids: crate::models::access_scope::AccessScope::Admin,
            iat_ms: None,
        }
    }

    #[test]
    fn plugin_config_read_requires_admin() {
        // get_plugin_config runs `auth.require_admin()?` first.
        let err = config_auth(false).require_admin().unwrap_err();
        assert!(
            matches!(err, AppError::Authorization(_)),
            "non-admin plugin-config read must be rejected with an Authorization error, got: {err:?}"
        );
        assert!(
            config_auth(true).require_admin().is_ok(),
            "admin plugin-config read must pass the guard"
        );
    }

    #[test]
    fn plugin_config_write_requires_admin() {
        // update_plugin_config runs `auth.require_admin()?` first.
        let err = config_auth(false).require_admin().unwrap_err();
        assert!(
            matches!(err, AppError::Authorization(_)),
            "non-admin plugin-config write must be rejected with an Authorization error, got: {err:?}"
        );
        assert!(
            config_auth(true).require_admin().is_ok(),
            "admin plugin-config write must pass the guard"
        );
    }

    /// Source-scan routing gate: `/:id/config` must be registered inside
    /// `admin_router()` (admin_middleware) and NOT inside the auth-only
    /// `router()`. Pins the routing decision so a future refactor can't
    /// silently move plugin config back under `auth_middleware` where any
    /// authenticated user could read/overwrite global plugin config
    /// (mirrors `plugin_install_and_lifecycle_require_admin` in routes.rs).
    #[test]
    fn plugin_config_route_is_admin_gated() {
        let src = include_str!("plugins.rs");

        let router_body = src
            .split("pub fn router()")
            .nth(1)
            .expect("router() must exist")
            .split("pub fn admin_router()")
            .next()
            .expect("router() body must precede admin_router()");
        let admin_body = src
            .split("pub fn admin_router()")
            .nth(1)
            .expect("admin_router() must exist")
            .split("pub fn format_router()")
            .next()
            .expect("admin_router() body must precede format_router()");

        assert!(
            admin_body.contains("\"/:id/config\""),
            "plugin config route must be registered inside admin_router()"
        );
        assert!(
            !router_body.contains("\"/:id/config\""),
            "plugin config route must NOT be in the auth-only router()"
        );
    }

    // -----------------------------------------------------------------------
    // Save-time SSRF validation of plugin config callback URLs (issue #2536)
    // -----------------------------------------------------------------------

    #[test]
    fn config_urls_reject_metadata_and_loopback() {
        for url in [
            "http://169.254.169.254/latest/meta-data",
            "http://127.0.0.1:9090/",
        ] {
            let cfg = serde_json::json!({ "webhook_url": url });
            assert!(
                validate_plugin_config_urls(&cfg).is_err(),
                "webhook_url `{url}` must be rejected at save time"
            );
            let cfg = serde_json::json!({ "validator_url": url });
            assert!(
                validate_plugin_config_urls(&cfg).is_err(),
                "validator_url `{url}` must be rejected at save time"
            );
        }
    }

    #[test]
    fn config_urls_reject_rfc1918() {
        for url in [
            "http://10.0.0.5/api",
            "http://172.16.0.1/",
            "http://192.168.1.1/",
        ] {
            let cfg = serde_json::json!({ "validator_url": url });
            assert!(
                validate_plugin_config_urls(&cfg).is_err(),
                "validator_url `{url}` (RFC1918) must be rejected at save time"
            );
        }
    }

    #[test]
    fn config_urls_reject_dangerous_schemes() {
        for url in ["file:///etc/passwd", "gopher://127.0.0.1:6379/_INFO"] {
            let cfg = serde_json::json!({ "webhook_url": url });
            assert!(
                validate_plugin_config_urls(&cfg).is_err(),
                "webhook_url `{url}` (dangerous scheme) must be rejected at save time"
            );
        }
    }

    #[test]
    fn config_urls_reject_encoded_internal_ips() {
        // Decimal-encoded 127.0.0.1 and IPv6-encoded internal targets.
        for url in [
            "http://2130706433/",
            "http://[::1]:9090/",
            "http://[::ffff:169.254.169.254]/latest/meta-data",
        ] {
            let cfg = serde_json::json!({ "validator_url": url });
            assert!(
                validate_plugin_config_urls(&cfg).is_err(),
                "validator_url `{url}` (encoded internal IP) must be rejected at save time"
            );
        }
    }

    #[test]
    fn config_urls_reject_per_hook_targets() {
        let cfg = serde_json::json!({
            "hooks": {
                "before_upload": { "url": "http://169.254.169.254/" }
            }
        });
        assert!(
            validate_plugin_config_urls(&cfg).is_err(),
            "per-hook url pointing at metadata must be rejected"
        );
        let cfg = serde_json::json!({
            "hooks": {
                "before_upload": { "validator_url": "http://127.0.0.1:5432/" }
            }
        });
        assert!(
            validate_plugin_config_urls(&cfg).is_err(),
            "per-hook validator_url pointing at loopback must be rejected"
        );
    }

    #[test]
    fn config_urls_allow_legit_external() {
        let cfg = serde_json::json!({
            "webhook_url": "https://hooks.example.com/ingest",
            "validator_url": "https://validator.example.com/check",
            "hooks": {
                "before_upload": { "url": "https://cb.example.net/hook" }
            },
            "rules": { "max_size_bytes": 1048576 }
        });
        assert!(
            validate_plugin_config_urls(&cfg).is_ok(),
            "legit external callback URLs must pass save-time validation"
        );
    }

    #[test]
    fn config_urls_allow_config_without_url_fields() {
        // Free-form config with no callback URLs is unaffected.
        let cfg = serde_json::json!({ "rules": { "max_size_bytes": 1024 } });
        assert!(validate_plugin_config_urls(&cfg).is_ok());
    }

    /// `DELETE /plugins/{id}` removes a WASM plugin with the format key it
    /// owns, refuses while a repository uses that format unless forced, and
    /// never removes a key the plugin does not own. Control: a record without
    /// a module is deleted as before.
    #[tokio::test]
    async fn test_delete_plugin_removes_its_format_key() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::plugin_registry::PluginRegistry;
        use axum::http::StatusCode;
        use std::sync::Arc;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let dir = tempfile::tempdir().expect("tempdir");
        let mut state = tdh::build_state(pool.clone(), &dir.path().to_string_lossy());
        Arc::get_mut(&mut state)
            .expect("fresh state")
            .wasm_plugin_service = Some(Arc::new(WasmPluginService::new(
            pool.clone(),
            Arc::new(PluginRegistry::new().expect("registry")),
            dir.path().to_path_buf(),
            false,
            None,
        )));
        let auth = tdh::admin_auth(Uuid::new_v4(), "admin");
        let delete = |id: Uuid, query: &'static str| {
            let app = tdh::router_with_auth_ext(admin_router(), state.clone(), auth.clone());
            let req = axum::http::Request::builder()
                .method("DELETE")
                .uri(format!("/{id}{query}"))
                .body(axum::body::Body::empty())
                .expect("request");
            async move { tdh::send(app, req).await.0 }
        };
        // A plugin row of `source_type` naming format key `key`.
        let insert = |source_type: &'static str, key: String| {
            let pool = pool.clone();
            async move {
                let id = Uuid::new_v4();
                sqlx::query(
                    "INSERT INTO plugins (id, name, version, display_name, status, plugin_type, \
                                          source_type, manifest) \
                     VALUES ($1, $2, '1.0.0', 'Delete test', 'active', 'format_handler', \
                             $3::plugin_source_type, $4)",
                )
                .bind(id)
                .bind(format!("del-{}", id.simple()))
                .bind(source_type)
                .bind(serde_json::json!({ "format": { "key": key } }))
                .execute(&pool)
                .await
                .expect("insert plugin");
                id
            }
        };
        let key_exists = |key: String| {
            let pool = pool.clone();
            async move {
                sqlx::query_scalar::<_, bool>(
                    "SELECT EXISTS(SELECT 1 FROM format_handlers WHERE format_key = $1)",
                )
                .bind(key)
                .fetch_one(&pool)
                .await
                .expect("format key")
            }
        };

        let key = format!("del-{}", &Uuid::new_v4().simple().to_string()[..12]);
        let owner = insert("wasm_zip", key.clone()).await;
        sqlx::query(
            "INSERT INTO format_handlers (format_key, plugin_id, handler_type, display_name) \
             VALUES ($1, $2, 'wasm', 'Delete test')",
        )
        .bind(&key)
        .bind(owner)
        .execute(&pool)
        .await
        .expect("insert format key");
        let (repo_id, _, repo_dir) = tdh::create_repo(&pool, "local", "generic").await;
        sqlx::query("UPDATE repositories SET format_key = $2 WHERE id = $1")
            .bind(repo_id)
            .bind(&key)
            .execute(&pool)
            .await
            .expect("repository of the plugin's format");
        let stray = insert("wasm_zip", "npm".to_string()).await;
        let record = insert("core", key.clone()).await;

        let stray_deleted = delete(stray, "").await;
        let npm_kept = key_exists("npm".to_string()).await;
        let record_deleted = delete(record, "").await;
        let key_kept = key_exists(key.clone()).await;
        let in_use = delete(owner, "").await;
        let forced = delete(owner, "?force=true").await;
        let key_left = key_exists(key.clone()).await;
        let missing = delete(owner, "").await;

        sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await
            .expect("clean up repository");
        sqlx::query("DELETE FROM plugins WHERE id = ANY($1)")
            .bind(vec![owner, stray, record])
            .execute(&pool)
            .await
            .expect("clean up plugins");
        sqlx::query("DELETE FROM format_handlers WHERE format_key = $1")
            .bind(&key)
            .execute(&pool)
            .await
            .expect("clean up key");
        let _ = std::fs::remove_dir_all(repo_dir);

        assert_eq!(stray_deleted, StatusCode::OK);
        assert!(npm_kept, "a key the plugin does not own is kept");
        assert_eq!(record_deleted, StatusCode::OK, "control");
        assert!(key_kept, "control: a record without a module owns no key");
        assert_eq!(in_use, StatusCode::CONFLICT, "a repository uses the format");
        assert_eq!(forced, StatusCode::OK);
        assert!(!key_left, "the plugin's format key goes with it");
        assert_eq!(missing, StatusCode::NOT_FOUND);
    }

    /// #7711: a plugin an earlier version left in `error` can be disabled and
    /// enabled again. Repeating either call stays 200, an unknown id is 404.
    #[tokio::test]
    async fn plugin_in_error_can_be_disabled_and_enabled_7711() {
        use crate::api::handlers::test_db_helpers as tdh;
        use axum::http::StatusCode;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let state = tdh::build_state(pool.clone(), "/tmp");
        let auth = tdh::admin_auth(Uuid::new_v4(), "admin");
        let call = |id: Uuid, action: &'static str| {
            let app = tdh::router_with_auth_ext(admin_router(), state.clone(), auth.clone());
            let req = axum::http::Request::builder()
                .method("POST")
                .uri(format!("/{id}/{action}"))
                .body(axum::body::Body::empty())
                .expect("request");
            async move { tdh::send(app, req).await.0 }
        };
        let set_error = |id: Uuid| {
            sqlx::query(
                "UPDATE plugins SET status = 'error', error_message = 'no file' \
                 WHERE id = $1",
            )
            .bind(id)
            .execute(&pool)
        };
        let row = |id: Uuid| {
            sqlx::query_as::<_, (String, Option<String>)>(
                "SELECT status::text, error_message FROM plugins WHERE id = $1",
            )
            .bind(id)
            .fetch_one(&pool)
        };

        let id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO plugins (id, name, version, display_name, status, plugin_type) \
             VALUES ($1, $2, '1.0.0', 'Status test', 'error', 'format_handler')",
        )
        .bind(id)
        .bind(format!("status-{}", id.simple()))
        .execute(&pool)
        .await
        .expect("insert plugin");

        let disabled = (call(id, "disable").await, row(id).await.expect("row").0);
        let disabled_again = (call(id, "disable").await, row(id).await.expect("row").0);
        set_error(id).await.expect("set error");
        let enabled = (call(id, "enable").await, row(id).await.expect("row"));
        let enabled_again = (call(id, "enable").await, row(id).await.expect("row").0);
        sqlx::query("DELETE FROM plugins WHERE id = $1")
            .bind(id)
            .execute(&pool)
            .await
            .expect("clean up plugin");
        let unknown = (call(id, "enable").await, call(id, "disable").await);

        assert_eq!(disabled, (StatusCode::OK, "disabled".to_string()));
        assert_eq!(disabled_again, (StatusCode::OK, "disabled".to_string()));
        assert_eq!(
            enabled,
            (StatusCode::OK, ("active".to_string(), None)),
            "enabling clears the old error"
        );
        assert_eq!(enabled_again, (StatusCode::OK, "active".to_string()));
        assert_eq!(unknown, (StatusCode::NOT_FOUND, StatusCode::NOT_FOUND));
    }

    /// #4671: the unimplemented local-path install answered 500 (an alerting
    /// server fault) after resolving the caller's path on the server. It is
    /// now a 501 with the stable `NOT_IMPLEMENTED` code, whatever the path.
    #[tokio::test]
    async fn test_install_from_local_is_501_not_implemented() {
        use crate::api::handlers::test_db_helpers as tdh;
        use axum::http::StatusCode;
        let auth = tdh::admin_auth(uuid::Uuid::new_v4(), "admin");
        for path in ["/", "/definitely/not/a/real/path"] {
            let app = Router::new()
                .route("/install/local", post(install_from_local))
                .layer(Extension(auth.clone()));
            let req = axum::http::Request::builder()
                .method("POST")
                .uri("/install/local")
                .header("content-type", "application/json")
                .body(axum::body::Body::from(
                    serde_json::json!({ "path": path }).to_string(),
                ))
                .unwrap();
            let (status, body) = tdh::send(app, req).await;
            assert_eq!(status, StatusCode::NOT_IMPLEMENTED, "path {path}");
            let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
            assert_eq!(json["code"], "NOT_IMPLEMENTED");
            assert_eq!(json["message"], LOCAL_INSTALL_NOT_IMPLEMENTED);
        }
    }
}
