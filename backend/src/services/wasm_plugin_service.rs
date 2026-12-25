//! WASM plugin service for managing WASM-based format handler plugins.
//!
//! Provides Git/ZIP installation, format handler CRUD operations,
//! manifest validation, and plugin lifecycle logging.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use sqlx::PgPool;
use tracing::{debug, info, warn};
use uuid::Uuid;

use crate::error::{AppError, Result};
use crate::models::format_handler::{
    CreateFormatHandler, FormatHandlerRecord, FormatHandlerResponse, FormatHandlerType,
    UpdateFormatHandler,
};
use crate::models::plugin::{Plugin, PluginSourceType, PluginStatus};
use crate::models::plugin_manifest::{ManifestValidationError, PluginManifest};

use super::plugin_registry::PluginRegistry;

mod git_transport;

/// Result of a plugin installation operation.
#[derive(Debug, Clone)]
pub struct PluginInstallResult {
    pub plugin_id: Uuid,
    pub name: String,
    pub version: String,
    pub format_key: String,
}

/// Metadata returned from testing a format handler (T062).
#[derive(Debug, Clone)]
pub struct TestMetadata {
    pub path: String,
    pub version: Option<String>,
    pub content_type: String,
    pub size_bytes: u64,
}

/// Detached-signature file name suffix expected alongside a plugin's WASM file.
const PLUGIN_SIG_SUFFIX: &str = ".sig";

/// The largest WASM module a Git source may provide (#6639): every replica
/// loads it from the database, so it must stay a reasonable row.
pub const MAX_GIT_MODULE_BYTES: u64 = 64 * 1024 * 1024;

/// Read the module a Git source provides, refusing one over
/// [`MAX_GIT_MODULE_BYTES`] before reading it.
async fn read_module_bounded(path: &Path) -> Result<Vec<u8>> {
    let len = tokio::fs::metadata(path)
        .await
        .map_err(|e| AppError::Internal(format!("Failed to read WASM binary: {}", e)))?
        .len();
    if len > MAX_GIT_MODULE_BYTES {
        return Err(AppError::Validation(format!(
            "WASM binary is {len} bytes, over the {MAX_GIT_MODULE_BYTES}-byte limit for plugins"
        )));
    }
    tokio::fs::read(path)
        .await
        .map_err(|e| AppError::Internal(format!("Failed to read WASM binary: {}", e)))
}

/// Lowercase hex sha256 of a module, the key it is stored and verified by.
pub(crate) fn module_sha256(wasm: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(wasm))
}

/// Compute the detached-signature path for a WASM file: `<wasm>.sig`.
///
/// e.g. `/plugins/foo.wasm` -> `/plugins/foo.wasm.sig`.
fn sig_path_for(wasm_path: &Path) -> PathBuf {
    let mut s = wasm_path.as_os_str().to_owned();
    s.push(PLUGIN_SIG_SUFFIX);
    PathBuf::from(s)
}

/// Verify a detached Ed25519 signature over `msg`.
///
/// `pubkey_b64` is the base64-encoded 32-byte verifying key; `sig_b64` is the
/// base64-encoded 64-byte signature. Returns `false` on any decode/length/parse
/// failure or signature mismatch — never panics, never trusts malformed input.
fn verify_ed25519(pubkey_b64: &str, msg: &[u8], sig_b64: &str) -> bool {
    use base64::Engine;
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};

    let engine = base64::engine::general_purpose::STANDARD;

    let key_bytes = match engine.decode(pubkey_b64.trim()) {
        Ok(b) => b,
        Err(_) => return false,
    };
    let key_arr: [u8; 32] = match key_bytes.as_slice().try_into() {
        Ok(a) => a,
        Err(_) => return false,
    };
    let verifying_key = match VerifyingKey::from_bytes(&key_arr) {
        Ok(k) => k,
        Err(_) => return false,
    };

    let sig_bytes = match engine.decode(sig_b64.trim()) {
        Ok(b) => b,
        Err(_) => return false,
    };
    let sig_arr: [u8; 64] = match sig_bytes.as_slice().try_into() {
        Ok(a) => a,
        Err(_) => return false,
    };
    let signature = Signature::from_bytes(&sig_arr);

    verifying_key.verify(msg, &signature).is_ok()
}

/// Pure gate decision for the plugin signature policy (fail-closed).
///
/// When `require` is false, installation is always permitted (back-compat /
/// first-party trust). When `require` is true, ALL of the following must hold,
/// otherwise an error is returned:
///   * a trusted public key is configured (no key => reject, fail closed),
///   * a signature file accompanies the WASM,
///   * the signature verifies against the trusted key (`sig_valid`).
fn signature_gate(
    require: bool,
    trusted_key: Option<&str>,
    sig_present: bool,
    sig_valid: bool,
) -> Result<()> {
    if !require {
        return Ok(());
    }
    if trusted_key.is_none() {
        return Err(AppError::Validation(
            "Plugin signing is required but no trusted public key is configured \
             (set PLUGINS_TRUSTED_PUBKEY, or set PLUGINS_REQUIRE_SIGNED=false to opt out)"
                .to_string(),
        ));
    }
    if !sig_present {
        return Err(AppError::Validation(
            "Plugin signing is required but the plugin is missing a detached \
             signature (plugin.wasm.sig)"
                .to_string(),
        ));
    }
    if !sig_valid {
        return Err(AppError::Validation(
            "Plugin signature verification failed: the signature does not match \
             the trusted publisher key"
                .to_string(),
        ));
    }
    Ok(())
}

/// WASM plugin service for managing format handler plugins.
pub struct WasmPluginService {
    db: PgPool,
    registry: Arc<PluginRegistry>,
    plugins_dir: PathBuf,
    /// When true, every install/reload ingress path requires a valid detached
    /// Ed25519 signature over the WASM bytes (fail-closed supply-chain control).
    require_signed: bool,
    /// Operator-provisioned base64 Ed25519 public key trusted to sign plugins.
    trusted_pubkey: Option<String>,
    /// sha256 of the module each registered plugin was activated from, so a
    /// reconcile can tell a module replaced on another replica from the one
    /// already loaded here (#6639).
    loaded_modules: tokio::sync::Mutex<std::collections::HashMap<Uuid, String>>,
}

impl WasmPluginService {
    /// Create a new WASM plugin service.
    pub fn new(
        db: PgPool,
        registry: Arc<PluginRegistry>,
        plugins_dir: PathBuf,
        require_signed: bool,
        trusted_pubkey: Option<String>,
    ) -> Self {
        Self {
            db,
            registry,
            plugins_dir,
            require_signed,
            trusted_pubkey,
            loaded_modules: Default::default(),
        }
    }

    /// The database pool (#6639: the replica sync lives in
    /// `wasm_plugin_replicas`).
    pub(crate) fn db(&self) -> &PgPool {
        &self.db
    }

    /// The modules this replica has activated, by plugin id.
    pub(crate) fn loaded_modules(
        &self,
    ) -> &tokio::sync::Mutex<std::collections::HashMap<Uuid, String>> {
        &self.loaded_modules
    }

    /// Get the plugin registry.
    pub fn registry(&self) -> &Arc<PluginRegistry> {
        &self.registry
    }

    /// Enforce the plugin signature policy against the exact WASM bytes that
    /// will be executed, BEFORE any DB record / format handler / registry
    /// activation. Locates a detached `<wasm>.sig` next to `wasm_path`, verifies
    /// it against the operator-provisioned trusted Ed25519 key, and applies the
    /// fail-closed [`signature_gate`]. Shared by the ZIP, Git, and reload
    /// ingress paths so the policy lives in exactly one place.
    pub(crate) async fn enforce_signature_policy(
        &self,
        wasm_path: &Path,
        wasm_bytes: &[u8],
    ) -> Result<()> {
        let sig_path = sig_path_for(wasm_path);
        let sig_contents = tokio::fs::read_to_string(&sig_path).await.ok();
        let sig_present = sig_contents.is_some();
        let sig_valid = match (self.trusted_pubkey.as_deref(), sig_contents.as_deref()) {
            (Some(key), Some(sig)) => verify_ed25519(key, wasm_bytes, sig),
            _ => false,
        };
        signature_gate(
            self.require_signed,
            self.trusted_pubkey.as_deref(),
            sig_present,
            sig_valid,
        )
    }

    /// Admit a module found on this replica's disk for a plugin installed
    /// before modules were stored (#6639). With `PLUGINS_REQUIRE_SIGNED` the
    /// install policy applies in full; without it, a detached signature next
    /// to the file must still verify against the trusted key when one is
    /// configured.
    pub(crate) async fn verify_legacy_module(
        &self,
        wasm_path: &Path,
        wasm_bytes: &[u8],
    ) -> Result<()> {
        if self.require_signed {
            return self.enforce_signature_policy(wasm_path, wasm_bytes).await;
        }
        let sig = tokio::fs::read_to_string(sig_path_for(wasm_path))
            .await
            .ok();
        match (sig, self.trusted_pubkey.as_deref()) {
            (Some(sig), Some(key)) if !verify_ed25519(key, wasm_bytes, &sig) => {
                Err(AppError::Validation(
                    "Plugin signature verification failed: the signature does not match \
                     the trusted publisher key"
                        .to_string(),
                ))
            }
            _ => Ok(()),
        }
    }

    // =========================================================================
    // T013: Format Handler CRUD Operations
    // =========================================================================

    /// Synchronise `format_handlers` with the format handlers actually
    /// compiled into this binary (#3157).
    ///
    /// `format_handlers` was seeded exactly once, by migration
    /// `014_wasm_plugins.sql`, with the 13 handlers that existed at the time.
    /// Every format added since — `pub`, `composer`, `swift`, `hex`,
    /// `terraform`, `protobuf`, `incus` and ~17 more — extended only the
    /// `repository_format` enum, so `GET /api/v1/formats` under-reported the
    /// running backend by two thirds and those formats had no row to toggle,
    /// which silently exempted them from the enable/disable control surface
    /// the other 13 had. Because migrations are the same on a fresh install as
    /// on an upgrade, this was never an upgrade-only gap.
    ///
    /// Running the sync at startup — rather than adding another static seed
    /// migration — makes [`crate::formats::core_format_handlers`] the source
    /// of truth and the table an *enablement overlay* on it: whatever the
    /// binary compiles in has a row, so the two cannot drift again.
    ///
    /// The upsert is deliberately narrow:
    ///
    /// * `is_enabled` is never written on conflict — an operator who disabled
    ///   a handler keeps it disabled across restarts.
    /// * rows owned by a WASM plugin (`handler_type = 'wasm'`) are left
    ///   untouched, so a plugin that claimed a key keeps its own metadata.
    ///
    /// Idempotent and safe to run concurrently from several replicas.
    pub async fn sync_core_format_handlers(&self) -> Result<u64> {
        let mut synced = 0u64;
        for handler in crate::formats::core_format_handlers() {
            let extensions: Vec<String> =
                handler.extensions.iter().map(|e| e.to_string()).collect();
            // `generic` is the catch-all fallback handler and was seeded at
            // priority 0 in migration 014; keep it last in the listing.
            let priority: i32 = if handler.format_key == "generic" {
                0
            } else {
                100
            };

            let result = sqlx::query(
                r#"
                INSERT INTO format_handlers
                    (format_key, handler_type, display_name, description, extensions, is_enabled, priority)
                VALUES ($1, 'core', $2, $3, $4, true, $5)
                ON CONFLICT (format_key) DO UPDATE SET
                    display_name = EXCLUDED.display_name,
                    description  = EXCLUDED.description,
                    extensions   = EXCLUDED.extensions
                WHERE format_handlers.handler_type = 'core'
                "#,
            )
            .bind(handler.format_key)
            .bind(handler.display_name)
            .bind(handler.description)
            .bind(&extensions)
            .bind(priority)
            .execute(&self.db)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

            synced += result.rows_affected();
        }

        info!(
            "Core format handler registry synced: {} rows written across {} compiled-in handlers",
            synced,
            crate::formats::core_format_handlers().len()
        );

        Ok(synced)
    }

    /// List all format handlers with optional filters.
    pub async fn list_format_handlers(
        &self,
        handler_type: Option<FormatHandlerType>,
        enabled_only: Option<bool>,
    ) -> Result<Vec<FormatHandlerResponse>> {
        let handlers = match (handler_type, enabled_only) {
            (Some(ht), Some(true)) => {
                sqlx::query_as!(
                    FormatHandlerRecord,
                    r#"
                    SELECT id, format_key, plugin_id,
                           handler_type as "handler_type: FormatHandlerType",
                           display_name, description, extensions,
                           is_enabled, priority, created_at, updated_at
                    FROM format_handlers
                    WHERE handler_type = $1 AND is_enabled = true
                    ORDER BY priority DESC, display_name
                    "#,
                    ht as FormatHandlerType
                )
                .fetch_all(&self.db)
                .await
            }
            (Some(ht), _) => {
                sqlx::query_as!(
                    FormatHandlerRecord,
                    r#"
                    SELECT id, format_key, plugin_id,
                           handler_type as "handler_type: FormatHandlerType",
                           display_name, description, extensions,
                           is_enabled, priority, created_at, updated_at
                    FROM format_handlers
                    WHERE handler_type = $1
                    ORDER BY priority DESC, display_name
                    "#,
                    ht as FormatHandlerType
                )
                .fetch_all(&self.db)
                .await
            }
            (_, Some(true)) => {
                sqlx::query_as!(
                    FormatHandlerRecord,
                    r#"
                    SELECT id, format_key, plugin_id,
                           handler_type as "handler_type: FormatHandlerType",
                           display_name, description, extensions,
                           is_enabled, priority, created_at, updated_at
                    FROM format_handlers
                    WHERE is_enabled = true
                    ORDER BY priority DESC, display_name
                    "#
                )
                .fetch_all(&self.db)
                .await
            }
            _ => {
                sqlx::query_as!(
                    FormatHandlerRecord,
                    r#"
                    SELECT id, format_key, plugin_id,
                           handler_type as "handler_type: FormatHandlerType",
                           display_name, description, extensions,
                           is_enabled, priority, created_at, updated_at
                    FROM format_handlers
                    ORDER BY priority DESC, display_name
                    "#
                )
                .fetch_all(&self.db)
                .await
            }
        }
        .map_err(|e| AppError::Database(e.to_string()))?;

        Ok(handlers
            .into_iter()
            .map(FormatHandlerResponse::from)
            .collect())
    }

    /// Get a format handler by format key.
    pub async fn get_format_handler(&self, format_key: &str) -> Result<FormatHandlerResponse> {
        let handler = sqlx::query_as!(
            FormatHandlerRecord,
            r#"
            SELECT id, format_key, plugin_id,
                   handler_type as "handler_type: FormatHandlerType",
                   display_name, description, extensions,
                   is_enabled, priority, created_at, updated_at
            FROM format_handlers
            WHERE format_key = $1
            "#,
            format_key
        )
        .fetch_optional(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?
        .ok_or_else(|| AppError::NotFound(format!("Format handler '{}' not found", format_key)))?;

        let mut response = FormatHandlerResponse::from(handler);

        // Add repository count
        let count: Option<i64> = sqlx::query_scalar(
            "SELECT COUNT(*) FROM repositories WHERE format = $1::repository_format",
        )
        .bind(format_key)
        .fetch_one(&self.db)
        .await
        .ok();

        response.repository_count = count;

        Ok(response)
    }

    /// Create a new format handler record.
    pub async fn create_format_handler(
        &self,
        request: CreateFormatHandler,
    ) -> Result<FormatHandlerResponse> {
        let priority = request.priority.unwrap_or(50);

        let handler = sqlx::query_as!(
            FormatHandlerRecord,
            r#"
            INSERT INTO format_handlers (format_key, plugin_id, handler_type, display_name, description, extensions, priority)
            VALUES ($1, $2, $3, $4, $5, $6, $7)
            RETURNING id, format_key, plugin_id,
                      handler_type as "handler_type: FormatHandlerType",
                      display_name, description, extensions,
                      is_enabled, priority, created_at, updated_at
            "#,
            request.format_key,
            request.plugin_id,
            request.handler_type as FormatHandlerType,
            request.display_name,
            request.description,
            &request.extensions,
            priority
        )
        .fetch_one(&self.db)
        .await
        .map_err(|e| {
            let msg = e.to_string();
            if msg.contains("duplicate key") {
                AppError::Conflict(format!(
                    "Format handler '{}' already exists",
                    request.format_key
                ))
            } else {
                AppError::Database(msg)
            }
        })?;

        info!("Created format handler: {}", handler.format_key);
        self.log_event(
            request.plugin_id,
            "format_handler_created",
            "info",
            &format!("Format handler '{}' created", handler.format_key),
            None,
        )
        .await;

        Ok(FormatHandlerResponse::from(handler))
    }

    /// Update a format handler.
    pub async fn update_format_handler(
        &self,
        format_key: &str,
        request: UpdateFormatHandler,
    ) -> Result<FormatHandlerResponse> {
        // First get the current handler
        let current = self.get_format_handler(format_key).await?;

        // Build update query dynamically
        let handler = sqlx::query_as!(
            FormatHandlerRecord,
            r#"
            UPDATE format_handlers
            SET display_name = COALESCE($2, display_name),
                description = COALESCE($3, description),
                extensions = COALESCE($4, extensions),
                is_enabled = COALESCE($5, is_enabled),
                priority = COALESCE($6, priority),
                updated_at = NOW()
            WHERE format_key = $1
            RETURNING id, format_key, plugin_id,
                      handler_type as "handler_type: FormatHandlerType",
                      display_name, description, extensions,
                      is_enabled, priority, created_at, updated_at
            "#,
            format_key,
            request.display_name,
            request.description,
            request.extensions.as_deref(),
            request.is_enabled,
            request.priority
        )
        .fetch_one(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        info!("Updated format handler: {}", format_key);
        self.log_event(
            current.plugin_id,
            "format_handler_updated",
            "info",
            &format!("Format handler '{}' updated", format_key),
            Some(serde_json::json!({
                "changes": request
            })),
        )
        .await;

        Ok(FormatHandlerResponse::from(handler))
    }

    /// Enable a format handler.
    pub async fn enable_format_handler(&self, format_key: &str) -> Result<FormatHandlerResponse> {
        let handler = sqlx::query_as!(
            FormatHandlerRecord,
            r#"
            UPDATE format_handlers
            SET is_enabled = true, updated_at = NOW()
            WHERE format_key = $1
            RETURNING id, format_key, plugin_id,
                      handler_type as "handler_type: FormatHandlerType",
                      display_name, description, extensions,
                      is_enabled, priority, created_at, updated_at
            "#,
            format_key
        )
        .fetch_optional(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?
        .ok_or_else(|| AppError::NotFound(format!("Format handler '{}' not found", format_key)))?;

        info!("Enabled format handler: {}", format_key);
        self.log_event(
            handler.plugin_id,
            "format_handler_enabled",
            "info",
            &format!("Format handler '{}' enabled", format_key),
            None,
        )
        .await;

        Ok(FormatHandlerResponse::from(handler))
    }

    /// Disable a format handler.
    pub async fn disable_format_handler(&self, format_key: &str) -> Result<FormatHandlerResponse> {
        // Check if this is the last enabled handler
        let enabled_count: i64 =
            sqlx::query_scalar!("SELECT COUNT(*) FROM format_handlers WHERE is_enabled = true")
                .fetch_one(&self.db)
                .await
                .map_err(|e| AppError::Database(e.to_string()))?
                .unwrap_or(0);

        if enabled_count == 1 {
            // Check if the one to disable is the last enabled one
            let is_enabled: bool = sqlx::query_scalar!(
                "SELECT is_enabled FROM format_handlers WHERE format_key = $1",
                format_key
            )
            .fetch_one(&self.db)
            .await
            .unwrap_or(false);

            if is_enabled {
                return Err(AppError::Validation(
                    "Cannot disable the last enabled format handler".to_string(),
                ));
            }
        }

        let handler = sqlx::query_as!(
            FormatHandlerRecord,
            r#"
            UPDATE format_handlers
            SET is_enabled = false, updated_at = NOW()
            WHERE format_key = $1
            RETURNING id, format_key, plugin_id,
                      handler_type as "handler_type: FormatHandlerType",
                      display_name, description, extensions,
                      is_enabled, priority, created_at, updated_at
            "#,
            format_key
        )
        .fetch_optional(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?
        .ok_or_else(|| AppError::NotFound(format!("Format handler '{}' not found", format_key)))?;

        info!("Disabled format handler: {}", format_key);
        self.log_event(
            handler.plugin_id,
            "format_handler_disabled",
            "info",
            &format!("Format handler '{}' disabled", format_key),
            None,
        )
        .await;

        Ok(FormatHandlerResponse::from(handler))
    }

    /// Delete a format handler (for WASM plugins only).
    pub async fn delete_format_handler(&self, format_key: &str) -> Result<()> {
        // Only allow deleting WASM handlers
        let handler = self.get_format_handler(format_key).await?;

        if handler.handler_type == FormatHandlerType::Core {
            return Err(AppError::Validation(
                "Cannot delete core format handlers".to_string(),
            ));
        }

        // Check for repositories using this format
        let repo_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM repositories WHERE format = $1::repository_format",
        )
        .bind(format_key)
        .fetch_one(&self.db)
        .await
        .unwrap_or(Some(0))
        .unwrap_or(0);

        if repo_count > 0 {
            return Err(AppError::Conflict(format!(
                "Cannot delete format handler '{}': {} repositories are using it",
                format_key, repo_count
            )));
        }

        sqlx::query!(
            "DELETE FROM format_handlers WHERE format_key = $1",
            format_key
        )
        .execute(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        info!("Deleted format handler: {}", format_key);
        self.log_event(
            handler.plugin_id,
            "format_handler_deleted",
            "info",
            &format!("Format handler '{}' deleted", format_key),
            None,
        )
        .await;

        Ok(())
    }

    // =========================================================================
    // T014: Manifest Validation
    // =========================================================================

    /// Validate a plugin manifest.
    pub fn validate_manifest(&self, manifest: &PluginManifest) -> Result<()> {
        manifest.validate().map_err(|e| match e {
            ManifestValidationError::InvalidPluginName(name) => {
                AppError::Validation(format!("Invalid plugin name '{}': must be lowercase letters, numbers, and hyphens, starting with a letter", name))
            }
            ManifestValidationError::InvalidVersion(version) => {
                AppError::Validation(format!("Invalid version '{}': must be semantic version (e.g., 1.0.0)", version))
            }
            ManifestValidationError::InvalidFormatKey(key) => {
                AppError::Validation(format!("Invalid format key '{}': must be lowercase letters, numbers, and hyphens, starting with a letter", key))
            }
            ManifestValidationError::MissingDisplayName => {
                AppError::Validation("Missing display_name in [format] section".to_string())
            }
            ManifestValidationError::InvalidMemoryLimits { min, max } => {
                AppError::Validation(format!("Invalid memory limits: min ({} MB) must be <= max ({} MB)", min, max))
            }
            ManifestValidationError::InvalidTimeout(secs) => {
                AppError::Validation(format!("Invalid timeout {}: must be between 1 and 300 seconds", secs))
            }
        })
    }

    /// Check if a format key conflicts with an existing handler.
    pub async fn check_format_key_conflict(
        &self,
        format_key: &str,
        plugin_id: Option<Uuid>,
    ) -> Result<()> {
        let existing = sqlx::query_scalar!(
            "SELECT plugin_id FROM format_handlers WHERE format_key = $1",
            format_key
        )
        .fetch_optional(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        if let Some(existing_plugin_id) = existing {
            // If updating the same plugin, no conflict
            if plugin_id == existing_plugin_id {
                return Ok(());
            }

            // Check if it's a core handler
            let handler_type: Option<FormatHandlerType> = sqlx::query_scalar!(
                r#"SELECT handler_type as "handler_type: FormatHandlerType" FROM format_handlers WHERE format_key = $1"#,
                format_key
            )
            .fetch_optional(&self.db)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

            if handler_type == Some(FormatHandlerType::Core) {
                return Err(AppError::Conflict(format!(
                    "Format key '{}' conflicts with a core format handler",
                    format_key
                )));
            }

            return Err(AppError::Conflict(format!(
                "Format key '{}' is already registered by another plugin",
                format_key
            )));
        }

        Ok(())
    }

    // =========================================================================
    // T015: Plugin Lifecycle Logging
    // =========================================================================

    /// Log a plugin event.
    pub async fn log_event(
        &self,
        plugin_id: Option<Uuid>,
        event_type: &str,
        severity: &str,
        message: &str,
        details: Option<serde_json::Value>,
    ) {
        let Some(plugin_id) = plugin_id else {
            debug!(
                "Skipping event log (no plugin_id): {} - {}",
                event_type, message
            );
            return;
        };

        let result = sqlx::query!(
            r#"
            INSERT INTO plugin_events (plugin_id, event_type, severity, message, details)
            VALUES ($1, $2, $3, $4, $5)
            "#,
            plugin_id,
            event_type,
            severity,
            message,
            details
        )
        .execute(&self.db)
        .await;

        if let Err(e) = result {
            warn!("Failed to log plugin event: {}", e);
        }
    }

    /// Get plugin events.
    pub async fn get_plugin_events(
        &self,
        plugin_id: Uuid,
        limit: Option<i64>,
    ) -> Result<Vec<serde_json::Value>> {
        let limit = limit.unwrap_or(100);

        let events = sqlx::query!(
            r#"
            SELECT id, plugin_id, event_type, severity, message, details, created_at
            FROM plugin_events
            WHERE plugin_id = $1
            ORDER BY created_at DESC
            LIMIT $2
            "#,
            plugin_id,
            limit
        )
        .fetch_all(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        let results: Vec<serde_json::Value> = events
            .into_iter()
            .map(|e| {
                serde_json::json!({
                    "id": e.id,
                    "plugin_id": e.plugin_id,
                    "event_type": e.event_type,
                    "severity": e.severity,
                    "message": e.message,
                    "details": e.details,
                    "created_at": e.created_at,
                })
            })
            .collect();

        Ok(results)
    }

    /// Log plugin installed event.
    pub async fn log_plugin_installed(
        &self,
        plugin_id: Uuid,
        name: &str,
        version: &str,
        source: &str,
    ) {
        self.log_event(
            Some(plugin_id),
            "installed",
            "info",
            &format!("Plugin {} v{} installed from {}", name, version, source),
            Some(serde_json::json!({
                "name": name,
                "version": version,
                "source": source,
            })),
        )
        .await;
    }

    /// Log plugin enabled event.
    pub async fn log_plugin_enabled(&self, plugin_id: Uuid, name: &str) {
        self.log_event(
            Some(plugin_id),
            "enabled",
            "info",
            &format!("Plugin {} enabled", name),
            None,
        )
        .await;
    }

    /// Log plugin disabled event.
    pub async fn log_plugin_disabled(&self, plugin_id: Uuid, name: &str) {
        self.log_event(
            Some(plugin_id),
            "disabled",
            "info",
            &format!("Plugin {} disabled", name),
            None,
        )
        .await;
    }

    /// Log plugin reload event.
    pub async fn log_plugin_reloaded(
        &self,
        plugin_id: Uuid,
        name: &str,
        old_version: &str,
        new_version: &str,
    ) {
        self.log_event(
            Some(plugin_id),
            "reloaded",
            "info",
            &format!(
                "Plugin {} reloaded from v{} to v{}",
                name, old_version, new_version
            ),
            Some(serde_json::json!({
                "old_version": old_version,
                "new_version": new_version,
            })),
        )
        .await;
    }

    /// Log plugin uninstalled event.
    pub async fn log_plugin_uninstalled(&self, plugin_id: Uuid, name: &str) {
        self.log_event(
            Some(plugin_id),
            "uninstalled",
            "info",
            &format!("Plugin {} uninstalled", name),
            None,
        )
        .await;
    }

    /// Log plugin error event.
    pub async fn log_plugin_error(&self, plugin_id: Uuid, name: &str, error: &str) {
        self.log_event(
            Some(plugin_id),
            "error",
            "error",
            &format!("Plugin {} error: {}", name, error),
            Some(serde_json::json!({
                "error": error,
            })),
        )
        .await;
    }

    // =========================================================================
    // T016-T020: Git Installation (User Story 1)
    // =========================================================================

    /// Install a plugin from a Git repository URL.
    ///
    /// Clones the repository, parses plugin.toml manifest, validates WASM binary,
    /// stores in plugins directory, and activates in registry.
    pub async fn install_from_git(
        &self,
        url: &str,
        git_ref: Option<&str>,
    ) -> Result<PluginInstallResult> {
        // Validate the URL to prevent SSRF via file://, ssh://, or git://
        // protocols targeting internal resources.
        Self::validate_git_source_url(url)?;

        info!("Installing plugin from Git: {} (ref: {:?})", url, git_ref);

        // Ensure plugins directory exists
        self.ensure_plugins_dir().await?;

        // Create temp directory for cloning
        let temp_dir = tempfile::tempdir()
            .map_err(|e| AppError::Internal(format!("Failed to create temp directory: {}", e)))?;

        // Clone the repository
        let repo = self.clone_repository(url, temp_dir.path()).await?;

        // Checkout the specified ref if provided
        if let Some(ref_name) = git_ref {
            self.checkout_ref(&repo, ref_name)?;
        }

        // Discover and parse plugin.toml
        let manifest = self.discover_manifest(temp_dir.path()).await?;

        // Validate the manifest
        self.validate_manifest(&manifest)?;

        // Get format key from manifest
        let format_key = manifest
            .format
            .as_ref()
            .map(|f| f.key.clone())
            .ok_or_else(|| {
                AppError::Validation("Plugin manifest missing [format] section".to_string())
            })?;

        // Check for format key conflicts
        self.check_format_key_conflict(&format_key, None).await?;

        // Check for duplicate plugin name
        self.check_plugin_name_conflict(&manifest.plugin.name)
            .await?;

        // Find and validate WASM binary
        let wasm_path = self.find_wasm_binary(temp_dir.path()).await?;
        let wasm_bytes = read_module_bounded(&wasm_path).await?;

        // Validate WASM component
        self.registry
            .runtime()
            .validate(&wasm_bytes)
            .map_err(|e| AppError::Validation(format!("Invalid WASM component: {}", e)))?;

        // Supply-chain gate: reject before any DB record / format handler /
        // registry activation unless the WASM is signed by the trusted key.
        self.enforce_signature_policy(&wasm_path, &wasm_bytes)
            .await?;

        // Copy WASM to plugins directory
        let dest_path = self.wasm_path(&manifest.plugin.name);
        tokio::fs::copy(&wasm_path, &dest_path)
            .await
            .map_err(|e| AppError::Internal(format!("Failed to copy WASM binary: {}", e)))?;

        info!("WASM binary stored at: {:?}", dest_path);

        // Create plugin record in database
        let plugin = self
            .create_plugin_record(
                &manifest,
                PluginSourceType::WasmGit,
                Some(url),
                git_ref,
                &dest_path,
                &wasm_bytes,
            )
            .await?;

        // Create format handler record
        self.create_format_handler(CreateFormatHandler {
            format_key: format_key.clone(),
            plugin_id: Some(plugin.id),
            handler_type: FormatHandlerType::Wasm,
            display_name: manifest.format.as_ref().unwrap().display_name.clone(),
            description: manifest.plugin.description.clone(),
            extensions: manifest.format.as_ref().unwrap().extensions.clone(),
            priority: Some(50),
        })
        .await?;

        // Activate plugin in registry
        self.activate_plugin(&plugin, &wasm_bytes, &manifest)
            .await?;

        // Log installation
        self.log_plugin_installed(
            plugin.id,
            &manifest.plugin.name,
            &manifest.plugin.version,
            url,
        )
        .await;
        self.notify_plugins_changed(plugin.id).await;

        info!(
            "Plugin {} v{} installed successfully from Git",
            manifest.plugin.name, manifest.plugin.version
        );

        Ok(PluginInstallResult {
            plugin_id: plugin.id,
            name: manifest.plugin.name,
            version: manifest.plugin.version,
            format_key,
        })
    }

    /// Refuse a plugin git source that the outbound SSRF guard rejects
    /// (non-http(s) scheme, blocked host, private/internal address). Shared
    /// by install and every re-fetch so both refuse with the same `400`.
    fn validate_git_source_url(url: &str) -> Result<()> {
        crate::util::validation::validate_outbound_url(url, "Plugin git URL")
    }

    /// Clone a Git repository to the target directory.
    ///
    /// `http(s)` fetches go through `git_transport`, which connects only to
    /// addresses the SSRF policy admits at connect time, so a host that
    /// passed `validate_git_source_url` and then changed its address is not
    /// fetched from (GHSA-p28r-8m4q-w9pg). A redirect hop the policy refuses
    /// is refused just as firmly, and both refusals answer `400` instead of
    /// an opaque internal error (#4869).
    async fn clone_repository(&self, url: &str, target: &Path) -> Result<git2::Repository> {
        git_transport::ensure_registered().map_err(AppError::Internal)?;

        let url = url.to_string();
        let target = target.to_path_buf();

        // Run Git clone in blocking task
        let result = tokio::task::spawn_blocking(move || git2::Repository::clone(&url, &target))
            .await
            .map_err(|e| AppError::Internal(format!("Git clone task failed: {}", e)))?;

        result.map_err(|e| {
            let msg = e.to_string();
            if crate::services::ssrf_refusal::is_ssrf_refusal(&msg) {
                // Either refusal counts: the connect-time DNS guard (the
                // host resolved to an address the policy blocks) and the
                // per-hop redirect policy (a redirect target the policy
                // refuses) are the same answer for the caller — a source
                // the server may not fetch from (#4869).
                AppError::Validation(format!(
                    "Plugin git URL: the host or a redirect target points at an \
                     address that outbound requests may not reach (see \
                     AK_SSRF_ALLOW_PRIVATE_CIDRS): {msg}"
                ))
            } else if msg.contains("not found") || msg.contains("404") {
                AppError::NotFound(format!("Git repository not found: {}", msg))
            } else if msg.contains("timeout") {
                AppError::Internal("Git clone timed out".to_string())
            } else if msg.contains("authentication") || msg.contains("401") {
                AppError::Unauthorized("Git authentication failed".to_string())
            } else {
                AppError::Internal(format!("Git clone failed: {}", msg))
            }
        })
    }

    /// Checkout a specific ref (tag, branch, or commit).
    fn checkout_ref(&self, repo: &git2::Repository, ref_name: &str) -> Result<()> {
        // Try to find the reference
        let reference = repo
            .find_reference(&format!("refs/tags/{}", ref_name))
            .or_else(|_| repo.find_reference(&format!("refs/remotes/origin/{}", ref_name)))
            .or_else(|_| repo.find_reference(&format!("refs/heads/{}", ref_name)))
            .or_else(|_| {
                // Try as a commit SHA
                let oid = git2::Oid::from_str(ref_name)?;
                repo.find_commit(oid)?;
                repo.head()
            })
            .map_err(|e: git2::Error| {
                AppError::Validation(format!("Git ref '{}' not found: {}", ref_name, e))
            })?;

        // Get the commit to checkout
        let commit = reference
            .peel_to_commit()
            .or_else(|_| {
                let oid = git2::Oid::from_str(ref_name)?;
                repo.find_commit(oid)
            })
            .map_err(|e: git2::Error| {
                AppError::Internal(format!("Failed to resolve commit: {}", e))
            })?;

        // Checkout the commit
        repo.checkout_tree(commit.as_object(), None)
            .map_err(|e| AppError::Internal(format!("Git checkout failed: {}", e)))?;

        repo.set_head_detached(commit.id())
            .map_err(|e| AppError::Internal(format!("Git set_head failed: {}", e)))?;

        info!("Checked out ref '{}' at commit {}", ref_name, commit.id());
        Ok(())
    }

    /// Discover and parse plugin.toml manifest.
    async fn discover_manifest(&self, repo_path: &Path) -> Result<PluginManifest> {
        let manifest_path = repo_path.join("plugin.toml");

        if !manifest_path.exists() {
            return Err(AppError::Validation(
                "plugin.toml not found in repository root".to_string(),
            ));
        }

        let content = tokio::fs::read_to_string(&manifest_path)
            .await
            .map_err(|e| AppError::Internal(format!("Failed to read plugin.toml: {}", e)))?;

        PluginManifest::from_toml(&content)
            .map_err(|e| AppError::Validation(format!("Invalid plugin.toml: {}", e)))
    }

    /// Find the WASM binary in the repository.
    async fn find_wasm_binary(&self, repo_path: &Path) -> Result<PathBuf> {
        // Check common locations
        let candidates = [
            repo_path.join("target/wasm32-wasi/release/plugin.wasm"),
            repo_path.join("target/wasm32-wasip1/release/plugin.wasm"),
            repo_path.join("plugin.wasm"),
            repo_path.join("out/plugin.wasm"),
            repo_path.join("dist/plugin.wasm"),
        ];

        for path in &candidates {
            if path.exists() {
                info!("Found WASM binary at: {:?}", path);
                return Ok(path.clone());
            }
        }

        // Search for any .wasm file
        let mut entries = tokio::fs::read_dir(repo_path)
            .await
            .map_err(|e| AppError::Internal(format!("Failed to read directory: {}", e)))?;

        while let Some(entry) = entries
            .next_entry()
            .await
            .map_err(|e| AppError::Internal(format!("Failed to read directory entry: {}", e)))?
        {
            let path = entry.path();
            if path.extension().map(|e| e == "wasm").unwrap_or(false) {
                info!("Found WASM binary at: {:?}", path);
                return Ok(path);
            }
        }

        Err(AppError::Validation(
            "No WASM binary found. Expected plugin.wasm in repository root or target directory"
                .to_string(),
        ))
    }

    /// Check if a plugin name already exists.
    async fn check_plugin_name_conflict(&self, name: &str) -> Result<()> {
        let exists =
            sqlx::query_scalar!("SELECT EXISTS(SELECT 1 FROM plugins WHERE name = $1)", name)
                .fetch_one(&self.db)
                .await
                .map_err(|e| AppError::Database(e.to_string()))?;

        if exists == Some(true) {
            return Err(AppError::Conflict(format!(
                "Plugin '{}' already exists",
                name
            )));
        }

        Ok(())
    }

    /// Create a plugin record in the database.
    async fn create_plugin_record(
        &self,
        manifest: &PluginManifest,
        source_type: PluginSourceType,
        source_url: Option<&str>,
        source_ref: Option<&str>,
        wasm_path: &Path,
        wasm_bytes: &[u8],
    ) -> Result<Plugin> {
        let capabilities = serde_json::to_value(manifest.to_capabilities())
            .map_err(|e| AppError::Internal(format!("Failed to serialize capabilities: {}", e)))?;
        let resource_limits = serde_json::to_value(manifest.to_resource_limits()).map_err(|e| {
            AppError::Internal(format!("Failed to serialize resource_limits: {}", e))
        })?;
        let manifest_json = serde_json::to_value(manifest)
            .map_err(|e| AppError::Internal(format!("Failed to serialize manifest: {}", e)))?;

        let wasm_path_str = wasm_path.to_string_lossy().to_string();

        // Note: The Plugin struct returned here needs to match the updated schema
        // with the new WASM fields. Using raw query to handle all fields.
        let plugin_id = Uuid::new_v4();

        // The row and its module commit together, so no replica ever sees a
        // plugin it has no module for (#6639).
        let mut tx = self
            .db
            .begin()
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;
        sqlx::query!(
            r#"
            INSERT INTO plugins (
                id, name, version, display_name, description, author, homepage, license,
                status, plugin_type, source_type, source_url, source_ref, wasm_path,
                manifest, capabilities, resource_limits
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'active', 'format_handler', $9, $10, $11, $12, $13, $14, $15)
            "#,
            plugin_id,
            manifest.plugin.name,
            manifest.plugin.version,
            manifest.format.as_ref().map(|f| f.display_name.clone()).unwrap_or_else(|| manifest.plugin.name.clone()),
            manifest.plugin.description,
            manifest.plugin.author,
            manifest.plugin.homepage,
            manifest.plugin.license,
            source_type as PluginSourceType,
            source_url,
            source_ref,
            wasm_path_str,
            manifest_json,
            capabilities,
            resource_limits
        )
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            let msg = e.to_string();
            if msg.contains("duplicate key") {
                AppError::Conflict(format!("Plugin '{}' already exists", manifest.plugin.name))
            } else {
                AppError::Database(msg)
            }
        })?;
        crate::services::wasm_plugin_replicas::upsert_module(&mut *tx, plugin_id, wasm_bytes)
            .await?;
        tx.commit()
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

        // Fetch the created plugin
        self.get_wasm_plugin(plugin_id).await
    }

    /// Get a WASM plugin by ID.
    pub async fn get_wasm_plugin(&self, plugin_id: Uuid) -> Result<Plugin> {
        let plugin = sqlx::query_as::<_, Plugin>(
            r#"
            SELECT
                id, name, version, display_name, description, author, homepage, license,
                status, plugin_type, source_type,
                source_url, source_ref, wasm_path, manifest, capabilities, resource_limits,
                config, config_schema, error_message, installed_at, enabled_at, updated_at
            FROM plugins
            WHERE id = $1
            "#,
        )
        .bind(plugin_id)
        .fetch_optional(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?
        .ok_or_else(|| AppError::NotFound("Plugin not found".to_string()))?;

        Ok(plugin)
    }

    /// List all WASM plugins.
    pub async fn list_wasm_plugins(&self) -> Result<Vec<Plugin>> {
        let plugins = sqlx::query_as::<_, Plugin>(
            r#"
            SELECT
                id, name, version, display_name, description, author, homepage, license,
                status, plugin_type, source_type,
                source_url, source_ref, wasm_path, manifest, capabilities, resource_limits,
                config, config_schema, error_message, installed_at, enabled_at, updated_at
            FROM plugins
            WHERE source_type != 'core'
            ORDER BY name
            "#,
        )
        .fetch_all(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        Ok(plugins)
    }

    /// Activate a plugin in the registry.
    pub(crate) async fn activate_plugin(
        &self,
        plugin: &Plugin,
        wasm_bytes: &[u8],
        manifest: &PluginManifest,
    ) -> Result<()> {
        let format_key = manifest
            .format
            .as_ref()
            .map(|f| f.key.clone())
            .ok_or_else(|| AppError::Internal("Missing format key".to_string()))?;

        self.registry
            .register(
                plugin.id,
                plugin.name.clone(),
                format_key,
                plugin.version.clone(),
                wasm_bytes,
                manifest.to_capabilities(),
                manifest.to_resource_limits(),
            )
            .await
            .map_err(|e| AppError::Internal(format!("Failed to activate plugin: {}", e)))?;

        self.loaded_modules
            .lock()
            .await
            .insert(plugin.id, module_sha256(wasm_bytes));
        info!("Plugin {} activated in registry", plugin.name);
        Ok(())
    }

    /// Activate a plugin from its stored module (#6639): the copy in the
    /// database, verified by its sha256, or this replica's cached file when it
    /// still matches. Used by the startup load and the replica sync.
    pub async fn activate_plugin_at_startup(&self, plugin: &Plugin) -> Result<()> {
        let wasm_bytes = self.load_plugin_module(plugin).await?;

        // Parse manifest from stored JSON
        let manifest: PluginManifest = plugin
            .manifest
            .as_ref()
            .and_then(|m| serde_json::from_value(m.clone()).ok())
            .ok_or_else(|| AppError::Internal("Missing plugin manifest".to_string()))?;

        // Activate the plugin
        self.activate_plugin(plugin, &wasm_bytes, &manifest).await
    }

    /// Enable a WASM plugin.
    pub async fn enable_wasm_plugin(&self, plugin_id: Uuid) -> Result<Plugin> {
        let plugin = self.get_wasm_plugin(plugin_id).await?;

        if plugin.status == PluginStatus::Active {
            return Ok(plugin);
        }

        // Load WASM and activate
        if plugin.wasm_path.is_some() {
            let wasm_bytes = self.load_plugin_module(&plugin).await?;

            // Parse manifest from stored JSON
            let manifest: PluginManifest = plugin
                .manifest
                .as_ref()
                .and_then(|m| serde_json::from_value(m.clone()).ok())
                .ok_or_else(|| AppError::Internal("Missing plugin manifest".to_string()))?;

            self.activate_plugin(&plugin, &wasm_bytes, &manifest)
                .await?;
        }

        // Update status in database
        sqlx::query!(
            "UPDATE plugins SET status = 'active', enabled_at = NOW(), updated_at = NOW() WHERE id = $1",
            plugin_id
        )
        .execute(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        // Enable format handler
        if let Some(format) = plugin
            .manifest
            .as_ref()
            .and_then(|m| m.get("format"))
            .and_then(|f| f.get("key"))
            .and_then(|k| k.as_str())
        {
            self.enable_format_handler(format).await?;
        }

        self.log_plugin_enabled(plugin_id, &plugin.name).await;
        self.notify_plugins_changed(plugin_id).await;

        self.get_wasm_plugin(plugin_id).await
    }

    /// Disable a WASM plugin.
    pub async fn disable_wasm_plugin(&self, plugin_id: Uuid) -> Result<Plugin> {
        let plugin = self.get_wasm_plugin(plugin_id).await?;

        if plugin.status == PluginStatus::Disabled {
            return Ok(plugin);
        }

        // Unregister from registry
        let _ = self.registry.unregister(plugin_id).await;

        // Update status in database
        sqlx::query!(
            "UPDATE plugins SET status = 'disabled', updated_at = NOW() WHERE id = $1",
            plugin_id
        )
        .execute(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        // Disable format handler
        if let Some(format) = plugin
            .manifest
            .as_ref()
            .and_then(|m| m.get("format"))
            .and_then(|f| f.get("key"))
            .and_then(|k| k.as_str())
        {
            let _ = self.disable_format_handler(format).await;
        }

        self.log_plugin_disabled(plugin_id, &plugin.name).await;
        self.notify_plugins_changed(plugin_id).await;

        self.get_wasm_plugin(plugin_id).await
    }

    // =========================================================================
    // T031-T035: ZIP Installation (User Story 2)
    // =========================================================================

    /// Install a plugin from a ZIP file.
    ///
    /// Extracts the ZIP, parses plugin.toml manifest, validates WASM binary,
    /// stores in plugins directory, and activates in registry.
    pub async fn install_from_zip(&self, zip_data: &[u8]) -> Result<PluginInstallResult> {
        info!("Installing plugin from ZIP ({} bytes)", zip_data.len());

        // Ensure plugins directory exists
        self.ensure_plugins_dir().await?;

        // Create temp directory for extraction
        let temp_dir = tempfile::tempdir()
            .map_err(|e| AppError::Internal(format!("Failed to create temp directory: {}", e)))?;

        // Extract ZIP to temp directory
        self.extract_zip(zip_data, temp_dir.path()).await?;

        // Validate required files exist
        self.validate_zip_contents(temp_dir.path()).await?;

        // Discover and parse plugin.toml
        let manifest = self.discover_manifest(temp_dir.path()).await?;

        // Validate the manifest
        self.validate_manifest(&manifest)?;

        // Get format key from manifest
        let format_key = manifest
            .format
            .as_ref()
            .map(|f| f.key.clone())
            .ok_or_else(|| {
                AppError::Validation("Plugin manifest missing [format] section".to_string())
            })?;

        // Check for format key conflicts
        self.check_format_key_conflict(&format_key, None).await?;

        // Check for duplicate plugin name
        self.check_plugin_name_conflict(&manifest.plugin.name)
            .await?;

        // Find and validate WASM binary
        let wasm_path = self.find_wasm_binary(temp_dir.path()).await?;
        let wasm_bytes = tokio::fs::read(&wasm_path)
            .await
            .map_err(|e| AppError::Internal(format!("Failed to read WASM binary: {}", e)))?;

        // Validate WASM component
        self.registry
            .runtime()
            .validate(&wasm_bytes)
            .map_err(|e| AppError::Validation(format!("Invalid WASM component: {}", e)))?;

        // Supply-chain gate: reject before any DB record / format handler /
        // registry activation unless the WASM is signed by the trusted key.
        self.enforce_signature_policy(&wasm_path, &wasm_bytes)
            .await?;

        // Copy WASM to plugins directory
        let dest_path = self.wasm_path(&manifest.plugin.name);
        tokio::fs::copy(&wasm_path, &dest_path)
            .await
            .map_err(|e| AppError::Internal(format!("Failed to copy WASM binary: {}", e)))?;

        info!("WASM binary stored at: {:?}", dest_path);

        // Create plugin record in database
        let plugin = self
            .create_plugin_record(
                &manifest,
                PluginSourceType::WasmZip,
                None,
                None,
                &dest_path,
                &wasm_bytes,
            )
            .await?;

        // Create format handler record
        self.create_format_handler(CreateFormatHandler {
            format_key: format_key.clone(),
            plugin_id: Some(plugin.id),
            handler_type: FormatHandlerType::Wasm,
            display_name: manifest.format.as_ref().unwrap().display_name.clone(),
            description: manifest.plugin.description.clone(),
            extensions: manifest.format.as_ref().unwrap().extensions.clone(),
            priority: Some(50),
        })
        .await?;

        // Activate plugin in registry
        self.activate_plugin(&plugin, &wasm_bytes, &manifest)
            .await?;

        // Log installation
        self.log_plugin_installed(
            plugin.id,
            &manifest.plugin.name,
            &manifest.plugin.version,
            "ZIP upload",
        )
        .await;
        self.notify_plugins_changed(plugin.id).await;

        info!(
            "Plugin {} v{} installed successfully from ZIP",
            manifest.plugin.name, manifest.plugin.version
        );

        Ok(PluginInstallResult {
            plugin_id: plugin.id,
            name: manifest.plugin.name,
            version: manifest.plugin.version,
            format_key,
        })
    }

    /// Extract a ZIP file to the target directory.
    async fn extract_zip(&self, zip_data: &[u8], target: &Path) -> Result<()> {
        let zip_data = zip_data.to_vec();
        let target = target.to_path_buf();

        // Run ZIP extraction in blocking task
        tokio::task::spawn_blocking(move || {
            use std::io::Cursor;
            use zip::ZipArchive;

            let reader = Cursor::new(zip_data);
            let mut archive = ZipArchive::new(reader)
                .map_err(|e| AppError::Validation(format!("Invalid ZIP file: {}", e)))?;

            for i in 0..archive.len() {
                let mut file = archive
                    .by_index(i)
                    .map_err(|e| AppError::Internal(format!("Failed to read ZIP entry: {}", e)))?;

                let outpath = match file.enclosed_name() {
                    Some(path) => target.join(path),
                    None => continue, // Skip paths with parent directory references
                };

                if file.is_dir() {
                    std::fs::create_dir_all(&outpath).map_err(|e| {
                        AppError::Internal(format!("Failed to create directory: {}", e))
                    })?;
                } else {
                    if let Some(parent) = outpath.parent() {
                        if !parent.exists() {
                            std::fs::create_dir_all(parent).map_err(|e| {
                                AppError::Internal(format!(
                                    "Failed to create parent directory: {}",
                                    e
                                ))
                            })?;
                        }
                    }
                    let mut outfile = std::fs::File::create(&outpath)
                        .map_err(|e| AppError::Internal(format!("Failed to create file: {}", e)))?;
                    std::io::copy(&mut file, &mut outfile).map_err(|e| {
                        AppError::Internal(format!("Failed to extract file: {}", e))
                    })?;
                }
            }

            Ok::<(), AppError>(())
        })
        .await
        .map_err(|e| AppError::Internal(format!("ZIP extraction task failed: {}", e)))??;

        Ok(())
    }

    /// Validate that required files exist in extracted ZIP.
    async fn validate_zip_contents(&self, path: &Path) -> Result<()> {
        let manifest_path = path.join("plugin.toml");
        if !manifest_path.exists() {
            return Err(AppError::Validation(
                "ZIP file missing required plugin.toml".to_string(),
            ));
        }

        // Check for WASM file (either in root or common locations)
        let has_wasm = self.find_wasm_binary(path).await.is_ok();
        if !has_wasm {
            return Err(AppError::Validation(
                "ZIP file missing required plugin.wasm".to_string(),
            ));
        }

        Ok(())
    }

    // =========================================================================
    // T045-T049: Hot-Reload (User Story 4)
    // =========================================================================

    /// Reload a plugin from its source.
    ///
    /// Fetches the new version from the original source, validates it,
    /// and atomically swaps the plugin while allowing in-flight requests
    /// to complete on the old version.
    pub async fn reload_plugin(&self, plugin_id: Uuid) -> Result<Plugin> {
        let plugin = self.get_wasm_plugin(plugin_id).await?;
        let old_version = plugin.version.clone();

        info!(
            "Reloading plugin {} from {:?} (current: v{})",
            plugin.name, plugin.source_type, old_version
        );

        // Determine reload source
        let (new_manifest, new_wasm) = match plugin.source_type {
            PluginSourceType::WasmGit => {
                // Re-clone from Git source
                let url = plugin.source_url.as_ref().ok_or_else(|| {
                    AppError::Internal("Missing source URL for Git plugin".to_string())
                })?;
                let git_ref = plugin.source_ref.as_deref();

                self.fetch_from_git(url, git_ref).await?
            }
            PluginSourceType::WasmZip | PluginSourceType::WasmLocal => {
                return Err(AppError::Validation(
                    "Cannot reload ZIP or local plugins. Re-upload to update.".to_string(),
                ));
            }
            PluginSourceType::Core => {
                return Err(AppError::Validation(
                    "Cannot reload core plugins".to_string(),
                ));
            }
        };

        // Validate the new manifest
        self.validate_manifest(&new_manifest)?;

        // Check that plugin name matches
        if new_manifest.plugin.name != plugin.name {
            return Err(AppError::Validation(format!(
                "Plugin name mismatch: expected '{}', got '{}'",
                plugin.name, new_manifest.plugin.name
            )));
        }

        // Validate WASM component
        self.registry
            .runtime()
            .validate(&new_wasm)
            .map_err(|e| AppError::Validation(format!("Invalid WASM component: {}", e)))?;

        // Store new WASM (overwrite old)
        let wasm_path = self.wasm_path(&plugin.name);
        tokio::fs::write(&wasm_path, &new_wasm)
            .await
            .map_err(|e| AppError::Internal(format!("Failed to write WASM: {}", e)))?;

        // Activate new version in registry (atomic swap)
        let format_key = new_manifest
            .format
            .as_ref()
            .map(|f| f.key.clone())
            .ok_or_else(|| AppError::Internal("Missing format key".to_string()))?;

        self.registry
            .register(
                plugin.id,
                plugin.name.clone(),
                format_key,
                new_manifest.plugin.version.clone(),
                &new_wasm,
                new_manifest.to_capabilities(),
                new_manifest.to_resource_limits(),
            )
            .await
            .map_err(|e| AppError::Internal(format!("Failed to reload plugin: {}", e)))?;
        // This replica now runs the new module: a reconcile here must not
        // compile it again.
        self.loaded_modules
            .lock()
            .await
            .insert(plugin_id, module_sha256(&new_wasm));

        // Update database record and the stored module together, so another
        // replica never pairs the new module with the old manifest (#6639).
        let manifest_json = serde_json::to_value(&new_manifest)
            .map_err(|e| AppError::Internal(format!("Failed to serialize manifest: {}", e)))?;
        let capabilities = serde_json::to_value(new_manifest.to_capabilities())
            .map_err(|e| AppError::Internal(format!("Failed to serialize capabilities: {}", e)))?;
        let resource_limits = serde_json::to_value(new_manifest.to_resource_limits())
            .map_err(|e| AppError::Internal(format!("Failed to serialize limits: {}", e)))?;

        let mut tx = self
            .db
            .begin()
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;
        sqlx::query!(
            r#"
            UPDATE plugins
            SET version = $2, manifest = $3, capabilities = $4, resource_limits = $5, updated_at = NOW()
            WHERE id = $1
            "#,
            plugin_id,
            new_manifest.plugin.version,
            manifest_json,
            capabilities,
            resource_limits
        )
        .execute(&mut *tx)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;
        crate::services::wasm_plugin_replicas::upsert_module(&mut *tx, plugin_id, &new_wasm)
            .await?;
        tx.commit()
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

        // Log reload
        self.log_plugin_reloaded(
            plugin_id,
            &plugin.name,
            &old_version,
            &new_manifest.plugin.version,
        )
        .await;
        self.notify_plugins_changed(plugin_id).await;

        info!(
            "Plugin {} reloaded from v{} to v{}",
            plugin.name, old_version, new_manifest.plugin.version
        );

        self.get_wasm_plugin(plugin_id).await
    }

    /// Fetch plugin from Git repository.
    async fn fetch_from_git(
        &self,
        url: &str,
        git_ref: Option<&str>,
    ) -> Result<(PluginManifest, Vec<u8>)> {
        // The stored source was validated at install time, but its host may
        // since resolve to an internal address (DNS rebinding, a repo moved
        // behind a private host), so every re-fetch re-runs the same guard
        // before any clone is attempted (#4757).
        Self::validate_git_source_url(url)?;

        let temp_dir = tempfile::tempdir()
            .map_err(|e| AppError::Internal(format!("Failed to create temp directory: {}", e)))?;

        let repo = self.clone_repository(url, temp_dir.path()).await?;

        if let Some(ref_name) = git_ref {
            self.checkout_ref(&repo, ref_name)?;
        }

        let manifest = self.discover_manifest(temp_dir.path()).await?;
        let wasm_path = self.find_wasm_binary(temp_dir.path()).await?;
        let wasm_bytes = read_module_bounded(&wasm_path).await?;

        // Reload ingress is gated by the same supply-chain policy as install:
        // a re-clone must still carry a valid signature over the new WASM
        // before it can replace the running plugin. The sig file lives next to
        // the freshly cloned WASM, so verify while the temp dir is still alive.
        self.enforce_signature_policy(&wasm_path, &wasm_bytes)
            .await?;

        Ok((manifest, wasm_bytes))
    }

    // =========================================================================
    // T050-T053: Uninstall (User Story 5)
    // =========================================================================

    /// Uninstall a plugin.
    ///
    /// Removes the plugin from the registry, deletes the WASM file,
    /// and removes database records.
    pub async fn uninstall_plugin(&self, plugin_id: Uuid, force: bool) -> Result<()> {
        let plugin = self.get_wasm_plugin(plugin_id).await?;

        // Check if it's a core plugin
        if plugin.source_type == PluginSourceType::Core {
            return Err(AppError::Validation(
                "Cannot uninstall core plugins".to_string(),
            ));
        }

        // Get format key
        let format_key = plugin
            .manifest
            .as_ref()
            .and_then(|m| m.get("format"))
            .and_then(|f| f.get("key"))
            .and_then(|k| k.as_str())
            .map(String::from);

        // Check for dependent repositories
        if let Some(ref fk) = format_key {
            let repo_count: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM repositories WHERE format = $1::repository_format",
            )
            .bind(fk.as_str())
            .fetch_one(&self.db)
            .await
            .unwrap_or(Some(0))
            .unwrap_or(0);

            if repo_count > 0 && !force {
                return Err(AppError::Conflict(format!(
                    "Cannot uninstall plugin '{}': {} repositories are using format '{}'. Use force=true to override.",
                    plugin.name,
                    repo_count,
                    fk
                )));
            }

            if repo_count > 0 {
                warn!(
                    "Force uninstalling plugin {} with {} dependent repositories",
                    plugin.name, repo_count
                );
            }
        }

        info!("Uninstalling plugin {}", plugin.name);

        // Unregister from registry
        let _ = self.registry.unregister(plugin_id).await;

        // Delete format handler record
        if let Some(ref fk) = format_key {
            let _ = sqlx::query!("DELETE FROM format_handlers WHERE format_key = $1", fk)
                .execute(&self.db)
                .await;
        }

        // Delete plugin events
        let _ = sqlx::query!("DELETE FROM plugin_events WHERE plugin_id = $1", plugin_id)
            .execute(&self.db)
            .await;

        // Delete plugin hooks
        let _ = sqlx::query!("DELETE FROM plugin_hooks WHERE plugin_id = $1", plugin_id)
            .execute(&self.db)
            .await;

        // Delete plugin config
        let _ = sqlx::query!("DELETE FROM plugin_config WHERE plugin_id = $1", plugin_id)
            .execute(&self.db)
            .await;

        // Delete plugin record
        sqlx::query!("DELETE FROM plugins WHERE id = $1", plugin_id)
            .execute(&self.db)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

        // Delete WASM file
        if let Some(ref wasm_path) = plugin.wasm_path {
            if let Err(e) = tokio::fs::remove_file(wasm_path).await {
                warn!("Failed to delete WASM file: {}", e);
            }
        }

        self.loaded_modules.lock().await.remove(&plugin_id);
        self.notify_plugins_changed(plugin_id).await;
        info!("Plugin {} uninstalled successfully", plugin.name);

        Ok(())
    }

    // =========================================================================
    // T062: Test Format Handler
    // =========================================================================

    /// Test a format handler with sample content.
    /// Returns parsed metadata and validation result.
    pub async fn test_format_handler(
        &self,
        format_key: &str,
        path: &str,
        content: &[u8],
    ) -> Result<(TestMetadata, Result<()>)> {
        // First check if format handler exists and is enabled
        let handler = self.get_format_handler(format_key).await?;

        if !handler.is_enabled {
            return Err(AppError::Validation(format!(
                "Format handler '{}' is disabled",
                format_key
            )));
        }

        // For WASM handlers, use the registry
        if handler.handler_type == FormatHandlerType::Wasm {
            if let Some(plugin_id) = handler.plugin_id {
                // Get the plugin and run through registry
                return self.test_wasm_handler(plugin_id, path, content).await;
            } else {
                return Err(AppError::Internal(format!(
                    "WASM handler '{}' has no associated plugin",
                    format_key
                )));
            }
        }

        // For core handlers, use the format module
        let core_handler = crate::formats::get_core_handler(format_key).ok_or_else(|| {
            AppError::NotFound(format!("Core handler '{}' not found", format_key))
        })?;

        let bytes = bytes::Bytes::copy_from_slice(content);

        // Parse metadata
        let metadata_value = core_handler.parse_metadata(path, &bytes).await?;

        // Convert to TestMetadata
        let metadata = TestMetadata {
            path: path.to_string(),
            version: metadata_value
                .get("version")
                .and_then(|v| v.as_str())
                .map(String::from),
            content_type: metadata_value
                .get("content_type")
                .and_then(|v| v.as_str())
                .unwrap_or("application/octet-stream")
                .to_string(),
            size_bytes: content.len() as u64,
        };

        // Validate
        let validation_result = core_handler.validate(path, &bytes).await;

        Ok((metadata, validation_result))
    }

    /// Test a WASM handler through the registry.
    async fn test_wasm_handler(
        &self,
        plugin_id: Uuid,
        path: &str,
        content: &[u8],
    ) -> Result<(TestMetadata, Result<()>)> {
        // Get format key from plugin
        let plugin = self.get_wasm_plugin(plugin_id).await?;
        let format_key = plugin
            .manifest
            .as_ref()
            .and_then(|m| m.get("format"))
            .and_then(|f| f.get("key"))
            .and_then(|k| k.as_str())
            .ok_or_else(|| AppError::Internal("Plugin manifest missing format key".to_string()))?;

        // Execute through registry
        let metadata = self
            .registry
            .execute_parse_metadata(format_key, path, content)
            .await?;

        let validation_result = self
            .registry
            .execute_validate(format_key, path, content)
            .await;

        let test_metadata = TestMetadata {
            path: metadata.path,
            version: metadata.version,
            content_type: metadata.content_type,
            size_bytes: metadata.size_bytes,
        };

        // Convert nested result to the expected type
        let validation = match validation_result {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(AppError::Validation(format!("Validation failed: {}", e))),
            Err(e) => Err(AppError::Internal(format!("WASM execution failed: {}", e))),
        };

        Ok((test_metadata, validation))
    }

    // =========================================================================
    // Helper Methods
    // =========================================================================

    /// Get the plugins directory path.
    pub fn plugins_dir(&self) -> &Path {
        &self.plugins_dir
    }

    /// Ensure the plugins directory exists.
    pub async fn ensure_plugins_dir(&self) -> Result<()> {
        tokio::fs::create_dir_all(&self.plugins_dir)
            .await
            .map_err(|e| AppError::Internal(format!("Failed to create plugins directory: {}", e)))
    }

    /// Get the path for a plugin's WASM file.
    pub fn wasm_path(&self, plugin_name: &str) -> PathBuf {
        self.plugins_dir.join(format!("{}.wasm", plugin_name))
    }
}

#[cfg(ak_test_shard = "services-2")]
#[cfg(test)]
mod tests {
    use super::*;

    use crate::models::repository::RepositoryFormat;

    // -----------------------------------------------------------------------
    // Pure helper functions (moved from module scope — test-only)
    // -----------------------------------------------------------------------

    fn build_wasm_path(plugins_dir: &Path, plugin_name: &str) -> PathBuf {
        plugins_dir.join(format!("{}.wasm", plugin_name))
    }

    fn wasm_binary_candidates(repo_path: &Path) -> Vec<PathBuf> {
        vec![
            repo_path.join("target/wasm32-wasi/release/plugin.wasm"),
            repo_path.join("target/wasm32-wasip1/release/plugin.wasm"),
            repo_path.join("plugin.wasm"),
            repo_path.join("out/plugin.wasm"),
            repo_path.join("dist/plugin.wasm"),
        ]
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum GitCloneErrorKind {
        NotFound,
        Timeout,
        Unauthorized,
        Other,
    }

    fn classify_git_clone_error(error_msg: &str) -> GitCloneErrorKind {
        if error_msg.contains("not found") || error_msg.contains("404") {
            GitCloneErrorKind::NotFound
        } else if error_msg.contains("timeout") {
            GitCloneErrorKind::Timeout
        } else if error_msg.contains("authentication") || error_msg.contains("401") {
            GitCloneErrorKind::Unauthorized
        } else {
            GitCloneErrorKind::Other
        }
    }

    fn manifest_validation_error_message(e: &ManifestValidationError) -> String {
        match e {
            ManifestValidationError::InvalidPluginName(name) => {
                format!("Invalid plugin name '{}': must be lowercase letters, numbers, and hyphens, starting with a letter", name)
            }
            ManifestValidationError::InvalidVersion(version) => {
                format!(
                    "Invalid version '{}': must be semantic version (e.g., 1.0.0)",
                    version
                )
            }
            ManifestValidationError::InvalidFormatKey(key) => {
                format!("Invalid format key '{}': must be lowercase letters, numbers, and hyphens, starting with a letter", key)
            }
            ManifestValidationError::MissingDisplayName => {
                "Missing display_name in [format] section".to_string()
            }
            ManifestValidationError::InvalidMemoryLimits { min, max } => {
                format!(
                    "Invalid memory limits: min ({} MB) must be <= max ({} MB)",
                    min, max
                )
            }
            ManifestValidationError::InvalidTimeout(secs) => {
                format!(
                    "Invalid timeout {}: must be between 1 and 300 seconds",
                    secs
                )
            }
        }
    }

    fn extract_format_key(manifest: &PluginManifest) -> Option<String> {
        manifest.format.as_ref().map(|f| f.key.clone())
    }

    fn extract_format_key_from_json(manifest_json: &serde_json::Value) -> Option<String> {
        manifest_json
            .get("format")
            .and_then(|f| f.get("key"))
            .and_then(|k| k.as_str())
            .map(String::from)
    }

    fn classify_db_error_for_create(error_msg: &str, entity_name: &str) -> String {
        if error_msg.contains("duplicate key") {
            format!("Plugin '{}' already exists", entity_name)
        } else {
            error_msg.to_string()
        }
    }

    fn build_installed_event_message(name: &str, version: &str, source: &str) -> String {
        format!("Plugin {} v{} installed from {}", name, version, source)
    }

    fn build_reloaded_event_message(name: &str, old_version: &str, new_version: &str) -> String {
        format!(
            "Plugin {} reloaded from v{} to v{}",
            name, old_version, new_version
        )
    }

    fn build_error_event_message(name: &str, error: &str) -> String {
        format!("Plugin {} error: {}", name, error)
    }

    fn validate_reload_source_type(source_type: PluginSourceType) -> Option<&'static str> {
        match source_type {
            PluginSourceType::WasmGit => None,
            PluginSourceType::WasmZip | PluginSourceType::WasmLocal => {
                Some("Cannot reload ZIP or local plugins. Re-upload to update.")
            }
            PluginSourceType::Core => Some("Cannot reload core plugins"),
        }
    }

    fn validate_plugin_name_match(expected: &str, actual: &str) -> Option<String> {
        if expected != actual {
            Some(format!(
                "Plugin name mismatch: expected '{}', got '{}'",
                expected, actual
            ))
        } else {
            None
        }
    }

    fn can_delete_handler(handler_type: FormatHandlerType) -> bool {
        handler_type != FormatHandlerType::Core
    }

    fn would_disable_last_handler(enabled_count: i64, target_is_enabled: bool) -> bool {
        enabled_count == 1 && target_is_enabled
    }

    // =======================================================================
    // build_wasm_path
    // =======================================================================

    #[test]
    fn test_build_wasm_path_basic() {
        let path = build_wasm_path(Path::new("/tmp/plugins"), "test-plugin");
        assert_eq!(path, PathBuf::from("/tmp/plugins/test-plugin.wasm"));
    }

    #[test]
    fn test_build_wasm_path_with_hyphens() {
        let path = build_wasm_path(Path::new("/opt/plugins"), "my-complex-plugin-name");
        assert_eq!(
            path,
            PathBuf::from("/opt/plugins/my-complex-plugin-name.wasm")
        );
    }

    #[test]
    fn test_build_wasm_path_with_numbers() {
        let path = build_wasm_path(Path::new("/data/plugins"), "plugin123");
        assert_eq!(path, PathBuf::from("/data/plugins/plugin123.wasm"));
    }

    #[test]
    fn test_build_wasm_path_empty_name() {
        let path = build_wasm_path(Path::new("/tmp/plugins"), "");
        assert_eq!(path, PathBuf::from("/tmp/plugins/.wasm"));
    }

    #[test]
    fn test_build_wasm_path_nested_dir() {
        let path = build_wasm_path(
            Path::new("/var/lib/artifact-keeper/plugins"),
            "unity-format",
        );
        assert_eq!(
            path,
            PathBuf::from("/var/lib/artifact-keeper/plugins/unity-format.wasm")
        );
    }

    // =======================================================================
    // wasm_binary_candidates
    // =======================================================================

    #[test]
    fn test_wasm_binary_candidates_count() {
        let candidates = wasm_binary_candidates(Path::new("/repo"));
        assert_eq!(candidates.len(), 5);
    }

    #[test]
    fn test_wasm_binary_candidates_wasi_first() {
        let candidates = wasm_binary_candidates(Path::new("/repo"));
        assert_eq!(
            candidates[0],
            PathBuf::from("/repo/target/wasm32-wasi/release/plugin.wasm")
        );
    }

    #[test]
    fn test_wasm_binary_candidates_wasip1_second() {
        let candidates = wasm_binary_candidates(Path::new("/repo"));
        assert_eq!(
            candidates[1],
            PathBuf::from("/repo/target/wasm32-wasip1/release/plugin.wasm")
        );
    }

    #[test]
    fn test_wasm_binary_candidates_root_third() {
        let candidates = wasm_binary_candidates(Path::new("/repo"));
        assert_eq!(candidates[2], PathBuf::from("/repo/plugin.wasm"));
    }

    #[test]
    fn test_wasm_binary_candidates_out_and_dist() {
        let candidates = wasm_binary_candidates(Path::new("/repo"));
        assert_eq!(candidates[3], PathBuf::from("/repo/out/plugin.wasm"));
        assert_eq!(candidates[4], PathBuf::from("/repo/dist/plugin.wasm"));
    }

    // =======================================================================
    // classify_git_clone_error
    // =======================================================================

    #[test]
    fn test_classify_not_found_404() {
        assert_eq!(
            classify_git_clone_error("HTTP 404 not found"),
            GitCloneErrorKind::NotFound
        );
    }

    #[test]
    fn test_classify_not_found_text() {
        assert_eq!(
            classify_git_clone_error("repository not found"),
            GitCloneErrorKind::NotFound
        );
    }

    #[test]
    fn test_classify_timeout() {
        assert_eq!(
            classify_git_clone_error("connection timeout"),
            GitCloneErrorKind::Timeout
        );
    }

    #[test]
    fn test_classify_unauthorized_auth() {
        assert_eq!(
            classify_git_clone_error("authentication required"),
            GitCloneErrorKind::Unauthorized
        );
    }

    #[test]
    fn test_classify_unauthorized_401() {
        assert_eq!(
            classify_git_clone_error("HTTP 401 Unauthorized"),
            GitCloneErrorKind::Unauthorized
        );
    }

    #[test]
    fn test_classify_other_error() {
        assert_eq!(
            classify_git_clone_error("network unreachable"),
            GitCloneErrorKind::Other
        );
    }

    #[test]
    fn test_classify_empty_string() {
        assert_eq!(classify_git_clone_error(""), GitCloneErrorKind::Other);
    }

    // =======================================================================
    // manifest_validation_error_message
    // =======================================================================

    #[test]
    fn test_error_message_invalid_name() {
        let e = ManifestValidationError::InvalidPluginName("BAD".to_string());
        let msg = manifest_validation_error_message(&e);
        assert!(msg.contains("BAD"));
        assert!(msg.contains("Invalid plugin name"));
    }

    #[test]
    fn test_error_message_invalid_version() {
        let e = ManifestValidationError::InvalidVersion("xyz".to_string());
        let msg = manifest_validation_error_message(&e);
        assert!(msg.contains("xyz"));
        assert!(msg.contains("semantic version"));
    }

    #[test]
    fn test_error_message_invalid_format_key() {
        let e = ManifestValidationError::InvalidFormatKey("UPPER".to_string());
        let msg = manifest_validation_error_message(&e);
        assert!(msg.contains("UPPER"));
        assert!(msg.contains("Invalid format key"));
    }

    #[test]
    fn test_error_message_missing_display_name() {
        let e = ManifestValidationError::MissingDisplayName;
        let msg = manifest_validation_error_message(&e);
        assert!(msg.contains("Missing display_name"));
    }

    #[test]
    fn test_error_message_invalid_memory_limits() {
        let e = ManifestValidationError::InvalidMemoryLimits { min: 512, max: 64 };
        let msg = manifest_validation_error_message(&e);
        assert!(msg.contains("512"));
        assert!(msg.contains("64"));
    }

    #[test]
    fn test_error_message_invalid_timeout() {
        let e = ManifestValidationError::InvalidTimeout(0);
        let msg = manifest_validation_error_message(&e);
        assert!(msg.contains("0"));
        assert!(msg.contains("between 1 and 300"));
    }

    // =======================================================================
    // extract_format_key
    // =======================================================================

    #[test]
    fn test_extract_format_key_present() {
        use crate::models::plugin_manifest::PluginManifest;
        let toml = r#"
[plugin]
name = "test"
version = "1.0.0"
[format]
key = "my-format"
display_name = "My Format"
"#;
        let manifest = PluginManifest::from_toml(toml).unwrap();
        assert_eq!(extract_format_key(&manifest), Some("my-format".to_string()));
    }

    #[test]
    fn test_extract_format_key_absent() {
        use crate::models::plugin_manifest::PluginManifest;
        let toml = r#"
[plugin]
name = "test"
version = "1.0.0"
"#;
        let manifest = PluginManifest::from_toml(toml).unwrap();
        assert_eq!(extract_format_key(&manifest), None);
    }

    // =======================================================================
    // extract_format_key_from_json
    // =======================================================================

    #[test]
    fn test_extract_format_key_from_json_present() {
        let json = serde_json::json!({
            "format": { "key": "unity", "display_name": "Unity" }
        });
        assert_eq!(
            extract_format_key_from_json(&json),
            Some("unity".to_string())
        );
    }

    #[test]
    fn test_extract_format_key_from_json_absent() {
        let json = serde_json::json!({ "plugin": { "name": "test" } });
        assert_eq!(extract_format_key_from_json(&json), None);
    }

    #[test]
    fn test_extract_format_key_from_json_null() {
        let json = serde_json::json!(null);
        assert_eq!(extract_format_key_from_json(&json), None);
    }

    #[test]
    fn test_extract_format_key_from_json_key_not_string() {
        let json = serde_json::json!({
            "format": { "key": 42 }
        });
        assert_eq!(extract_format_key_from_json(&json), None);
    }

    // =======================================================================
    // classify_db_error_for_create
    // =======================================================================

    #[test]
    fn test_classify_db_error_duplicate() {
        let msg =
            classify_db_error_for_create("duplicate key violates unique constraint", "my-plugin");
        assert_eq!(msg, "Plugin 'my-plugin' already exists");
    }

    #[test]
    fn test_classify_db_error_other() {
        let msg = classify_db_error_for_create("connection refused", "my-plugin");
        assert_eq!(msg, "connection refused");
    }

    #[test]
    fn test_classify_db_error_empty() {
        let msg = classify_db_error_for_create("", "test");
        assert_eq!(msg, "");
    }

    // =======================================================================
    // build_installed_event_message
    // =======================================================================

    #[test]
    fn test_installed_message() {
        let msg =
            build_installed_event_message("my-plugin", "1.0.0", "https://github.com/example/repo");
        assert_eq!(
            msg,
            "Plugin my-plugin v1.0.0 installed from https://github.com/example/repo"
        );
    }

    #[test]
    fn test_installed_message_zip() {
        let msg = build_installed_event_message("test", "2.0.0", "ZIP upload");
        assert!(msg.contains("ZIP upload"));
    }

    // =======================================================================
    // build_reloaded_event_message
    // =======================================================================

    #[test]
    fn test_reloaded_message() {
        let msg = build_reloaded_event_message("my-plugin", "1.0.0", "2.0.0");
        assert_eq!(msg, "Plugin my-plugin reloaded from v1.0.0 to v2.0.0");
    }

    #[test]
    fn test_reloaded_message_same_version() {
        let msg = build_reloaded_event_message("test", "1.0.0", "1.0.0");
        assert!(msg.contains("v1.0.0 to v1.0.0"));
    }

    // =======================================================================
    // build_error_event_message
    // =======================================================================

    #[test]
    fn test_error_message_basic() {
        let msg = build_error_event_message("my-plugin", "WASM validation failed");
        assert_eq!(msg, "Plugin my-plugin error: WASM validation failed");
    }

    #[test]
    fn test_error_message_empty_error() {
        let msg = build_error_event_message("test", "");
        assert_eq!(msg, "Plugin test error: ");
    }

    // =======================================================================
    // validate_reload_source_type
    // =======================================================================

    #[test]
    fn test_reload_wasm_git_ok() {
        assert!(validate_reload_source_type(PluginSourceType::WasmGit).is_none());
    }

    #[test]
    fn test_reload_wasm_zip_blocked() {
        let err = validate_reload_source_type(PluginSourceType::WasmZip);
        assert!(err.is_some());
        assert!(err.unwrap().contains("ZIP"));
    }

    #[test]
    fn test_reload_wasm_local_blocked() {
        let err = validate_reload_source_type(PluginSourceType::WasmLocal);
        assert!(err.is_some());
        assert!(err.unwrap().contains("Re-upload"));
    }

    #[test]
    fn test_reload_core_blocked() {
        let err = validate_reload_source_type(PluginSourceType::Core);
        assert!(err.is_some());
        assert!(err.unwrap().contains("core"));
    }

    // =======================================================================
    // validate_plugin_name_match
    // =======================================================================

    #[test]
    fn test_name_match_same() {
        assert!(validate_plugin_name_match("my-plugin", "my-plugin").is_none());
    }

    #[test]
    fn test_name_match_different() {
        let err = validate_plugin_name_match("expected", "actual");
        assert!(err.is_some());
        assert!(err.as_ref().unwrap().contains("expected"));
        assert!(err.as_ref().unwrap().contains("actual"));
    }

    #[test]
    fn test_name_match_empty_vs_nonempty() {
        assert!(validate_plugin_name_match("", "something").is_some());
    }

    #[test]
    fn test_name_match_both_empty() {
        assert!(validate_plugin_name_match("", "").is_none());
    }

    // =======================================================================
    // can_delete_handler
    // =======================================================================

    #[test]
    fn test_can_delete_wasm_handler() {
        assert!(can_delete_handler(FormatHandlerType::Wasm));
    }

    #[test]
    fn test_cannot_delete_core_handler() {
        assert!(!can_delete_handler(FormatHandlerType::Core));
    }

    // =======================================================================
    // would_disable_last_handler
    // =======================================================================

    #[test]
    fn test_would_disable_last_one_enabled_target_enabled() {
        assert!(would_disable_last_handler(1, true));
    }

    #[test]
    fn test_would_not_disable_last_one_enabled_target_disabled() {
        assert!(!would_disable_last_handler(1, false));
    }

    #[test]
    fn test_would_not_disable_last_multiple_enabled() {
        assert!(!would_disable_last_handler(3, true));
    }

    #[test]
    fn test_would_not_disable_last_zero_enabled() {
        assert!(!would_disable_last_handler(0, true));
    }

    #[test]
    fn test_would_not_disable_last_zero_and_disabled() {
        assert!(!would_disable_last_handler(0, false));
    }

    // =======================================================================
    // Struct construction and derive tests
    // =======================================================================

    #[test]
    fn test_plugin_install_result_fields() {
        let result = PluginInstallResult {
            plugin_id: Uuid::new_v4(),
            name: "test-plugin".to_string(),
            version: "1.0.0".to_string(),
            format_key: "test-format".to_string(),
        };
        assert_eq!(result.name, "test-plugin");
        assert_eq!(result.version, "1.0.0");
        assert_eq!(result.format_key, "test-format");
    }

    #[test]
    fn test_plugin_install_result_clone() {
        let result = PluginInstallResult {
            plugin_id: Uuid::new_v4(),
            name: "my-plugin".to_string(),
            version: "2.0.0".to_string(),
            format_key: "my-format".to_string(),
        };
        let cloned = result.clone();
        assert_eq!(cloned.plugin_id, result.plugin_id);
        assert_eq!(cloned.name, result.name);
    }

    #[test]
    fn test_plugin_install_result_debug() {
        let result = PluginInstallResult {
            plugin_id: Uuid::nil(),
            name: "debug-test".to_string(),
            version: "0.1.0".to_string(),
            format_key: "debug-format".to_string(),
        };
        let debug_output = format!("{:?}", result);
        assert!(debug_output.contains("debug-test"));
    }

    #[test]
    fn test_test_metadata_with_version() {
        let meta = TestMetadata {
            path: "com/example/test.jar".to_string(),
            version: Some("1.0.0".to_string()),
            content_type: "application/java-archive".to_string(),
            size_bytes: 12345,
        };
        assert_eq!(meta.path, "com/example/test.jar");
        assert_eq!(meta.version, Some("1.0.0".to_string()));
        assert_eq!(meta.size_bytes, 12345);
    }

    #[test]
    fn test_test_metadata_without_version() {
        let meta = TestMetadata {
            path: "generic/file.bin".to_string(),
            version: None,
            content_type: "application/octet-stream".to_string(),
            size_bytes: 0,
        };
        assert_eq!(meta.version, None);
        assert_eq!(meta.size_bytes, 0);
    }

    #[test]
    fn test_test_metadata_clone() {
        let meta = TestMetadata {
            path: "/test".to_string(),
            version: Some("1.0".to_string()),
            content_type: "text/plain".to_string(),
            size_bytes: 100,
        };
        let cloned = meta.clone();
        assert_eq!(cloned.path, meta.path);
        assert_eq!(cloned.version, meta.version);
    }

    #[test]
    fn test_test_metadata_debug() {
        let meta = TestMetadata {
            path: "debug/path".to_string(),
            version: None,
            content_type: "text/plain".to_string(),
            size_bytes: 42,
        };
        let debug_output = format!("{:?}", meta);
        assert!(debug_output.contains("debug/path"));
    }

    // =======================================================================
    // Manifest validation
    // =======================================================================

    #[test]
    fn test_validate_manifest_valid() {
        use crate::models::plugin_manifest::PluginManifest;
        let toml = r#"
[plugin]
name = "test-plugin"
version = "1.0.0"
[format]
key = "test-format"
display_name = "Test Format"
extensions = [".test"]
"#;
        let manifest = PluginManifest::from_toml(toml).unwrap();
        assert!(manifest.validate().is_ok());
    }

    #[test]
    fn test_validate_manifest_invalid_name() {
        use crate::models::plugin_manifest::{ManifestValidationError, PluginManifest};
        let toml = r#"
[plugin]
name = "INVALID"
version = "1.0.0"
"#;
        let manifest = PluginManifest::from_toml(toml).unwrap();
        assert!(matches!(
            manifest.validate(),
            Err(ManifestValidationError::InvalidPluginName(_))
        ));
    }

    #[test]
    fn test_validate_manifest_invalid_version() {
        use crate::models::plugin_manifest::{ManifestValidationError, PluginManifest};
        let toml = r#"
[plugin]
name = "valid-name"
version = "not-a-version"
"#;
        let manifest = PluginManifest::from_toml(toml).unwrap();
        assert!(matches!(
            manifest.validate(),
            Err(ManifestValidationError::InvalidVersion(_))
        ));
    }

    #[test]
    fn test_validate_manifest_invalid_format_key() {
        use crate::models::plugin_manifest::{ManifestValidationError, PluginManifest};
        let toml = r#"
[plugin]
name = "valid-name"
version = "1.0.0"
[format]
key = "INVALID_KEY"
display_name = "Test"
"#;
        let manifest = PluginManifest::from_toml(toml).unwrap();
        assert!(matches!(
            manifest.validate(),
            Err(ManifestValidationError::InvalidFormatKey(_))
        ));
    }

    #[test]
    fn test_validate_manifest_missing_display_name() {
        use crate::models::plugin_manifest::{ManifestValidationError, PluginManifest};
        let toml = r#"
[plugin]
name = "valid-name"
version = "1.0.0"
[format]
key = "valid-key"
display_name = ""
"#;
        let manifest = PluginManifest::from_toml(toml).unwrap();
        assert!(matches!(
            manifest.validate(),
            Err(ManifestValidationError::MissingDisplayName)
        ));
    }

    #[test]
    fn test_validate_manifest_invalid_memory_limits() {
        use crate::models::plugin_manifest::{ManifestValidationError, PluginManifest};
        let toml = r#"
[plugin]
name = "valid-name"
version = "1.0.0"
[requirements]
min_memory_mb = 256
max_memory_mb = 64
timeout_secs = 5
"#;
        let manifest = PluginManifest::from_toml(toml).unwrap();
        assert!(matches!(
            manifest.validate(),
            Err(ManifestValidationError::InvalidMemoryLimits { .. })
        ));
    }

    #[test]
    fn test_validate_manifest_invalid_timeout_zero() {
        use crate::models::plugin_manifest::{ManifestValidationError, PluginManifest};
        let toml = r#"
[plugin]
name = "valid-name"
version = "1.0.0"
[requirements]
timeout_secs = 0
"#;
        let manifest = PluginManifest::from_toml(toml).unwrap();
        assert!(matches!(
            manifest.validate(),
            Err(ManifestValidationError::InvalidTimeout(0))
        ));
    }

    #[test]
    fn test_validate_manifest_invalid_timeout_over_300() {
        use crate::models::plugin_manifest::{ManifestValidationError, PluginManifest};
        let toml = r#"
[plugin]
name = "valid-name"
version = "1.0.0"
[requirements]
timeout_secs = 500
"#;
        let manifest = PluginManifest::from_toml(toml).unwrap();
        assert!(matches!(
            manifest.validate(),
            Err(ManifestValidationError::InvalidTimeout(500))
        ));
    }

    #[test]
    fn test_manifest_from_toml_invalid() {
        use crate::models::plugin_manifest::PluginManifest;
        assert!(PluginManifest::from_toml("this is not valid toml [[[").is_err());
    }

    #[test]
    fn test_manifest_to_capabilities() {
        use crate::models::plugin_manifest::PluginManifest;
        let toml = r#"
[plugin]
name = "cap-test"
version = "1.0.0"
[capabilities]
parse_metadata = true
generate_index = true
validate_artifact = false
"#;
        let manifest = PluginManifest::from_toml(toml).unwrap();
        let caps = manifest.to_capabilities();
        assert!(caps.parse_metadata);
        assert!(caps.generate_index);
        assert!(!caps.validate_artifact);
    }

    #[test]
    fn test_manifest_to_resource_limits() {
        use crate::models::plugin_manifest::PluginManifest;
        let toml = r#"
[plugin]
name = "limits-test"
version = "1.0.0"
[requirements]
max_memory_mb = 256
timeout_secs = 30
"#;
        let manifest = PluginManifest::from_toml(toml).unwrap();
        let limits = manifest.to_resource_limits();
        assert_eq!(limits.memory_mb, 256);
        assert_eq!(limits.timeout_secs, 30);
        assert_eq!(limits.fuel, 30 * 100_000_000);
    }

    // =======================================================================
    // Type equality tests
    // =======================================================================

    #[test]
    fn test_format_handler_type_equality() {
        assert_eq!(FormatHandlerType::Core, FormatHandlerType::Core);
        assert_eq!(FormatHandlerType::Wasm, FormatHandlerType::Wasm);
        assert_ne!(FormatHandlerType::Core, FormatHandlerType::Wasm);
    }

    #[test]
    fn test_plugin_source_type_equality() {
        assert_eq!(PluginSourceType::WasmGit, PluginSourceType::WasmGit);
        assert_eq!(PluginSourceType::WasmZip, PluginSourceType::WasmZip);
        assert_eq!(PluginSourceType::WasmLocal, PluginSourceType::WasmLocal);
        assert_eq!(PluginSourceType::Core, PluginSourceType::Core);
        assert_ne!(PluginSourceType::Core, PluginSourceType::WasmGit);
    }

    #[test]
    fn test_plugin_status_equality() {
        assert_eq!(PluginStatus::Active, PluginStatus::Active);
        assert_eq!(PluginStatus::Disabled, PluginStatus::Disabled);
        assert_ne!(PluginStatus::Active, PluginStatus::Disabled);
    }

    // =======================================================================
    // GitCloneErrorKind derive tests
    // =======================================================================

    #[test]
    fn test_git_clone_error_kind_debug() {
        let kind = GitCloneErrorKind::NotFound;
        assert_eq!(format!("{:?}", kind), "NotFound");
    }

    #[test]
    fn test_git_clone_error_kind_clone() {
        let kind = GitCloneErrorKind::Timeout;
        let cloned = kind.clone();
        assert_eq!(kind, cloned);
    }

    #[test]
    fn test_git_clone_error_kind_eq() {
        assert_eq!(GitCloneErrorKind::NotFound, GitCloneErrorKind::NotFound);
        assert_ne!(GitCloneErrorKind::NotFound, GitCloneErrorKind::Timeout);
        assert_ne!(GitCloneErrorKind::Unauthorized, GitCloneErrorKind::Other);
    }

    // -----------------------------------------------------------------------
    // Plugin signature policy (supply-chain trust) — pure, DB-free
    // -----------------------------------------------------------------------

    use base64::Engine as _;
    use ed25519_dalek::{Signer, SigningKey};

    /// Build a deterministic test keypair from a fixed 32-byte seed and produce
    /// (base64 pubkey, base64 signature) over `msg`. No RNG / network needed.
    fn test_keypair_sign(seed: u8, msg: &[u8]) -> (String, String) {
        let signing_key = SigningKey::from_bytes(&[seed; 32]);
        let verifying_key = signing_key.verifying_key();
        let signature = signing_key.sign(msg);
        let engine = base64::engine::general_purpose::STANDARD;
        (
            engine.encode(verifying_key.to_bytes()),
            engine.encode(signature.to_bytes()),
        )
    }

    #[test]
    fn test_sig_path_for_appends_suffix() {
        assert_eq!(
            sig_path_for(Path::new("/plugins/foo.wasm")),
            PathBuf::from("/plugins/foo.wasm.sig")
        );
    }

    #[test]
    fn test_verify_ed25519_valid_signature() {
        let msg = b"the exact wasm bytes we will execute";
        let (pubkey, sig) = test_keypair_sign(7, msg);
        assert!(verify_ed25519(&pubkey, msg, &sig));
    }

    #[test]
    fn test_verify_ed25519_tampered_message() {
        let msg = b"original wasm bytes";
        let (pubkey, sig) = test_keypair_sign(7, msg);
        assert!(!verify_ed25519(&pubkey, b"tampered wasm bytes", &sig));
    }

    #[test]
    fn test_verify_ed25519_wrong_key() {
        let msg = b"some wasm bytes";
        let (_pubkey, sig) = test_keypair_sign(7, msg);
        let (other_pubkey, _other_sig) = test_keypair_sign(9, msg);
        assert!(!verify_ed25519(&other_pubkey, msg, &sig));
    }

    #[test]
    fn test_verify_ed25519_malformed_inputs() {
        let msg = b"bytes";
        let (pubkey, sig) = test_keypair_sign(7, msg);
        // Malformed base64 / wrong-length material must be rejected, not panic.
        assert!(!verify_ed25519("not base64 !!!", msg, &sig));
        assert!(!verify_ed25519(&pubkey, msg, "not base64 !!!"));
        assert!(!verify_ed25519("", msg, &sig));
        assert!(!verify_ed25519(&pubkey, msg, ""));
        // Valid base64 but wrong byte length.
        let short = base64::engine::general_purpose::STANDARD.encode([0u8; 8]);
        assert!(!verify_ed25519(&short, msg, &sig));
        assert!(!verify_ed25519(&pubkey, msg, &short));
    }

    /// A plugin signature made for 1.12.4 (a publisher's Ed25519 signature
    /// over the raw WASM bytes, `plugin.wasm.sig`) verifies against its key
    /// on this tree, and still refuses a modified module (#6729).
    #[test]
    fn plugin_signatures_from_1_12_4_verify() {
        use base64::Engine;
        let doc: serde_json::Value = serde_json::from_str(include_str!(
            "../../test_fixtures/crypto-golden-1.12.4/fixtures.json"
        ))
        .expect("fixtures.json parses");
        let rows = doc["plugin_signatures"]
            .as_array()
            .expect("plugin_signatures");
        assert!(!rows.is_empty());
        for row in rows {
            let key = row["public_key_b64"].as_str().expect("key");
            let sig = row["signature_b64"].as_str().expect("sig");
            let mut wasm = base64::engine::general_purpose::STANDARD
                .decode(row["wasm_b64"].as_str().expect("wasm"))
                .expect("wasm base64");
            assert!(verify_ed25519(key, &wasm, sig));
            wasm.push(0);
            assert!(!verify_ed25519(key, &wasm, sig));
        }
    }

    #[test]
    fn test_signature_gate_not_required_allows_missing_sig() {
        // Back-compat: opt-out mode permits unsigned plugins.
        assert!(signature_gate(false, None, false, false).is_ok());
        assert!(signature_gate(false, Some("key"), false, false).is_ok());
    }

    #[test]
    fn test_signature_gate_required_no_trusted_key_fails_closed() {
        let err = signature_gate(true, None, true, true).unwrap_err();
        assert!(matches!(err, AppError::Validation(_)));
    }

    #[test]
    fn test_signature_gate_required_missing_sig_rejected() {
        let err = signature_gate(true, Some("key"), false, false).unwrap_err();
        assert!(matches!(err, AppError::Validation(_)));
    }

    #[test]
    fn test_signature_gate_required_invalid_sig_rejected() {
        let err = signature_gate(true, Some("key"), true, false).unwrap_err();
        assert!(matches!(err, AppError::Validation(_)));
    }

    #[test]
    fn test_signature_gate_required_valid_sig_ok() {
        assert!(signature_gate(true, Some("key"), true, true).is_ok());
    }

    // -----------------------------------------------------------------------
    // Core format handler registry sync (#3157)
    //
    // `format_handlers` was seeded once by migration 014 with 13 handlers and
    // never extended, so `GET /api/v1/formats` under-reported the running
    // backend by ~24 handlers (including `pub`) and those handlers had no row
    // to enable/disable. `sync_core_format_handlers` projects the compiled-in
    // registry into the table at startup.
    // -----------------------------------------------------------------------

    /// Connect to the test database when `DATABASE_URL` is set; otherwise
    /// return `None` so the test skips cleanly. A connect failure under
    /// `AK_TESTS_REQUIRE_DB` panics rather than fiction-greening (#2924).
    async fn try_pool() -> Option<PgPool> {
        crate::testing::try_pool_with(3).await
    }

    /// Build a service bound to `pool`. The plugin registry is real but no
    /// WASM plugin is loaded, which is exactly the shape a fresh install has.
    fn format_sync_service(pool: PgPool) -> WasmPluginService {
        let registry = Arc::new(PluginRegistry::new().expect("plugin registry"));
        WasmPluginService::new(
            pool,
            registry,
            std::env::temp_dir().join("ak-3157-plugins"),
            false,
            None,
        )
    }

    /// Format keys present in the listing.
    async fn listed_keys(svc: &WasmPluginService) -> std::collections::HashSet<String> {
        svc.list_format_handlers(None, None)
            .await
            .expect("list format handlers")
            .into_iter()
            .map(|h| h.format_key)
            .collect()
    }

    /// Restore the pre-fix state for `keys`: delete the core rows so the table
    /// holds only what migration 014 seeded.
    async fn delete_core_rows(pool: &PgPool, keys: &[&str]) {
        for key in keys {
            sqlx::query(
                "DELETE FROM format_handlers WHERE format_key = $1 AND handler_type = 'core'",
            )
            .bind(key)
            .execute(pool)
            .await
            .expect("delete core format handler row");
        }
    }

    #[tokio::test]
    async fn test_repository_format_all_matches_the_database_enum() {
        let Some(pool) = try_pool().await else {
            return;
        };

        // Independent oracle: the `repository_format` labels are created by
        // the migrations, a source maintained separately from the Rust enum.
        // If a format is added to one and not the other, this fails — which is
        // the drift that produced #3157 in the first place.
        let db_labels: Vec<String> = sqlx::query_scalar(
            "SELECT e.enumlabel::text FROM pg_enum e \
             JOIN pg_type t ON t.oid = e.enumtypid \
             WHERE t.typname = 'repository_format'",
        )
        .fetch_all(&pool)
        .await
        .expect("read repository_format enum labels");

        let db: std::collections::HashSet<String> = db_labels.into_iter().collect();
        let rust: std::collections::HashSet<String> = RepositoryFormat::ALL
            .iter()
            .map(|f| f.as_key().to_string())
            .collect();

        assert!(!db.is_empty(), "repository_format enum has no labels");
        let missing_in_rust: Vec<_> = db.difference(&rust).collect();
        let missing_in_db: Vec<_> = rust.difference(&db).collect();
        assert!(
            missing_in_rust.is_empty(),
            "repository_format labels absent from RepositoryFormat::ALL: {:?}",
            missing_in_rust
        );
        assert!(
            missing_in_db.is_empty(),
            "RepositoryFormat::ALL entries with no repository_format label: {:?}",
            missing_in_db
        );
    }

    #[tokio::test]
    async fn test_sync_core_format_handlers_lists_formats_the_014_seed_missed() {
        let _guard = crate::api::handlers::test_db_helpers::format_registry_serial_lock().await;
        let Some(pool) = try_pool().await else {
            return;
        };
        let svc = format_sync_service(pool.clone());

        // Arrange: the pre-fix state — only what migration 014 seeded.
        let after_seed = ["pub", "composer", "swift", "protobuf", "incus", "terraform"];
        delete_core_rows(&pool, &after_seed).await;

        let before = listed_keys(&svc).await;
        // Positive control in the same fixture: the listing itself works, so
        // the absence below is a real gap and not an empty/failing endpoint.
        assert!(
            before.contains("maven"),
            "listing is broken: even the seeded 'maven' handler is missing"
        );
        for key in after_seed {
            assert!(
                !before.contains(key),
                "fixture did not reproduce the bug: '{}' is already listed",
                key
            );
        }

        // Act.
        svc.sync_core_format_handlers()
            .await
            .expect("sync core format handlers");

        // Assert: every compiled-in handler is now listed.
        let after = listed_keys(&svc).await;
        for key in after_seed {
            assert!(
                after.contains(key),
                "'{}' is compiled in but still missing from GET /api/v1/formats",
                key
            );
        }
        // The originally seeded handlers survive the sync.
        for key in ["maven", "npm", "oci", "generic"] {
            assert!(after.contains(key), "sync dropped seeded handler '{}'", key);
        }
        assert!(
            after.len() >= crate::formats::core_format_handlers().len(),
            "listing ({}) is smaller than the compiled-in registry ({})",
            after.len(),
            crate::formats::core_format_handlers().len()
        );
    }

    #[tokio::test]
    async fn test_sync_core_format_handlers_preserves_operator_disable() {
        let _guard = crate::api::handlers::test_db_helpers::format_registry_serial_lock().await;
        let Some(pool) = try_pool().await else {
            return;
        };
        let svc = format_sync_service(pool.clone());

        svc.sync_core_format_handlers().await.expect("initial sync");

        // A format added after the 014 seed had no row, so it could not be
        // disabled at all. It must be togglable now...
        let disabled = svc
            .disable_format_handler("cran")
            .await
            .expect("disable a handler that the 014 seed never created");
        assert!(!disabled.is_enabled);

        // ...and the choice must survive the next restart's sync.
        svc.sync_core_format_handlers()
            .await
            .expect("re-sync after disable");
        let after = svc
            .get_format_handler("cran")
            .await
            .expect("handler still present");
        assert!(
            !after.is_enabled,
            "sync re-enabled a handler the operator had disabled"
        );

        // Restore.
        svc.enable_format_handler("cran")
            .await
            .expect("re-enable handler");
    }

    #[tokio::test]
    async fn test_sync_core_format_handlers_leaves_wasm_owned_rows_alone() {
        let _guard = crate::api::handlers::test_db_helpers::format_registry_serial_lock().await;
        let Some(pool) = try_pool().await else {
            return;
        };
        let svc = format_sync_service(pool.clone());

        // A WASM plugin that claimed a key must keep its own metadata: the
        // sync only owns rows it created.
        delete_core_rows(&pool, &["hex"]).await;
        sqlx::query(
            "INSERT INTO format_handlers (format_key, handler_type, display_name, description, extensions, is_enabled, priority) \
             VALUES ('hex', 'wasm', 'Plugin Hex', 'installed by a plugin', ARRAY[]::TEXT[], true, 10) \
             ON CONFLICT (format_key) DO NOTHING",
        )
        .execute(&pool)
        .await
        .expect("seed wasm-owned row");

        svc.sync_core_format_handlers()
            .await
            .expect("sync core format handlers");

        let row = svc.get_format_handler("hex").await.expect("hex row");
        assert_eq!(
            row.display_name, "Plugin Hex",
            "sync overwrote a WASM-owned format handler row"
        );
        assert_eq!(row.handler_type, FormatHandlerType::Wasm);

        // Restore the core row for the rest of the suite.
        sqlx::query("DELETE FROM format_handlers WHERE format_key = 'hex'")
            .execute(&pool)
            .await
            .expect("drop test row");
        svc.sync_core_format_handlers()
            .await
            .expect("restore core rows");
    }

    // -----------------------------------------------------------------------
    // Reload re-fetches the stored git source through the SSRF guard (#4757)
    //
    // `install_from_git` validated the URL, but `reload_plugin` re-cloned the
    // stored `source_url` through `fetch_from_git` with no validation, so a
    // source at (or later resolving to) a private address was cloned from.
    // -----------------------------------------------------------------------

    /// Insert a WASM git plugin row whose stored source is `source_url`.
    async fn insert_git_plugin(pool: &PgPool, name: &str, source_url: &str) -> Uuid {
        let id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO plugins (id, name, version, display_name, status, plugin_type, \
             source_type, source_url) \
             VALUES ($1, $2, '1.0.0', $2, 'active', 'format_handler', 'wasm_git', $3)",
        )
        .bind(id)
        .bind(name)
        .bind(source_url)
        .execute(pool)
        .await
        .expect("insert git plugin row");
        id
    }

    #[tokio::test]
    async fn test_reload_refuses_private_git_source_without_cloning() {
        let Some(pool) = try_pool().await else {
            return;
        };
        let name = format!("ssrf-4757-{}", &Uuid::new_v4().simple().to_string()[..8]);
        let id = insert_git_plugin(&pool, &name, "http://10.10.10.10/x.git").await;
        let svc = format_sync_service(pool.clone());

        // The refusal must come from validation before any clone: a clone of
        // 10.10.10.10 would either hang on connect or fail as a git error, so
        // a bounded wait plus the Validation variant proves none was tried.
        let outcome =
            tokio::time::timeout(std::time::Duration::from_secs(5), svc.reload_plugin(id)).await;

        sqlx::query("DELETE FROM plugins WHERE id = $1")
            .bind(id)
            .execute(&pool)
            .await
            .expect("delete git plugin row");

        let err = outcome
            .expect("reload attempted a network clone instead of refusing up front")
            .expect_err("reload of a private git source must be refused");
        match &err {
            AppError::Validation(msg) => {
                assert!(msg.contains("Plugin git URL"), "unexpected message: {msg}");
                assert!(
                    msg.contains("AK_SSRF_ALLOW_PRIVATE_CIDRS"),
                    "refusal must name the setting that admits the host: {msg}"
                );
            }
            other => panic!("expected a validation refusal, got {other:?}"),
        }
    }

    #[test]
    fn test_git_source_validation_admits_public_https() {
        // The clone itself is skipped; only the guard every re-fetch passes
        // through is exercised. An IP literal keeps DNS out of the test.
        assert!(WasmPluginService::validate_git_source_url(
            "https://140.82.112.3/example/plugin.git"
        )
        .is_ok());
        assert!(matches!(
            WasmPluginService::validate_git_source_url("http://10.10.10.10/x.git"),
            Err(AppError::Validation(_))
        ));
        assert!(matches!(
            WasmPluginService::validate_git_source_url("file:///etc/passwd"),
            Err(AppError::Validation(_))
        ));
    }

    // -----------------------------------------------------------------------
    // Clones connect only to addresses the SSRF policy admits
    // (GHSA-p28r-8m4q-w9pg)
    //
    // `validate_git_source_url` resolves the host before a clone; the clone
    // must not resolve it again on its own and connect wherever it points by
    // then. A host that resolves to loopback at clone time stands in for one
    // whose address changed after the URL check.
    // -----------------------------------------------------------------------

    /// A service whose pool is never used (clone touches no table).
    fn clone_only_service() -> WasmPluginService {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://u:p@127.0.0.1:1/none")
            .expect("lazy pool");
        WasmPluginService::new(
            pool,
            Arc::new(PluginRegistry::new().expect("plugin registry")),
            std::env::temp_dir().join("ak-plugin-clone-tests"),
            false,
            None,
        )
    }

    #[tokio::test]
    async fn test_clone_does_not_connect_to_a_host_resolving_to_a_blocked_address() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind listener");
        let port = listener.local_addr().expect("local addr").port();
        let svc = clone_only_service();
        let target = tempfile::tempdir().expect("tempdir");
        let target_path = target.path().join("repo");

        let url = format!("http://localhost:{port}/plugin.git");
        let clone = tokio::spawn(async move { svc.clone_repository(&url, &target_path).await });

        let accepted =
            tokio::time::timeout(std::time::Duration::from_secs(3), listener.accept()).await;
        assert!(
            accepted.is_err(),
            "the clone connected to a loopback address the SSRF policy blocks"
        );
        let outcome = tokio::time::timeout(std::time::Duration::from_secs(10), clone)
            .await
            .expect("clone finished")
            .expect("clone task");
        let Err(err) = outcome else {
            panic!("a clone of a blocked address must fail");
        };
        assert!(
            matches!(err, AppError::Validation(ref msg) if msg.contains("Plugin git URL")),
            "the refusal reads like the URL check's: {err:?}"
        );
    }

    /// A one-commit repository and the pack an upload-pack server would send
    /// for it.
    fn single_commit_pack(files: &[(&str, &[u8])]) -> (git2::Oid, Vec<u8>) {
        let dir = tempfile::tempdir().expect("tempdir");
        let repo = git2::Repository::init_bare(dir.path()).expect("init");
        let mut tree = repo.treebuilder(None).expect("treebuilder");
        for (name, content) in files {
            let blob = repo.blob(content).expect("blob");
            tree.insert(name, blob, 0o100644).expect("insert");
        }
        let tree = repo
            .find_tree(tree.write().expect("tree"))
            .expect("find tree");
        let sig = git2::Signature::now("t", "t@example.com").expect("signature");
        let commit = repo
            .commit(None, &sig, &sig, "plugin", &tree, &[])
            .expect("commit");
        let mut builder = repo.packbuilder().expect("packbuilder");
        builder.insert_commit(commit).expect("insert commit");
        let mut buf = git2::Buf::new();
        builder.write_buf(&mut buf).expect("write pack");
        (commit, buf.to_vec())
    }

    /// A tag and a branch are checked out at their own commit, files included.
    #[tokio::test]
    async fn test_checkout_ref_checks_out_a_tag_and_a_branch() {
        let dir = tempfile::tempdir().expect("tempdir");
        let repo = git2::Repository::init(dir.path()).expect("init");
        let sig = git2::Signature::now("t", "t@example.com").expect("signature");
        let mut parent: Option<git2::Oid> = None;
        let mut commits = Vec::new();
        for content in ["tagged", "branch", "tip"] {
            let blob = repo.blob(content.as_bytes()).expect("blob");
            let mut tree = repo.treebuilder(None).expect("treebuilder");
            tree.insert("plugin.toml", blob, 0o100644).expect("insert");
            let tree = repo
                .find_tree(tree.write().expect("tree"))
                .expect("find tree");
            let parents: Vec<_> = parent
                .iter()
                .map(|id| repo.find_commit(*id).expect("parent"))
                .collect();
            let commit = repo
                .commit(
                    Some("HEAD"),
                    &sig,
                    &sig,
                    content,
                    &tree,
                    &parents.iter().collect::<Vec<_>>(),
                )
                .expect("commit");
            parent = Some(commit);
            commits.push(commit);
        }
        let tagged = repo.find_object(commits[0], None).expect("tagged");
        repo.tag("v1", &tagged, &sig, "v1", false).expect("tag");
        repo.reference("refs/remotes/origin/next", commits[1], false, "test")
            .expect("branch");

        // A clone has its default branch checked out.
        repo.checkout_head(Some(git2::build::CheckoutBuilder::new().force()))
            .expect("checkout the default branch");

        let svc = clone_only_service();
        for (name, commit, content) in [
            ("v1", commits[0], "tagged"),
            ("next", commits[1], "branch"),
            ("v1", commits[0], "tagged"),
        ] {
            svc.checkout_ref(&repo, name).expect("checkout");
            assert!(repo.head_detached().expect("detached"), "{name}");
            let head = repo.head().expect("head").target();
            assert_eq!(head, Some(commit), "{name}");
            let file = std::fs::read_to_string(dir.path().join("plugin.toml")).expect("file");
            assert_eq!(file, content, "{name}");
        }
        assert!(matches!(
            svc.checkout_ref(&repo, "no-such-ref"),
            Err(AppError::Validation(_))
        ));
    }

    fn pkt_line(payload: &str) -> String {
        format!("{:04x}{payload}", payload.len() + 4)
    }

    #[tokio::test]
    async fn test_clone_over_smart_http_through_the_guarded_client() {
        use wiremock::matchers::{method, path, query_param};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let (commit, pack) = single_commit_pack(&[("plugin.toml", b"name = \"x\"\n")]);
        let advertisement = format!(
            "{}0000{}{}0000",
            pkt_line("# service=git-upload-pack\n"),
            pkt_line(&format!("{commit} HEAD\0symref=HEAD:refs/heads/main\n")),
            pkt_line(&format!("{commit} refs/heads/main\n")),
        );
        let mut result = b"0008NAK\n".to_vec();
        result.extend_from_slice(&pack);

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/plugin.git/info/refs"))
            .and(query_param("service", "git-upload-pack"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header(
                        "content-type",
                        "application/x-git-upload-pack-advertisement",
                    )
                    .set_body_bytes(advertisement.into_bytes()),
            )
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/plugin.git/git-upload-pack"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/x-git-upload-pack-result")
                    .set_body_bytes(result),
            )
            .mount(&server)
            .await;

        let svc = clone_only_service();
        let target = tempfile::tempdir().expect("tempdir");
        let target_path = target.path().join("repo");
        // An IP literal is never re-resolved, so the loopback mock is
        // reachable; the URL check (not exercised here) is what refuses it.
        let url = format!("{}/plugin.git", server.uri());
        let repo = svc
            .clone_repository(&url, &target_path)
            .await
            .expect("clone over smart HTTP");

        assert_eq!(repo.head().expect("head").target(), Some(commit));
        assert_eq!(
            std::fs::read(target_path.join("plugin.toml")).expect("checked out"),
            b"name = \"x\"\n"
        );
        let requests = server.received_requests().await.expect("recorded");
        assert!(
            requests.iter().all(|r| r
                .headers
                .get("user-agent")
                .is_some_and(|v| v == "git/2.0 (artifact-keeper)")),
            "every git request went through the guarded client"
        );
    }

    /// A plugin git source that redirects to an address the SSRF policy
    /// refuses must be refused like the connect-time refusal: a bad
    /// request, not an opaque internal error (#4869).
    ///
    /// The redirect is aborted before the target is contacted — the point
    /// of the policy — so the clone fails either way. What matters is HOW
    /// it fails: the redirect refusal travels as a different phrase than
    /// the connect-time one ("redirect target rejected by SSRF policy" vs
    /// "blocked by SSRF policy"), and a mapping that recognized only the
    /// second one answered 500 where the caller is owed a 400.
    #[tokio::test]
    async fn test_clone_of_a_redirect_to_a_blocked_target_is_a_validation_refusal() {
        use wiremock::matchers::{method, path, query_param};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/plugin.git/info/refs"))
            .and(query_param("service", "git-upload-pack"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("location", "http://169.254.169.254/latest/meta-data"),
            )
            .mount(&server)
            .await;

        let svc = clone_only_service();
        let target = tempfile::tempdir().expect("tempdir");
        let target_path = target.path().join("repo");
        // The entry hop is an IP literal, so it is never re-resolved; only
        // the redirect target is refused.
        let url = format!("{}/plugin.git", server.uri());

        let outcome = svc.clone_repository(&url, &target_path).await;
        let Err(err) = outcome else {
            panic!("a clone of a refused redirect must fail");
        };

        assert!(
            matches!(err, AppError::Validation(ref msg) if msg.contains("Plugin git URL")),
            "the redirect refusal reads like the URL check's: {err:?}"
        );
    }
}
