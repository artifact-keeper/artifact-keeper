//! Plugin registry for hot-swap storage of WASM plugins.
//!
//! Provides Arc<RwLock<HashMap>> based storage for active plugins,
//! enabling hot-reload without affecting in-flight requests.

use std::collections::HashMap;
use std::sync::Arc;

use tokio::sync::RwLock;
use tracing::{debug, info, warn};
use uuid::Uuid;

use crate::models::plugin::{PluginCapabilities, PluginResourceLimits};

use super::wasm_bindings::{
    FormatPlugin, WasmHttpRequest, WasmHttpResponse, WasmRepoContext, WitHttpRequest,
    WitMetadataV2, WitRepoContext,
};
use super::wasm_runtime::{
    execute_with_timeout, CompiledPlugin, PluginContext, WasmError, WasmIndexFile, WasmMetadata,
    WasmResult, WasmRuntime, WasmValidationError,
};

/// The most memory a wasm32 guest can address: 65536 pages of 64 KiB.
const WASM32_MAX_MEMORY_BYTES: u64 = 4 * 1024 * 1024 * 1024;

/// The input limit of a plugin with `limits`: its guest memory limit, in
/// bytes, and never more than a wasm32 guest can address. `memory_mb` comes
/// from the plugin's manifest (`requirements.max_memory_mb`), so the plugin
/// author sets it, unbounded. See [`PluginRegistry::input_limit_bytes`].
pub(crate) fn plugin_input_limit_bytes(limits: &PluginResourceLimits) -> u64 {
    (u64::from(limits.memory_mb) * 1024 * 1024).min(WASM32_MAX_MEMORY_BYTES)
}

/// What the artifact calls of a plugin (`validate`, `parse-metadata`) need
/// of an upload. See [`PluginRegistry::upload_input_needs`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PluginInputNeeds {
    /// The largest input a call can take ([`plugin_input_limit_bytes`]).
    pub limit_bytes: u64,
    /// The plugin validates artifacts: `validate` takes the whole upload,
    /// and its verdict decides whether the upload is stored.
    pub validates: bool,
    /// The plugin parses metadata: `parse-metadata` takes the whole upload,
    /// and a failure there only leaves the artifact without plugin metadata.
    pub parses: bool,
}

/// Active plugin in the registry.
///
/// Contains the compiled WASM component and metadata needed for execution.
/// Uses Arc for the compiled plugin to allow shared access during hot-reload.
pub struct ActivePlugin {
    /// Plugin database ID
    pub id: Uuid,
    /// Plugin name (unique identifier)
    pub name: String,
    /// Format key this plugin handles
    pub format_key: String,
    /// Plugin version string
    pub version: String,
    /// Internal version counter for hot-reload tracking
    pub internal_version: u64,
    /// Compiled WASM component (v1 world)
    pub compiled: Arc<CompiledPlugin>,
    /// Compiled WASM component for v2 world (handle-request support)
    pub compiled_v2: Option<Arc<CompiledPlugin>>,
    /// Plugin capabilities
    pub capabilities: PluginCapabilities,
    /// Resource limits for execution
    pub limits: PluginResourceLimits,
}

impl std::fmt::Debug for ActivePlugin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ActivePlugin")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("format_key", &self.format_key)
            .field("version", &self.version)
            .field("internal_version", &self.internal_version)
            .finish()
    }
}

/// Plugin registry for managing active WASM plugins.
///
/// Uses Arc<RwLock<HashMap>> for thread-safe hot-swap storage.
/// New versions are loaded into new Engines; old versions drain naturally.
pub struct PluginRegistry {
    /// Active plugins indexed by format key
    plugins_by_format: Arc<RwLock<HashMap<String, Arc<ActivePlugin>>>>,
    /// Active plugins indexed by plugin ID
    plugins_by_id: Arc<RwLock<HashMap<Uuid, Arc<ActivePlugin>>>>,
    /// Version counter for tracking hot-reload generations
    version_counter: Arc<RwLock<u64>>,
    /// WASM runtime for compilation
    runtime: Arc<WasmRuntime>,
}

impl PluginRegistry {
    /// Create a new plugin registry.
    pub fn new() -> WasmResult<Self> {
        let runtime = WasmRuntime::new()?;

        Ok(Self {
            plugins_by_format: Arc::new(RwLock::new(HashMap::new())),
            plugins_by_id: Arc::new(RwLock::new(HashMap::new())),
            version_counter: Arc::new(RwLock::new(0)),
            runtime: Arc::new(runtime),
        })
    }

    /// Create a plugin registry with a custom runtime.
    pub fn with_runtime(runtime: WasmRuntime) -> Self {
        Self {
            plugins_by_format: Arc::new(RwLock::new(HashMap::new())),
            plugins_by_id: Arc::new(RwLock::new(HashMap::new())),
            version_counter: Arc::new(RwLock::new(0)),
            runtime: Arc::new(runtime),
        }
    }

    /// Get the WASM runtime.
    pub fn runtime(&self) -> &WasmRuntime {
        &self.runtime
    }

    /// Get the next internal version number.
    async fn next_version(&self) -> u64 {
        let mut counter = self.version_counter.write().await;
        *counter += 1;
        *counter
    }

    /// Register a plugin from WASM bytes.
    ///
    /// Compiles the WASM component and adds it to the registry.
    /// If a plugin with the same format key exists, it's atomically replaced
    /// (hot-reload). In-flight requests using the old version will complete
    /// normally due to Arc reference counting.
    #[allow(clippy::too_many_arguments)]
    pub async fn register(
        &self,
        id: Uuid,
        name: String,
        format_key: String,
        version: String,
        wasm_bytes: &[u8],
        capabilities: PluginCapabilities,
        limits: PluginResourceLimits,
    ) -> WasmResult<()> {
        info!(
            "Registering plugin {} ({}) version {} for format {}",
            name, id, version, format_key
        );

        // Compile the WASM component (v1 world)
        let compiled = self.runtime.compile(wasm_bytes)?;
        let compiled = Arc::new(compiled);

        // Compile v2 world if plugin declares handle_request capability
        let compiled_v2 = if capabilities.handle_request {
            match self.runtime.compile(wasm_bytes) {
                Ok(c) => {
                    info!("Plugin {} compiled for v2 world (handle-request)", name);
                    Some(Arc::new(c))
                }
                Err(e) => {
                    warn!(
                        "Plugin {} declared handle_request but v2 compilation failed: {}",
                        name, e
                    );
                    None
                }
            }
        } else {
            None
        };

        // Get next internal version
        let internal_version = self.next_version().await;

        let plugin = Arc::new(ActivePlugin {
            id,
            name: name.clone(),
            format_key: format_key.clone(),
            version: version.clone(),
            internal_version,
            compiled,
            compiled_v2,
            capabilities,
            limits,
        });

        // Atomically update both indexes
        {
            let mut by_format = self.plugins_by_format.write().await;
            let mut by_id = self.plugins_by_id.write().await;

            // Check for existing plugin with same format key but different ID
            if let Some(existing) = by_format.get(&format_key) {
                if existing.id != id {
                    return Err(WasmError::ValidationFailed(format!(
                        "Format key '{}' is already registered by plugin '{}'",
                        format_key, existing.name
                    )));
                }
                info!(
                    "Hot-reloading plugin {} from v{} (internal {}) to v{} (internal {})",
                    name, existing.version, existing.internal_version, version, internal_version
                );
            }

            // A plugin serves one key: drop one it was registered under before.
            by_format.retain(|key, active| active.id != id || *key == format_key);
            by_format.insert(format_key, plugin.clone());
            by_id.insert(id, plugin);
        }

        info!(
            "Plugin {} registered successfully (internal version {})",
            name, internal_version
        );

        Ok(())
    }

    /// Unregister a plugin by ID.
    ///
    /// Removes the plugin from the registry. In-flight requests using the
    /// plugin will complete normally due to Arc reference counting.
    pub async fn unregister(&self, id: Uuid) -> WasmResult<()> {
        let mut by_format = self.plugins_by_format.write().await;
        let mut by_id = self.plugins_by_id.write().await;

        let plugin = by_id.remove(&id);
        if let Some(plugin) = plugin {
            // Only this plugin's entries: a key is not proof of ownership.
            by_format.retain(|_, active| active.id != id);
            info!("Unregistered plugin {} ({})", plugin.name, id);
            Ok(())
        } else {
            warn!("Attempted to unregister unknown plugin {}", id);
            Err(WasmError::ValidationFailed(format!(
                "Plugin {} not found in registry",
                id
            )))
        }
    }

    /// Get a plugin by format key.
    ///
    /// Returns an Arc reference to the plugin, which keeps it alive
    /// even if it's hot-reloaded during request processing.
    pub async fn get_by_format(&self, format_key: &str) -> Option<Arc<ActivePlugin>> {
        let by_format = self.plugins_by_format.read().await;
        by_format.get(format_key).cloned()
    }

    /// Get a plugin by ID.
    pub async fn get_by_id(&self, id: Uuid) -> Option<Arc<ActivePlugin>> {
        let by_id = self.plugins_by_id.read().await;
        by_id.get(&id).cloned()
    }

    /// The largest input, in bytes, a call into the plugin registered for
    /// `format_key` can take, or `None` when no plugin is registered for it.
    ///
    /// A plugin receives its input by value: the host lowers it into the
    /// guest's linear memory, which is capped at the plugin's `memory_mb`. A
    /// larger input can never be lowered, so a caller refuses it before
    /// reading it instead of allocating it on the host first
    /// (GHSA-qv9j-ffjx-mj3j).
    pub async fn input_limit_bytes(&self, format_key: &str) -> Option<u64> {
        self.get_by_format(format_key)
            .await
            .map(|plugin| plugin_input_limit_bytes(&plugin.limits))
    }

    /// The input limit of the plugin registered for `format_key` and which
    /// of its artifact calls take the upload, or `None` when no plugin is
    /// registered for it. A call that is not made lowers nothing, so an
    /// upload larger than the limit is refused only when the plugin
    /// validates it.
    pub async fn upload_input_needs(&self, format_key: &str) -> Option<PluginInputNeeds> {
        self.get_by_format(format_key)
            .await
            .map(|plugin| PluginInputNeeds {
                limit_bytes: plugin_input_limit_bytes(&plugin.limits),
                validates: plugin.capabilities.validate_artifact,
                parses: plugin.capabilities.parse_metadata,
            })
    }

    /// Check if a format key is registered.
    pub async fn has_format(&self, format_key: &str) -> bool {
        let by_format = self.plugins_by_format.read().await;
        by_format.contains_key(format_key)
    }

    /// List all registered format keys.
    pub async fn list_formats(&self) -> Vec<String> {
        let by_format = self.plugins_by_format.read().await;
        by_format.keys().cloned().collect()
    }

    /// List all registered plugins.
    pub async fn list_plugins(&self) -> Vec<PluginInfo> {
        let by_id = self.plugins_by_id.read().await;
        by_id
            .values()
            .map(|p| PluginInfo {
                id: p.id,
                name: p.name.clone(),
                format_key: p.format_key.clone(),
                version: p.version.clone(),
                internal_version: p.internal_version,
            })
            .collect()
    }

    /// Get the number of registered plugins.
    pub async fn plugin_count(&self) -> usize {
        let by_id = self.plugins_by_id.read().await;
        by_id.len()
    }

    /// Clear all plugins from the registry.
    ///
    /// Used for testing or shutdown.
    pub async fn clear(&self) {
        let mut by_format = self.plugins_by_format.write().await;
        let mut by_id = self.plugins_by_id.write().await;

        by_format.clear();
        by_id.clear();

        info!("Plugin registry cleared");
    }

    /// Resolve a plugin by format key, returning an error if not registered.
    async fn resolve_plugin(&self, format_key: &str) -> WasmResult<Arc<ActivePlugin>> {
        self.get_by_format(format_key).await.ok_or_else(|| {
            WasmError::ValidationFailed(format!("No plugin registered for format '{}'", format_key))
        })
    }

    /// Create a store and instantiate a v1 FormatPlugin for the given plugin.
    async fn instantiate_v1(
        &self,
        plugin: &ActivePlugin,
    ) -> WasmResult<(wasmtime::Store<PluginContext>, FormatPlugin)> {
        let mut store = self.runtime.create_yielding_store(
            &plugin.compiled,
            &plugin.id.to_string(),
            &plugin.format_key,
            &plugin.limits,
        )?;

        let instance = FormatPlugin::instantiate_async(
            &mut store,
            plugin.compiled.component(),
            plugin.compiled.linker(),
        )
        .await
        .map_err(|e| WasmError::InstantiationFailed(e.to_string()))?;

        Ok((store, instance))
    }

    /// Execute parse_metadata on a plugin.
    ///
    /// Looks up the plugin by format key and executes the parse_metadata
    /// function with timeout protection.
    pub async fn execute_parse_metadata(
        &self,
        format_key: &str,
        path: &str,
        data: &[u8],
    ) -> WasmResult<WasmMetadata> {
        let plugin = self.resolve_plugin(format_key).await?;

        if !plugin.capabilities.parse_metadata {
            return Err(WasmError::ValidationFailed(format!(
                "Plugin '{}' does not support parse_metadata",
                plugin.name
            )));
        }

        debug!(
            "Executing parse_metadata on plugin {} for path {}",
            plugin.name, path
        );

        let result = execute_with_timeout(plugin.limits.timeout_secs, async {
            let (mut store, instance) = self.instantiate_v1(&plugin).await?;
            let handler = instance.artifact_keeper_format_handler();
            let result = handler.call_parse_metadata(&mut store, path, data).await;
            result.map_err(WasmError::from_call)
        })
        .await?;

        match result {
            Ok(metadata) => Ok(WasmMetadata::from(metadata)),
            Err(msg) => Err(WasmError::PluginError(msg)),
        }
    }

    /// Execute validate on a plugin.
    ///
    /// Looks up the plugin by format key and executes the validate function
    /// with timeout protection.
    pub async fn execute_validate(
        &self,
        format_key: &str,
        path: &str,
        data: &[u8],
    ) -> WasmResult<Result<(), WasmValidationError>> {
        let plugin = self.resolve_plugin(format_key).await?;

        if !plugin.capabilities.validate_artifact {
            return Ok(Ok(()));
        }

        debug!(
            "Executing validate on plugin {} for path {}",
            plugin.name, path
        );

        let result = execute_with_timeout(plugin.limits.timeout_secs, async {
            let (mut store, instance) = self.instantiate_v1(&plugin).await?;
            let handler = instance.artifact_keeper_format_handler();
            let result = handler.call_validate(&mut store, path, data).await;
            result.map_err(WasmError::from_call)
        })
        .await?;

        match result {
            Ok(()) => Ok(Ok(())),
            Err(msg) => Ok(Err(WasmValidationError {
                message: msg,
                field: None,
            })),
        }
    }

    /// Execute generate_index on a plugin.
    ///
    /// Looks up the plugin by format key and executes the generate_index function
    /// with timeout protection.
    pub async fn execute_generate_index(
        &self,
        format_key: &str,
        artifacts: &[WasmMetadata],
    ) -> WasmResult<Option<Vec<WasmIndexFile>>> {
        let plugin = self.resolve_plugin(format_key).await?;

        if !plugin.capabilities.generate_index {
            return Ok(None);
        }

        debug!(
            "Executing generate_index on plugin {} with {} artifacts",
            plugin.name,
            artifacts.len()
        );

        let wit_artifacts: Vec<super::wasm_bindings::WitMetadata> =
            artifacts.iter().map(Into::into).collect();

        let result = execute_with_timeout(plugin.limits.timeout_secs, async {
            let (mut store, instance) = self.instantiate_v1(&plugin).await?;
            let handler = instance.artifact_keeper_format_handler();
            let result = handler
                .call_generate_index(&mut store, &wit_artifacts)
                .await;
            result.map_err(WasmError::from_call)
        })
        .await?;

        match result {
            Ok(Some(files)) => Ok(Some(super::wasm_bindings::index_files_from_wit(files))),
            Ok(None) => Ok(None),
            Err(msg) => Err(WasmError::PluginError(msg)),
        }
    }

    /// Check if a plugin supports handle_request (v2 protocol serving).
    pub async fn has_handle_request(&self, format_key: &str) -> bool {
        self.get_by_format(format_key)
            .await
            .map(|p| p.capabilities.handle_request && p.compiled_v2.is_some())
            .unwrap_or(false)
    }

    /// Execute handle_request on a v2 plugin.
    ///
    /// Routes an HTTP request to the plugin for native protocol serving
    /// (e.g., PEP 503 for pip, repodata for dnf).
    pub async fn execute_handle_request(
        &self,
        format_key: &str,
        request: WasmHttpRequest,
        context: &WasmRepoContext,
        artifacts: &[WasmMetadata],
    ) -> WasmResult<WasmHttpResponse> {
        let plugin = self.get_by_format(format_key).await.ok_or_else(|| {
            WasmError::ValidationFailed(format!("No plugin registered for format '{}'", format_key))
        })?;

        let compiled_v2 = plugin.compiled_v2.as_ref().ok_or_else(|| {
            WasmError::ValidationFailed(format!(
                "Plugin '{}' does not support handle_request",
                plugin.name
            ))
        })?;

        debug!(
            "Executing handle_request on plugin {} for {} {}",
            plugin.name, request.method, request.path
        );

        let mut store = self.runtime.create_yielding_store(
            compiled_v2,
            &plugin.id.to_string(),
            &plugin.format_key,
            &plugin.limits,
        )?;

        // By value: the body moves into the WIT request, no host copy.
        let wit_request: WitHttpRequest = request.into();
        let wit_context: WitRepoContext = context.into();
        let wit_artifacts: Vec<WitMetadataV2> = artifacts.iter().map(Into::into).collect();

        let result = execute_with_timeout(plugin.limits.timeout_secs, async {
            let instance = super::wasm_bindings::v2::FormatPluginV2::instantiate_async(
                &mut store,
                compiled_v2.component(),
                compiled_v2.linker(),
            )
            .await
            .map_err(|e| WasmError::InstantiationFailed(e.to_string()))?;

            let req_handler = instance.artifact_keeper_format_request_handler();
            let result = req_handler
                .call_handle_request(&mut store, &wit_request, &wit_context, &wit_artifacts)
                .await;
            result.map_err(WasmError::from_call)
        })
        .await?;

        match result {
            Ok(response) => Ok(WasmHttpResponse::from(response)),
            Err(msg) => Err(WasmError::PluginError(msg)),
        }
    }
}

impl Default for PluginRegistry {
    fn default() -> Self {
        Self::new().expect("Failed to create default PluginRegistry")
    }
}

/// Summary information about a registered plugin.
#[derive(Debug, Clone)]
pub struct PluginInfo {
    pub id: Uuid,
    pub name: String,
    pub format_key: String,
    pub version: String,
    pub internal_version: u64,
}

#[cfg(ak_test_shard = "services-1")]
#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_registry_creation() {
        let registry = PluginRegistry::new();
        assert!(registry.is_ok());
    }

    #[tokio::test]
    async fn test_registry_empty() {
        let registry = PluginRegistry::new().unwrap();
        assert_eq!(registry.plugin_count().await, 0);
        assert!(registry.list_formats().await.is_empty());
        assert!(registry.list_plugins().await.is_empty());
    }

    #[tokio::test]
    async fn test_has_format() {
        let registry = PluginRegistry::new().unwrap();
        assert!(!registry.has_format("test-format").await);
    }

    #[tokio::test]
    async fn test_get_nonexistent_plugin() {
        let registry = PluginRegistry::new().unwrap();
        assert!(registry.get_by_format("nonexistent").await.is_none());
        assert!(registry.get_by_id(Uuid::new_v4()).await.is_none());
    }

    #[tokio::test]
    async fn test_unregister_nonexistent() {
        let registry = PluginRegistry::new().unwrap();
        let result = registry.unregister(Uuid::new_v4()).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_clear_registry() {
        let registry = PluginRegistry::new().unwrap();
        registry.clear().await;
        assert_eq!(registry.plugin_count().await, 0);
    }

    #[tokio::test]
    async fn test_execute_parse_metadata_no_plugin() {
        let registry = PluginRegistry::new().unwrap();
        let result = registry
            .execute_parse_metadata("nonexistent", "/test.jar", b"test")
            .await;
        assert!(matches!(result, Err(WasmError::ValidationFailed(_))));
    }

    #[tokio::test]
    async fn input_limit_is_the_guest_memory_limit() {
        let limits = |memory_mb| PluginResourceLimits {
            memory_mb,
            ..PluginResourceLimits::default()
        };
        assert_eq!(plugin_input_limit_bytes(&limits(64)), 64 * 1024 * 1024);
        assert_eq!(plugin_input_limit_bytes(&limits(1)), 1024 * 1024);
        assert_eq!(plugin_input_limit_bytes(&limits(4096)), 4 << 30);
        assert_eq!(
            plugin_input_limit_bytes(&limits(4097)),
            4 << 30,
            "clamped to what a wasm32 guest can address"
        );
        assert_eq!(
            plugin_input_limit_bytes(&limits(u32::MAX)),
            4 << 30,
            "no overflow at the largest memory limit"
        );
        let registry = PluginRegistry::new().unwrap();
        assert_eq!(registry.input_limit_bytes("nonexistent").await, None);
        assert_eq!(registry.upload_input_needs("nonexistent").await, None);
    }

    #[tokio::test]
    async fn test_execute_validate_no_plugin() {
        let registry = PluginRegistry::new().unwrap();
        let result = registry
            .execute_validate("nonexistent", "/test.jar", b"test")
            .await;
        assert!(matches!(result, Err(WasmError::ValidationFailed(_))));
    }

    #[tokio::test]
    async fn test_execute_generate_index_no_plugin() {
        let registry = PluginRegistry::new().unwrap();
        let result = registry.execute_generate_index("nonexistent", &[]).await;
        assert!(matches!(result, Err(WasmError::ValidationFailed(_))));
    }

    #[tokio::test]
    async fn test_version_counter_increments() {
        let registry = PluginRegistry::new().unwrap();
        let v1 = registry.next_version().await;
        let v2 = registry.next_version().await;
        let v3 = registry.next_version().await;
        assert_eq!(v1, 1);
        assert_eq!(v2, 2);
        assert_eq!(v3, 3);
    }

    #[tokio::test]
    async fn test_has_handle_request_no_plugin() {
        let registry = PluginRegistry::new().unwrap();
        assert!(!registry.has_handle_request("nonexistent").await);
    }

    #[tokio::test]
    async fn test_execute_handle_request_no_plugin() {
        let registry = PluginRegistry::new().unwrap();
        let request = WasmHttpRequest {
            method: "GET".to_string(),
            path: "/simple/".to_string(),
            query: String::new(),
            headers: vec![],
            body: vec![],
        };
        let context = WasmRepoContext {
            repo_key: "test-repo".to_string(),
            base_url: "http://localhost/ext/pypi/test-repo".to_string(),
            download_base_url: "http://localhost/api/v1/repositories/test-repo/download"
                .to_string(),
        };
        let result = registry
            .execute_handle_request("nonexistent", request, &context, &[])
            .await;
        assert!(matches!(result, Err(WasmError::ValidationFailed(_))));
    }

    #[tokio::test]
    async fn test_resolve_plugin_not_found() {
        let registry = PluginRegistry::new().unwrap();
        let result = registry.resolve_plugin("missing-format").await;
        assert!(result.is_err());
        if let Err(WasmError::ValidationFailed(msg)) = result {
            assert!(msg.contains("missing-format"));
        }
    }

    #[test]
    fn test_plugin_info_debug_clone() {
        let info = PluginInfo {
            id: Uuid::nil(),
            name: "test".to_string(),
            format_key: "fmt".to_string(),
            version: "0.1.0".to_string(),
            internal_version: 42,
        };
        let cloned = info.clone();
        assert_eq!(cloned.name, "test");
        assert_eq!(cloned.format_key, "fmt");
        assert_eq!(cloned.version, "0.1.0");
        assert_eq!(cloned.internal_version, 42);
        let debug = format!("{:?}", info);
        assert!(debug.contains("PluginInfo"));
        assert!(debug.contains("test"));
    }

    #[test]
    fn test_registry_default() {
        // Default should succeed (creates a WasmRuntime internally)
        let registry = PluginRegistry::default();
        // Verify it's empty
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            assert_eq!(registry.plugin_count().await, 0);
        });
    }

    #[test]
    fn test_registry_runtime_accessor() {
        let registry = PluginRegistry::new().unwrap();
        let _runtime = registry.runtime();
    }

    #[tokio::test]
    async fn test_register_invalid_wasm_bytes() {
        let registry = PluginRegistry::new().unwrap();
        let result = registry
            .register(
                Uuid::new_v4(),
                "bad-plugin".to_string(),
                "bad-format".to_string(),
                "1.0.0".to_string(),
                b"not valid wasm bytes",
                PluginCapabilities::default(),
                PluginResourceLimits::default(),
            )
            .await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_register_empty_wasm_bytes() {
        let registry = PluginRegistry::new().unwrap();
        let result = registry
            .register(
                Uuid::new_v4(),
                "empty-plugin".to_string(),
                "empty-format".to_string(),
                "1.0.0".to_string(),
                b"",
                PluginCapabilities::default(),
                PluginResourceLimits::default(),
            )
            .await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_with_runtime_constructor() {
        let runtime = WasmRuntime::new().unwrap();
        let registry = PluginRegistry::with_runtime(runtime);
        assert_eq!(registry.plugin_count().await, 0);
        assert!(registry.list_formats().await.is_empty());
        assert!(!registry.has_format("test").await);
    }

    #[tokio::test]
    async fn test_unregister_error_message_contains_id() {
        let registry = PluginRegistry::new().unwrap();
        let id = Uuid::new_v4();
        let result = registry.unregister(id).await;
        match result {
            Err(WasmError::ValidationFailed(msg)) => {
                assert!(msg.contains(&id.to_string()));
                assert!(msg.contains("not found"));
            }
            other => panic!("Expected ValidationFailed, got: {:?}", other),
        }
    }

    #[tokio::test]
    async fn test_list_plugins_empty() {
        let registry = PluginRegistry::new().unwrap();
        let plugins = registry.list_plugins().await;
        assert!(plugins.is_empty());
    }

    #[tokio::test]
    async fn test_list_formats_empty() {
        let registry = PluginRegistry::new().unwrap();
        let formats = registry.list_formats().await;
        assert!(formats.is_empty());
    }

    #[tokio::test]
    async fn test_get_by_id_nonexistent() {
        let registry = PluginRegistry::new().unwrap();
        let id = Uuid::nil();
        assert!(registry.get_by_id(id).await.is_none());
    }

    #[tokio::test]
    async fn test_clear_then_count() {
        let registry = PluginRegistry::new().unwrap();
        registry.clear().await;
        assert_eq!(registry.plugin_count().await, 0);
        assert!(registry.list_formats().await.is_empty());
        assert!(registry.list_plugins().await.is_empty());
    }

    #[tokio::test]
    async fn test_resolve_plugin_error_message_content() {
        let registry = PluginRegistry::new().unwrap();
        let result = registry.resolve_plugin("custom-rpm").await;
        match result {
            Err(WasmError::ValidationFailed(msg)) => {
                assert!(msg.contains("custom-rpm"));
                assert!(msg.contains("No plugin registered"));
            }
            other => panic!("Expected ValidationFailed, got: {:?}", other),
        }
    }

    #[tokio::test]
    async fn test_execute_parse_metadata_error_message() {
        let registry = PluginRegistry::new().unwrap();
        let result = registry
            .execute_parse_metadata("custom-deb", "/test.deb", b"fake")
            .await;
        match result {
            Err(WasmError::ValidationFailed(msg)) => {
                assert!(msg.contains("custom-deb"));
            }
            other => panic!("Expected ValidationFailed, got: {:?}", other),
        }
    }

    #[tokio::test]
    async fn test_execute_validate_error_message() {
        let registry = PluginRegistry::new().unwrap();
        let result = registry
            .execute_validate("custom-npm", "/package.tgz", b"fake")
            .await;
        match result {
            Err(WasmError::ValidationFailed(msg)) => {
                assert!(msg.contains("custom-npm"));
            }
            other => panic!("Expected ValidationFailed, got: {:?}", other),
        }
    }

    #[tokio::test]
    async fn test_execute_generate_index_error_message() {
        let registry = PluginRegistry::new().unwrap();
        let result = registry.execute_generate_index("custom-cargo", &[]).await;
        match result {
            Err(WasmError::ValidationFailed(msg)) => {
                assert!(msg.contains("custom-cargo"));
            }
            other => panic!("Expected ValidationFailed, got: {:?}", other),
        }
    }

    #[tokio::test]
    async fn test_execute_handle_request_no_plugin_error_message() {
        let registry = PluginRegistry::new().unwrap();
        let request = WasmHttpRequest {
            method: "GET".to_string(),
            path: "/".to_string(),
            query: String::new(),
            headers: vec![],
            body: vec![],
        };
        let context = WasmRepoContext {
            repo_key: "r".to_string(),
            base_url: "http://localhost".to_string(),
            download_base_url: "http://localhost/dl".to_string(),
        };
        let result = registry
            .execute_handle_request("no-such-format", request, &context, &[])
            .await;
        match result {
            Err(WasmError::ValidationFailed(msg)) => {
                assert!(msg.contains("no-such-format"));
            }
            other => panic!("Expected ValidationFailed, got: {:?}", other),
        }
    }

    #[tokio::test]
    async fn test_has_handle_request_without_v2() {
        // A plugin with handle_request capability but no compiled_v2 should return false
        let registry = PluginRegistry::new().unwrap();
        // No plugins registered, so has_handle_request returns false
        assert!(!registry.has_handle_request("any-format").await);
    }

    #[tokio::test]
    async fn test_version_counter_starts_at_zero() {
        let registry = PluginRegistry::new().unwrap();
        // First call should return 1 (increments from 0)
        let v = registry.next_version().await;
        assert_eq!(v, 1);
    }

    #[tokio::test]
    async fn test_register_invalid_wasm_with_handle_request() {
        let registry = PluginRegistry::new().unwrap();
        let caps = PluginCapabilities {
            handle_request: true,
            ..Default::default()
        };
        let result = registry
            .register(
                Uuid::new_v4(),
                "v2-plugin".to_string(),
                "v2-format".to_string(),
                "1.0.0".to_string(),
                b"invalid wasm",
                caps,
                PluginResourceLimits::default(),
            )
            .await;
        // Should fail at v1 compilation before even attempting v2
        assert!(result.is_err());
    }

    /// Minimal valid WASM component (WAT text format).
    /// This compiles but cannot be instantiated (no exports).
    const MINIMAL_COMPONENT: &[u8] = b"(component)";

    #[tokio::test]
    async fn test_register_and_lookup_minimal_component() {
        let registry = PluginRegistry::new().unwrap();
        let id = Uuid::new_v4();
        let result = registry
            .register(
                id,
                "test-plugin".to_string(),
                "test-format".to_string(),
                "1.0.0".to_string(),
                MINIMAL_COMPONENT,
                PluginCapabilities::default(),
                PluginResourceLimits::default(),
            )
            .await;
        assert!(result.is_ok(), "register failed: {:?}", result.err());

        // Verify plugin is findable by format key
        let plugin = registry.get_by_format("test-format").await;
        assert!(plugin.is_some());
        let plugin = plugin.unwrap();
        assert_eq!(plugin.name, "test-plugin");
        assert_eq!(plugin.format_key, "test-format");
        assert_eq!(plugin.version, "1.0.0");
        assert_eq!(plugin.id, id);
        assert_eq!(plugin.internal_version, 1);
        assert!(plugin.compiled_v2.is_none()); // no handle_request

        // Verify plugin is findable by ID
        assert!(registry.get_by_id(id).await.is_some());

        // Verify counts and lists
        assert_eq!(registry.plugin_count().await, 1);
        assert!(registry.has_format("test-format").await);
        assert!(!registry.has_format("other-format").await);

        let formats = registry.list_formats().await;
        assert_eq!(formats.len(), 1);
        assert!(formats.contains(&"test-format".to_string()));

        let plugins = registry.list_plugins().await;
        assert_eq!(plugins.len(), 1);
        assert_eq!(plugins[0].name, "test-plugin");
    }

    #[tokio::test]
    async fn upload_input_needs_follow_the_capabilities() {
        let registry = PluginRegistry::new().unwrap();
        registry
            .register(
                Uuid::new_v4(),
                "needs-plugin".to_string(),
                "needs-format".to_string(),
                "1.0.0".to_string(),
                MINIMAL_COMPONENT,
                PluginCapabilities {
                    parse_metadata: true,
                    generate_index: false,
                    validate_artifact: false,
                    handle_request: false,
                },
                PluginResourceLimits {
                    memory_mb: 32,
                    ..PluginResourceLimits::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(
            registry.upload_input_needs("needs-format").await,
            Some(PluginInputNeeds {
                limit_bytes: 32 * 1024 * 1024,
                validates: false,
                parses: true,
            })
        );
    }

    #[tokio::test]
    async fn test_register_with_handle_request_compiles_v2() {
        let registry = PluginRegistry::new().unwrap();
        let caps = PluginCapabilities {
            handle_request: true,
            ..Default::default()
        };
        let result = registry
            .register(
                Uuid::new_v4(),
                "v2-plugin".to_string(),
                "v2-format".to_string(),
                "2.0.0".to_string(),
                MINIMAL_COMPONENT,
                caps,
                PluginResourceLimits::default(),
            )
            .await;
        assert!(result.is_ok(), "register failed: {:?}", result.err());

        let plugin = registry.get_by_format("v2-format").await.unwrap();
        assert!(plugin.compiled_v2.is_some());
        assert!(plugin.capabilities.handle_request);
    }

    #[tokio::test]
    async fn test_unregister_existing_plugin() {
        let registry = PluginRegistry::new().unwrap();
        let id = Uuid::new_v4();
        registry
            .register(
                id,
                "removable".to_string(),
                "removable-fmt".to_string(),
                "1.0.0".to_string(),
                MINIMAL_COMPONENT,
                PluginCapabilities::default(),
                PluginResourceLimits::default(),
            )
            .await
            .unwrap();
        assert_eq!(registry.plugin_count().await, 1);

        let result = registry.unregister(id).await;
        assert!(result.is_ok());
        assert_eq!(registry.plugin_count().await, 0);
        assert!(registry.get_by_format("removable-fmt").await.is_none());
        assert!(registry.get_by_id(id).await.is_none());
    }

    #[tokio::test]
    async fn test_hot_reload_same_id() {
        let registry = PluginRegistry::new().unwrap();
        let id = Uuid::new_v4();

        // Register v1
        registry
            .register(
                id,
                "hot-plugin".to_string(),
                "hot-fmt".to_string(),
                "1.0.0".to_string(),
                MINIMAL_COMPONENT,
                PluginCapabilities::default(),
                PluginResourceLimits::default(),
            )
            .await
            .unwrap();
        let v1 = registry.get_by_format("hot-fmt").await.unwrap();
        assert_eq!(v1.version, "1.0.0");
        assert_eq!(v1.internal_version, 1);

        // Hot-reload with same ID, new version
        registry
            .register(
                id,
                "hot-plugin".to_string(),
                "hot-fmt".to_string(),
                "2.0.0".to_string(),
                MINIMAL_COMPONENT,
                PluginCapabilities::default(),
                PluginResourceLimits::default(),
            )
            .await
            .unwrap();
        let v2 = registry.get_by_format("hot-fmt").await.unwrap();
        assert_eq!(v2.version, "2.0.0");
        assert_eq!(v2.internal_version, 2);

        // Still only one plugin
        assert_eq!(registry.plugin_count().await, 1);
    }

    #[tokio::test]
    async fn test_register_different_id_same_format_key_rejected() {
        let registry = PluginRegistry::new().unwrap();
        let id1 = Uuid::new_v4();
        let id2 = Uuid::new_v4();

        registry
            .register(
                id1,
                "plugin-a".to_string(),
                "shared-fmt".to_string(),
                "1.0.0".to_string(),
                MINIMAL_COMPONENT,
                PluginCapabilities::default(),
                PluginResourceLimits::default(),
            )
            .await
            .unwrap();

        // Different ID, same format_key should be rejected
        let result = registry
            .register(
                id2,
                "plugin-b".to_string(),
                "shared-fmt".to_string(),
                "1.0.0".to_string(),
                MINIMAL_COMPONENT,
                PluginCapabilities::default(),
                PluginResourceLimits::default(),
            )
            .await;
        assert!(matches!(result, Err(WasmError::ValidationFailed(_))));
    }

    #[tokio::test]
    async fn test_has_handle_request_with_v2_plugin() {
        let registry = PluginRegistry::new().unwrap();
        let caps = PluginCapabilities {
            handle_request: true,
            ..Default::default()
        };
        registry
            .register(
                Uuid::new_v4(),
                "protocol-plugin".to_string(),
                "proto-fmt".to_string(),
                "1.0.0".to_string(),
                MINIMAL_COMPONENT,
                caps,
                PluginResourceLimits::default(),
            )
            .await
            .unwrap();

        assert!(registry.has_handle_request("proto-fmt").await);
        assert!(!registry.has_handle_request("other-fmt").await);
    }

    #[tokio::test]
    async fn test_active_plugin_debug_format() {
        let registry = PluginRegistry::new().unwrap();
        let id = Uuid::new_v4();
        registry
            .register(
                id,
                "debug-test".to_string(),
                "debug-fmt".to_string(),
                "0.1.0".to_string(),
                MINIMAL_COMPONENT,
                PluginCapabilities::default(),
                PluginResourceLimits::default(),
            )
            .await
            .unwrap();

        let plugin = registry.get_by_format("debug-fmt").await.unwrap();
        let debug_str = format!("{:?}", plugin);
        assert!(debug_str.contains("ActivePlugin"));
        assert!(debug_str.contains("debug-test"));
        assert!(debug_str.contains("debug-fmt"));
        assert!(debug_str.contains("0.1.0"));
    }

    /// Registering a plugin again under another format key drops the old key,
    /// and unregistering it leaves none. Control: another plugin keeps its key.
    #[tokio::test]
    async fn test_a_plugin_is_reachable_only_under_its_current_format_key() {
        let registry = PluginRegistry::new().unwrap();
        let (id, other) = (Uuid::new_v4(), Uuid::new_v4());
        for (id, key) in [(other, "other-fmt"), (id, "old-fmt"), (id, "new-fmt")] {
            registry
                .register(
                    id,
                    format!("plugin-{id}"),
                    key.to_string(),
                    "1.0.0".to_string(),
                    MINIMAL_COMPONENT,
                    PluginCapabilities::default(),
                    PluginResourceLimits::default(),
                )
                .await
                .unwrap();
        }
        assert!(!registry.has_format("old-fmt").await);
        assert!(registry.has_format("new-fmt").await);

        registry.unregister(id).await.unwrap();
        assert_eq!(registry.list_formats().await, ["other-fmt"]);
    }

    /// A registry with `component` registered under `slow-fmt`, allowed one
    /// second and the fuel that goes with it.
    async fn registry_with_one_second_plugin(component: &str) -> PluginRegistry {
        let registry = PluginRegistry::new().unwrap();
        registry
            .register(
                Uuid::new_v4(),
                "slow-test".to_string(),
                "slow-fmt".to_string(),
                "1.0.0".to_string(),
                component.as_bytes(),
                PluginCapabilities::default(),
                PluginResourceLimits {
                    memory_mb: 16,
                    timeout_secs: 1,
                    fuel: 100_000_000,
                },
            )
            .await
            .unwrap();
        registry
    }

    /// A plugin that waits in a host call uses no fuel, so only the deadline
    /// ends it. Control: the same plugin with a short wait accepts.
    #[tokio::test]
    async fn test_a_waiting_plugin_is_stopped_at_its_timeout() {
        use crate::services::wasm_runtime::test_component;
        let short = registry_with_one_second_plugin(&test_component::waiting(1_000_000)).await;
        let accepted = short.execute_validate("slow-fmt", "a.bin", b"x").await;
        assert!(matches!(accepted, Ok(Ok(()))), "control: {accepted:?}");

        let long = registry_with_one_second_plugin(&test_component::waiting(10_000_000_000)).await;
        let stopped = long.execute_validate("slow-fmt", "a.bin", b"x").await;
        assert!(matches!(stopped, Err(WasmError::Timeout(1))), "{stopped:?}");
    }

    /// A plugin that spends its time in short synchronous host calls uses
    /// next to no fuel, and is stopped at its timeout as well. The call runs on
    /// a thread of its own: where it does not yield, no timeout of this test's
    /// runtime could end it either, and the test would hang instead of fail.
    #[test]
    fn test_a_plugin_looping_on_host_calls_is_stopped_at_its_timeout() {
        use crate::services::wasm_runtime::test_component;
        let (done, result) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let stopped = runtime.block_on(async {
                // 6 GiB of random bytes in all: far more than the timeout allows.
                let component = test_component::drawing_random(100_000, 64 * 1024);
                let registry = registry_with_one_second_plugin(&component).await;
                registry.execute_validate("slow-fmt", "a.bin", b"x").await
            });
            let _ = done.send(stopped);
        });
        let stopped = result
            .recv_timeout(std::time::Duration::from_secs(20))
            .expect("the call must end soon after its timeout of one second");
        assert!(matches!(stopped, Err(WasmError::Timeout(1))), "{stopped:?}");
    }

    /// One host call cannot be made to run long: more random bytes than the
    /// limit are refused. Control: the limit itself is allowed.
    #[tokio::test]
    async fn test_a_plugin_cannot_draw_many_random_bytes_in_one_call() {
        use crate::services::wasm_runtime::test_component;
        for (bytes, allowed) in [(64 * 1024, true), (64 * 1024 + 1, false)] {
            let component = test_component::drawing_random(1, bytes);
            let registry = registry_with_one_second_plugin(&component).await;
            let result = registry.execute_validate("slow-fmt", "a.bin", b"x").await;
            assert_eq!(matches!(result, Ok(Ok(()))), allowed, "{bytes}: {result:?}");
        }
    }

    /// A plugin that only computes lets other tasks of its thread run. This
    /// test has a single thread, so the other task gets a turn before the call
    /// ends only if the call yields. The guest never returns and has fuel for
    /// far longer than one epoch tick; fuel or the timeout ends it.
    #[tokio::test]
    async fn test_a_computing_plugin_does_not_hold_its_thread() {
        use crate::services::wasm_runtime::test_component;
        use std::sync::atomic::{AtomicBool, Ordering};
        let registry = PluginRegistry::new().unwrap();
        registry
            .register(
                Uuid::new_v4(),
                "slow-test".to_string(),
                "slow-fmt".to_string(),
                "1.0.0".to_string(),
                test_component::spinning().as_bytes(),
                PluginCapabilities::default(),
                PluginResourceLimits {
                    memory_mb: 16,
                    timeout_secs: 1,
                    fuel: 2_000_000_000,
                },
            )
            .await
            .unwrap();
        let ran = Arc::new(AtomicBool::new(false));
        let other = tokio::spawn({
            let ran = ran.clone();
            async move { ran.store(true, Ordering::SeqCst) }
        });
        let result = registry.execute_validate("slow-fmt", "a.bin", b"x").await;
        let ran_during_the_call = ran.load(Ordering::SeqCst);
        other.await.unwrap();

        assert!(
            matches!(
                result,
                Err(WasmError::FuelExhausted | WasmError::Timeout(1))
            ),
            "control: {result:?}"
        );
        assert!(ran_during_the_call, "the call must yield while it computes");
    }

    #[tokio::test]
    async fn test_clear_removes_registered_plugins() {
        let registry = PluginRegistry::new().unwrap();
        registry
            .register(
                Uuid::new_v4(),
                "clear-test".to_string(),
                "clear-fmt".to_string(),
                "1.0.0".to_string(),
                MINIMAL_COMPONENT,
                PluginCapabilities::default(),
                PluginResourceLimits::default(),
            )
            .await
            .unwrap();
        assert_eq!(registry.plugin_count().await, 1);

        registry.clear().await;
        assert_eq!(registry.plugin_count().await, 0);
        assert!(registry.get_by_format("clear-fmt").await.is_none());
        assert!(registry.list_formats().await.is_empty());
    }
}
