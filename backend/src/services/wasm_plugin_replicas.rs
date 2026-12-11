//! WASM plugins across replicas (#6639).
//!
//! A plugin used to exist only on the replica that installed it: the module
//! was copied to that replica's `PLUGINS_DIR` and registered in that process,
//! while its `plugins` row was shared. Another replica loaded plugins only at
//! startup, found no file, and set the shared row to `error`, which then kept
//! every replica, including the installing one, from loading it on restart.
//!
//! This module makes the database the source of truth for the module too:
//!
//! - Install and reload store the module in `plugin_modules` (migration 459),
//!   keyed by plugin and checked by sha256 on every load. `PLUGINS_DIR` is
//!   only a local cache: a replica uses its file when the hash still matches
//!   and otherwise loads the stored copy and rewrites the file.
//! - A plugin installed before the module was stored is backfilled from the
//!   file of whichever replica still has it, at its next start, when the
//!   file is under that replica's `PLUGINS_DIR`, is a valid component and
//!   passes the install signature policy; a module already stored always
//!   wins over a file.
//! - Every install, enable, disable, reload and uninstall publishes
//!   [`PLUGIN_CHANGED_CHANNEL`]; each replica then reconciles its registry
//!   with the `plugins` table ([`WasmPluginService::reconcile_registry`]),
//!   and also on (re)connect and every [`RECONCILE_INTERVAL`], so a missed
//!   notification converges.
//! - A replica that cannot load a plugin logs it and counts
//!   `ak_plugin_load_failures_total`; it no longer changes the shared status,
//!   which describes what the operator asked for, not what one replica
//!   managed to load.

use std::sync::Arc;
use std::time::Duration;

use metrics::counter;
use sqlx::postgres::PgListener;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};
use uuid::Uuid;

use crate::error::{AppError, Result};
use crate::models::plugin::{Plugin, PluginSourceType, PluginStatus};
use crate::services::wasm_plugin_service::{module_sha256, WasmPluginService};

/// Notification channel a replica publishes on after it changed a plugin; the
/// payload is the plugin id. Versioned like the cache-invalidation channels.
pub const PLUGIN_CHANGED_CHANNEL: &str = "ak_plugin_changed_v1";

/// How often each replica reconciles even without a notification, bounding
/// how long a missed one keeps a replica out of step.
pub const RECONCILE_INTERVAL: Duration = Duration::from_secs(300);

/// Upper bound for the listener's reconnect backoff.
const MAX_RECONNECT_BACKOFF: Duration = Duration::from_secs(30);

/// What one [`WasmPluginService::reconcile_registry`] pass changed on this
/// replica.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ReconcileReport {
    /// Plugins newly activated, or re-activated from a replaced module.
    pub loaded: u32,
    /// Plugins removed from this replica's registry (disabled or uninstalled).
    pub unloaded: u32,
    /// Active plugins this replica could not load. Not written anywhere
    /// shared: logged and counted here only.
    pub failed: u32,
}

/// Store `wasm` as the module of `plugin_id`, replacing any earlier one. Takes
/// an executor so install and reload write it in the same transaction as the
/// `plugins` row it belongs to.
pub(crate) async fn upsert_module<'e, E: sqlx::PgExecutor<'e>>(
    executor: E,
    plugin_id: Uuid,
    wasm: &[u8],
) -> Result<()> {
    sqlx::query(
        "INSERT INTO plugin_modules (plugin_id, sha256, size_bytes, wasm) \
         VALUES ($1, $2, $3, $4) \
         ON CONFLICT (plugin_id) DO UPDATE SET sha256 = EXCLUDED.sha256, \
             size_bytes = EXCLUDED.size_bytes, wasm = EXCLUDED.wasm, updated_at = NOW()",
    )
    .bind(plugin_id)
    .bind(module_sha256(wasm))
    .bind(wasm.len() as i64)
    .bind(wasm)
    .execute(executor)
    .await
    .map_err(|e| AppError::Database(format!("Failed to store plugin module: {e}")))?;
    Ok(())
}

impl WasmPluginService {
    /// Store `wasm` as the module of `plugin_id`, replacing any earlier one
    /// (what a reload through another replica does).
    #[cfg(test)]
    pub(crate) async fn store_plugin_module(&self, plugin_id: Uuid, wasm: &[u8]) -> Result<()> {
        upsert_module(self.db(), plugin_id, wasm).await
    }

    /// The sha256 of the stored module of `plugin_id`, if one is stored.
    async fn stored_module_sha256(&self, plugin_id: Uuid) -> Result<Option<String>> {
        sqlx::query_scalar("SELECT sha256 FROM plugin_modules WHERE plugin_id = $1")
            .bind(plugin_id)
            .fetch_optional(self.db())
            .await
            .map_err(|e| AppError::Database(e.to_string()))
    }

    /// The module bytes of `plugin`: this replica's cached file when its hash
    /// matches the stored module, else the stored module (verified, and
    /// written back to the cache). A plugin with no stored module is not
    /// loaded: [`Self::backfill_plugin_modules`] is the only way a module
    /// found on disk becomes one.
    pub(crate) async fn load_plugin_module(&self, plugin: &Plugin) -> Result<Vec<u8>> {
        let Some(expected) = self.stored_module_sha256(plugin.id).await? else {
            return Err(AppError::Internal(format!(
                "Plugin {} has no stored module (installed before #6639 and not yet \
                 stored from the installing replica's file)",
                plugin.name
            )));
        };
        // This replica's cache: its own PLUGINS_DIR, whatever path the
        // installing replica recorded.
        let cache_path = self.wasm_path(&plugin.name);
        if let Ok(bytes) = tokio::fs::read(&cache_path).await {
            if module_sha256(&bytes) == expected {
                return Ok(bytes);
            }
        }
        let bytes: Vec<u8> =
            sqlx::query_scalar("SELECT wasm FROM plugin_modules WHERE plugin_id = $1")
                .bind(plugin.id)
                .fetch_one(self.db())
                .await
                .map_err(|e| AppError::Database(e.to_string()))?;
        if module_sha256(&bytes) != expected {
            return Err(AppError::Internal(format!(
                "Stored module of plugin {} does not match its sha256",
                plugin.name
            )));
        }
        if let Err(e) = write_cache_file(&cache_path, &bytes).await {
            // The cache only saves a database read at the next load.
            warn!(plugin = %plugin.name, error = %e, "Could not cache plugin module locally");
        }
        Ok(bytes)
    }

    /// Store the module of every plugin that has none yet from this
    /// replica's file (plugins installed before #6639). Returns how many this
    /// replica stored.
    ///
    /// A file on one replica must never decide what every replica runs over
    /// a module that is already stored, so the write is `DO NOTHING` on
    /// conflict and the stored sha is read back. Before storing, the file
    /// must lie under this replica's `PLUGINS_DIR` (after resolving links),
    /// be a valid component, and pass [`WasmPluginService::verify_legacy_module`]
    /// (the install signature policy).
    pub async fn backfill_plugin_modules(&self) -> Result<u64> {
        let missing: Vec<(Uuid, String, Option<String>)> = sqlx::query_as(
            "SELECT p.id, p.name, p.wasm_path FROM plugins p \
             WHERE p.source_type <> 'core' AND p.wasm_path IS NOT NULL \
               AND NOT EXISTS (SELECT 1 FROM plugin_modules m WHERE m.plugin_id = p.id)",
        )
        .fetch_all(self.db())
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;
        let mut stored = 0;
        for (id, name, recorded) in missing {
            let Some((path, bytes)) = self.legacy_module_file(&name, recorded.as_deref()).await
            else {
                continue;
            };
            if let Err(e) = self.registry().runtime().validate(&bytes) {
                warn!(plugin = %name, error = %e, "Local plugin file is not a valid component; not stored");
                continue;
            }
            if let Err(e) = self.verify_legacy_module(&path, &bytes).await {
                warn!(plugin = %name, error = %e, "Local plugin file fails the signature policy; not stored");
                continue;
            }
            sqlx::query(
                "INSERT INTO plugin_modules (plugin_id, sha256, size_bytes, wasm) \
                 VALUES ($1, $2, $3, $4) ON CONFLICT (plugin_id) DO NOTHING",
            )
            .bind(id)
            .bind(module_sha256(&bytes))
            .bind(bytes.len() as i64)
            .bind(&bytes)
            .execute(self.db())
            .await
            .map_err(|e| AppError::Database(format!("Failed to store plugin module: {e}")))?;
            if self.stored_module_sha256(id).await? == Some(module_sha256(&bytes)) {
                info!(plugin = %name, "Stored local plugin module for other replicas");
                stored += 1;
            }
        }
        Ok(stored)
    }

    /// The legacy module file of plugin `name` on this replica, read from
    /// its own cache path, else from the path recorded at install, and only
    /// when that file resolves to a path under this replica's `PLUGINS_DIR`.
    async fn legacy_module_file(
        &self,
        name: &str,
        recorded: Option<&str>,
    ) -> Option<(std::path::PathBuf, Vec<u8>)> {
        let root = tokio::fs::canonicalize(self.plugins_dir()).await.ok()?;
        let mut candidates = vec![self.wasm_path(name)];
        if let Some(recorded) = recorded {
            candidates.push(std::path::PathBuf::from(recorded));
        }
        for candidate in candidates {
            let Ok(real) = tokio::fs::canonicalize(&candidate).await else {
                continue;
            };
            if !real.starts_with(&root) {
                warn!(plugin = %name, path = %candidate.display(), "Plugin file outside PLUGINS_DIR; not stored");
                continue;
            }
            if let Ok(bytes) = tokio::fs::read(&real).await {
                return Some((candidate, bytes));
            }
        }
        None
    }

    /// Bring this replica's registry in line with the `plugins` table: load
    /// every active plugin that is missing or whose stored module changed,
    /// and unload every plugin that is no longer active. A plugin that fails
    /// to load is logged and counted, and its shared status is left alone.
    pub async fn reconcile_registry(&self) -> Result<ReconcileReport> {
        let plugins = self.list_wasm_plugins().await?;
        let mut report = ReconcileReport::default();
        let mut wanted = std::collections::HashSet::new();

        for plugin in &plugins {
            if plugin.status != PluginStatus::Active
                || plugin.source_type == PluginSourceType::Core
                || plugin.wasm_path.is_none()
            {
                continue;
            }
            wanted.insert(plugin.id);
            let registered = self.registry().get_by_id(plugin.id).await.is_some();
            let current = self.loaded_modules().lock().await.get(&plugin.id).cloned();
            let stored = self.stored_module_sha256(plugin.id).await.ok().flatten();
            if registered && current.is_some() && (stored.is_none() || current == stored) {
                continue;
            }
            match self.activate_plugin_at_startup(plugin).await {
                Ok(()) => {
                    info!(plugin = %plugin.name, version = %plugin.version, "Loaded plugin");
                    report.loaded += 1;
                }
                Err(e) => {
                    counter!("ak_plugin_load_failures_total", "plugin" => plugin.name.clone())
                        .increment(1);
                    warn!(
                        plugin = %plugin.name,
                        error = %e,
                        "Could not load plugin on this replica; its status is left unchanged"
                    );
                    report.failed += 1;
                }
            }
        }

        for active in self.registry().list_plugins().await {
            if !wanted.contains(&active.id) {
                let _ = self.registry().unregister(active.id).await;
                self.loaded_modules().lock().await.remove(&active.id);
                info!(plugin = %active.name, "Unloaded plugin that is no longer active");
                report.unloaded += 1;
            }
        }
        Ok(report)
    }

    /// Tell every replica that `plugin_id` changed. Best effort: a replica
    /// that misses it converges at its next periodic reconcile.
    pub(crate) async fn notify_plugins_changed(&self, plugin_id: Uuid) {
        if let Err(e) = sqlx::query("SELECT pg_notify($1, $2)")
            .bind(PLUGIN_CHANGED_CHANNEL)
            .bind(plugin_id.to_string())
            .execute(self.db())
            .await
        {
            warn!(error = %e, "Could not notify other replicas of a plugin change");
        }
    }
}

/// Write `bytes` to `path` through a temporary file and a rename, so a
/// concurrent reader never sees a partial module.
async fn write_cache_file(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        tokio::fs::create_dir_all(dir).await?;
    }
    let tmp = path.with_extension(format!("wasm.tmp-{}", Uuid::new_v4().simple()));
    tokio::fs::write(&tmp, bytes).await?;
    if let Err(e) = tokio::fs::rename(&tmp, path).await {
        let _ = tokio::fs::remove_file(&tmp).await;
        return Err(e);
    }
    Ok(())
}

/// Run one reconcile and log its outcome.
async fn reconcile_and_log(service: &WasmPluginService) {
    match service.reconcile_registry().await {
        Ok(r) if r.loaded + r.unloaded + r.failed > 0 => info!(
            loaded = r.loaded,
            unloaded = r.unloaded,
            failed = r.failed,
            "Plugin registry reconciled"
        ),
        Ok(_) => {}
        Err(e) => warn!(error = %e, "Plugin registry reconcile failed"),
    }
}

/// Keep this replica's plugin registry in step with the other replicas:
/// reconcile on (re)connect, on every [`PLUGIN_CHANGED_CHANNEL`] notification
/// and every [`RECONCILE_INTERVAL`], until `shutdown`.
///
/// The first `LISTEN` is established before this returns, so a change
/// committed afterwards is observed; if the database is unreachable the task
/// keeps retrying with backoff.
pub async fn start_plugin_sync_listener(
    service: Arc<WasmPluginService>,
    shutdown: CancellationToken,
) -> JoinHandle<()> {
    let initial = connect(&service).await;
    tokio::spawn(async move {
        let mut listener = initial;
        let mut backoff = Duration::from_secs(1);
        loop {
            let current = match listener.take() {
                Some(l) => l,
                None => {
                    tokio::select! {
                        _ = shutdown.cancelled() => return,
                        _ = tokio::time::sleep(backoff) => {}
                    }
                    backoff = (backoff * 2).min(MAX_RECONNECT_BACKOFF);
                    match connect(&service).await {
                        Some(l) => l,
                        None => continue,
                    }
                }
            };
            backoff = Duration::from_secs(1);
            if listen(&service, current, &shutdown).await {
                return;
            }
        }
    })
}

/// Connect and `LISTEN`, then reconcile: anything changed while this replica
/// was not listening was missed.
async fn connect(service: &WasmPluginService) -> Option<PgListener> {
    let mut listener = match PgListener::connect_with(service.db()).await {
        Ok(l) => l,
        Err(e) => {
            warn!(error = %e, "Plugin sync listener connect failed");
            return None;
        }
    };
    if let Err(e) = listener.listen(PLUGIN_CHANGED_CHANNEL).await {
        warn!(error = %e, "Plugin sync LISTEN failed");
        return None;
    }
    reconcile_and_log(service).await;
    Some(listener)
}

/// Reconcile on each notification and each quiet [`RECONCILE_INTERVAL`] until
/// the connection is lost (returns `false`) or `shutdown` (returns `true`).
async fn listen(
    service: &WasmPluginService,
    mut listener: PgListener,
    shutdown: &CancellationToken,
) -> bool {
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => return true,
            _ = tokio::time::sleep(RECONCILE_INTERVAL) => reconcile_and_log(service).await,
            received = listener.try_recv() => match received {
                // A notification, or sqlx reconnected under the hood (and
                // anything sent in the gap was missed): reconcile either way.
                Ok(_) => reconcile_and_log(service).await,
                Err(e) => {
                    warn!(error = %e, "Plugin sync listener lost; reconnecting");
                    return false;
                }
            },
        }
    }
}

#[cfg(ak_test_shard = "services-2")]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::services::plugin_registry::PluginRegistry;
    use sqlx::PgPool;
    use std::path::Path;

    /// The smallest valid WASM component (preamble only), optionally with a
    /// custom section so two modules differ while both stay valid.
    fn component(tag: &[u8]) -> Vec<u8> {
        let mut bytes = b"\0asm\x0d\x00\x01\x00".to_vec();
        if !tag.is_empty() {
            let mut section = vec![tag.len() as u8];
            section.extend_from_slice(tag);
            bytes.push(0x00);
            bytes.push(section.len() as u8);
            bytes.extend(section);
        }
        bytes
    }

    /// A plugin ZIP (plugin.toml + plugin.wasm) for `name` serving `name`.
    fn plugin_zip(name: &str, wasm: &[u8]) -> Vec<u8> {
        plugin_zip_signed(name, wasm, None)
    }

    /// The test publisher key: (base64 verifying key, signing key).
    fn publisher() -> (String, ed25519_dalek::SigningKey) {
        use base64::Engine;
        let key = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
        let public =
            base64::engine::general_purpose::STANDARD.encode(key.verifying_key().to_bytes());
        (public, key)
    }

    /// The detached signature `plugin.wasm.sig` carries: base64 Ed25519.
    fn sign(key: &ed25519_dalek::SigningKey, wasm: &[u8]) -> String {
        use base64::Engine;
        use ed25519_dalek::Signer;
        base64::engine::general_purpose::STANDARD.encode(key.sign(wasm).to_bytes())
    }

    /// [`plugin_zip`], with `plugin.wasm.sig` when `key` is given.
    fn plugin_zip_signed(
        name: &str,
        wasm: &[u8],
        key: Option<&ed25519_dalek::SigningKey>,
    ) -> Vec<u8> {
        use std::io::Write;
        let manifest = format!(
            "[plugin]\nname = \"{name}\"\nversion = \"1.0.0\"\n\n\
             [format]\nkey = \"{name}\"\ndisplay_name = \"Replica test\"\nextensions = [\".rt\"]\n"
        );
        let mut out = std::io::Cursor::new(Vec::new());
        let mut zip = zip::ZipWriter::new(&mut out);
        let opts = zip::write::SimpleFileOptions::default();
        zip.start_file("plugin.toml", opts).expect("manifest entry");
        zip.write_all(manifest.as_bytes()).expect("manifest");
        zip.start_file("plugin.wasm", opts).expect("module entry");
        zip.write_all(wasm).expect("module");
        if let Some(key) = key {
            zip.start_file("plugin.wasm.sig", opts)
                .expect("signature entry");
            zip.write_all(sign(key, wasm).as_bytes())
                .expect("signature");
        }
        zip.finish().expect("zip");
        out.into_inner()
    }

    /// One replica: its own registry and its own `PLUGINS_DIR`, sharing `pool`.
    fn replica(pool: &PgPool, dir: &Path) -> WasmPluginService {
        WasmPluginService::new(
            pool.clone(),
            Arc::new(PluginRegistry::new().expect("registry")),
            dir.to_path_buf(),
            false,
            None,
        )
    }

    /// A replica enforcing `PLUGINS_REQUIRE_SIGNED` with the test publisher.
    fn signed_replica(pool: &PgPool, dir: &Path) -> WasmPluginService {
        WasmPluginService::new(
            pool.clone(),
            Arc::new(PluginRegistry::new().expect("registry")),
            dir.to_path_buf(),
            true,
            Some(publisher().0),
        )
    }

    async fn stored_sha(pool: &PgPool, id: Uuid) -> Option<String> {
        sqlx::query_scalar("SELECT sha256 FROM plugin_modules WHERE plugin_id = $1")
            .bind(id)
            .fetch_optional(pool)
            .await
            .expect("stored sha")
    }

    async fn forget_module(pool: &PgPool, id: Uuid) {
        sqlx::query("DELETE FROM plugin_modules WHERE plugin_id = $1")
            .bind(id)
            .execute(pool)
            .await
            .expect("drop stored module");
    }

    fn unique_name() -> String {
        format!("rt-{}", &Uuid::new_v4().simple().to_string()[..12])
    }

    async fn status(pool: &PgPool, id: Uuid) -> String {
        sqlx::query_scalar("SELECT status::text FROM plugins WHERE id = $1")
            .bind(id)
            .fetch_one(pool)
            .await
            .expect("plugin status")
    }

    async fn registered(service: &WasmPluginService, id: Uuid) -> bool {
        service.registry().get_by_id(id).await.is_some()
    }

    /// #6639: a plugin installed through replica A loads on replica B, whose
    /// `PLUGINS_DIR` never saw the file, from the stored module; B caches it,
    /// and a second reconcile changes nothing.
    #[tokio::test]
    async fn plugin_installed_on_one_replica_loads_on_another() {
        let Some(pool) = crate::api::handlers::test_db_helpers::try_pool().await else {
            return;
        };
        let (dir_a, dir_b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let (a, b) = (replica(&pool, dir_a.path()), replica(&pool, dir_b.path()));
        let name = unique_name();
        let wasm = component(b"one");

        let installed = a
            .install_from_zip(&plugin_zip(&name, &wasm))
            .await
            .expect("install on A");
        let id = installed.plugin_id;
        assert!(registered(&a, id).await);
        assert!(!registered(&b, id).await, "B has not reconciled yet");

        b.reconcile_registry().await.expect("reconcile B");
        assert!(
            registered(&b, id).await,
            "B loads the plugin it never had a file for"
        );
        let cached = tokio::fs::read(b.wasm_path(&name))
            .await
            .expect("B cached the module");
        assert_eq!(cached, wasm);
        assert_eq!(
            b.loaded_modules().lock().await.get(&id),
            Some(&module_sha256(&wasm))
        );
        let before = b.registry().get_by_id(id).await.unwrap().internal_version;
        b.reconcile_registry().await.expect("reconcile B again");
        assert_eq!(
            b.registry().get_by_id(id).await.unwrap().internal_version,
            before,
            "an unchanged module is not reloaded"
        );

        a.uninstall_plugin(id, true).await.expect("uninstall");
    }

    /// A replica that cannot load a plugin (no stored module, no file, or a
    /// stored module that fails its hash) leaves the shared status alone, and
    /// a restarted replica with an empty `PLUGINS_DIR` loads it again.
    #[tokio::test]
    async fn a_replica_that_cannot_load_a_plugin_leaves_its_status_alone() {
        let Some(pool) = crate::api::handlers::test_db_helpers::try_pool().await else {
            return;
        };
        let dir_a = tempfile::tempdir().unwrap();
        let a = replica(&pool, dir_a.path());
        let name = unique_name();
        let id = a
            .install_from_zip(&plugin_zip(&name, &component(b"two")))
            .await
            .expect("install on A")
            .plugin_id;

        // A restarts with an empty PLUGINS_DIR (no persistent disk).
        tokio::fs::remove_file(a.wasm_path(&name))
            .await
            .expect("drop A's file");
        let restarted = replica(&pool, dir_a.path());
        restarted.reconcile_registry().await.expect("reconcile");
        assert!(
            registered(&restarted, id).await,
            "loaded from the stored module"
        );

        // The stored module no longer matches its hash: refused, not loaded.
        sqlx::query("UPDATE plugin_modules SET wasm = $2 WHERE plugin_id = $1")
            .bind(id)
            .bind(component(b"tampered"))
            .execute(&pool)
            .await
            .expect("tamper");
        tokio::fs::remove_file(a.wasm_path(&name))
            .await
            .expect("drop cache");
        let dir_c = tempfile::tempdir().unwrap();
        let c = replica(&pool, dir_c.path());
        let report = c.reconcile_registry().await.expect("reconcile C");
        assert!(report.failed >= 1, "{report:?}");
        assert!(
            !registered(&c, id).await,
            "a module failing its hash is not loaded"
        );
        assert_eq!(
            status(&pool, id).await,
            "active",
            "the shared status is unchanged"
        );

        // Neither a stored module nor a file: the same.
        sqlx::query("DELETE FROM plugin_modules WHERE plugin_id = $1")
            .bind(id)
            .execute(&pool)
            .await
            .expect("drop module");
        let dir_d = tempfile::tempdir().unwrap();
        let d = replica(&pool, dir_d.path());
        d.reconcile_registry().await.expect("reconcile D");
        assert!(!registered(&d, id).await);
        assert_eq!(status(&pool, id).await, "active");

        a.uninstall_plugin(id, true).await.expect("uninstall");
    }

    /// A plugin installed before modules were stored is stored from the file
    /// of the replica that has it, and then loads everywhere.
    #[tokio::test]
    async fn a_legacy_plugin_is_stored_from_the_replica_that_has_its_file() {
        let Some(pool) = crate::api::handlers::test_db_helpers::try_pool().await else {
            return;
        };
        let (dir_a, dir_b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let (a, b) = (replica(&pool, dir_a.path()), replica(&pool, dir_b.path()));
        let name = unique_name();
        let wasm = component(b"legacy");
        let id = a
            .install_from_zip(&plugin_zip(&name, &wasm))
            .await
            .expect("install on A")
            .plugin_id;
        sqlx::query("DELETE FROM plugin_modules WHERE plugin_id = $1")
            .bind(id)
            .execute(&pool)
            .await
            .expect("as before #6639");

        b.reconcile_registry().await.expect("reconcile B");
        assert!(!registered(&b, id).await, "nothing to load B from yet");
        assert!(a.backfill_plugin_modules().await.expect("backfill") >= 1);
        b.reconcile_registry().await.expect("reconcile B");
        assert!(registered(&b, id).await, "B loads the backfilled module");

        a.uninstall_plugin(id, true).await.expect("uninstall");
    }

    /// Disable, enable, a replaced module and uninstall made through A all
    /// reach B at its next reconcile; uninstall drops the stored module.
    #[tokio::test]
    async fn changes_made_through_one_replica_reach_the_other() {
        let Some(pool) = crate::api::handlers::test_db_helpers::try_pool().await else {
            return;
        };
        let (dir_a, dir_b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let (a, b) = (replica(&pool, dir_a.path()), replica(&pool, dir_b.path()));
        let name = unique_name();
        let id = a
            .install_from_zip(&plugin_zip(&name, &component(b"three")))
            .await
            .expect("install on A")
            .plugin_id;
        b.reconcile_registry().await.unwrap();
        assert!(registered(&b, id).await);

        a.disable_wasm_plugin(id).await.expect("disable");
        b.reconcile_registry().await.unwrap();
        assert!(
            !registered(&b, id).await,
            "disabled through A, unloaded on B"
        );

        a.enable_wasm_plugin(id).await.expect("enable");
        b.reconcile_registry().await.unwrap();
        assert!(registered(&b, id).await, "enabled through A, loaded on B");

        // A reload through A stores a new module: B swaps to it.
        let replaced = component(b"three-v2");
        a.store_plugin_module(id, &replaced)
            .await
            .expect("replace module");
        b.reconcile_registry().await.unwrap();
        assert_eq!(
            b.loaded_modules().lock().await.get(&id),
            Some(&module_sha256(&replaced))
        );

        a.uninstall_plugin(id, true).await.expect("uninstall");
        b.reconcile_registry().await.unwrap();
        assert!(
            !registered(&b, id).await,
            "uninstalled through A, unloaded on B"
        );
        let left: i64 =
            sqlx::query_scalar("SELECT count(*) FROM plugin_modules WHERE plugin_id = $1")
                .bind(id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(left, 0, "the stored module goes with the plugin");
    }

    /// The listener reconciles B as soon as A publishes a change.
    #[tokio::test]
    async fn the_sync_listener_follows_changes_made_on_another_replica() {
        let Some(pool) = crate::api::handlers::test_db_helpers::try_pool().await else {
            return;
        };
        let (dir_a, dir_b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let a = replica(&pool, dir_a.path());
        let b = Arc::new(replica(&pool, dir_b.path()));
        let stop = CancellationToken::new();
        // Returns once B is listening.
        let task = start_plugin_sync_listener(b.clone(), stop.clone()).await;
        let until = |want: bool, id: Uuid| {
            let b = b.clone();
            async move {
                tokio::time::timeout(Duration::from_secs(30), async {
                    while registered(&b, id).await != want {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                })
                .await
                .is_ok()
            }
        };
        let name = unique_name();

        let id = a
            .install_from_zip(&plugin_zip(&name, &component(b"four")))
            .await
            .expect("install on A")
            .plugin_id;
        assert!(until(true, id).await, "B loads the plugin installed on A");
        a.disable_wasm_plugin(id).await.expect("disable");
        assert!(until(false, id).await, "B unloads the plugin disabled on A");

        stop.cancel();
        let _ = task.await;
        a.uninstall_plugin(id, true).await.expect("uninstall");
    }

    /// With `PLUGINS_REQUIRE_SIGNED`, a plugin installed through A with its
    /// signature loads on B from the stored module, although B never had the
    /// `.sig` file.
    #[tokio::test]
    async fn a_signed_plugin_loads_on_a_replica_without_its_signature_file() {
        let Some(pool) = crate::api::handlers::test_db_helpers::try_pool().await else {
            return;
        };
        let (dir_a, dir_b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let (a, b) = (
            signed_replica(&pool, dir_a.path()),
            signed_replica(&pool, dir_b.path()),
        );
        let name = unique_name();
        let wasm = component(b"signed");
        let (_, key) = publisher();
        let id = a
            .install_from_zip(&plugin_zip_signed(&name, &wasm, Some(&key)))
            .await
            .expect("signed install on A")
            .plugin_id;

        b.reconcile_registry().await.expect("reconcile B");
        assert!(registered(&b, id).await, "B loads the signed plugin");
        assert!(
            !dir_b.path().join(format!("{name}.wasm.sig")).exists(),
            "B never had the signature file"
        );

        a.uninstall_plugin(id, true).await.expect("uninstall");
    }

    /// The legacy backfill admits only what an install would: under
    /// `PLUGINS_REQUIRE_SIGNED` an unsigned file is not stored, nor is a file
    /// outside `PLUGINS_DIR` or one that is not a component; the same unsigned
    /// file is stored by a replica that does not require signing.
    #[tokio::test]
    async fn the_legacy_backfill_admits_only_what_an_install_would() {
        let Some(pool) = crate::api::handlers::test_db_helpers::try_pool().await else {
            return;
        };
        let dir_a = tempfile::tempdir().unwrap();
        let a = replica(&pool, dir_a.path());
        let name = unique_name();
        let wasm = component(b"legacy-unsigned");
        let id = a
            .install_from_zip(&plugin_zip(&name, &wasm))
            .await
            .expect("unsigned install")
            .plugin_id;
        forget_module(&pool, id).await;

        // Unsigned, under a replica that requires signing: not stored.
        assert_eq!(
            signed_replica(&pool, dir_a.path())
                .backfill_plugin_modules()
                .await
                .expect("backfill"),
            0
        );
        assert_eq!(stored_sha(&pool, id).await, None);

        // A recorded path outside this replica's PLUGINS_DIR: not stored.
        let outside = tempfile::tempdir().unwrap();
        let elsewhere = outside.path().join(format!("{name}.wasm"));
        std::fs::write(&elsewhere, &wasm).unwrap();
        sqlx::query("UPDATE plugins SET wasm_path = $2 WHERE id = $1")
            .bind(id)
            .bind(elsewhere.to_string_lossy().to_string())
            .execute(&pool)
            .await
            .unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        replica(&pool, dir_b.path())
            .backfill_plugin_modules()
            .await
            .expect("backfill");
        assert_eq!(stored_sha(&pool, id).await, None, "outside PLUGINS_DIR");

        // Not a component: not stored.
        std::fs::write(dir_b.path().join(format!("{name}.wasm")), b"not wasm").unwrap();
        replica(&pool, dir_b.path())
            .backfill_plugin_modules()
            .await
            .expect("backfill");
        assert_eq!(stored_sha(&pool, id).await, None, "not a component");

        // The installing replica, not requiring signatures, stores it.
        assert!(a.backfill_plugin_modules().await.expect("backfill") >= 1);
        assert_eq!(stored_sha(&pool, id).await, Some(module_sha256(&wasm)));

        a.uninstall_plugin(id, true).await.expect("uninstall");
    }

    /// The replica that activated a module records its sha, so its own
    /// reconcile (on its own change notification) does not compile it again.
    #[tokio::test]
    async fn a_replica_that_activated_a_module_does_not_reload_it_on_reconcile() {
        let Some(pool) = crate::api::handlers::test_db_helpers::try_pool().await else {
            return;
        };
        let dir_a = tempfile::tempdir().unwrap();
        let a = replica(&pool, dir_a.path());
        let name = unique_name();
        let id = a
            .install_from_zip(&plugin_zip(&name, &component(b"five")))
            .await
            .expect("install")
            .plugin_id;
        let before = a.registry().get_by_id(id).await.unwrap().internal_version;
        let report = a.reconcile_registry().await.expect("reconcile");
        assert_eq!(
            a.registry().get_by_id(id).await.unwrap().internal_version,
            before,
            "the installing replica keeps the module it activated: {report:?}"
        );
        a.uninstall_plugin(id, true).await.expect("uninstall");
    }
}
