//! Artifact Keeper - Main Entry Point

// Optimised builds compute the layout of every nested async fn, and the
// longest proxy call chains nest deeper than the default limit of 128
// ("queries overflow the depth limit"). Debug and test builds do not reach it.
#![recursion_limit = "256"]

// ---------------------------------------------------------------------------
// Global allocator selection (non-Windows only)
// ---------------------------------------------------------------------------
// - `--features jemalloc`   -> use jemalloc
// - `--features mimalloc`   -> use mimalloc
// - `--features profiling`  -> use jemalloc with heap profiling enabled
//   (profiling implies jemalloc)
//
// If both jemalloc and mimalloc features are enabled, jemalloc wins.
// On Windows these features are unavailable; the system allocator is used.

#[cfg(all(feature = "jemalloc", not(target_os = "windows")))]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[cfg(all(feature = "mimalloc", not(feature = "jemalloc")))]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use axum::http::{header, HeaderName, Method};
use axum::Router;
use tower_http::cors::{AllowOrigin, CorsLayer};

use rand::RngExt;

// Gallery clients identify themselves and, when telemetry is enabled, carry a
// per-machine/session identifier. CORS_ORIGINS remains the authority for which
// browser origins may call the API.
const X_MARKET_CLIENT_ID: HeaderName = HeaderName::from_static("x-market-client-id");
const X_MARKET_USER_ID: HeaderName = HeaderName::from_static("x-market-user-id");
const VSCODE_SESSION_ID: HeaderName = HeaderName::from_static("vscode-sessionid");
const X_MARKET_SEARCH_ACTIVITY_ID: HeaderName =
    HeaderName::from_static("x-market-search-activity-id");

use artifact_keeper_backend::{
    api,
    config::Config,
    db,
    error::Result,
    grpc::{
        generated::{
            cve_history_service_server::CveHistoryServiceServer,
            sbom_service_server::SbomServiceServer,
            security_policy_service_server::SecurityPolicyServiceServer,
        },
        sbom_server::{CveHistoryGrpcServer, SbomGrpcServer, SecurityPolicyGrpcServer},
    },
    services::{
        auth_service::AuthService,
        cache_invalidation,
        dependency_track_service::DependencyTrackService,
        metrics_service,
        opensearch_service::OpenSearchService,
        password_policy::{validate_password, PasswordPolicyConfig},
        plugin_registry::PluginRegistry,
        proxy_service::ProxyService,
        scan_config_service::ScanConfigService,
        scan_result_service::ScanResultService,
        scanner_service::{AdvisoryClient, ScannerService},
        scheduler_service,
        smtp_service::SmtpService,
        storage_service::StorageService,
        wasm_plugin_service::WasmPluginService,
    },
};
use tokio_util::sync::CancellationToken;
use tonic::transport::Server as TonicServer;

#[cfg(windows)]
mod windows_service;

/// Wait for a shutdown signal (Ctrl+C or SIGTERM).
///
/// Returns once either signal is received. This allows Kubernetes to send
/// SIGTERM during pod termination while also supporting local Ctrl+C.
async fn shutdown_signal() {
    use tokio::signal;

    let ctrl_c = async {
        signal::ctrl_c()
            .await
            .expect("failed to install Ctrl+C handler");
    };

    #[cfg(unix)]
    let terminate = async {
        signal::unix::signal(signal::unix::SignalKind::terminate())
            .expect("failed to install SIGTERM handler")
            .recv()
            .await;
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => { tracing::info!("received Ctrl+C, starting graceful shutdown"); },
        _ = terminate => { tracing::info!("received SIGTERM, starting graceful shutdown"); },
    }
}

/// Load environment variables from `AK_ENV_FILE`, or `.env` in the working
/// directory. Variables already in the process environment win.
fn load_env_file() {
    if let Ok(env_file) = std::env::var("AK_ENV_FILE") {
        dotenvy::from_path(&env_file).ok();
    } else {
        dotenvy::dotenv().ok();
    }
}

/// [`load_env_file`], then install the TLS crypto provider the environment
/// selects (#6731). Split out so the order is testable: a rollback set only in
/// the env file must reach the install.
fn load_env_and_install_tls_provider(
) -> Result<&'static artifact_keeper_backend::tls_provider::TlsSelection> {
    load_env_file();
    artifact_keeper_backend::tls_provider::install_process_provider()
        .map_err(|e| artifact_keeper_backend::AppError::Config(format!("TLS crypto provider: {e}")))
}

/// Core server logic extracted so it can be called from both the normal entrypoint
/// and the Windows Service entrypoint with an externally-managed shutdown token.
pub async fn run_server(shutdown_token: Option<CancellationToken>) -> Result<()> {
    // Load `.env` / AK_ENV_FILE, then install the process-wide rustls
    // CryptoProvider, before any TLS operation (#6731). The order matters:
    // the AK_TLS_PROVIDER / AK_TLS_PQ rollbacks set in an env file (the
    // Windows service's config\.env included) must be visible to the install.
    // Logged once tracing is up, below.
    let tls_selection = load_env_and_install_tls_provider()?;

    // Resolve the stop token early so background workers spawned during
    // startup share one cancellation source. If the caller did not pass one
    // (console mode) we create our own and bind it to the OS signal listener.
    //
    // #5921: shutdown is two-phase. `runtime_shutdown_token` is cancelled
    // the moment a stop is requested: readiness fails and the workers that
    // claim background work stop claiming. `serve_token` is cancelled only
    // after the SHUTDOWN_DRAIN_SECS drain (see `services::shutdown_drain`):
    // it closes the listeners and stops the services requests still feed
    // during the drain (download events, the webhook producer, cache
    // invalidation, score refresh).
    let signal_driven = shutdown_token.is_none();
    let runtime_shutdown_token = match shutdown_token {
        Some(token) => token,
        None => {
            let token = CancellationToken::new();
            let signal_token = token.clone();
            tokio::spawn(async move {
                shutdown_signal().await;
                signal_token.cancel();
            });
            token
        }
    };
    let serve_token = CancellationToken::new();

    // Initialize tracing (with optional OpenTelemetry OTLP export).
    // Read OTel config directly from env since Config::from_env() might fail
    // and we want tracing available to log those errors.
    let otel_endpoint = std::env::var("OTEL_EXPORTER_OTLP_ENDPOINT").ok();
    let otel_service_name =
        std::env::var("OTEL_SERVICE_NAME").unwrap_or_else(|_| "artifact-keeper".into());
    let _otel_guard = artifact_keeper_backend::telemetry::init_tracing(
        otel_endpoint.as_deref(),
        &otel_service_name,
    );

    artifact_keeper_backend::tls_provider::log_selection(tls_selection);

    // Resolve LOG_PROBE_REQUESTS now so a typo warns at startup rather than on
    // the first probe request.
    artifact_keeper_backend::api::middleware::tracing::init_probe_request_logging();

    // Initialize the structured audit-event stream (#2413) from AUDIT_STREAM,
    // following the same pre-Config env-read pattern as telemetry. Default
    // `off`; `stdout` opts in to NDJSON audit records on stdout.
    let _audit_stream_guard =
        artifact_keeper_backend::services::audit_export::init_audit_stream_from_env();
    tracing::info!(
        audit_stream = _audit_stream_guard.mode().name(),
        "audit event stream configured"
    );

    // #5921: the drain between a stop request and closing the listeners,
    // read once the env file is loaded.
    tokio::spawn(
        artifact_keeper_backend::services::shutdown_drain::drain_then_close(
            runtime_shutdown_token.clone(),
            serve_token.clone(),
            artifact_keeper_backend::services::shutdown_drain::drain_from_env(),
        ),
    );
    // A second SIGTERM or Ctrl+C, during the drain or the close, exits at
    // once: the operator has asked twice.
    if signal_driven {
        let first = runtime_shutdown_token.clone();
        tokio::spawn(async move {
            first.cancelled().await;
            shutdown_signal().await;
            tracing::warn!("shutdown: second signal, exiting now without waiting for requests");
            std::process::exit(1);
        });
    }

    // Load configuration
    let config = Config::from_env()?;
    artifact_keeper_backend::api::middleware::tracing::warn_if_trace_context_untrusted(&config);

    // Log active allocator
    #[cfg(all(feature = "jemalloc", not(target_os = "windows")))]
    tracing::info!("Global allocator: jemalloc");
    #[cfg(all(feature = "mimalloc", not(feature = "jemalloc")))]
    tracing::info!("Global allocator: mimalloc");
    #[cfg(not(any(
        all(feature = "jemalloc", not(target_os = "windows")),
        all(feature = "mimalloc", not(feature = "jemalloc")),
    )))]
    tracing::info!("Global allocator: system");
    #[cfg(feature = "profiling")]
    tracing::info!("Jemalloc profiling enabled - set _RJEM_MALLOC_CONF=prof:true to activate");
    #[cfg(all(feature = "profiling", not(target_os = "windows")))]
    tracing::info!("CPU profiling endpoint enabled at /api/v1/admin/cpu-profile");

    tracing::info!(
        version = artifact_keeper_backend::build_info::VERSION,
        git = artifact_keeper_backend::build_info::short_sha(),
        "Starting Artifact Keeper"
    );

    // Install the Prometheus recorder before anything records a metric.
    // `db::create_pool` counts failed initial connect attempts in
    // `ak_db_pool_connection_failures_total{stage="startup"}`; with the
    // recorder installed later those increments went to the `metrics`
    // crate's no-op default and were never exported (#4828). The recorder
    // needs nothing from the database or the rest of startup.
    let metrics_handle = metrics_service::init_metrics();
    tracing::info!("Prometheus metrics recorder initialized");

    // #4182: a container starts with an open-file soft limit of 1024; lift it
    // to the hard limit before any listener or pool opens a descriptor.
    artifact_keeper_backend::services::fd_limit::raise_open_files_limit();
    metrics_service::publish_build_info();
    artifact_keeper_backend::tls_provider::publish_metric(tls_selection);
    metrics_service::register_conda_index_counters();
    artifact_keeper_backend::services::proxy_scan_service::publish_db_grace_window_gauges();
    // #6733: build the `/health` `crypto` report now, off the request path.
    // The rustls provider is installed above; the native-tls capture is a
    // loopback handshake on the blocking pool.
    artifact_keeper_backend::services::crypto_report::warm();

    // Connect to database
    let db_pool = db::create_pool(&config).await?;
    tracing::info!("Connected to database");

    // #5941: the read retry replays only once a write statement has been
    // seen through this process's real subscriber; otherwise it stays off.
    if artifact_keeper_backend::api::middleware::db_read_retry::enabled_from_env() {
        artifact_keeper_backend::api::middleware::db_read_retry::prove_write_detection(&db_pool)
            .await;
    }

    // Run migrations (skip with SKIP_MIGRATIONS=true when they run out of
    // band, e.g. `artifact-keeper db-migrate` in a pre-upgrade Job). The
    // ledger repairs run either way (#2686), and a skipped start still
    // refuses a database behind this binary (#6591).
    let skip_migrations = std::env::var("SKIP_MIGRATIONS")
        .unwrap_or_default()
        .eq_ignore_ascii_case("true");

    artifact_keeper_backend::migration_repair::prepare_schema(&db_pool, skip_migrations).await?;

    // Provision admin user on first boot; returns true when setup lock is needed
    let setup_required = provision_admin_user(
        &db_pool,
        &config.storage_path,
        &PasswordPolicyConfig::from_config(&config),
    )
    .await?;

    // Log loudly at WARN level when setup is still required so log-based
    // alerting and SIEM rules can surface "this server has not had its
    // admin password changed". Before #889, the same condition surfaced
    // implicitly via /readyz returning 503; that signal was load-bearing
    // for some operators and we removed it (the 503 caused Kubernetes
    // restart loops). Emitting a structured WARN here preserves the
    // alert path without driving Kubernetes to restart the pod.
    if setup_required {
        tracing::warn!(
            event = "setup_required",
            "Default admin password has not been changed. API mutations are gated by the setup middleware until the change-password flow runs. See the deployment documentation for credential bootstrap details."
        );
    }

    // Bootstrap OIDC config from environment variables when no DB configs exist yet.
    // This bridges the gap between env-var-based deployment and the database-backed
    // SSO config that the handlers actually use (fixes #238).
    bootstrap_oidc_from_env(&db_pool).await?;

    // Bootstrap LDAP config from environment variables when no DB configs exist yet.
    // Same bridge as OIDC above: the SSO handlers and provider list read from the
    // database, so LDAP_* env vars must be seeded into ldap_configs on first boot
    // for env-only deployments to work (fixes #1434).
    bootstrap_ldap_from_env(&db_pool).await?;

    // Initialize peer identity for mesh networking
    let peer_id = init_peer_identity(&db_pool, &config).await?;
    tracing::info!("Peer identity: {} ({})", config.peer_instance_name, peer_id);

    // Note: a startup warning claiming "permission rules are stored but not
    // consulted during request authorization (#794)" used to live here. That
    // gap was closed — fine-grained `permissions` rules are now enforced on
    // both the native-protocol path (`repo_visibility_middleware` in
    // `api/middleware/auth.rs`, via `PermissionService::check_repository_action`
    // for writes and `has_any_rules_for_target`/`check_permission` for reads)
    // and the REST path (`require_repo_action` in `api/handlers/repositories.rs`).
    // `/api/v1/system/config` reports `enforcement_enabled: true` accordingly.
    // The warning was left behind after #817/#824/#826/#827/#819/#2603 landed and
    // was misleading operators (#3185), so it has been removed. The regression
    // test `permission_service::tests::permission_rule_is_consulted_during_authorization`
    // pins the enforcement so this message and the behaviour cannot drift apart
    // again.

    let plugins_dir =
        PathBuf::from(std::env::var("PLUGINS_DIR").unwrap_or_else(|_| "./plugins".to_string()));
    let plugin_services =
        initialize_wasm_plugins_if_enabled(&config, db_pool.clone(), plugins_dir).await?;

    // Initialize OpenSearch (optional, graceful fallback)
    let search_service = match &config.opensearch_url {
        Some(url) => {
            tracing::info!("Initializing OpenSearch at {}", url);
            match OpenSearchService::new_with_prefix(
                url,
                config.opensearch_username.as_deref(),
                config.opensearch_password.as_deref(),
                config.opensearch_allow_invalid_certs,
                &config.opensearch_index_prefix,
            ) {
                Ok(s) => {
                    let service = Arc::new(s);
                    match service.configure_indexes().await {
                        Ok(()) => {
                            tracing::info!("OpenSearch indexes configured");
                            let svc = service.clone();
                            let pool = db_pool.clone();
                            tokio::spawn(async move {
                                match svc.is_index_empty().await {
                                    Ok(true) => {
                                        // Singleton lease: on a fresh
                                        // multi-replica deployment every replica
                                        // sees an empty index and would otherwise
                                        // start its own full reindex. The admin
                                        // endpoints take the same lease (#6404)
                                        let Some(lease) =
                                            artifact_keeper_backend::services::opensearch_service::try_acquire_reindex_lease(&pool)
                                                .await
                                        else {
                                            tracing::info!(
                                                "OpenSearch index is empty but another replica owns the bootstrap reindex; skipping"
                                            );
                                            return;
                                        };
                                        tracing::info!(
                                            "OpenSearch index is empty, starting background reindex"
                                        );
                                        if let Err(e) = svc.full_reindex_leased(&pool, lease).await
                                        {
                                            tracing::error!("Background reindex failed: {}", e);
                                        }
                                    }
                                    Ok(false) => {
                                        tracing::info!(
                                            "OpenSearch index already populated, skipping reindex"
                                        );
                                    }
                                    Err(e) => {
                                        tracing::warn!(
                                            "Failed to check OpenSearch index status: {}",
                                            e
                                        );
                                    }
                                }
                            });
                            Some(service)
                        }
                        Err(e) => {
                            tracing::warn!(
                                "Failed to configure OpenSearch indexes, continuing without search: {}",
                                e
                            );
                            None
                        }
                    }
                }
                Err(e) => {
                    tracing::warn!(
                        "Failed to initialize OpenSearch client, continuing without search: {}",
                        e
                    );
                    None
                }
            }
        }
        _ => {
            tracing::info!("OpenSearch not configured, search indexing disabled");
            None
        }
    };

    // Issues #976, #1224: surface the upstream private-IP allowlist at
    // boot so the posture is obvious in startup logs. Metadata IPs
    // remain blocked unconditionally; the validator handles that. The
    // warning is loud because relaxing the SSRF guard is a security
    // tradeoff the operator owns.
    if let Some(list) = artifact_keeper_backend::api::validation::private_cidr_allowlist_value() {
        tracing::warn!(
            target: "security",
            allowlist = %list,
            "AK_SSRF_ALLOW_PRIVATE_CIDRS (or alias UPSTREAM_PRIVATE_IP_ALLOWLIST) \
             is set; outbound targets (upstream and migration URLs, LDAP, \
             SSO/OIDC, webhooks) may now be in the listed private CIDRs. Cloud \
             metadata IPs and loopback remain blocked. SSRF risk surface \
             widened (issues #976, #1224, #4638)."
        );
    } else {
        if artifact_keeper_backend::api::validation::upstream_allow_private_ips_enabled() {
            tracing::warn!(
                target: "security",
                "UPSTREAM_ALLOW_PRIVATE_IPS=true; upstream / remote-proxy URLs \
                 may now target ALL RFC1918 / unique-local addresses. Cloud \
                 metadata IPs and loopback remain blocked. Prefer \
                 AK_SSRF_ALLOW_PRIVATE_CIDRS with explicit CIDRs for a \
                 narrower SSRF surface (issues #976, #1224, #1435)."
            );
        }
        if artifact_keeper_backend::api::validation::webhook_allow_private_ips_enabled() {
            tracing::warn!(
                target: "security",
                "WEBHOOK_ALLOW_PRIVATE_IPS=true; webhook delivery URLs may \
                 now target ALL RFC1918 / unique-local addresses, whether or \
                 not AK_SSRF_ALLOW_PRIVATE_CIDRS is also set. Cloud \
                 metadata IPs and loopback remain blocked. Unset it and use \
                 AK_SSRF_ALLOW_PRIVATE_CIDRS with explicit CIDRs for a \
                 narrower SSRF surface (issues #1435, #4428)."
            );
        }
    }

    // Create primary storage backend based on STORAGE_BACKEND config
    let primary_storage: Arc<dyn artifact_keeper_backend::storage::StorageBackend> = match config
        .storage_backend
        .as_str()
    {
        "s3" => {
            let s3 = artifact_keeper_backend::storage::s3::S3Backend::from_env().await?;
            tracing::info!("S3 storage backend initialized");
            // Issue #981: run a single connectivity probe so users see
            // the root cause (TLS, DNS, 403, region mismatch) at boot
            // instead of "storage probe timed out" minutes later in a
            // health log. Probe failure is a *warning* only: the user's
            // setup may rely on lazy bucket-creation or an offline boot
            // sequence, so we do not refuse to start.
            match s3.startup_probe().await {
                Ok(()) => tracing::info!("S3 connectivity probe succeeded"),
                Err(e) => tracing::warn!(
                    error = %e,
                    "S3 connectivity probe failed at startup; the service will \
                     continue starting but storage operations may fail until \
                     this is fixed (issue #981)"
                ),
            }
            Arc::new(s3)
        }
        "azure" => {
            let azure_config = artifact_keeper_backend::storage::azure::AzureConfig::from_env()?;
            let azure =
                artifact_keeper_backend::storage::azure::AzureBackend::new(azure_config).await?;
            tracing::info!("Azure Blob storage backend initialized");
            Arc::new(azure)
        }
        "gcs" => {
            let gcs_config = artifact_keeper_backend::storage::gcs::GcsConfig::from_env()?;
            let gcs = artifact_keeper_backend::storage::gcs::GcsBackend::new(gcs_config).await?;
            tracing::info!("GCS storage backend initialized");
            Arc::new(gcs)
        }
        _ => {
            tracing::info!(
                "Filesystem storage backend initialized at {}",
                config.storage_path
            );
            Arc::new(
                artifact_keeper_backend::storage::filesystem::FilesystemStorage::new(
                    &config.storage_path,
                ),
            )
        }
    };

    artifact_keeper_backend::config::log_presigned_redirect_state(
        &config,
        primary_storage.supports_redirect(),
    );

    // Build the storage registry for per-repo backend routing.
    // The registry maps backend names to initialized StorageBackend instances.
    // "filesystem" is always available (handled dynamically by the registry).
    let storage_registry = {
        use std::collections::HashMap;
        let mut backends: HashMap<
            String,
            Arc<dyn artifact_keeper_backend::storage::StorageBackend>,
        > = HashMap::new();
        // A backend that was configured but could not be initialized is
        // recorded here as well as logged, so a repository on it answers a
        // 503 naming the backend instead of a bare 500 STORAGE_ERROR (#4530).
        let mut skipped_backends: HashMap<String, String> = HashMap::new();

        // Register the primary backend under its type name if it is not filesystem
        if config.storage_backend != "filesystem" {
            backends.insert(config.storage_backend.clone(), primary_storage.clone());
        }

        // Try to register additional backends if credentials are available and
        // they are not already the primary backend.
        if config.storage_backend != "s3" {
            match artifact_keeper_backend::storage::s3::S3Backend::from_env().await {
                Ok(s3) => {
                    tracing::info!("Additional S3 storage backend registered");
                    backends.insert("s3".to_string(), Arc::new(s3));
                }
                // Not configured (no S3_BUCKET, no credentials) is the normal
                // case and stays silent; a malformed public endpoint is an
                // operator mistake worth surfacing (#4417).
                Err(e) if e.to_string().contains("S3_PUBLIC_ENDPOINT") => {
                    // ERROR rather than WARN: the backend is dead until the
                    // operator fixes its configuration, so it must be
                    // distinguishable from a cosmetic warning (#4530).
                    tracing::error!(error = %e, "Additional S3 storage backend skipped");
                    skipped_backends.insert("s3".to_string(), e.to_string());
                }
                Err(_) => {}
            }
        }
        if config.storage_backend != "azure" {
            match artifact_keeper_backend::storage::azure::AzureConfig::from_env() {
                Ok(azure_cfg) => {
                    match artifact_keeper_backend::storage::azure::AzureBackend::new(azure_cfg)
                        .await
                    {
                        Ok(azure) => {
                            tracing::info!("Additional Azure storage backend registered");
                            backends.insert("azure".to_string(), Arc::new(azure));
                        }
                        Err(e) => {
                            tracing::error!(
                                error = %e,
                                "Additional Azure storage backend skipped"
                            );
                            skipped_backends.insert("azure".to_string(), e.to_string());
                        }
                    }
                }
                Err(e) if e.to_string().contains("AZURE_STORAGE_PUBLIC_ENDPOINT") => {
                    tracing::error!(error = %e, "Additional Azure storage backend skipped");
                    skipped_backends.insert("azure".to_string(), e.to_string());
                }
                Err(_) => {}
            }
        }
        if config.storage_backend != "gcs" {
            match artifact_keeper_backend::storage::gcs::GcsConfig::from_env() {
                Ok(gcs_cfg) => {
                    match artifact_keeper_backend::storage::gcs::GcsBackend::new(gcs_cfg).await {
                        Ok(gcs) => {
                            tracing::info!("Additional GCS storage backend registered");
                            backends.insert("gcs".to_string(), Arc::new(gcs));
                        }
                        Err(e) => {
                            tracing::error!(error = %e, "Additional GCS storage backend skipped");
                            skipped_backends.insert("gcs".to_string(), e.to_string());
                        }
                    }
                }
                // `GCS_BUCKET not set` is the ordinary "not configured" case
                // and stays silent; any other configuration error means the
                // operator asked for GCS and its configuration is broken.
                Err(e) if !e.to_string().contains("GCS_BUCKET not set") => {
                    tracing::error!(error = %e, "Additional GCS storage backend skipped");
                    skipped_backends.insert("gcs".to_string(), e.to_string());
                }
                Err(_) => {}
            }
        }

        let available: Vec<String> = {
            let mut names = vec!["filesystem".to_string()];
            names.extend(backends.keys().cloned());
            names
        };
        tracing::info!("Storage backends available: {:?}", available);
        // The metric is a gauge because the set is fixed for the process
        // lifetime: a scrape either sees 0 (everything configured works) or
        // the number of dead backends to alert on (#4530). Set on every start
        // so 0 is an observed value, not an absent series.
        metrics::gauge!("ak_storage_backends_skipped").set(skipped_backends.len() as f64);
        if !skipped_backends.is_empty() {
            let mut skipped: Vec<String> = skipped_backends.keys().cloned().collect();
            skipped.sort();
            tracing::error!(
                skipped = ?skipped,
                "Storage backends configured but skipped at startup; repositories on them will \
                 answer 503 until the configuration is fixed (#4530)"
            );
        }

        let mut registry = artifact_keeper_backend::storage::StorageRegistry::new(
            backends,
            config.storage_backend.clone(),
        )
        // #3368: filesystem locations are rooted at the repository's own
        // directory (`<STORAGE_PATH>/<repo_key>`), but the proxy cache
        // writes through a handle rooted at `STORAGE_PATH`. Hand the
        // registry the global root so reserved bucket-root namespaces
        // resolve to the same file through either handle.
        .with_filesystem_bucket_root(&config.storage_path);
        for (name, error) in skipped_backends {
            registry.record_skipped_backend(name, error);
        }
        Arc::new(registry)
    };

    // One-shot backfill of oci_manifest_refs for index manifests that
    // pre-date migration 092 (artifact-keeper#1179). Runs after the
    // storage registry is wired up because it needs the registry to read
    // the parent manifest bodies from per-repo backends. Failures are
    // logged but do not block startup. On a fresh database or after the
    // first successful run, the candidate query returns zero rows and
    // this is a near-instant no-op.
    let _refs_backfill_stats =
        artifact_keeper_backend::services::oci_manifest_refs_backfill::run_backfill(
            &db_pool,
            storage_registry.clone(),
        )
        .await;

    // One-shot backfill of manifest_blob_refs for image manifests that
    // pre-date migration 120 (artifact-keeper#1635). GC prerequisite for
    // #1408 / #1610: reconstructs the (manifest -> blob) edges for the
    // existing corpus so a future blob GC can judge oci_blobs orphanhood
    // safely. ADDITIVE ONLY -- no deletion. Runs after the storage
    // registry is wired up because it reads manifest bodies from per-repo
    // backends. Failures are logged but do not block startup; on a fresh
    // database or after the first successful run the candidate query
    // returns zero rows and this is a near-instant no-op.
    // #1642: run the manifest_blob_refs backfill in the BACKGROUND rather than
    // awaiting it here. On a large post-upgrade corpus this scans every image
    // manifest serially (storage GET + parse + INSERT per manifest), which used
    // to delay the HTTP listener bind below by minutes. Deferring it is safe:
    // the backfill is additive-only (no deletion), and the blob-GC readiness
    // gate (`any_live_manifest_missing_refs`) keeps blob GC OFF until every live
    // manifest has its refs, so GC cannot act on a half-backfilled corpus. The
    // scheduler escalates any failures per-tick thereafter (#1409).
    {
        let db_pool = db_pool.clone();
        let storage_registry = storage_registry.clone();
        tokio::spawn(async move {
            let blob_refs_backfill_stats =
                artifact_keeper_backend::services::manifest_blob_refs_backfill::run_backfill_exclusive(
                    &db_pool,
                    storage_registry,
                )
                .await
                .unwrap_or_default();
            // A failed candidate (body missing from storage, over-cap, DB write
            // error) leaves that manifest ref-less, which keeps the blob-GC
            // readiness gate closed — the feature stays OFF. This log is the
            // earliest signal; the scheduler escalates per-tick thereafter.
            if blob_refs_backfill_stats.candidates_failed > 0 {
                tracing::error!(
                    candidates_scanned = blob_refs_backfill_stats.candidates_scanned,
                    edges_inserted = blob_refs_backfill_stats.edges_inserted,
                    candidates_failed = blob_refs_backfill_stats.candidates_failed,
                    "manifest_blob_refs backfill left {} live manifest(s) un-backfilled; \
                     blob GC stays gated off until they are resolved (the blob-GC tick \
                     retries the backfill, or re-push them, or delete the offending tag)",
                    blob_refs_backfill_stats.candidates_failed
                );
            } else {
                tracing::info!(
                    candidates_scanned = blob_refs_backfill_stats.candidates_scanned,
                    edges_inserted = blob_refs_backfill_stats.edges_inserted,
                    "manifest_blob_refs backfill complete"
                );
            }
        });
    }

    // Move stored migration source credentials off the passphrase that earlier
    // releases built into the source (GHSA-jjvh-93qm-xp34).
    tokio::spawn(
        artifact_keeper_backend::services::migration_credentials::run_reencryption(db_pool.clone()),
    );

    // Maintenance of the first-class `oci_manifests` existence table (#1683 /
    // #4433): at startup the backfill of manifests committed before migration
    // 268 plus the reconcile that removes rows for manifests no longer
    // addressable, then the reconcile again every
    // `OCI_MANIFESTS_RECONCILE_INTERVAL_SECS`. Every push/cache records its
    // row inline. Backgrounded: nothing reads the table yet, the pass is
    // idempotent, and it reads bodies from storage, so it must not delay the
    // HTTP listener bind. Failures are logged inside and retried next pass.
    {
        let db_pool = db_pool.clone();
        let storage_registry = storage_registry.clone();
        tokio::spawn(async move {
            artifact_keeper_backend::services::oci_manifests::run_maintenance(
                db_pool,
                storage_registry,
            )
            .await;
        });
    }

    // One-shot repair for Docker/OCI artifacts imported by migration runs
    // that pre-date #2457: those runs stored manifest/blob bytes under
    // generic CAS keys with only `artifacts` rows, so migrated tags were
    // unpullable (MANIFEST_UNKNOWN). The repair registers them in the OCI
    // index (`oci_tags`/`oci_blobs`/refs) via the same code path a live
    // push uses. Additive-only, idempotent (no-op once every candidate has
    // its `oci_tags` row), and backgrounded so it never delays the HTTP
    // listener bind (same rationale as the manifest_blob_refs backfill).
    {
        let db_pool = db_pool.clone();
        let storage_registry = storage_registry.clone();
        tokio::spawn(async move {
            let repair_stats =
                artifact_keeper_backend::services::oci_migration_reindex::run_repair(
                    &db_pool,
                    storage_registry,
                )
                .await;
            if repair_stats.candidates_failed > 0 || repair_stats.hollow_tags_flagged > 0 {
                tracing::warn!(
                    candidates_scanned = repair_stats.candidates_scanned,
                    manifests_registered = repair_stats.manifests_registered,
                    blobs_registered = repair_stats.blobs_registered,
                    children_registered = repair_stats.children_registered,
                    candidates_skipped = repair_stats.candidates_skipped,
                    candidates_failed = repair_stats.candidates_failed,
                    hollow_tags_flagged = repair_stats.hollow_tags_flagged,
                    orphan_tags_reconciled = repair_stats.orphan_tags_reconciled,
                    "OCI migration reindex left {} candidate(s) unregistered and \
                     flagged {} hollow tag(s); those images stay unpullable until \
                     re-migrated (referenced blobs/child manifests were never \
                     transferred). See the hollow-repositories WARN above.",
                    repair_stats.candidates_failed,
                    repair_stats.hollow_tags_flagged
                );
            } else {
                tracing::info!(
                    candidates_scanned = repair_stats.candidates_scanned,
                    manifests_registered = repair_stats.manifests_registered,
                    blobs_registered = repair_stats.blobs_registered,
                    children_registered = repair_stats.children_registered,
                    candidates_skipped = repair_stats.candidates_skipped,
                    orphan_tags_reconciled = repair_stats.orphan_tags_reconciled,
                    "OCI migration reindex complete"
                );
            }
        });
    }

    // #3647 / #3912: enabling quarantine on a Virtual repository is refused
    // at the API (a virtual has no cache of its own; the policy belongs on
    // its member remotes), but rows written before that gate are dead state.
    // Warn about them once per boot; the stored config is left untouched
    // (see `warn_unsupported_virtual_quarantine`).
    {
        let db_pool = db_pool.clone();
        tokio::spawn(async move {
            artifact_keeper_backend::services::quarantine_service::warn_unsupported_virtual_quarantine(
                &db_pool,
            )
            .await;
        });
    }

    // #5293: `pull` replication was accepted (and the default) but never
    // replicated anything; it is refused now. Name the rows written before
    // that once per boot, leaving them unchanged.
    {
        let db_pool = db_pool.clone();
        tokio::spawn(async move {
            artifact_keeper_backend::services::peer_instance_service::warn_inactive_pull_replication(
                &db_pool,
            )
            .await;
        });
    }

    // #4461: lifecycle regexes run in PostgreSQL. Policies stored before they
    // were compiled by PostgreSQL at create/update time can carry a pattern
    // that fails every run or (`\b`) protects nothing; name them once per
    // boot without changing them.
    {
        let db_pool = db_pool.clone();
        tokio::spawn(async move {
            artifact_keeper_backend::services::lifecycle_service::warn_invalid_lifecycle_regexes(
                &db_pool,
            )
            .await;
        });
    }

    // #4133: a CI OIDC provider whose audience is a Kubernetes API server's
    // accepts every pod's default ServiceAccount token. Create and update
    // refuse one now; name those stored before, once per boot, unchanged.
    {
        let db_pool = db_pool.clone();
        tokio::spawn(async move {
            artifact_keeper_backend::services::ci_oidc_service::warn_kubernetes_api_server_audiences(
                &db_pool,
            )
            .await;
        });
    }

    // #1331: name every signing key that is bound to Debian/RPM metadata
    // signing but cannot produce OpenPGP signatures (legacy PEM / X.509 keys),
    // once per boot; with SIGNING_AUTO_MIGRATE_LEGACY_KEYS=true, replace each
    // with a fresh key_type='gpg' key. Backgrounded: keygen is slow and this
    // must never delay or fail startup.
    {
        let signing = artifact_keeper_backend::services::signing_service::SigningService::new(
            db_pool.clone(),
            &config.jwt_secret,
        );
        let auto_migrate = config.signing_auto_migrate_legacy_keys;
        tokio::spawn(async move {
            signing.run_legacy_key_scan(auto_migrate).await;
        });
    }

    // Initialize security scanner service
    let advisory_client = {
        let mut client = AdvisoryClient::new(env_secret_or_log(
            "GITHUB_TOKEN",
            "continuing without a GitHub token",
        ));
        // #4055: the client's answer cache is where new advisory data enters
        // the system; report detected changes so the leased scheduler tick
        // can re-evaluate stored environments against them.
        client.set_delta_sink(std::sync::Arc::new(
            artifact_keeper_backend::services::environment_reeval::DbAdvisoryDeltaSink::new(
                db_pool.clone(),
            ),
        ));
        Arc::new(client)
    };
    let scan_result_service = Arc::new(ScanResultService::new(db_pool.clone()));
    let scan_config_service = Arc::new(ScanConfigService::new(db_pool.clone()));

    // #2093: token minter + scanner identity for private-repo image pulls.
    // Load the dedicated `_ak_scanner` service account (migration 138). When it
    // is present, the image/grype scanners mint short-lived, single-repo-scoped
    // pull tokens so they can pull private images; when absent (not yet
    // migrated), pulls fall back to anonymous — public repos only.
    let scanner_auth = Arc::new(AuthService::new(db_pool.clone(), Arc::new(config.clone())));
    let scanner_identity = match scanner_auth.load_scanner_identity().await {
        Ok(Some(u)) => {
            tracing::info!("Scanner service account loaded; private-repo image scanning enabled");
            Some(u)
        }
        Ok(None) => {
            tracing::warn!(
                "Scanner service account (_ak_scanner) not found; image scans will pull \
                 anonymously (public repositories only). Run migrations to enable private-repo \
                 scanning."
            );
            None
        }
        Err(e) => {
            tracing::error!("Failed to load scanner service account: {}", e);
            None
        }
    };

    // #5946: the queue worker's scans may use their own adapter URL, so the
    // scanner set is built once per URL.
    let build_scanner_service = |trivy_adapter_url: Option<String>| {
        ScannerService::new(
            db_pool.clone(),
            advisory_client.clone(),
            scan_result_service.clone(),
            scan_config_service.clone(),
            config.trivy_url.clone(),
            trivy_adapter_url,
            config.incus_scanner_enabled,
            config.trivy_ignore_embedded_pom_declarations,
            primary_storage.clone(),
            storage_registry.clone(),
            config.storage_path.clone(),
            config.scan_workspace_path.clone(),
            config.openscap_url.clone(),
            config.openscap_profile.clone(),
            scanner_auth.clone(),
            scanner_identity.clone(),
            config.scan_token_ttl_seconds,
        )
    };
    let mut scanner_service = build_scanner_service(config.trivy_adapter_url.clone());
    let mut worker_scanner_service = match config.scan_worker_trivy_adapter_url.clone() {
        Some(url) if config.scan_queue_enabled && config.scan_worker_enabled => {
            tracing::info!(
                adapter_url = %url,
                "Queued scans on this instance use SCAN_WORKER_TRIVY_ADAPTER_URL"
            );
            Some(build_scanner_service(Some(url)))
        }
        _ => None,
    };

    // Initialize Dependency-Track integration (before wrapping scanner in Arc,
    // so we can wire the DT service into the scan pipeline for SBOM submission).
    let dt_service_arc: Option<Arc<DependencyTrackService>> =
        match DependencyTrackService::from_env() {
            Some(Ok(dt_service)) => {
                tracing::info!("Dependency-Track integration enabled");
                Some(Arc::new(dt_service))
            }
            Some(Err(e)) => {
                tracing::warn!("Failed to initialize Dependency-Track: {}", e);
                None
            }
            None => None,
        };

    if let Some(ref dt) = dt_service_arc {
        scanner_service.set_dependency_track(dt.clone());
        if let Some(worker) = worker_scanner_service.as_mut() {
            worker.set_dependency_track(dt.clone());
        }
    }

    let scanner_service = Arc::new(scanner_service);
    let worker_scanner_service = worker_scanner_service.map(Arc::new);
    if let Some((is_error, notice)) =
        artifact_keeper_backend::services::grype_scanner::grype_absence_notice(
            artifact_keeper_backend::services::grype_scanner::grype_on_path().is_some(),
            config.scan_queue_enabled,
            config.scan_worker_enabled,
        )
    {
        if is_error {
            tracing::error!("{notice}");
        } else {
            tracing::warn!("{notice}");
        }
    }

    let scheduler_storage = primary_storage.clone();
    let mut app_state = match plugin_services {
        Some((plugin_registry, wasm_plugin_service)) => api::AppState::with_wasm_plugins(
            config.clone(),
            db_pool.clone(),
            primary_storage,
            storage_registry.clone(),
            plugin_registry,
            wasm_plugin_service,
        ),
        None => api::AppState::new(
            config.clone(),
            db_pool.clone(),
            primary_storage,
            storage_registry.clone(),
        ),
    };
    app_state.set_scanner_service(scanner_service);
    // Migrations started through the API run until the listeners close and
    // are paused at shutdown (#6253), so a migration started during the drain
    // is not handed an already-cancelled token (#5921).
    app_state.shutdown_token = serve_token.clone();
    // Health and readiness probes read the database through their own small
    // pool, so a burst that fills the request pool cannot fail them (#4182).
    app_state.probe_pool = db::create_probe_pool(&config)?;

    // Initialize quality check service for health scoring and quality gates
    let quality_check_service = Arc::new(
        artifact_keeper_backend::services::quality_check_service::QualityCheckService::new(
            db_pool.clone(),
        )
        .with_storage_registry(storage_registry.clone()),
    );
    app_state.set_quality_check_service(quality_check_service);
    if let Some(search) = search_service {
        artifact_keeper_backend::services::search_indexer::start_search_indexer(
            app_state.event_bus.clone(),
            app_state.db.clone(),
            search.clone(),
        );
        app_state.set_search_service(search);
    }
    if let Some(dt) = dt_service_arc {
        app_state.set_dependency_track(dt);
    }

    app_state.set_metrics_handle(metrics_handle);

    // Per-deployment proxy-cache scope (#3454). Proxy-cache content is
    // anchored at the storage ROOT rather than under `S3_PREFIX` (#3368), so
    // before this segment existed two deployments sharing a bucket wrote the
    // same `proxy-cache/<repo_key>/<path>` keys and served each other's cached
    // upstream bytes. The scope defaults to this deployment's persistent peer
    // instance id — the value seeded by `init_peer_identity` above, which is
    // stable across restarts and upgrades, shared by every replica, and not
    // rewritten when unrelated config (`PEER_INSTANCE_NAME`, endpoints) changes.
    let proxy_cache_scope =
        artifact_keeper_backend::services::proxy_cache_scope::ProxyCacheScope::from_env_and_identity(
            std::env::var(
                artifact_keeper_backend::services::proxy_cache_scope::PROXY_CACHE_SCOPE_ENV,
            )
            .ok()
            .as_deref(),
            peer_id,
        )?;
    tracing::info!(
        "Proxy cache scope: {} (key root {})",
        proxy_cache_scope.segment().unwrap_or("<unscoped>"),
        proxy_cache_scope.root()
    );

    // Initialize proxy service for remote repository caching. A default
    // backend without a proxy-cache arm (Azure) gets a filesystem facade under
    // STORAGE_PATH instead of no proxy service at all (#3923): remote
    // repositories pinned to `storage_backend: "filesystem"` are served, and
    // repository creation rejects remote repositories the facade cannot serve
    // (`remote_repository_backend_error`), so a single create can no longer
    // turn the next restart into an outage.
    let proxy_cache_backend =
        artifact_keeper_backend::services::storage_service::proxy_cache_backend_for(
            &config.storage_backend,
        )
        .to_string();
    match StorageService::proxy_cache_from_config(&config).await {
        Ok(storage_svc) => {
            let proxy_service = Arc::new(
                ProxyService::new(db_pool.clone(), Arc::new(storage_svc), proxy_cache_scope)
                    .with_stale_if_error_grace_secs(config.proxy_stale_if_error_grace_secs)
                    .with_upstream_settings(config.proxy_upstream)
                    .with_upstream_fetch_audit(config.audit_upstream_fetches),
            );
            app_state.set_proxy_service(proxy_service);
            tracing::info!(
                proxy_cache_backend = %proxy_cache_backend,
                "Proxy service initialized for remote repositories"
            );
            if proxy_cache_backend != config.storage_backend {
                warn_unservable_remote_repositories(&db_pool, &config.storage_backend).await?;
            }
        }
        Err(e) => {
            // Historical graceful degrade (e.g. missing S3 credentials on a
            // hosted-only deployment): remote repositories are disabled. The
            // one exception is the filesystem fallback of a default without a
            // proxy arm failing while remote repositories exist: booting
            // without a proxy service would silently black-hole them, so
            // startup stays fail-closed there (the #2670 guard).
            if proxy_cache_backend != config.storage_backend {
                let remote_repo_count = count_remote_repositories(&db_pool).await?;
                if remote_repo_count > 0 {
                    return Err(artifact_keeper_backend::error::AppError::Config(format!(
                        "STORAGE_BACKEND={} keeps the proxy cache on the local filesystem \
                         under STORAGE_PATH, but that proxy cache could not be initialized \
                         ({}), and {} remote repository(ies) are configured. Refusing to \
                         start rather than silently black-hole their upstream traffic.",
                        config.storage_backend, e, remote_repo_count
                    )));
                }
            }
            tracing::warn!(
                "Failed to initialize proxy service, remote repositories disabled: {}",
                e
            );
        }
    }

    let age_gate_service = Arc::new(
        artifact_keeper_backend::services::age_gate_service::AgeGateService::new(
            db_pool.clone(),
            app_state.event_bus.clone(),
        ),
    );
    app_state.set_age_gate_service(age_gate_service);
    // #4467: move age-gate state recorded under the pre-#4467 fingerprint of a
    // credentialed upstream URL to the userinfo-free one, so the upgrade does
    // not restart first-seen clocks or void approvals. Background, idempotent.
    {
        let pool = db_pool.clone();
        tokio::spawn(async move {
            match artifact_keeper_backend::services::age_gate_service::rekey_all_legacy_fingerprints(&pool).await {
                Ok(0) => {}
                Ok(moved) => tracing::info!(moved, "age gate: re-keyed legacy upstream fingerprints"),
                Err(e) => tracing::warn!(error = %e, "age gate: legacy upstream fingerprint re-key failed; retried on next start"),
            }
        });
    }

    // Initialize SMTP service (optional, graceful no-op when SMTP_HOST is absent)
    match SmtpService::new(&config) {
        Ok(smtp) => {
            if smtp.is_configured() {
                tracing::info!("SMTP service initialized");
            } else {
                tracing::info!("SMTP not configured, email delivery disabled");
            }
            app_state.set_smtp_service(Arc::new(smtp));
        }
        Err(e) => {
            tracing::warn!(
                "Failed to initialize SMTP service, email delivery disabled: {}",
                e
            );
        }
    }

    // Validate the webhook signing-secret encryption key at boot. We accept
    // any common base64 alphabet (standard or URL-safe, padded or not) so
    // operator-supplied keys generated by tools like `openssl rand -base64`
    // or Kubernetes secret generators work regardless of which characters
    // happen to land in the output (see #1350: a `_` byte from base64url
    // tripped the standard-only decoder).
    //
    // If the operator has set AK_WEBHOOK_SECRET_KEY but it is still malformed
    // after trying every alphabet, fail loud and early instead of letting
    // create/rotate-secret return HTTP 500 hours later. A missing key is
    // also fatal: webhooks v2 cannot create or rotate secrets without it.
    // Operators who want to run the backend without webhook support entirely
    // can omit the key by also disabling the producer
    // (WEBHOOKS_V2_PRODUCER_ENABLED=false, the default).
    match artifact_keeper_backend::services::webhook_secret_crypto::ensure_configured() {
        Ok(()) => tracing::info!("Webhook secret encryption key validated"),
        Err(artifact_keeper_backend::services::webhook_secret_crypto::WebhookSecretError::KeyMissing) => {
            tracing::warn!(
                "AK_WEBHOOK_SECRET_KEY is not configured; webhook create and \
                 rotate-secret endpoints will return HTTP 500 until it is set"
            );
        }
        Err(e) => {
            tracing::error!(
                "AK_WEBHOOK_SECRET_KEY is set but invalid: {}; refusing to start",
                e
            );
            std::process::exit(1);
        }
    }

    // Start email dispatcher (subscribes to EventBus for email_subscriptions delivery).
    // Webhook delivery goes through the v2 webhook pipeline below; the legacy
    // notification_dispatcher that combined both channels was removed in #920.
    artifact_keeper_backend::services::email_dispatcher::start_dispatcher(
        app_state.event_bus.clone(),
        app_state.db.clone(),
        app_state.smtp_service.clone(),
    );
    tracing::info!("Email dispatcher started");

    // #4336: recalculate a repository's grade status and coverage when an
    // artifact is deleted from it, not only after the next scan.
    artifact_keeper_backend::services::scan_result_service::spawn_score_refresher(
        app_state.event_bus.clone(),
        app_state.db.clone(),
        serve_token.clone(),
    );

    // Start webhooks v2 producer: subscribes to EventBus and enqueues rows
    // into webhook_deliveries. The delivery worker (woken on enqueue) drives
    // actual HTTP delivery. See backend/src/services/webhook_producer.rs.
    //
    // Gated behind WEBHOOKS_V2_PRODUCER_ENABLED (default off) so v1.1.9
    // ships the dual-write code path dark. Operators flip the flag once
    // they have rotated migrated webhook secrets and verified delivery.
    let producer_enabled = std::env::var("WEBHOOKS_V2_PRODUCER_ENABLED")
        .map(|v| v == "true" || v == "1")
        .unwrap_or(false);
    if producer_enabled {
        artifact_keeper_backend::services::webhook_producer::start_webhook_producer(
            app_state.event_bus.clone(),
            app_state.db.clone(),
            serve_token.clone(),
        );
        tracing::info!("Webhook producer started (WEBHOOKS_V2_PRODUCER_ENABLED=true)");
    } else {
        tracing::info!(
            "Webhook producer disabled (set WEBHOOKS_V2_PRODUCER_ENABLED=true to enable)"
        );
    }

    // Start the bounded download-event dispatcher (#2522): a bounded queue +
    // fixed pool of flush workers that batch-INSERT the download-path
    // side-effect writes (download_statistics + ARTIFACT_DOWNLOADED audit).
    // Replaces the per-request `tokio::spawn`s so a download flood against a
    // slow/failing event store sheds telemetry (bounded, counted) instead of
    // growing detached tasks + pool connections without bound. Started before
    // the HTTP servers bind so no request can observe an uninstalled
    // dispatcher. Sizing: DOWNLOAD_EVENT_QUEUE_DEPTH / DOWNLOAD_EVENT_FLUSH_WORKERS.
    artifact_keeper_backend::services::download_event_dispatch::start_download_event_dispatch(
        app_state.db.clone(),
        serve_token.clone(),
    );

    app_state
        .setup_required
        .store(setup_required, std::sync::atomic::Ordering::Relaxed);
    let state = Arc::new(app_state);

    // Prime the runtime guest-access handle (#867) with a real read before
    // serving anything. Refuse to start if it fails: an instance an admin
    // locked down through the API must not come up on the default (open).
    let guest_access = state.guest_access_policy.try_refresh().await.map_err(|e| {
        artifact_keeper_backend::error::AppError::Database(format!(
            "failed to read the guest-access setting at startup: {e}"
        ))
    })?;

    // Guest access is on by default for backward compatibility; a fresh install
    // still exposes nothing because repositories are private unless marked
    // public. Say so, loudly and once, when both are true (#3489).
    {
        use artifact_keeper_backend::api::middleware::guest_access;
        let public_repositories = guest_access::public_repository_count(&state.db).await?;
        if let Some(message) =
            guest_access::startup_notice(guest_access.enabled, public_repositories)
        {
            tracing::warn!(
                event = "guest_access_public_repositories",
                public_repositories,
                "{message}"
            );
        }
    }

    // Fan out authorization-cache and npm computed-packument invalidations
    // from other replicas via Postgres LISTEN/NOTIFY (migration 142 triggers
    // + services/cache_invalidation.rs; the packument event is emitted
    // application-side on local npm writes, #2490). Awaited so the initial LISTEN and the
    // conservative startup flush complete before requests are served; if the
    // connection fails the spawned task retries with backoff while requests
    // proceed under TTL-bound staleness.
    // Detached deliberately: lifecycle is governed by the shutdown token.
    let _cache_invalidation_task = cache_invalidation::start_cache_invalidation_listener(
        db_pool.clone(),
        cache_invalidation::CacheInvalidationHandles {
            repo_cache: state.repo_cache.clone(),
            repo_miss_cache: state.repo_miss_cache.clone(),
            permission_service: state.permission_service.clone(),
            npm_packument_cache: state.npm_packument_cache.clone(),
            cargo_index_cache: Some(state.index_cache.clone()),
        },
        // Served requests read the caches it invalidates, so it runs until
        // the listeners close (#5921).
        serve_token.clone(),
    )
    .await;

    // Keep this replica's WASM plugins in step with installs, enables,
    // disables, reloads and uninstalls made through any replica (#6639).
    // Detached deliberately: lifecycle is governed by the shutdown token.
    if let Some(wasm_service) = state.wasm_plugin_service.clone() {
        let _plugin_sync_task =
            artifact_keeper_backend::services::wasm_plugin_replicas::start_plugin_sync_listener(
                wasm_service,
                serve_token.clone(),
            )
            .await;
    }

    // #5288: install UPSTREAM_JOBS_PAUSED before the first scheduled upstream
    // job can tick, and say once which jobs the switch holds off.
    {
        use artifact_keeper_backend::services::upstream_pause;
        upstream_pause::set_env_default(config.upstream_jobs_paused);
        let pause_state = upstream_pause::state(&db_pool).await;
        if let Some(message) = upstream_pause::startup_message(&pause_state) {
            tracing::warn!(event = "upstream_jobs_paused", "{message}");
        }
    }

    // #4184: resume the conda warm jobs a previous process left running.
    // Detached deliberately: lifecycle is governed by the shutdown token.
    let _conda_warm_resume = artifact_keeper_backend::api::handlers::conda_warm::spawn_resume(
        state.clone(),
        runtime_shutdown_token.clone(),
    );

    // #2249: proactive packument invalidation from npm's replication feed.
    // Opt-in (NPM_UPSTREAM_FEED_ENABLED); one replica consumes cluster-wide
    // via an advisory lock. Detached deliberately: lifecycle is governed by
    // the shutdown token.
    let _upstream_feed_task =
        artifact_keeper_backend::services::upstream_feed::spawn_npm_feed_consumer(
            &config,
            db_pool.clone(),
            state.npm_packument_cache.clone(),
            runtime_shutdown_token.clone(),
            state.upstream_feed_status.clone(),
        );

    // #4173: fill the stored CEP-16 shards of conda channels that held
    // packages before the shard tables existed, in bounded, resumable
    // batches. Exits once every repository is done. Detached deliberately:
    // lifecycle is governed by the shutdown token.
    artifact_keeper_backend::api::handlers::conda::spawn_conda_shard_backfill(
        db_pool.clone(),
        runtime_shutdown_token.clone(),
    );

    // #5005: remove the shard synthesis spill directories a previous process
    // killed mid-synthesis (SIGKILL, OOM) left in TMPDIR. Off the startup
    // path; only directories untouched for an hour.
    let _conda_spill_sweep =
        artifact_keeper_backend::api::handlers::conda::sweep_conda_shard_synth_spills();

    // Instance quotas: add this replica's download transfer count to the
    // shared monthly counter, and keep the quota gauges current.
    let _transfer_quota_flusher = state.transfer_meter.spawn_flusher();
    // #5191: read how full the storage volume is, for the disk thresholds.
    let _disk_monitor = artifact_keeper_backend::services::quota::disk::spawn_monitor(
        &state.config,
        runtime_shutdown_token.clone(),
    );
    if state.config.quotas.storage_quota_bytes > 0 || state.config.quotas.transfer_quota_bytes > 0 {
        tracing::info!(
            storage_quota_bytes = state.config.quotas.storage_quota_bytes,
            transfer_quota_bytes = state.config.quotas.transfer_quota_bytes,
            transfer_grace_percent = state.config.quotas.transfer_grace_percent,
            "instance quotas enabled"
        );
    }

    // #4311: resume repository delete jobs that are pending or whose replica
    // died mid-delete (their claim lapsed).
    artifact_keeper_backend::api::handlers::repositories::spawn_repository_delete_resumer(
        state.clone(),
        runtime_shutdown_token.clone(),
    );

    // #5284: resume proxy-cache seed jobs that are pending or whose replica
    // died or restarted mid-seed (their claim lapsed).
    artifact_keeper_backend::api::handlers::repositories::spawn_cache_seed_resumer(
        state.clone(),
        runtime_shutdown_token.clone(),
    );

    // #4544: build the repodata of changed hosted RPM roots in the
    // background and serve it from storage. Every replica ticks; a lease per
    // root lets one of them build it. Detached deliberately: lifecycle is
    // governed by the shutdown token.
    artifact_keeper_backend::services::rpm_repodata_builder::spawn(
        state.clone(),
        runtime_shutdown_token.clone(),
    );

    // #5253: hourly upstream sync of Remote MCP registries. Every replica
    // ticks; a scheduler lease picks one per tick and a per-repository
    // cluster lock keeps a manual trigger from overlapping a run.
    artifact_keeper_backend::services::mcp_remote::spawn(
        state.clone(),
        runtime_shutdown_token.clone(),
    );

    // #5253: the MCP registry's async package resolver (fills Remote backing
    // repositories for versions published `resolving`). Every replica ticks;
    // jobs are row-claimed.
    artifact_keeper_backend::services::mcp_resolver::spawn(
        state.clone(),
        runtime_shutdown_token.clone(),
    );

    // Spawn background schedulers (metrics snapshots, health monitor, lifecycle)
    scheduler_service::spawn_all(
        db_pool.clone(),
        config.clone(),
        scheduler_storage,
        storage_registry.clone(),
        state.smtp_service.clone(),
        state.event_bus.clone(),
        advisory_client.clone(),
        state.proxy_service.clone(),
        state.npm_packument_cache.clone(),
        artifact_keeper_backend::services::lifecycle_service::SweepDerivedState::from_state(&state),
    );

    // Drains the durable scan queue (migration 362) when SCAN_QUEUE_ENABLED and
    // SCAN_WORKER_ENABLED are both on, before the listeners bind
    artifact_keeper_backend::services::scan_worker::spawn_scan_worker(
        match worker_scanner_service {
            Some(scanner) => {
                artifact_keeper_backend::services::scan_worker::state_with_worker_scanner(
                    &state, scanner,
                )
            }
            None => state.clone(),
        },
        runtime_shutdown_token.clone(),
    );

    // #5177: keep each scanner's vulnerability-database age (API + gauges)
    // current and warn when it passes SCAN_VULN_DB_MAX_AGE_HOURS.
    artifact_keeper_backend::services::vuln_db_status::spawn_refresher(
        state.clone(),
        runtime_shutdown_token.clone(),
    );

    // #5178: keep the conda->PyPI alias map current (file or optional URL)
    // and warn when a loaded mapping passes its configured age. Does nothing
    // when neither a refresh URL nor an age limit is configured.
    artifact_keeper_backend::services::conda_identity::spawn_refresher(
        runtime_shutdown_token.clone(),
    );

    // Keep a handle for the gRPC server before the sync worker consumes db_pool
    let grpc_db_pool = db_pool.clone();
    let migration_db_pool = db_pool.clone();

    // Spawn background sync worker for peer replication
    artifact_keeper_backend::services::sync_worker::spawn_sync_worker(
        db_pool,
        storage_registry.clone(),
    )
    .await;
    tracing::info!("Sync worker started");

    // Conditionally clone state for the metrics listener before the router takes
    // ownership. The clone only happens when METRICS_PORT is actually configured.
    let metrics_state = config.metrics_port.map(|_| state.clone());

    // Trusted-proxy ranges for the `http_request` span builder below (#4195),
    // shared into the per-request closure without copying the list.
    let trace_context_trusted_proxies: std::sync::Arc<
        [artifact_keeper_backend::api::middleware::rate_limit::CidrRange],
    > = config.rate_limit_trusted_proxy_cidrs.clone().into();

    // With trusted proxies configured but no XFF_TRUSTED_FOR_AUTHZ
    // assertion, authorization-grade client-IP resolution fails closed:
    // IP-conditioned permission rules (#1849) deny every proxied request and
    // auth-audit rows record NULL for the client IP. That is the safe
    // default — a proxy that does not append XFF leaves the chain wholly
    // attacker-controlled — but it surprises operators whose topology IS
    // appending, so say so loudly at startup.
    if !config.rate_limit_trusted_proxy_cidrs.is_empty() && !config.xff_trusted_for_authz {
        tracing::warn!(
            "RATE_LIMIT_TRUSTED_PROXY_CIDRS is set but XFF_TRUSTED_FOR_AUTHZ is not: \
             IP-conditioned permission rules (allowed_cidrs) and auth-audit IP attribution \
             resolve the client as UNKNOWN for requests arriving through trusted proxies \
             (fail closed). Set XFF_TRUSTED_FOR_AUTHZ=true only after confirming every \
             trusted proxy APPENDS X-Forwarded-For (Caddy and ingress-nginx do; Envoy \
             Gateway passes inbound XFF through unsanitized)."
        );
    }

    // Build router
    let app = Router::new()
        .merge(api::routes::create_router(state))
        .layer(axum::middleware::from_fn(
            artifact_keeper_backend::api::middleware::metrics::metrics_middleware,
        ))
        .layer({
            // In production the frontend is served from the same origin, so
            // credentials + same-origin work without an explicit allow-origin.
            // In development the Next.js dev server runs on a different port,
            // so we must whitelist that origin and enable credentials.
            // Private-network origins (192.168.x.x, 10.x.x.x, 172.16-31.x.x,
            // 127.x.x.x) are always allowed in development mode.
            if std::env::var("ENVIRONMENT").unwrap_or_default() == "development" {
                let explicit_origins: Vec<String> = std::env::var("CORS_ORIGINS")
                    .unwrap_or_else(|_| "http://localhost:3000".into())
                    .split(',')
                    .map(|s| s.trim().to_owned())
                    .collect();
                CorsLayer::new()
                    .allow_origin(AllowOrigin::predicate(
                        move |origin: &axum::http::HeaderValue, _req| {
                            let origin_str = origin.to_str().unwrap_or("");
                            if explicit_origins.iter().any(|o| o == origin_str) {
                                return true;
                            }
                            // Allow any private-network / loopback origin
                            if let Some(host) = origin_str
                                .strip_prefix("http://")
                                .or_else(|| origin_str.strip_prefix("https://"))
                            {
                                let host = host.split(':').next().unwrap_or("");
                                if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
                                    return ip.is_private() || ip.is_loopback();
                                }
                                return host == "localhost";
                            }
                            false
                        },
                    ))
                    .allow_methods([
                        Method::GET,
                        Method::POST,
                        Method::PUT,
                        Method::PATCH,
                        Method::DELETE,
                        Method::OPTIONS,
                    ])
                    .allow_headers([
                        header::CONTENT_TYPE,
                        header::AUTHORIZATION,
                        header::ACCEPT,
                        header::COOKIE,
                        X_MARKET_CLIENT_ID,
                        X_MARKET_USER_ID,
                        VSCODE_SESSION_ID,
                        X_MARKET_SEARCH_ACTIVITY_ID,
                    ])
                    .allow_credentials(true)
            } else {
                // Production: use CORS_ORIGINS env var if set, otherwise same-origin only
                let origins_str = std::env::var("CORS_ORIGINS").unwrap_or_default();
                if origins_str.is_empty() {
                    CorsLayer::new()
                } else {
                    let origins: Vec<_> = origins_str
                        .split(',')
                        .map(|s| s.trim().parse().expect("invalid CORS origin"))
                        .collect();
                    CorsLayer::new()
                        .allow_origin(AllowOrigin::list(origins))
                        .allow_methods([
                            Method::GET,
                            Method::POST,
                            Method::PUT,
                            Method::PATCH,
                            Method::DELETE,
                            Method::OPTIONS,
                        ])
                        .allow_headers([
                            header::CONTENT_TYPE,
                            header::AUTHORIZATION,
                            header::ACCEPT,
                            X_MARKET_CLIENT_ID,
                            X_MARKET_USER_ID,
                            VSCODE_SESSION_ID,
                            X_MARKET_SEARCH_ACTIVITY_ID,
                        ])
                }
            }
        })
        // #5253: a refusal the shared middleware gives on an `/mcp/` path is
        // re-rendered as problem+json with `no-store` (and the read routes'
        // CORS headers); every other path passes through untouched.
        .layer(axum::middleware::from_fn(
            artifact_keeper_backend::api::handlers::mcp::mcp_surface_guard,
        ))
        // #5253: MCP registry read routes answer cross-origin preflights
        // themselves (any origin, GET only, no credentials); the instance CORS
        // layer above would otherwise answer them same-origin.
        .layer(axum::middleware::from_fn(
            artifact_keeper_backend::api::handlers::mcp::mcp_cors_preflight,
        ))
        // VS Code gallery and asset routes (and public hosted VSIX downloads
        // opting in via response extension) answer cross-origin preflights and
        // requests for desktop/web editors (such as `Origin: vscode-file://vscode-app`)
        // with `Access-Control-Allow-Origin: *` and no credentials; the
        // instance CORS layer above would otherwise omit
        // `Access-Control-Allow-Origin` for origins outside `CORS_ORIGINS`.
        .layer(axum::middleware::from_fn(
            artifact_keeper_backend::api::handlers::vscode::vscode_gallery_cors,
        ))
        .layer(axum::middleware::from_fn(
            artifact_keeper_backend::api::middleware::security_headers::security_headers_middleware,
        ))
        // #5623 / #5701: a deliberate 5xx (a member outage's 503, a quota
        // 507) is not logged again as an ERROR `response failed` line.
        .layer(artifact_keeper_backend::api::middleware::request_span::http_trace_layer().make_span_with(
            move |request: &axum::http::Request<axum::body::Body>| {
                // Inbound W3C trace context is adopted only from trusted
                // proxies once RATE_LIMIT_TRUSTED_PROXY_CIDRS is set (#4195).
                artifact_keeper_backend::api::middleware::tracing::make_http_request_span(
                    request,
                    &trace_context_trusted_proxies,
                )
            },
        )
        // Status, body size and 5xx error status onto the same span (#4455),
        // then the default DEBUG "finished processing request" event.
        .on_response(
            artifact_keeper_backend::api::middleware::request_span::RecordResponseOnSpan::default(),
        ));

    // #5253: optional host-level MCP registry (`/v0.1/...`, `/v0/...`).
    let app = artifact_keeper_backend::api::handlers::mcp_edges::mount_default_repo(
        app,
        artifact_keeper_backend::api::handlers::mcp_edges::default_repo_from_env(
            std::env::var("MCP_DEFAULT_REPO").ok().as_deref(),
        ),
    );

    // The listeners close on `serve_token`, after the shutdown drain
    // (#5921); see where it is created in run_server.
    let shutdown_token = serve_token.clone();

    // Start HTTP server
    let addr: SocketAddr = config.bind_address.parse()?;

    // Start gRPC server on a separate port. A missing or unparseable
    // GRPC_PORT falls back to 9090; only a valid explicit one counts as
    // configured for the bind-failure rule below (#6213).
    let grpc_port_configured = std::env::var("GRPC_PORT")
        .ok()
        .and_then(|v| v.parse::<u16>().ok());
    let grpc_port = grpc_port_configured.unwrap_or(9090);
    // `SocketAddr::new` rather than a `format!`ed string so an IPv6 bind IP
    // (`::1`) needs no brackets (#2161).
    let grpc_addr = SocketAddr::new(config.grpc_bind_ip, grpc_port);

    // #6213: every listener is bound before anything is served. Two
    // explicitly configured listeners on the same address refuse startup; the
    // implicit gRPC default yields to HTTP or METRICS_PORT with an ERROR (see
    // `plan_listeners`).
    let listener_plan = api::serve::plan_listeners(
        addr,
        grpc_addr,
        grpc_port_configured.is_some(),
        config
            .metrics_port
            .map(|port| SocketAddr::new(config.metrics_bind_ip, port)),
    )
    .map_err(|e| {
        artifact_keeper_backend::error::AppError::Config(format!(
            "Listener configuration: {e}; give each listener its own port"
        ))
    })?;
    if let Some(msg) = &listener_plan.grpc_disabled {
        tracing::error!("{msg}");
    }

    // METRICS_PORT binds before gRPC, so the implicit gRPC default loses any
    // clash the planner missed. A metrics bind failure, or a gRPC one with
    // GRPC_PORT set, fails startup; with GRPC_PORT unset gRPC is logged off,
    // as before (#6213).
    let metrics_listener_addr = listener_plan.metrics.clone();
    let api::serve::BoundListeners {
        grpc: grpc_listener,
        metrics: metrics_listener,
    } = api::serve::bind_planned_listeners(&listener_plan, grpc_port_configured.is_some())
        .await
        .map_err(|e| artifact_keeper_backend::error::AppError::Config(e.to_string()))?;

    // Reuse the existing pool instead of creating a second one (PgPool is Arc-backed)
    let sbom_server = SbomGrpcServer::new(grpc_db_pool.clone());
    let cve_history_server = CveHistoryGrpcServer::new(grpc_db_pool.clone());
    let security_policy_server = SecurityPolicyGrpcServer::new(grpc_db_pool.clone());

    // gRPC auth interceptor - validates JWT Bearer tokens. Pass the shared
    // PgPool so the interceptor can consult the replica-safe credential-change
    // watermark on every request (#1173 / PR #1190 review). Without the pool
    // the interceptor would only see in-memory invalidations made on this
    // replica, leaving a stale-token window equal to the JWT lifetime after a
    // password reset / TOTP change on a peer replica.
    let grpc_auth = artifact_keeper_backend::grpc::auth_interceptor::AuthInterceptor::new(
        &config.jwt_secret,
        Some(grpc_db_pool),
    );

    // Info-disclosure hardening (#2226): gRPC server reflection lets an
    // unauthenticated peer enumerate the entire service catalog + message
    // schemas, so it is registered only when explicitly enabled
    // (GRPC_REFLECTION_ENABLED). Data-plane RPCs stay protected by the auth
    // interceptor either way.
    let grpc_reflection_enabled = config.grpc_reflection_enabled;

    let grpc_auth_sbom = grpc_auth.clone();
    let grpc_auth_cve = grpc_auth.clone();
    let grpc_auth_policy = grpc_auth;
    let grpc_shutdown_token = shutdown_token.clone();
    if let Some(grpc_listener) = grpc_listener {
        tokio::spawn(async move {
            // Logged once the port is bound (#6213).
            tracing::info!("gRPC server listening on {}", grpc_addr);
            #[allow(clippy::result_large_err)]
            let sbom_interceptor = move |req| grpc_auth_sbom.intercept(req);
            #[allow(clippy::result_large_err)]
            let cve_interceptor = move |req| grpc_auth_cve.intercept(req);
            #[allow(clippy::result_large_err)]
            let policy_interceptor = move |req| grpc_auth_policy.intercept(req);
            let mut server = TonicServer::builder()
                .add_service(SbomServiceServer::with_interceptor(
                    sbom_server,
                    sbom_interceptor,
                ))
                .add_service(CveHistoryServiceServer::with_interceptor(
                    cve_history_server,
                    cve_interceptor,
                ))
                .add_service(SecurityPolicyServiceServer::with_interceptor(
                    security_policy_server,
                    policy_interceptor,
                ));
            if grpc_reflection_enabled {
                // Include file descriptor for gRPC reflection
                let reflection_service = tonic_reflection::server::Builder::configure()
                    .register_encoded_file_descriptor_set(include_bytes!(concat!(
                        env!("OUT_DIR"),
                        "/sbom_descriptor.bin"
                    )))
                    .build_v1()
                    .expect("Failed to build reflection service");
                server = server.add_service(reflection_service);
                tracing::info!("gRPC server reflection enabled");
            }
            // TCP_NODELAY on, as `serve_with_shutdown` sets by default.
            let incoming =
                tonic::transport::server::TcpIncoming::from(grpc_listener).with_nodelay(Some(true));
            if let Err(e) = server
                .serve_with_incoming_shutdown(incoming, grpc_shutdown_token.cancelled())
                .await
            {
                tracing::error!("gRPC server error: {}", e);
            }
            tracing::info!("gRPC server shut down");
        });
    }

    // Optionally start an unauthenticated metrics-only listener on METRICS_PORT.
    if let (Some(metrics_listener), Some(metrics_addr), Some(metrics_state)) = (
        metrics_listener,
        metrics_listener_addr.map(|l| l.addr),
        metrics_state,
    ) {
        tracing::warn!(
            port = metrics_addr.port(),
            bind_ip = %metrics_addr.ip(),
            "Starting unauthenticated metrics listener - \
             ensure this port is not reachable from untrusted networks"
        );
        let metrics_shutdown = shutdown_token.clone();
        let header_read_timeout = config.http_header_read_timeout();
        let keep_alive_timeout = config.http_keep_alive_timeout();
        tokio::spawn(async move {
            let metrics_app = Router::new()
                .route(
                    "/metrics",
                    axum::routing::get(api::handlers::health::metrics),
                )
                .with_state(metrics_state);
            tracing::info!("Metrics listener on {}", metrics_addr);
            if let Err(e) = artifact_keeper_backend::api::serve::serve(
                metrics_listener,
                metrics_app.into_make_service(),
                header_read_timeout,
                keep_alive_timeout,
                async move { metrics_shutdown.cancelled().await },
            )
            .await
            {
                tracing::error!("Metrics listener error: {}", e);
            }
            tracing::info!("Metrics listener shut down");
        });
    }

    let http_shutdown_token = shutdown_token.clone();
    // #4647: the accept queue a CPU-starved process drains slowly. Logged so
    // an operator can see what the kernel actually granted.
    let listen_backlog = config.http_listen_backlog();
    let somaxconn = artifact_keeper_backend::api::serve::read_somaxconn();
    let listener = artifact_keeper_backend::api::serve::bind_listener(addr, listen_backlog).await?;
    tracing::info!("HTTP server listening on {}", addr);
    tracing::info!(
        requested = ?listen_backlog,
        somaxconn = ?somaxconn,
        effective = ?artifact_keeper_backend::api::serve::effective_listen_backlog(
            listen_backlog,
            somaxconn
        ),
        "HTTP listener accept backlog (HTTP_LISTEN_BACKLOG; unset = OS maximum)"
    );
    if let (Some(requested), Some(cap)) = (listen_backlog, somaxconn) {
        if requested > cap {
            tracing::warn!(
                "HTTP_LISTEN_BACKLOG={requested} exceeds net.core.somaxconn={cap}; the kernel \
                 caps the accept queue at {cap}. Raise the sysctl to use the larger value."
            );
        }
    }
    // Install `ConnectInfo<SocketAddr>` so the TCP peer address is available
    // in request extensions. Without it, `extract_client_ip_addr` never sees
    // a peer and the per-IP rate-limit key degenerates to the constant
    // `ip:unknown` bucket for every unauthenticated request (direct-to-backend
    // topology with no X-Forwarded-For), collapsing the login limiter into a
    // single global counter that 429s every account at once. It is also load-
    // bearing for the trusted-proxy X-Forwarded-For gate (#2023): the gate
    // keys on the real TCP peer and only believes XFF when that peer is a
    // configured trusted proxy.
    //
    // Boot-time guard (#2023): fail fast on startup if this wiring is ever
    // dropped (e.g. a future refactor reverting to a plain
    // `app.into_make_service()`), rather than silently degrading every
    // per-IP / login limiter to a single shared bucket. The probe runs the
    // EXACT `connect_info_make_service` adapter used by the serve call below,
    // applied to a sentinel clone of the real router, so any change that stops
    // injecting `ConnectInfo` fails here at startup. Gated to the serve path
    // so unit tests that build the Router directly never trip it.
    assert_connect_info_wired(app.clone()).await;
    //
    // Served through `api::serve` rather than `axum::serve` so slow clients
    // are bounded by HTTP_HEADER_READ_TIMEOUT_SECS (#4665) and idle keep-alive
    // connections by HTTP_KEEP_ALIVE_TIMEOUT_SECS (#7509): axum 0.7 sets no
    // hyper timer, so a client trickling its request head held the socket
    // indefinitely.
    artifact_keeper_backend::api::serve::serve(
        listener,
        connect_info_make_service(app),
        config.http_header_read_timeout(),
        config.http_keep_alive_timeout(),
        async move { http_shutdown_token.cancelled().await },
    )
    .await?;

    tracing::info!("HTTP server shut down");

    // #6253: a migration worker may be mid-transfer and never reach its next
    // status check before the process exits
    artifact_keeper_backend::services::migration_service::pause_jobs_on_shutdown(
        migration_db_pool.clone(),
        artifact_keeper_backend::services::cluster_work::WorkerIdentity::for_process().as_str(),
    )
    .await;

    // #5921: hand the singleton jobs this process holds to the next replica
    // now rather than at their lease TTL. The jobs were told to stop when
    // the drain began; wait for them until the bounded job-wait deadline set
    // then (#6487), and leave the lease of any still running to lapse, so no
    // other replica starts one while it may still run here.
    let still_running = artifact_keeper_backend::services::cluster_work::wait_for_scheduler_jobs(
        artifact_keeper_backend::services::shutdown_drain::scheduler_job_wait_deadline()
            .unwrap_or_else(tokio::time::Instant::now),
    )
    .await;
    if !still_running.is_empty() {
        tracing::warn!(
            running_scheduler_jobs = still_running.len(),
            "shutdown: scheduler jobs still running at the end of the job wait; their leases lapse at their TTL"
        );
    }
    let released =
        artifact_keeper_backend::services::cluster_work::release_scheduler_leases_held_by(
            &migration_db_pool,
            artifact_keeper_backend::services::cluster_work::WorkerIdentity::for_process().as_str(),
            &still_running,
        )
        .await;
    tracing::info!(released_scheduler_leases = released, "shutdown complete");

    Ok(())
}

/// The single source of truth for installing `ConnectInfo<SocketAddr>` on the
/// HTTP serve path (#2023). Both the real `api::serve::serve` call and the boot-time
/// guard route through this adapter, so the guard validates exactly the wiring
/// that is served — reverting it (e.g. to a plain `into_make_service()`) is a
/// one-line change here that the guard then catches at startup.
fn connect_info_make_service(
    app: Router,
) -> axum::extract::connect_info::IntoMakeServiceWithConnectInfo<Router, std::net::SocketAddr> {
    app.into_make_service_with_connect_info::<std::net::SocketAddr>()
}

/// Boot-time assertion that the serve-path `ConnectInfo<SocketAddr>` wiring
/// actually injects the TCP peer address into request extensions (#2023).
///
/// Appends a sentinel `ConnectInfo`-reading route to the real router, wraps it
/// with the SAME [`connect_info_make_service`] adapter the server uses, drives
/// one synthetic connection through it, and panics if the handler does not
/// observe the peer. A future change that stops wiring `ConnectInfo` (reverting
/// to a plain `into_make_service()`) fails this probe at startup instead of
/// silently collapsing every per-IP / login rate-limit bucket into one shared
/// counter. Called only from the serve path, so unit tests that build the
/// Router directly are unaffected.
async fn assert_connect_info_wired(app: Router) {
    use axum::extract::connect_info::Connected;
    use std::net::SocketAddr;
    use tower::Service;

    const PROBE_PATH: &str = "/__connect_info_boot_probe__";

    // A fake connected stream that reports a fixed peer address, mirroring how
    // `axum::serve` feeds accepted TCP connections to the make-service.
    #[derive(Clone)]
    struct ProbeStream(SocketAddr);
    impl Connected<ProbeStream> for SocketAddr {
        fn connect_info(target: ProbeStream) -> Self {
            target.0
        }
    }

    let probe_peer: SocketAddr = "203.0.113.123:54321".parse().expect("probe peer parses");
    // Sentinel route on the REAL router so the probe exercises the same
    // make-service wiring that will serve production traffic.
    let app = app.route(
        PROBE_PATH,
        axum::routing::get(
            |axum::extract::ConnectInfo(peer): axum::extract::ConnectInfo<SocketAddr>| async move {
                peer.to_string()
            },
        ),
    );

    let mut make = connect_info_make_service(app);
    // `MakeService::call` yields the per-connection service for this peer.
    let mut svc = make
        .call(ProbeStream(probe_peer))
        .await
        .expect("connect-info make-service must produce a per-connection service");
    let request = axum::http::Request::builder()
        .uri(PROBE_PATH)
        .body(axum::body::Body::empty())
        .expect("probe request builds");
    let response = svc.call(request).await.expect("probe request must route");
    let status = response.status();
    assert!(
        status.is_success(),
        "ConnectInfo<SocketAddr> wiring is not active: boot probe returned {status} \
         (expected the serve path's connect_info_make_service to inject the peer)"
    );
    #[allow(clippy::disallowed_methods)]
    // STREAMING-EXEMPT: 64-byte boot self-probe body; not an artifact path (#1608)
    let body = axum::body::to_bytes(response.into_body(), 64)
        .await
        .expect("probe body");
    let observed = String::from_utf8_lossy(&body);
    assert_eq!(
        observed,
        probe_peer.to_string(),
        "ConnectInfo<SocketAddr> wiring did not propagate the TCP peer to request \
         extensions (observed {observed:?}); the per-IP / login rate-limit keying \
         would silently collapse to a single shared bucket"
    );
}

// ---------------------------------------------------------------------------
// Platform-specific entrypoints
// ---------------------------------------------------------------------------

/// `artifact-keeper healthcheck [URL]`: the image's HEALTHCHECK probe, run
/// before any runtime or config is built (see `cli::healthcheck`). Exits the
/// process when the subcommand is given; returns otherwise.
fn run_healthcheck_subcommand_if_requested() {
    use artifact_keeper_backend::cli::healthcheck;
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some(healthcheck::SUBCOMMAND) {
        std::process::exit(healthcheck::run(&args[2..]));
    }
}

/// `artifact-keeper tls-probe URL`: one HTTPS GET through the outbound HTTP
/// client, to check which TLS key exchange the shipped binary offers (see
/// `cli::tls_probe`, #6752). Exits the process when the subcommand is given.
fn run_tls_probe_subcommand_if_requested() {
    use artifact_keeper_backend::cli::tls_probe;
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some(tls_probe::SUBCOMMAND) {
        std::process::exit(tls_probe::run(&args[2..]));
    }
}

/// `artifact-keeper db-migrate`: apply the schema migrations and exit (see
/// `cli::db_migrate`). Exits the process when the subcommand is given.
fn run_db_migrate_subcommand_if_requested() {
    use artifact_keeper_backend::cli::db_migrate;
    let args: Vec<String> = std::env::args().collect();
    if db_migrate::requested(&args) {
        std::process::exit(db_migrate::main(&args));
    }
}

#[cfg(not(windows))]
fn main() -> std::process::ExitCode {
    run_healthcheck_subcommand_if_requested();
    run_tls_probe_subcommand_if_requested();
    run_db_migrate_subcommand_if_requested();
    let result = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("Failed to create tokio runtime")
        .block_on(run_server(None));
    artifact_keeper_backend::telemetry::exit_code(result)
}

#[cfg(windows)]
fn main() -> Result<()> {
    use artifact_keeper_backend::error::AppError;

    run_healthcheck_subcommand_if_requested();
    run_tls_probe_subcommand_if_requested();
    run_db_migrate_subcommand_if_requested();
    let args: Vec<String> = std::env::args().collect();

    if args.iter().any(|a| a == "--service") {
        windows_service::run_as_service().map_err(|e| {
            eprintln!("Service error: {e}");
            AppError::Config(e.to_string())
        })
    } else if args.iter().any(|a| a == "--install") {
        windows_service::install_service(&args).map_err(|e| {
            eprintln!("Install error: {e}");
            AppError::Config(e.to_string())
        })
    } else if args.iter().any(|a| a == "--uninstall") {
        windows_service::uninstall_service().map_err(|e| {
            eprintln!("Uninstall error: {e}");
            AppError::Config(e.to_string())
        })
    } else {
        // Console mode: same as Linux/macOS
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("Failed to create tokio runtime");
        runtime.block_on(run_server(None))
    }
}

/// Initialize the WASM plugin system (T068).
///
/// Creates the plugin registry, loads active plugins from the database,
/// and returns both the registry and the plugin service.
async fn initialize_wasm_plugins_if_enabled(
    config: &Config,
    db_pool: sqlx::PgPool,
    plugins_dir: PathBuf,
) -> Result<Option<(Arc<PluginRegistry>, Arc<WasmPluginService>)>> {
    if !config.plugins_enabled {
        tracing::info!(
            event = "plugins_disabled_by_operator",
            "WASM plugin runtime disabled by operator"
        );
        return Ok(None);
    }

    initialize_wasm_plugins(
        db_pool,
        plugins_dir,
        config.plugins_require_signed,
        config.plugins_trusted_pubkey.clone(),
        config.plugins_require_signed_manifest,
    )
    .await
    .map(Some)
}

async fn initialize_wasm_plugins(
    db_pool: sqlx::PgPool,
    plugins_dir: PathBuf,
    require_signed: bool,
    trusted_pubkey: Option<String>,
    require_signed_manifest: bool,
) -> Result<(Arc<PluginRegistry>, Arc<WasmPluginService>)> {
    tracing::info!("Initializing WASM plugin system");

    // Create plugin registry
    let registry = Arc::new(PluginRegistry::new().map_err(|e| {
        artifact_keeper_backend::error::AppError::Internal(format!(
            "Failed to create plugin registry: {}",
            e
        ))
    })?);

    // Create WASM plugin service. The signature policy gates the install/reload
    // ingress paths; startup loading below intentionally reuses already-trusted
    // DB records and is not re-gated.
    let wasm_service = Arc::new(
        WasmPluginService::new(
            db_pool.clone(),
            registry.clone(),
            plugins_dir.clone(),
            require_signed,
            trusted_pubkey,
        )
        .with_signed_manifest_required(require_signed_manifest),
    );

    // Ensure plugins directory exists
    wasm_service.ensure_plugins_dir().await?;

    // Project the compiled-in format handler registry into `format_handlers`
    // so the table describes the handlers this binary actually provides
    // (#3157). Idempotent; never overwrites an operator's enable/disable
    // choice or a WASM plugin's own row.
    match wasm_service.sync_core_format_handlers().await {
        Ok(rows) => tracing::info!("Core format handlers synchronized ({} rows)", rows),
        Err(e) => {
            // The registry listing degrades to whatever is already in the
            // table; that is not a reason to refuse to serve traffic.
            tracing::error!("Failed to synchronize core format handlers: {}", e);
        }
    }

    // Plugins installed before their module was kept in the database are
    // stored from this replica's file, when it has one, so every other
    // replica can load them too (#6639).
    match wasm_service.backfill_plugin_modules().await {
        Ok(0) => {}
        Ok(n) => tracing::info!("Stored {} plugin module(s) for other replicas", n),
        Err(e) => tracing::warn!("Could not store local plugin modules: {}", e),
    }

    // Load every active plugin from its stored module. A plugin this replica
    // cannot load is logged and counted, and its shared status is left alone:
    // another replica may load it fine (#6639).
    let report = wasm_service.reconcile_registry().await?;
    tracing::info!(
        "WASM plugin system initialized: {} plugins loaded, {} errors",
        report.loaded,
        report.failed
    );

    Ok((registry, wasm_service))
}

/// Initialize or retrieve the persistent peer identity for this instance.
///
/// The `is_local` row in `peer_instances` is reconciled from
/// `PEER_INSTANCE_NAME` / `PEER_PUBLIC_ENDPOINT` on EVERY boot, exactly like
/// `peer_instance_identity` — not only seeded at first boot — so env changes
/// after the initial deployment reach the Peers UI instead of it showing the
/// stale first-boot name/endpoint forever (#2832).
async fn init_peer_identity(db: &sqlx::PgPool, config: &Config) -> Result<uuid::Uuid> {
    // Check if identity already exists
    let existing: Option<uuid::Uuid> =
        sqlx::query_scalar("SELECT peer_instance_id FROM peer_instance_identity LIMIT 1")
            .fetch_optional(db)
            .await
            .map_err(|e| artifact_keeper_backend::error::AppError::Database(e.to_string()))?;

    let peer_instances =
        artifact_keeper_backend::services::peer_instance_service::PeerInstanceService::new(
            db.clone(),
        );

    let id = match existing {
        Some(id) => {
            // Update name/endpoint in case config changed
            sqlx::query(
                "UPDATE peer_instance_identity SET name = $1, endpoint_url = $2, updated_at = NOW()",
            )
            .bind(&config.peer_instance_name)
            .bind(&config.peer_public_endpoint)
            .execute(db)
            .await
            .map_err(|e| artifact_keeper_backend::error::AppError::Database(e.to_string()))?;
            id
        }
        None => {
            // Generate new identity
            let id = uuid::Uuid::new_v4();
            sqlx::query(
                "INSERT INTO peer_instance_identity (peer_instance_id, name, endpoint_url) VALUES ($1, $2, $3)",
            )
            .bind(id)
            .bind(&config.peer_instance_name)
            .bind(&config.peer_public_endpoint)
            .execute(db)
            .await
            .map_err(|e| artifact_keeper_backend::error::AppError::Database(e.to_string()))?;
            id
        }
    };

    peer_instances
        .reconcile_local_instance(
            &config.peer_instance_name,
            &config.peer_public_endpoint,
            &config.peer_api_key,
        )
        .await?;

    Ok(id)
}

/// Bootstrap an OIDC provider from environment variables.  This lets operators
/// configure OIDC entirely via env vars (OIDC_ISSUER, OIDC_CLIENT_ID,
/// OIDC_CLIENT_SECRET, etc.) without needing admin API access first.
///
/// The provider named by OIDC_NAME (default `default`) is reconciled on every
/// boot. If providers already exist but none carries that name, bootstrap skips
/// creation and warns rather than duplicating a pre-existing provider.
async fn bootstrap_oidc_from_env(db: &sqlx::PgPool) -> Result<()> {
    use artifact_keeper_backend::services::auth_config_service::{
        plan_provider_reconcile, AuthConfigService, ReconcileAction, UpdateOidcConfigRequest,
    };
    use artifact_keeper_backend::services::oidc_env_bootstrap::{
        plan_admin_group_reconcile, plan_mapping_reconcile, warn_discarded_mapping_keys,
        AdminGroupReconcile,
    };

    let req = match build_oidc_bootstrap_request() {
        Some(r) => r,
        None => {
            // #2819: the OIDC_* env vars are absent (removed or never set).
            // Any provider a previous boot seeded from the environment must
            // not outlive its configuration: disable (never delete) rows the
            // bootstrap owns, so the login page stops advertising a flow
            // that can no longer complete and local login recovers once no
            // enabled provider remains. Admin-created providers — and
            // env-seeded rows an admin later edited or toggled (which clears
            // the `env_seeded` marker) — are untouched.
            for name in AuthConfigService::disable_env_seeded_oidc(db).await? {
                tracing::warn!(
                    "Disabled OIDC provider '{}': it was seeded from OIDC_* environment \
                     variables that are no longer set. Re-set the env vars to re-enable it, \
                     or re-enable it via the admin API to take manual ownership.",
                    name
                );
            }
            return Ok(());
        }
    };

    // Reconcile the env-managed provider (matched by name) on every boot so
    // changing OIDC_* env and redeploying takes effect. Other (UI-created)
    // providers are left untouched.
    let existing = AuthConfigService::list_oidc(db).await?;
    let pairs: Vec<(uuid::Uuid, String)> =
        existing.iter().map(|c| (c.id, c.name.clone())).collect();

    match plan_provider_reconcile(&req.name, &pairs) {
        ReconcileAction::Create => {
            let mut req = req;
            // Record which mapping keys came from the environment (#3507) so
            // the next boot can tell an env-set key (removable by unsetting
            // the variable) from one an admin set through the admin API
            // (preserved). Nothing exists to discard on a create.
            req.attribute_mapping = Some(
                plan_mapping_reconcile(&serde_json::json!({}), req.attribute_mapping.as_ref())
                    .desired,
            );
            let config = AuthConfigService::create_oidc(db, req).await?;
            // Record env ownership so removing the env vars later disables
            // this row rather than leaving it advertised forever (#2819).
            AuthConfigService::mark_oidc_env_seeded(db, config.id).await?;
            tracing::info!(
                "Bootstrapped OIDC provider '{}' (id={}) from environment variables",
                config.name,
                config.id
            );
        }
        ReconcileAction::Update(id) => {
            let name = req.name.clone();
            let mut update: UpdateOidcConfigRequest = req.into();
            // `OIDC_ADMIN_GROUP` is env-definitive like every other key the
            // bootstrap writes: the conversion above replaces the whole
            // attribute_mapping, so an unset variable clears a persisted admin
            // group and group-based admin elevation stops (#3420). Log the
            // transition either way — silently changing who is admin, in
            // either direction, is the part operators cannot audit.
            if existing.iter().any(|c| c.id == id) {
                // #3507: the replace above is applied to a *complete* desired
                // mapping instead of the handful of keys OIDC_* derives, so
                // admin-API-set keys the environment does not own survive the
                // boot. Env-owned keys still win, and an env-owned key the
                // environment stopped setting is still deleted. Read from the
                // row because API responses drop the ownership marker (#7506)
                let current = AuthConfigService::get_oidc_stored_attribute_mapping(db, id).await?;
                let plan = plan_mapping_reconcile(&current, update.attribute_mapping.as_ref());
                warn_discarded_mapping_keys(&name, &plan.discarded);
                update.attribute_mapping = Some(plan.desired);
                match plan_admin_group_reconcile(update.admin_group.as_deref(), &current) {
                    AdminGroupReconcile::Set { from: None, to } => tracing::info!(
                        "OIDC provider '{}': OIDC_ADMIN_GROUP sets the admin group to '{}'",
                        name,
                        to
                    ),
                    AdminGroupReconcile::Set {
                        from: Some(from),
                        to,
                    } => tracing::info!(
                        "OIDC provider '{}': OIDC_ADMIN_GROUP changes the admin group from \
                         '{}' to '{}'",
                        name,
                        from,
                        to
                    ),
                    AdminGroupReconcile::Cleared(previous) => tracing::warn!(
                        "OIDC provider '{}': OIDC_ADMIN_GROUP is not set, so the persisted admin \
                         group '{}' is being cleared and members of that group will no longer be \
                         granted admin on login. Set OIDC_ADMIN_GROUP to keep it; the env \
                         bootstrap owns this provider's attribute mapping.",
                        name,
                        previous
                    ),
                    AdminGroupReconcile::Unchanged => {}
                }
            }
            let cfg = AuthConfigService::update_oidc(db, id, update).await?;
            // `update_oidc` clears the env-ownership marker (admin updates
            // take ownership); the bootstrap is the env, so re-assert it.
            AuthConfigService::mark_oidc_env_seeded(db, cfg.id).await?;
            tracing::info!(
                "Reconciled env-managed OIDC provider '{}' (id={}) from environment variables",
                name,
                cfg.id
            );
        }
        ReconcileAction::Skip(existing_name) => {
            tracing::warn!(
                "OIDC_* env set but an OIDC provider ('{}') already exists and none is named \
                 '{}'; env bootstrap skipped to avoid creating a duplicate. Set OIDC_NAME to the \
                 existing provider's name (or rename it to '{}') to let env vars manage it, or \
                 unset OIDC_*.",
                existing_name,
                req.name,
                req.name
            );
        }
    }

    Ok(())
}

/// Resolve a secret for a path where a broken `<NAME>_FILE` must not take the
/// process down (#4142): log the error — naming the variable and the path,
/// never the contents — and treat the secret as absent, exactly as if the
/// variable were unset.
fn env_secret_or_log(name: &str, on_error: &str) -> Option<String> {
    match artifact_keeper_backend::config::secret_or_env(name) {
        Ok(secret) => secret,
        Err(e) => {
            tracing::error!(error = %e, "{name}_FILE is set but unusable; {on_error}");
            None
        }
    }
}

/// Build a CreateOidcConfigRequest from OIDC_* environment variables.
/// Returns None if any of the three required env vars are missing or empty.
///
/// Reading the process environment is all this does; the assembly and every
/// reconcile decision live in `services::oidc_env_bootstrap` so they are
/// covered by the library's unit-test target (the binary target's tests are
/// not built by `cargo test --lib`).
fn build_oidc_bootstrap_request(
) -> Option<artifact_keeper_backend::services::auth_config_service::CreateOidcConfigRequest> {
    use artifact_keeper_backend::services::oidc_env_bootstrap::{
        build_oidc_request_from_values, OidcEnvVars,
    };

    build_oidc_request_from_values(OidcEnvVars {
        name: std::env::var("OIDC_NAME").ok(),
        issuer: std::env::var("OIDC_ISSUER").ok(),
        client_id: std::env::var("OIDC_CLIENT_ID").ok(),
        client_secret: env_secret_or_log("OIDC_CLIENT_SECRET", "not bootstrapping OIDC"),
        scopes: std::env::var("OIDC_SCOPES").ok(),
        groups_claim: std::env::var("OIDC_GROUPS_CLAIM").ok(),
        admin_group: std::env::var("OIDC_ADMIN_GROUP").ok(),
        redirect_uri: std::env::var("OIDC_REDIRECT_URI").ok(),
        username_claim: std::env::var("OIDC_USERNAME_CLAIM").ok(),
        email_claim: std::env::var("OIDC_EMAIL_CLAIM").ok(),
        display_name_claim: std::env::var("OIDC_DISPLAY_NAME_CLAIM").ok(),
        map_groups_to_groups: std::env::var("OIDC_MAP_GROUPS_TO_GROUPS").ok(),
        auto_create_users: std::env::var("OIDC_AUTO_CREATE_USERS").ok(),
        pkce_enabled: std::env::var("OIDC_PKCE_ENABLED").ok(),
        allowed_signing_algs: std::env::var("OIDC_ALLOWED_SIGNING_ALGS").ok(),
    })
}

/// Bootstrap an LDAP provider from environment variables.  This lets operators
/// configure LDAP entirely via env vars (LDAP_URL, LDAP_BASE_DN, LDAP_BIND_DN,
/// etc.) without needing admin API access first.  Mirrors
/// `bootstrap_oidc_from_env` (fixes #1434).
///
/// The provider named by LDAP_NAME (default `default`) is reconciled on every
/// boot. If providers already exist but none carries that name, bootstrap skips
/// creation and warns rather than duplicating a pre-existing provider (#1887).
/// The reconcile writes only the fields the environment owns and preserves
/// admin-API-set values for the rest (#3904); the rule lives in
/// `services::ldap_env_bootstrap`.
async fn bootstrap_ldap_from_env(db: &sqlx::PgPool) -> Result<()> {
    use artifact_keeper_backend::services::auth_config_service::AuthConfigService;
    use artifact_keeper_backend::services::ldap_env_bootstrap::{
        reconcile_ldap_from_env, warn_discarded_fields, LdapEnvOutcome,
    };

    let req = match build_ldap_bootstrap_request() {
        Some(r) => r,
        None => {
            // LDAP_* is not set: disable any provider the env bootstrap still
            // manages (#4857, the #2819 OIDC pattern), so the login page
            // stops offering only an LDAP form for a directory the operator
            // removed and local login recovers once no enabled provider
            // remains. Admin-created providers, and env-seeded ones an
            // administrator re-enabled, are untouched.
            for name in AuthConfigService::disable_env_managed_ldap(db).await? {
                tracing::warn!(
                    "Disabled LDAP provider '{}': it was seeded from LDAP_* environment \
                     variables that are no longer set. Re-enable it via the admin API to keep \
                     using it (that also takes manual ownership of it).",
                    name
                );
            }
            return Ok(());
        }
    };
    let wanted = req.name.clone();

    match reconcile_ldap_from_env(db, req).await? {
        LdapEnvOutcome::Created { id, name } => tracing::info!(
            "Bootstrapped LDAP provider '{}' (id={}) from environment variables",
            name,
            id
        ),
        LdapEnvOutcome::Reconciled {
            id,
            name,
            discarded,
        } => {
            warn_discarded_fields(&name, &discarded);
            tracing::info!(
                "Reconciled env-managed LDAP provider '{}' (id={}) from environment variables",
                name,
                id
            );
        }
        LdapEnvOutcome::Skipped { existing_name } => tracing::warn!(
            "LDAP_* env set but an LDAP provider ('{}') already exists and none is named \
             '{}'; env bootstrap skipped to avoid creating a duplicate. Set LDAP_NAME to the \
             existing provider's name (or rename it to '{}') to let env vars manage it, or \
             unset LDAP_*.",
            existing_name,
            wanted,
            wanted
        ),
    }

    Ok(())
}

/// Build a CreateLdapConfigRequest from LDAP_* environment variables.
/// Returns None if any of the required env vars are missing or empty. The
/// assembly itself lives in `services::ldap_env_bootstrap` so the library's
/// unit-test target covers it.
fn build_ldap_bootstrap_request(
) -> Option<artifact_keeper_backend::services::auth_config_service::CreateLdapConfigRequest> {
    use artifact_keeper_backend::services::ldap_env_bootstrap::{
        build_ldap_request_from_values, LdapEnvVars,
    };

    build_ldap_request_from_values(LdapEnvVars {
        name: std::env::var("LDAP_NAME").ok(),
        url: std::env::var("LDAP_URL").ok(),
        base_dn: std::env::var("LDAP_BASE_DN").ok(),
        bind_dn: std::env::var("LDAP_BIND_DN").ok(),
        bind_password: env_secret_or_log("LDAP_BIND_PASSWORD", "not bootstrapping LDAP"),
        user_filter: std::env::var("LDAP_USER_FILTER").ok(),
        username_attr: std::env::var("LDAP_USERNAME_ATTR").ok(),
        email_attr: std::env::var("LDAP_EMAIL_ATTR").ok(),
        display_name_attr: std::env::var("LDAP_DISPLAY_NAME_ATTR").ok(),
        groups_attr: std::env::var("LDAP_GROUPS_ATTR").ok(),
        group_base_dn: std::env::var("LDAP_GROUP_BASE_DN").ok(),
        group_filter: std::env::var("LDAP_GROUP_FILTER").ok(),
        admin_group_dn: std::env::var("LDAP_ADMIN_GROUP_DN").ok(),
        use_starttls: std::env::var("LDAP_USE_STARTTLS").ok(),
    })
}

/// Provision the initial admin user on first boot and determine setup mode.
///
/// Returns `true` when the API should be locked until the admin replaces the
/// password it was provisioned with, i.e. while `must_change_password` and
/// `setup_pending` are both set. `must_change_password` alone is an ordinary
/// pending change (a reset, a forced change, an expired password), which is
/// enforced on that account and locks nobody else out (#7430). A password
/// preset via `INITIAL_ADMIN_PASSWORD`/`_FILE` (#2803) deliberately still
/// returns `true`: it is a bootstrap credential, not a final one.
///
/// Uses a PostgreSQL advisory lock to prevent race conditions when multiple
/// replicas start simultaneously.  The lock is held for the duration of the
/// check-and-create sequence so only one replica performs the initial insert.
async fn provision_admin_user(
    db: &sqlx::PgPool,
    storage_path: &str,
    policy: &PasswordPolicyConfig,
) -> Result<bool> {
    use std::path::Path;

    // Skip admin provisioning when SSO handles admin assignment (issue #211)
    if std::env::var("SKIP_ADMIN_PROVISIONING")
        .unwrap_or_default()
        .eq_ignore_ascii_case("true")
    {
        tracing::info!(
            "SKIP_ADMIN_PROVISIONING=true - skipping built-in admin user creation. \
             Admin access must be granted via SSO group mapping."
        );
        return Ok(false);
    }

    // #4142: ADMIN_PASSWORD may also come from a mounted secret file
    // (ADMIN_PASSWORD_FILE). Resolve it once so every read below sees the
    // same value; a configured-but-unusable file aborts startup rather than
    // silently degrading to a generated password.
    let admin_password = artifact_keeper_backend::config::secret_or_env("ADMIN_PASSWORD")
        .map_err(artifact_keeper_backend::error::AppError::Config)?;

    // #2803: a password preset by the deployment (env var, or a mounted
    // secret file) is consulted ONLY on the create branch below, so a restart
    // can never reset an admin that already exists -- including one whose
    // password was deliberately changed after the first boot.
    let preset_password = resolve_initial_admin_password(
        std::env::var(INITIAL_ADMIN_PASSWORD_ENV).ok(),
        std::env::var(INITIAL_ADMIN_PASSWORD_FILE_ENV).ok(),
    );
    let preset_configured = preset_password.is_some();

    let storage_dir = Path::new(storage_path);
    let password_file = storage_dir.join("admin.password");

    // Ensure the storage directory exists before we try to write anything.
    // Docker named volumes normally create the mount point, but bind mounts,
    // alternative runtimes (Podman rootless, Kubernetes emptyDir), and custom
    // STORAGE_PATH values may not.  Creating it here avoids a silent failure
    // when writing the admin password file later. (fixes #787)
    if let Err(e) = std::fs::create_dir_all(storage_dir) {
        tracing::warn!(
            "Could not create storage directory {}: {}",
            storage_dir.display(),
            e
        );
    }

    // Acquire a cluster-wide advisory lock so that concurrent replicas
    // serialize their admin provisioning.  The lock key is a stable hash
    // of a well-known string.  We use a transaction-scoped lock
    // (pg_advisory_xact_lock) so it is automatically released when the
    // transaction commits or rolls back.
    let mut tx = db
        .begin()
        .await
        .map_err(|e| artifact_keeper_backend::error::AppError::Database(e.to_string()))?;

    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('admin_password_init'))")
        .execute(&mut *tx)
        .await
        .map_err(|e| artifact_keeper_backend::error::AppError::Database(e.to_string()))?;

    // #2875: detect installs already affected by the pre-fix collision. A row
    // that is `auth_provider = 'local'` yet still carries a federated
    // `external_id` is the fingerprint of a federated identity that a prior
    // build merged into the built-in local admin. We cannot safely un-merge it
    // automatically (the original local-admin credentials were overwritten and
    // the federated user's original username is lost), so surface it loudly for
    // manual remediation. Read-only; never mutates.
    let collided: Option<(i64,)> = sqlx::query_as(
        "SELECT COUNT(*) FROM users WHERE auth_provider = 'local' AND external_id IS NOT NULL",
    )
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| artifact_keeper_backend::error::AppError::Database(e.to_string()))?;
    if let Some((n,)) = collided {
        if n > 0 {
            tracing::error!(
                collided_accounts = n,
                "SECURITY (#2875): {n} local account(s) still carry a federated external_id -- the \
                 fingerprint of an SSO identity merged into a local account by a pre-fix build. \
                 Review these rows: an operator should verify each account's true owner, reset the \
                 built-in admin credential, and clear the stray external_id on any account that \
                 should remain local. See the v1.6.3 advisory.",
            );
        }
    }

    // Re-check admin existence while holding the lock (double-check pattern).
    //
    // #2875: only a NON-FEDERATED admin counts as "the built-in admin exists".
    // A federated (SSO) principal always carries `external_id`; if such a user
    // happens to be admin (e.g. an OIDC user named `admin` under
    // SKIP_ADMIN_PROVISIONING, or granted admin then demoted), it must NOT be
    // mistaken for the built-in local admin here -- otherwise the maintenance
    // branch below would flip its `auth_provider` to 'local' and stamp the
    // built-in admin password onto it, merging the two identities. Excluding
    // `external_id IS NOT NULL` routes that case to the create branch, whose
    // upsert is itself guarded against clobbering a federated row.
    //
    // The row examined here is the built-in `admin` account and only that one
    // (#4634). Everything that follows -- arming the setup gate, regenerating
    // `admin.password`, rewriting the password hash -- is about that account
    // (every write below is keyed on `username = 'admin'`, and the password
    // file and the setup instructions name it). The lookup used to be
    // `LIMIT 1` over EVERY local admin with no `ORDER BY`, so an unrelated
    // admin created in the UI with a temporary password and not yet logged in
    // could be the row returned: the gate armed on its flag and the real
    // `admin`, with nothing pending, had its password replaced. Other admins
    // with a pending change are still forced to rotate at their own login.
    //
    // `is_active` is read alongside, NOT filtered on (#3723): filtering would
    // route a deactivated built-in admin to the create branch, whose upsert
    // overwrites its hash and re-arms the gate on every boot.
    //
    // The row stays locked until this is done: another replica can be finishing
    // the setup right now, and the password chosen there must not be replaced
    // by a generated one (#7430). NO KEY, so as not to wait for uploads in
    // progress: their foreign key to the uploader holds a share of the row.
    let admin_row: Option<(bool, bool, bool)> = sqlx::query_as(
        "SELECT must_change_password, COALESCE(setup_pending, false), is_active FROM users \
         WHERE username = 'admin' AND is_admin = true AND external_id IS NULL \
         FOR NO KEY UPDATE",
    )
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| artifact_keeper_backend::error::AppError::Database(e.to_string()))?;

    // No built-in `admin`, but another local admin exists (the operator renamed
    // or removed it): an admin account is already provisioned, so there is
    // nothing to create, no password to regenerate and no gate to arm. This is
    // the "an admin exists" half of the old lookup, kept as a plain existence
    // check that cannot depend on row order.
    if admin_row.is_none() {
        let other_local_admin: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM users WHERE is_admin = true AND external_id IS NULL)",
        )
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| artifact_keeper_backend::error::AppError::Database(e.to_string()))?;
        if other_local_admin {
            tx.commit()
                .await
                .map_err(|e| artifact_keeper_backend::error::AppError::Database(e.to_string()))?;
            return Ok(false);
        }
    }

    let demo_mode = matches!(std::env::var("DEMO_MODE").as_deref(), Ok("true" | "1"));

    if let Some((must_change, setup_pending, is_active)) = admin_row {
        // Ensure existing admin user always has auth_provider = 'local' so
        // password-based login works.  This is a no-op when the column is
        // already correct but fixes installs that ended up with a wrong value.
        sqlx::query(
            "UPDATE users SET auth_provider = 'local' \
             WHERE username = 'admin' AND auth_provider != 'local' \
               AND external_id IS NULL",
        )
        .execute(&mut *tx)
        .await
        .map_err(|e| artifact_keeper_backend::error::AppError::Database(e.to_string()))?;

        // #4313: say so when ADMIN_PASSWORD no longer matches the account.
        // It only seeds the admin on first boot, so editing it afterwards (a
        // quickstart user trying to "set" the password in .env) used to
        // change nothing and leave no trace of why the login kept failing.
        let env_password = compare_admin_password_env(&mut tx, admin_password.clone()).await?;

        // A well-known ADMIN_PASSWORD puts the account back into setup, but
        // only while it is the account's password: the variable usually stays
        // behind after the admin has changed it (#7430).
        let well_known = env_password == AdminPasswordEnv::InUse
            && admin_password
                .as_deref()
                .is_some_and(is_insecure_default_password);
        if well_known && !demo_mode && !(must_change && setup_pending) {
            tracing::warn!("ADMIN_PASSWORD matches a well-known default.");
            sqlx::query(
                "UPDATE users SET must_change_password = true, setup_pending = true \
                 WHERE username = 'admin'",
            )
            .execute(&mut *tx)
            .await
            .map_err(|e| artifact_keeper_backend::error::AppError::Database(e.to_string()))?;
            tx.commit()
                .await
                .map_err(|e| artifact_keeper_backend::error::AppError::Database(e.to_string()))?;
            // Nobody can make the change while the admin is deactivated (#3723).
            return Ok(is_active);
        }

        if must_change {
            // #3723: a deactivated built-in admin cannot log in (local auth
            // filters on `is_active`), so nobody could complete the
            // change-password flow the gate points at. Arming it would lock
            // the whole instance -- anonymous reads included -- with no
            // in-band way out, and regenerating a password for the account
            // would advertise a credential that can never be accepted.
            if !is_active {
                tracing::warn!(
                    "Built-in admin user is deactivated; not arming the setup gate \
                     because nobody could complete the password change. Set \
                     SKIP_ADMIN_PROVISIONING=true for SSO-only deployments."
                );
                tx.commit().await.map_err(|e| {
                    artifact_keeper_backend::error::AppError::Database(e.to_string())
                })?;
                return Ok(false);
            }
            if !setup_pending {
                tracing::info!(
                    "The built-in admin has a password change pending. It is enforced \
                     when that account signs in; the API is not locked."
                );
                tx.commit().await.map_err(|e| {
                    artifact_keeper_backend::error::AppError::Database(e.to_string())
                })?;
                return Ok(false);
            }
            tracing::warn!(
                "Admin user has not changed default password. \
                 API is locked until password is changed."
            );
            if password_file.exists() {
                tracing::info!("Admin password file: {}", password_file.display());
            } else if preset_configured {
                // #2803: when the initial password was preset, no password
                // file was ever written -- the credential lives in the
                // deployment's secret store, not in this volume. A missing
                // file therefore does not mean the plaintext was lost, and
                // regenerating would invalidate the credential the operator
                // still holds on every single restart.
                tracing::info!(
                    "Initial admin password was preset via {} (or its _FILE variant); \
                     no admin.password file is written for that path and none is \
                     regenerated. The preset password stays valid until it is changed.",
                    INITIAL_ADMIN_PASSWORD_ENV
                );
            } else {
                // The password file is missing (deleted, volume recreated, or
                // the initial write failed).  Generate a new password, write
                // the file FIRST, then update the DB hash.  If the file write
                // fails we skip the DB update so the old hash remains usable
                // on retry.
                tracing::warn!(
                    "Admin password file missing at {}. Regenerating password.",
                    password_file.display()
                );
                let password = generate_random_password();
                if let Err(e) = write_admin_password_file(&password_file, &password) {
                    tracing::error!("Failed to write admin password file: {}", e);
                    tracing::error!(
                        "Admin password could not be persisted. \
                         Re-run the server or check file permissions for: {}",
                        password_file.display()
                    );
                } else {
                    // File written successfully, now update the DB hash to match.
                    let password_hash = AuthService::hash_password(&password).await?;
                    // #2875: never write the built-in admin password onto a
                    // federated row; scope strictly to the local, non-federated
                    // built-in admin.
                    sqlx::query(
                        "UPDATE users SET password_hash = $1 \
                         WHERE username = 'admin' AND auth_provider = 'local' \
                           AND external_id IS NULL",
                    )
                    .bind(&password_hash)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| {
                        artifact_keeper_backend::error::AppError::Database(e.to_string())
                    })?;
                    log_admin_setup_banner(&password_file, Some(&password));
                }
            }
            tx.commit()
                .await
                .map_err(|e| artifact_keeper_backend::error::AppError::Database(e.to_string()))?;
            return Ok(true);
        }
        if setup_pending {
            // Setup was finished without clearing the marker: through a
            // replica on the previous release, or by hand in SQL.
            sqlx::query("UPDATE users SET setup_pending = false WHERE username = 'admin'")
                .execute(&mut *tx)
                .await
                .map_err(|e| artifact_keeper_backend::error::AppError::Database(e.to_string()))?;
        }
        tx.commit()
            .await
            .map_err(|e| artifact_keeper_backend::error::AppError::Database(e.to_string()))?;
        return Ok(false);
    }

    // --- No admin user exists yet: create one. ---

    let InitialAdminCredential {
        password,
        must_change,
        preset_from,
    } = match decide_initial_admin_credential(
        admin_password.clone(),
        preset_password,
        demo_mode,
        policy,
    ) {
        Ok(cred) => cred,
        Err(e) => {
            // Release the advisory lock before aborting startup so a replica
            // that is configured correctly is not blocked behind us.
            tx.rollback()
                .await
                .map_err(|e| artifact_keeper_backend::error::AppError::Database(e.to_string()))?;
            return Err(e);
        }
    };

    // Write the password file BEFORE updating the database.  If the file
    // write fails, we abort without inserting the DB row so the next startup
    // can retry cleanly.  This avoids the scenario where the hash is in the
    // DB but the plaintext is lost.
    // A preset password is never written to disk: it is already held by the
    // deployment, and copying it into the storage volume would spread a secret
    // that a `_FILE` secret mount exists precisely to keep out of it (#2803).
    if must_change && preset_from.is_none() {
        if let Err(e) = write_admin_password_file(&password_file, &password) {
            tracing::error!("Failed to write admin password file: {}", e);
            tracing::error!(
                "Admin password could not be persisted. \
                 Re-run the server or check file permissions for: {}",
                password_file.display()
            );
            // Roll back the transaction (advisory lock released).  The next
            // replica or restart will retry.
            tx.rollback()
                .await
                .map_err(|e| artifact_keeper_backend::error::AppError::Database(e.to_string()))?;
            return Err(artifact_keeper_backend::error::AppError::Config(format!(
                "Cannot persist admin password file at {}. \
                 Fix file permissions and restart.",
                password_file.display()
            )));
        }
    }

    let password_hash = AuthService::hash_password(&password).await?;

    // #2875: the built-in admin is keyed on username='admin'. If a FEDERATED
    // (SSO) user already holds that username, the ON CONFLICT upsert must NOT
    // clobber it -- doing so would stamp the built-in admin password onto the
    // federated account and flip it to a local login, merging the two
    // identities into one admin account. The WHERE on DO UPDATE restricts the
    // update to a genuine local, non-federated row; when the conflicting row is
    // federated the update is skipped (rows_affected == 0) and we refuse to
    // provision rather than hijack the identity.
    let provisioned = sqlx::query(
        r#"
        INSERT INTO users (username, email, password_hash, is_admin, must_change_password,
                           setup_pending, auth_provider)
        VALUES ('admin', 'admin@localhost', $1, true, $2, $2, 'local')
        ON CONFLICT (username) DO UPDATE
            SET password_hash = EXCLUDED.password_hash,
                must_change_password = EXCLUDED.must_change_password,
                setup_pending = EXCLUDED.setup_pending,
                auth_provider = 'local'
            WHERE users.auth_provider = 'local' AND users.external_id IS NULL
        "#,
    )
    .bind(&password_hash)
    .bind(must_change)
    .execute(&mut *tx)
    .await
    .map_err(|e| artifact_keeper_backend::error::AppError::Database(e.to_string()))?;

    if provisioned.rows_affected() == 0 {
        // The 'admin' username is held by a federated (external_id IS NOT NULL)
        // account. Refuse to overwrite it. Do NOT abort startup (the federated
        // account may legitimately be the SSO-managed admin); log loudly and
        // continue without a built-in local admin.
        tx.rollback()
            .await
            .map_err(|e| artifact_keeper_backend::error::AppError::Database(e.to_string()))?;
        tracing::error!(
            "Refusing to provision the built-in 'admin' user: the username 'admin' is already held \
             by a federated (SSO) account. Overwriting it would merge that identity with the local \
             admin (#2875). Rename or remove the federated account, or set \
             SKIP_ADMIN_PROVISIONING=true to let SSO manage admin access. Continuing without a \
             built-in local admin."
        );
        return Ok(false);
    }

    tx.commit()
        .await
        .map_err(|e| artifact_keeper_backend::error::AppError::Database(e.to_string()))?;

    if must_change {
        if let Some(var) = preset_from {
            // Name the variable, never the value: the whole point of the
            // `_FILE` form is that the password stays out of anything that
            // reads the environment, and a log line would undo that.
            tracing::info!(
                "Initial admin user 'admin' created with the password supplied via {}. \
                 No admin.password file was written -- the credential is held by the \
                 deployment. The API is LOCKED until that password is changed on first \
                 login.",
                var
            );
            return Ok(true);
        }
        // Only echo the plaintext when we generated it ourselves. If the
        // password came from ADMIN_PASSWORD but matched an insecure default,
        // it was already supplied by the operator and is presumably logged
        // elsewhere; we still force a change but don't re-emit it.
        let echo = admin_password.is_none();
        log_admin_setup_banner(&password_file, echo.then_some(password.as_str()));
        Ok(true)
    } else {
        tracing::info!("Admin user created with password from ADMIN_PASSWORD env var");
        Ok(false)
    }
}

/// How `ADMIN_PASSWORD` relates to the built-in admin account that exists.
#[derive(Debug, PartialEq)]
enum AdminPasswordEnv {
    /// It is the account's password.
    InUse,
    /// The account has another password; the variable does nothing.
    Ignored,
    /// Not set, or there is no local password to compare it with.
    NotCompared,
}

/// Compare `ADMIN_PASSWORD` with the password of the built-in admin account
/// that already exists, logging a warning when it does not match (#4313).
///
/// `ADMIN_PASSWORD` is applied only when the admin account is created; a
/// restart never resets an existing password (#2803). An operator who edits
/// the variable after the first boot therefore logs in with a password the
/// account never had, and nothing said why. The value is compared, never
/// logged.
async fn compare_admin_password_env(
    tx: &mut sqlx::PgConnection,
    admin_password: Option<String>,
) -> Result<AdminPasswordEnv> {
    let Some(env_pw) = admin_password.filter(|p| !p.is_empty()) else {
        return Ok(AdminPasswordEnv::NotCompared);
    };
    let hash: Option<String> = sqlx::query_scalar(
        "SELECT password_hash FROM users \
         WHERE username = 'admin' AND is_admin = true AND external_id IS NULL \
           AND auth_provider = 'local'",
    )
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| artifact_keeper_backend::error::AppError::Database(e.to_string()))?
    .flatten();
    let Some(hash) = hash else {
        return Ok(AdminPasswordEnv::NotCompared);
    };
    if AuthService::verify_password(&env_pw, &hash)
        .await
        .unwrap_or(false)
    {
        return Ok(AdminPasswordEnv::InUse);
    }
    tracing::warn!(
        "ADMIN_PASSWORD is set but does not match the existing 'admin' account, so it is \
         being ignored: it only sets the password when the account is first created, and a \
         restart never resets it. Log in with the password from the first boot (an \
         installer-generated .env records it; otherwise see admin.password in the storage \
         volume) and change it in the UI. For a fresh evaluation stack, remove the volumes \
         (docker compose down -v) and start again."
    );
    Ok(AdminPasswordEnv::Ignored)
}

/// Generate a random 20-character password for the admin user.
fn generate_random_password() -> String {
    const CHARSET: &[u8] = b"abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!@#$%&*";
    let mut rng = rand::rng();
    (0..20)
        .map(|_| {
            let idx = rng.random_range(0..CHARSET.len());
            CHARSET[idx] as char
        })
        .collect()
}

/// Write the admin password and setup instructions to a file.
///
/// Returns `Ok(())` on success.  On failure the error is propagated so that
/// callers can avoid updating the database hash (preventing the "hash in DB
/// but plaintext lost" scenario).
fn write_admin_password_file(
    password_file: &std::path::Path,
    password: &str,
) -> std::io::Result<()> {
    let file_contents = format!(
        "{}\n\n\
        # ONE-TIME SETUP -- this password must be changed before the API unlocks.\n\
        #\n\
        # Step 1: Login to get a JWT token:\n\
        #   curl -s -X POST http://localhost:8080/api/v1/auth/login \\\n\
        #     -H 'Content-Type: application/json' \\\n\
        #     -d '{{\"username\":\"admin\",\"password\":\"<password-above>\"}}'\n\
        #\n\
        # Step 2: Change the password (use the access_token from step 1):\n\
        #   curl -s -X POST http://localhost:8080/api/v1/users/me/password \\\n\
        #     -H 'Authorization: Bearer <access_token>' \\\n\
        #     -H 'Content-Type: application/json' \\\n\
        #     -d '{{\"current_password\":\"<password-above>\",\"new_password\":\"<your-new-password>\"}}'\n\
        #\n\
        # The API is LOCKED until you complete these steps.\n\
        # Do NOT use this password directly in API calls -- you must login first.\n",
        password
    );
    write_file_private(password_file, file_contents.as_bytes())?;
    tracing::info!("Admin password written to: {}", password_file.display());
    Ok(())
}

/// Write `contents` to `path` so that the file is never observable at
/// world-readable permissions.
///
/// The bytes go to a freshly created sibling temp file (same directory, so the
/// final `rename` is atomic), which on unix is opened with mode 0o600 via
/// `O_CREAT | O_EXCL`. Only after the data is flushed to disk is the temp file
/// renamed over the target. This closes the TOCTOU window that a
/// `write()`-then-`set_permissions()` sequence leaves open, during which the
/// file exists at the process umask (typically world-readable) before the
/// follow-up chmod. The temp file is removed if any step fails.
fn write_file_private(path: &std::path::Path, contents: &[u8]) -> std::io::Result<()> {
    use std::io::Write;

    let dir = path.parent().unwrap_or_else(|| std::path::Path::new("."));
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".to_string());
    // A random suffix keeps the temp name unpredictable (so a co-tenant can't
    // pre-create it) and avoids collisions with a leftover temp from a crash.
    let tmp = dir.join(format!(
        ".{}.tmp.{}.{:016x}",
        file_name,
        std::process::id(),
        rand::rng().random::<u64>(),
    ));

    let mut file = open_private_new(&tmp)?;
    let result = file.write_all(contents).and_then(|()| file.sync_all());
    drop(file);
    if let Err(e) = result {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

/// Create a brand-new file for writing, private to the owner where the platform
/// supports it. `create_new` (O_EXCL) guarantees we are not following a symlink
/// or clobbering an attacker-planted file.
#[cfg(unix)]
fn open_private_new(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

#[cfg(not(unix))]
fn open_private_new(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    // Non-unix build (e.g. the Windows service): there is no umask/0o600, so
    // fall back to a plain exclusive create. The temp+rename still avoids the
    // partially-written-file window; file ACLs inherit from the parent dir.
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
}

/// Build the banner's password line.
///
/// By default the plaintext is NOT echoed to logs -- only a pointer to the file
/// is shown -- so the initial admin password does not leak into log
/// aggregators. Operators who want the old behaviour can opt in explicitly with
/// `ARTIFACT_KEEPER_LOG_ADMIN_PASSWORD=true`.
fn admin_banner_password_line(password_file: &std::path::Path, password: Option<&str>) -> String {
    let log_password = std::env::var("ARTIFACT_KEEPER_LOG_ADMIN_PASSWORD")
        .unwrap_or_default()
        .eq_ignore_ascii_case("true");

    match (password, log_password) {
        (Some(pw), true) => format!("  Password:  {}\n", pw),
        _ => format!("  Password:  see file {}\n", password_file.display()),
    }
}

/// Log the setup banner with instructions for the admin user.
///
/// The banner points operators at the password file rather than echoing the
/// plaintext: the file is written 0o600 and the password is single-use anyway
/// (the API is locked behind `must_change_password = true` and the first login
/// forces a rotation). Set `ARTIFACT_KEEPER_LOG_ADMIN_PASSWORD=true` to also
/// echo the plaintext into logs (not recommended on shared log aggregators;
/// issue #1009).
fn log_admin_setup_banner(password_file: &std::path::Path, password: Option<&str>) {
    let password_line = admin_banner_password_line(password_file, password);

    tracing::info!(
        "\n\
        ===========================================================\n\
        \n\
          Initial admin user created.\n\
        \n\
          Username:  admin\n\
        {}\
        \n\
          File:      {}\n\
          Read it by exec'ing into the artifact-keeper backend container:\n\
            Docker:      docker exec artifact-keeper-backend cat {}\n\
            Kubernetes:  kubectl exec deploy/artifact-keeper-backend -- cat {}\n\
        \n\
          The API is LOCKED until you change this password.\n\
          Open the web UI and log in -- you will be redirected to\n\
          the forced-change-password screen. Alternatively call\n\
          POST /api/v1/auth/login then POST /api/v1/users/<id>/password.\n\
        \n\
          The password is written only to the file above and is NOT\n\
          logged. Rotate it on first login. Set\n\
          ARTIFACT_KEEPER_LOG_ADMIN_PASSWORD=true to also echo it here.\n\
        \n\
        ===========================================================",
        password_line,
        password_file.display(),
        password_file.display(),
        password_file.display(),
    );
}

fn is_insecure_default_password(password: &str) -> bool {
    const INSECURE_DEFAULTS: &[&str] = &[
        "admin",
        "password",
        "changeme",
        "admin123",
        "Password1",
        "letmein",
        "welcome",
        "123456",
        "admin1234",
        "default",
    ];
    INSECURE_DEFAULTS
        .iter()
        .any(|d| d.eq_ignore_ascii_case(password))
}

/// Env var carrying the preset initial admin password (#2803).
const INITIAL_ADMIN_PASSWORD_ENV: &str = "INITIAL_ADMIN_PASSWORD";

/// Env var carrying the *path* to a file holding the preset initial admin
/// password (#2803). Prefer this one: a value in `INITIAL_ADMIN_PASSWORD` is
/// visible to anything that can read the process environment -- `docker
/// inspect`, the Kubernetes pod spec, `/proc/<pid>/environ` -- whereas a
/// mounted secret file is not.
const INITIAL_ADMIN_PASSWORD_FILE_ENV: &str = "INITIAL_ADMIN_PASSWORD_FILE";

/// Resolve the preset initial admin password from either a direct
/// `INITIAL_ADMIN_PASSWORD` value or a path in `INITIAL_ADMIN_PASSWORD_FILE`,
/// returning the password together with the name of the variable it came from
/// (for diagnostics that must never contain the password itself).
///
/// Mirrors the `*_FILE` secret-mounting convention this codebase already uses
/// for `DEPENDENCY_TRACK_API_KEY_FILE` (issue #2084), including its
/// precedence: the direct value wins when both are set. File contents are
/// trimmed of surrounding whitespace/newlines. A blank variable, an empty
/// path, a missing file, or an empty/whitespace-only file all yield `None`.
///
/// Trimming means a password with leading or trailing whitespace cannot be
/// delivered by either form. That matches `resolve_api_key` and is the lesser
/// evil: `echo secret > /run/secrets/pw` appends a newline, and silently
/// seeding an admin whose password ends in `\n` -- unreachable from any login
/// form -- is far more likely than an operator deliberately choosing
/// surrounding whitespace.
fn resolve_initial_admin_password(
    direct: Option<String>,
    password_file: Option<String>,
) -> Option<(String, &'static str)> {
    if let Some(pw) = direct {
        let pw = pw.trim();
        if !pw.is_empty() {
            return Some((pw.to_string(), INITIAL_ADMIN_PASSWORD_ENV));
        }
    }

    let path = password_file?;
    let path = path.trim();
    if path.is_empty() {
        return None;
    }

    match std::fs::read_to_string(path) {
        Ok(contents) => {
            let pw = contents.trim();
            if pw.is_empty() {
                None
            } else {
                Some((pw.to_string(), INITIAL_ADMIN_PASSWORD_FILE_ENV))
            }
        }
        Err(e) => {
            // Do not fail startup here: the create branch below falls back to
            // a generated password, which is strictly better than refusing to
            // boot. The path is safe to log; its contents are not.
            tracing::warn!(
                "Could not read {}={}: {}. Falling back to a generated initial admin password.",
                INITIAL_ADMIN_PASSWORD_FILE_ENV,
                path,
                e
            );
            None
        }
    }
}

/// The credential a first-boot provisioning run installs on the built-in admin.
///
/// Deliberately has **no** `Debug` (nor `Clone`/`Serialize`): a derived one
/// would print `password` verbatim into any diagnostic that formatted it.
struct InitialAdminCredential {
    password: String,
    must_change: bool,
    /// `Some(var)` when the password was preset by the operator through
    /// [`INITIAL_ADMIN_PASSWORD_ENV`] / [`INITIAL_ADMIN_PASSWORD_FILE_ENV`];
    /// `None` when it was generated here or supplied via `ADMIN_PASSWORD`.
    /// Carries the variable *name*, never the value.
    preset_from: Option<&'static str>,
}

/// Decide which credential a *newly created* built-in admin gets.
///
/// Pure so the precedence and validation rules can be tested without a
/// database or process-global env (the DB-backed provisioning test is
/// quarantined on a shared database, see #3796).
///
/// Precedence, highest first:
/// 1. `ADMIN_PASSWORD` -- pre-existing behaviour, unchanged: the operator
///    asserts a final password and the setup gate is skipped unless the value
///    is a well-known default.
/// 2. `INITIAL_ADMIN_PASSWORD` / `INITIAL_ADMIN_PASSWORD_FILE` (#2803) -- a
///    *bootstrap* credential for unattended deployments. The account is still
///    created with `must_change_password = true`, so the setup gate stays
///    armed and the value is single-use.
/// 3. A generated random password, written to the admin password file.
///
/// The preset password is held to the same policy as any user-chosen password
/// (`PASSWORD_*` settings) plus the well-known-default list, and a violation
/// is a hard startup error rather than a warning: silently seeding a weak
/// admin is the failure mode this feature exists to avoid, and the operator
/// is present at deploy time to fix it. `ADMIN_PASSWORD` keeps its historical
/// warn-and-arm-the-gate behaviour -- tightening it would break existing
/// deployments on upgrade.
fn decide_initial_admin_credential(
    admin_password: Option<String>,
    preset: Option<(String, &'static str)>,
    demo_mode: bool,
    policy: &PasswordPolicyConfig,
) -> Result<InitialAdminCredential> {
    if let Some(p) = admin_password.filter(|p| !p.is_empty()) {
        if let Some((_, var)) = preset {
            tracing::warn!(
                "Both ADMIN_PASSWORD and {} are set; using ADMIN_PASSWORD and ignoring {}.",
                var,
                var
            );
        }
        let must_change = if is_insecure_default_password(&p) && !demo_mode {
            tracing::warn!("ADMIN_PASSWORD matches a well-known default.");
            true
        } else {
            false
        };
        return Ok(InitialAdminCredential {
            password: p,
            must_change,
            preset_from: None,
        });
    }

    if let Some((p, var)) = preset {
        let mut violations: Vec<String> = Vec::new();
        if is_insecure_default_password(&p) {
            violations.push("Password matches a well-known default".to_string());
        }
        if let Err(errs) = validate_password(&p, policy) {
            violations.extend(errs);
        }
        if !violations.is_empty() {
            // The violation strings describe the *rules*, never the value.
            return Err(artifact_keeper_backend::error::AppError::Config(format!(
                "{} does not satisfy the password policy: {}. Refusing to seed a weak built-in \
                 admin; supply a stronger value (the password itself is never logged).",
                var,
                violations.join("; ")
            )));
        }
        return Ok(InitialAdminCredential {
            password: p,
            must_change: true,
            preset_from: Some(var),
        });
    }

    Ok(InitialAdminCredential {
        password: generate_random_password(),
        must_change: true,
        preset_from: None,
    })
}

/// Number of remote/proxy repositories configured on this instance.
async fn count_remote_repositories(db_pool: &sqlx::PgPool) -> Result<i64> {
    Ok(sqlx::query_scalar(
        "SELECT COUNT(*) FROM repositories WHERE repo_type = 'remote'::repository_type",
    )
    .fetch_one(db_pool)
    .await?)
}

/// Log, at error level, the remote repositories a proxy-cache fallback facade
/// cannot serve faithfully (#3923).
///
/// When the default backend has no proxy-cache arm the facade is the
/// filesystem under `STORAGE_PATH` (see
/// `storage_service::proxy_cache_backend_for`), which matches only remote
/// repositories pinned to `filesystem`. Creation rejects any other pin, so
/// such rows predate that check. They are reported rather than made fatal:
/// the proxy service is up and still fetches upstream for them, so there is
/// no silent black hole to fail closed on, and refusing to start took the
/// whole instance down over one repository.
async fn warn_unservable_remote_repositories(
    db_pool: &sqlx::PgPool,
    default_backend: &str,
) -> Result<()> {
    let keys: Vec<String> = sqlx::query_scalar(
        "SELECT key FROM repositories \
         WHERE repo_type = 'remote'::repository_type AND storage_backend <> 'filesystem' \
         ORDER BY key",
    )
    .fetch_all(db_pool)
    .await?;
    if count_remote_repositories(db_pool).await? > 0 {
        tracing::warn!(
            backend = %default_backend,
            "Remote repositories cache upstream content on the local filesystem under \
             STORAGE_PATH because STORAGE_BACKEND={default_backend} has no proxy-cache \
             support. With more than one replica, STORAGE_PATH must be shared storage \
             (e.g. a ReadWriteMany volume): otherwise each replica keeps its own cache while \
             cache records are shared, so purges, quarantine and scans reach only one \
             replica's copy (#3923)."
        );
    }
    if !keys.is_empty() {
        tracing::error!(
            backend = %default_backend,
            repositories = ?keys,
            "Remote repositories are pinned to a storage backend the proxy cache cannot use \
             (STORAGE_BACKEND={default_backend} has no proxy-cache support, so the cache is kept \
             under STORAGE_PATH). Their upstream content is still proxied, but cached copies are \
             written to the local filesystem; recreate them with storage_backend \"filesystem\" (#3923)."
        );
    }
    Ok(())
}

#[cfg(ak_test_shard = "router")]
#[cfg(test)]
mod tests {
    use super::*;

    /// #3723: a deactivated built-in admin still flagged
    /// `must_change_password` must not arm the setup gate at boot -- nobody
    /// can complete the flow -- and must not have a fresh password generated
    /// and written for it, since that credential could never be accepted.
    ///
    /// QUARANTINED (#3796), surfaced by #3494 turning the bin-target tests on
    /// for the first time. The precondition below -- zero local admin rows in
    /// the whole `users` table -- cannot hold in the unit-test job, which runs
    /// ~16k tests at 8 threads against ONE shared Postgres in which many of
    /// them create local admins (measured: 5 present by the time this runs).
    /// It passes alone against a clean database. The `db-serial` group does
    /// not help: it serializes group members, not the hundreds of admin-
    /// creating tests outside it. Un-ignore with the fix in #3796.
    #[tokio::test]
    async fn provision_admin_user_does_not_arm_gate_for_inactive_admin_3723() {
        // Runs on its own freshly-migrated database (#3796): the shared
        // unit-test database, where hundreds of tests create admins, could
        // never guarantee the precondition this test needs.
        let Some(iso) = artifact_keeper_backend::testing::try_isolated_pool().await else {
            return;
        };
        let pool = iso.pool.clone();
        // The function keys its writes on `username = 'admin'`, so the row
        // under test has to carry that name. Clear a leftover from an aborted
        // run, then refuse to run against a DB holding a real admin.
        const MARKER_EMAIL: &str = "admin-3723@test.local";
        sqlx::query("DELETE FROM users WHERE username = 'admin' AND email = $1")
            .bind(MARKER_EMAIL)
            .execute(&pool)
            .await
            .expect("clear leftover");
        // Any other local admin row (a leftover from an aborted run of another
        // DB-backed test) would change which branch runs. Say so up front
        // rather than failing a later assertion for an unrelated reason.
        sqlx::query(
            "INSERT INTO users (username, email, password_hash, auth_provider, is_admin, \
                                must_change_password, setup_pending, is_active) \
             VALUES ('admin', $1, 'seed-hash-3723', 'local', true, true, true, false)",
        )
        .bind(MARKER_EMAIL)
        .execute(&pool)
        .await
        .expect("seed inactive admin");

        let dir = std::env::temp_dir().join(format!("ak-provision-3723-{}", uuid::Uuid::new_v4()));
        let password_file = dir.join("admin.password");
        let hash_of = |pool: sqlx::PgPool| async move {
            sqlx::query_scalar::<_, String>(
                "SELECT password_hash FROM users WHERE username = 'admin'",
            )
            .fetch_one(&pool)
            .await
            .expect("read admin hash")
        };

        let armed = provision_admin_user(
            &pool,
            dir.to_str().unwrap(),
            &PasswordPolicyConfig::default(),
        )
        .await
        .expect("provision_admin_user");
        assert!(
            !armed,
            "a deactivated built-in admin must not arm the setup gate"
        );
        assert_eq!(
            hash_of(pool.clone()).await,
            "seed-hash-3723",
            "must not rotate the hash of an account that cannot log in"
        );
        assert!(
            !password_file.exists(),
            "must not write a credential for an account that cannot log in"
        );

        // Control: reactivated, the same row arms the gate and regenerates
        // the missing password file exactly as before.
        sqlx::query("UPDATE users SET is_active = true WHERE username = 'admin' AND email = $1")
            .bind(MARKER_EMAIL)
            .execute(&pool)
            .await
            .expect("reactivate admin");
        let armed = provision_admin_user(
            &pool,
            dir.to_str().unwrap(),
            &PasswordPolicyConfig::default(),
        )
        .await
        .expect("provision_admin_user (active)");
        let file_written = password_file.exists();
        let hash_after = hash_of(pool.clone()).await;

        // Clean up BEFORE asserting: the row is now an active admin with a
        // pending change, i.e. exactly what arms the gate for every other
        // DB-backed test, and must not outlive a failed assertion.
        let _ = sqlx::query("DELETE FROM users WHERE username = 'admin' AND email = $1")
            .bind(MARKER_EMAIL)
            .execute(&pool)
            .await;
        let _ = std::fs::remove_dir_all(&dir);

        assert!(
            armed,
            "an active admin with a pending change still arms the gate"
        );
        assert!(file_written, "the missing password file is regenerated");
        assert_ne!(hash_after, "seed-hash-3723");
    }

    /// #4634: an unrelated admin that still holds a temporary password must
    /// not arm the setup gate or cause the built-in `admin`'s password to be
    /// regenerated. The pending admin is inserted FIRST, so a sequential scan
    /// (what the old `LIMIT 1` lookup did on a table this small) returns it
    /// before `admin`.
    #[tokio::test]
    async fn provision_admin_user_ignores_other_admins_pending_change_4634() {
        let Some(iso) = artifact_keeper_backend::testing::try_isolated_pool().await else {
            return;
        };
        let pool = iso.pool.clone();
        for (username, hash, must_change) in [
            ("pending-4634", "seed-hash-pending", true),
            ("admin", "seed-hash-admin", false),
        ] {
            sqlx::query(
                "INSERT INTO users (username, email, password_hash, auth_provider, is_admin, \
                                    must_change_password, setup_pending) \
                 VALUES ($1, $2, $3, 'local', true, $4, $4)",
            )
            .bind(username)
            .bind(format!("{username}@test.local"))
            .bind(hash)
            .bind(must_change)
            .execute(&pool)
            .await
            .expect("seed admin");
        }
        async fn hash_of(pool: &sqlx::PgPool, username: &str) -> Option<String> {
            sqlx::query_scalar::<_, String>("SELECT password_hash FROM users WHERE username = $1")
                .bind(username)
                .fetch_optional(pool)
                .await
                .expect("read hash")
        }

        let dir = std::env::temp_dir().join(format!("ak-provision-4634-{}", uuid::Uuid::new_v4()));
        let password_file = dir.join("admin.password");
        let policy = PasswordPolicyConfig::default();

        let armed = provision_admin_user(&pool, dir.to_str().unwrap(), &policy)
            .await
            .expect("provision_admin_user");
        let admin_hash = hash_of(&pool, "admin").await;
        let pending_hash = hash_of(&pool, "pending-4634").await;
        let file_written = password_file.exists();

        // No built-in `admin` at all (renamed or removed), another admin still
        // pending: nothing is created, regenerated or armed either.
        sqlx::query("DELETE FROM users WHERE username = 'admin'")
            .execute(&pool)
            .await
            .expect("remove built-in admin");
        let armed_without_builtin = provision_admin_user(&pool, dir.to_str().unwrap(), &policy)
            .await
            .expect("provision_admin_user (no built-in admin)");
        let recreated = hash_of(&pool, "admin").await;
        let file_written_without_builtin = password_file.exists();
        let _ = std::fs::remove_dir_all(&dir);

        assert!(
            !armed,
            "another admin's pending change must not arm the gate"
        );
        assert_eq!(
            admin_hash.as_deref(),
            Some("seed-hash-admin"),
            "the built-in admin's password must not be regenerated"
        );
        assert_eq!(pending_hash.as_deref(), Some("seed-hash-pending"));
        assert!(!file_written, "no admin.password may be written");
        assert!(
            !armed_without_builtin,
            "a missing built-in admin with another admin present arms nothing"
        );
        assert_eq!(recreated, None, "an existing admin means no new admin");
        assert!(!file_written_without_builtin);
    }

    // -----------------------------------------------------------------
    // #2803: presetting the initial admin password
    // -----------------------------------------------------------------

    /// The `*_FILE` half is the one a real deployment should use, so it has to
    /// behave exactly like the `DEPENDENCY_TRACK_API_KEY_FILE` convention it
    /// copies: direct value wins, contents trimmed, every degenerate input
    /// yields `None` rather than an empty password.
    #[test]
    fn resolve_initial_admin_password_env_and_file_2803() {
        // Direct value.
        assert_eq!(
            resolve_initial_admin_password(Some("  Bootstrap-2803!x  ".into()), None),
            Some(("Bootstrap-2803!x".to_string(), INITIAL_ADMIN_PASSWORD_ENV))
        );

        // File value, trailing newline tolerated (`echo secret > file`).
        let dir = std::env::temp_dir().join(format!("ak-2803-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let secret_file = dir.join("initial-admin-password");
        std::fs::write(&secret_file, "Bootstrap-2803!x\n").expect("write secret");
        assert_eq!(
            resolve_initial_admin_password(None, Some(secret_file.to_string_lossy().into_owned())),
            Some((
                "Bootstrap-2803!x".to_string(),
                INITIAL_ADMIN_PASSWORD_FILE_ENV
            ))
        );

        // Direct value wins when both are set.
        let empty_file = dir.join("blank");
        std::fs::write(&empty_file, "   \n").expect("write blank");
        assert_eq!(
            resolve_initial_admin_password(
                Some("Direct-Wins-2803!".into()),
                Some(secret_file.to_string_lossy().into_owned())
            ),
            Some(("Direct-Wins-2803!".to_string(), INITIAL_ADMIN_PASSWORD_ENV))
        );

        // Degenerate inputs never produce an empty password.
        assert_eq!(resolve_initial_admin_password(None, None), None);
        assert_eq!(
            resolve_initial_admin_password(Some("   ".into()), None),
            None
        );
        assert_eq!(
            resolve_initial_admin_password(None, Some("  ".into())),
            None
        );
        assert_eq!(
            resolve_initial_admin_password(None, Some(empty_file.to_string_lossy().into_owned())),
            None
        );
        assert_eq!(
            resolve_initial_admin_password(
                None,
                Some(dir.join("does-not-exist").to_string_lossy().into_owned())
            ),
            None
        );
        // A blank direct value still falls through to the file.
        assert_eq!(
            resolve_initial_admin_password(
                Some("".into()),
                Some(secret_file.to_string_lossy().into_owned())
            ),
            Some((
                "Bootstrap-2803!x".to_string(),
                INITIAL_ADMIN_PASSWORD_FILE_ENV
            ))
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A preset password seeds the account but must NOT clear the setup gate:
    /// it is a bootstrap credential delivered through a deployment channel,
    /// so `must_change_password` stays set exactly as the issue asks.
    #[test]
    fn preset_initial_admin_password_still_requires_a_change_2803() {
        let cred = decide_initial_admin_credential(
            None,
            Some(("Bootstrap-2803!x".into(), INITIAL_ADMIN_PASSWORD_ENV)),
            false,
            &PasswordPolicyConfig::default(),
        )
        .expect("preset accepted");
        assert_eq!(cred.password, "Bootstrap-2803!x");
        assert!(
            cred.must_change,
            "a preset initial password must still force a change on first login"
        );
        assert_eq!(cred.preset_from, Some(INITIAL_ADMIN_PASSWORD_ENV));
    }

    /// `ADMIN_PASSWORD` predates this feature and asserts a *final* password;
    /// it keeps precedence and its `must_change = false` semantics so no
    /// existing deployment changes behaviour on upgrade.
    #[test]
    fn admin_password_keeps_precedence_over_preset_2803() {
        let cred = decide_initial_admin_credential(
            Some("Final-Admin-2803!".into()),
            Some(("Bootstrap-2803!x".into(), INITIAL_ADMIN_PASSWORD_ENV)),
            false,
            &PasswordPolicyConfig::default(),
        )
        .expect("ADMIN_PASSWORD accepted");
        assert_eq!(cred.password, "Final-Admin-2803!");
        assert!(!cred.must_change);
        assert_eq!(cred.preset_from, None);
    }

    /// With neither variable set the historical behaviour is untouched: a
    /// generated password, gate armed, and nothing marked as preset (so the
    /// password file is still written).
    #[test]
    fn generated_password_path_is_unchanged_2803() {
        let cred =
            decide_initial_admin_credential(None, None, false, &PasswordPolicyConfig::default())
                .expect("generated");
        assert_eq!(cred.password.len(), 20);
        assert!(cred.must_change);
        assert_eq!(cred.preset_from, None);
    }

    /// A weak preset fails startup loudly rather than silently seeding a weak
    /// admin -- and the diagnostic names the rule, never the password.
    #[test]
    fn weak_preset_initial_admin_password_is_rejected_2803() {
        let policy = PasswordPolicyConfig::default();

        // Well-known default.
        // NB: `expect_err` is deliberately not used anywhere here --
        // `InitialAdminCredential` has no `Debug`, precisely so a derived one
        // cannot print the password into a panic message or a log line.
        let err = match decide_initial_admin_credential(
            None,
            Some(("changeme".into(), INITIAL_ADMIN_PASSWORD_ENV)),
            false,
            &policy,
        ) {
            Ok(_) => panic!("a well-known default must be refused"),
            Err(e) => e,
        };
        let msg = err.to_string();
        assert!(msg.contains(INITIAL_ADMIN_PASSWORD_ENV), "{msg}");
        assert!(
            !msg.contains("changeme"),
            "the rejected password must never appear in the error: {msg}"
        );

        // Too short for the configured policy.
        let err = match decide_initial_admin_credential(
            None,
            Some(("s3cr3t".into(), INITIAL_ADMIN_PASSWORD_FILE_ENV)),
            false,
            &policy,
        ) {
            Ok(_) => panic!("a password below min_length must be refused"),
            Err(e) => e,
        };
        assert!(!err.to_string().contains("s3cr3t"), "{err}");

        // And the operator's own strictness is honoured: the same value that
        // passes the default policy is refused once zxcvbn is turned up.
        let strict = PasswordPolicyConfig {
            min_strength: 4,
            ..PasswordPolicyConfig::default()
        };
        assert!(decide_initial_admin_credential(
            None,
            Some(("Summer2026".into(), INITIAL_ADMIN_PASSWORD_ENV)),
            false,
            &PasswordPolicyConfig::default(),
        )
        .is_ok());
        assert!(decide_initial_admin_credential(
            None,
            Some(("Summer2026".into(), INITIAL_ADMIN_PASSWORD_ENV)),
            false,
            &strict,
        )
        .is_err());
    }

    /// #4313: an ADMIN_PASSWORD edited after the first boot is reported as
    /// ignored instead of silently doing nothing; the first-boot value, an
    /// unset or empty variable, and a missing account are not.
    #[tokio::test]
    async fn changed_admin_password_env_is_reported_as_ignored_4313() {
        let Some(iso) = artifact_keeper_backend::testing::try_isolated_pool().await else {
            return;
        };
        let pool = iso.pool.clone();
        let mut conn = pool.acquire().await.expect("conn");
        assert_eq!(
            compare_admin_password_env(&mut conn, Some("Anything-4313!".into()))
                .await
                .expect("no admin yet"),
            AdminPasswordEnv::NotCompared,
            "no account yet: nothing to compare"
        );
        let hash = AuthService::hash_password("First-Boot-4313!")
            .await
            .expect("hash");
        sqlx::query(
            "INSERT INTO users (username, email, password_hash, is_admin, must_change_password, \
             auth_provider) VALUES ('admin', 'admin@localhost', $1, true, false, 'local')",
        )
        .bind(&hash)
        .execute(&pool)
        .await
        .expect("seed admin");

        for (value, outcome) in [
            (Some("Edited-Later-4313!"), AdminPasswordEnv::Ignored),
            (Some("First-Boot-4313!"), AdminPasswordEnv::InUse),
            (Some(""), AdminPasswordEnv::NotCompared),
            (None, AdminPasswordEnv::NotCompared),
        ] {
            assert_eq!(
                compare_admin_password_env(&mut conn, value.map(str::to_string))
                    .await
                    .expect("compare"),
                outcome,
                "{value:?}"
            );
        }
    }

    /// End-to-end over the real provisioning path: first boot installs the
    /// preset password (and the admin can authenticate with it), the gate is
    /// armed, no plaintext is copied into the storage volume -- and a restart
    /// with the variable STILL SET does not touch an admin that already
    /// exists, so a deliberate password change is never silently undone and a
    /// leaked variable does not become permanent access.
    ///
    /// QUARANTINED for the same reason as
    /// `provision_admin_user_does_not_arm_gate_for_inactive_admin_3723`
    /// above (#3796): it needs a database with no other local admin row,
    /// which cannot hold in the shared unit-test database. Passes alone
    /// against a clean one.
    #[tokio::test]
    async fn preset_initial_admin_password_is_first_boot_only_2803() {
        // Own database, see the #3723 test above for why.
        let Some(iso) = artifact_keeper_backend::testing::try_isolated_pool().await else {
            return;
        };
        let pool = iso.pool.clone();
        const PRESET: &str = "Bootstrap-2803!x";
        sqlx::query("DELETE FROM users WHERE username = 'admin'")
            .execute(&pool)
            .await
            .expect("clear leftover");

        let dir = std::env::temp_dir().join(format!("ak-provision-2803-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let secret_file = dir.join("initial-admin-password");
        std::fs::write(&secret_file, format!("{PRESET}\n")).expect("write secret");
        let password_file = dir.join("admin.password");

        // nextest runs one process per test, so setting process-global env
        // here cannot race another test.
        std::env::set_var(INITIAL_ADMIN_PASSWORD_FILE_ENV, &secret_file);
        std::env::remove_var(INITIAL_ADMIN_PASSWORD_ENV);
        std::env::remove_var("ADMIN_PASSWORD");
        std::env::remove_var("SKIP_ADMIN_PROVISIONING");

        let policy = PasswordPolicyConfig::default();
        let armed = provision_admin_user(&pool, dir.to_str().unwrap(), &policy)
            .await
            .expect("first boot");

        let row: (String, bool) = sqlx::query_as(
            "SELECT password_hash, must_change_password FROM users WHERE username = 'admin'",
        )
        .fetch_one(&pool)
        .await
        .expect("read seeded admin");
        let logs_in = AuthService::verify_password(PRESET, &row.0)
            .await
            .expect("verify");
        let leaked_file = password_file.exists();

        // Second boot with the preset still configured and no admin.password
        // file on the volume (none is ever written for a preset). Before
        // #2803 a missing file meant "plaintext lost" and triggered a
        // regeneration, which would have invalidated the operator's preset
        // on every restart. The hash must be untouched and the gate stays
        // armed because the password has not been changed yet.
        let armed_restart = provision_admin_user(&pool, dir.to_str().unwrap(), &policy)
            .await
            .expect("restart before rotation");
        let unchanged: (String, bool) = sqlx::query_as(
            "SELECT password_hash, must_change_password FROM users WHERE username = 'admin'",
        )
        .fetch_one(&pool)
        .await
        .expect("read admin after restart");
        assert!(
            armed_restart,
            "gate stays armed until the preset is changed"
        );
        assert_eq!(
            unchanged.0, row.0,
            "restart must not regenerate a preset password"
        );
        assert!(unchanged.1, "must_change_password survives a restart");
        assert!(
            !password_file.exists(),
            "a preset never produces admin.password"
        );

        // Second boot with the variable still set, after the admin has
        // changed the password (the state a leaked variable would otherwise
        // be able to overwrite).
        let rotated = AuthService::hash_password("Rotated-By-The-Admin-2803!")
            .await
            .expect("hash");
        sqlx::query(
            "UPDATE users SET password_hash = $1, must_change_password = false \
             WHERE username = 'admin'",
        )
        .bind(&rotated)
        .execute(&pool)
        .await
        .expect("rotate");
        let armed_again = provision_admin_user(&pool, dir.to_str().unwrap(), &policy)
            .await
            .expect("second boot");
        let after: (String, bool) = sqlx::query_as(
            "SELECT password_hash, must_change_password FROM users WHERE username = 'admin'",
        )
        .fetch_one(&pool)
        .await
        .expect("read admin after restart");

        // Clean up BEFORE asserting: an 'admin' row must not outlive a failed
        // assertion, it is what arms the gate for every other DB-backed test.
        let _ = sqlx::query("DELETE FROM users WHERE username = 'admin'")
            .execute(&pool)
            .await;
        std::env::remove_var(INITIAL_ADMIN_PASSWORD_FILE_ENV);
        let _ = std::fs::remove_dir_all(&dir);

        assert!(
            logs_in,
            "the admin must be able to log in with the preset password"
        );
        assert!(
            row.1,
            "the preset password must still be flagged must-change"
        );
        assert!(armed, "the setup gate stays armed for a preset password");
        assert!(
            !leaked_file,
            "the preset password must not be copied into the storage volume"
        );
        assert_eq!(
            after.0, rotated,
            "a restart with the variable still set must not reset a changed password"
        );
        assert!(
            !after.1,
            "a restart must not re-arm the setup gate on a rotated admin"
        );
        assert!(!armed_again);
    }

    #[test]
    fn test_insecure_default_admin() {
        assert!(is_insecure_default_password("admin"));
    }

    #[test]
    fn test_insecure_default_case_insensitive() {
        assert!(is_insecure_default_password("ADMIN"));
        assert!(is_insecure_default_password("PASSWORD"));
    }

    #[test]
    fn test_secure_password_not_flagged() {
        assert!(!is_insecure_default_password("xK9#mP2$vL5nQ8"));
    }

    #[test]
    fn test_all_insecure_defaults_detected() {
        let defaults = [
            "admin",
            "password",
            "changeme",
            "admin123",
            "Password1",
            "letmein",
            "welcome",
            "123456",
            "admin1234",
            "default",
        ];
        for pw in defaults {
            assert!(
                is_insecure_default_password(pw),
                "{pw} should be flagged as insecure"
            );
        }
    }

    #[test]
    fn test_insecure_defaults_mixed_case_variations() {
        assert!(is_insecure_default_password("ChAnGeMe"));
        assert!(is_insecure_default_password("LETMEIN"));
        assert!(is_insecure_default_password("Welcome"));
        assert!(is_insecure_default_password("Default"));
        assert!(is_insecure_default_password("ADMIN123"));
        assert!(is_insecure_default_password("password1"));
    }

    #[test]
    fn test_empty_password_not_flagged() {
        assert!(!is_insecure_default_password(""));
    }

    #[test]
    fn test_near_miss_passwords_not_flagged() {
        // Passwords similar to but not matching the insecure list
        assert!(!is_insecure_default_password("admin2"));
        assert!(!is_insecure_default_password("password!"));
        assert!(!is_insecure_default_password("changeme1"));
        assert!(!is_insecure_default_password("1234567"));
        assert!(!is_insecure_default_password("defaults"));
    }

    #[test]
    fn test_long_secure_password_not_flagged() {
        assert!(!is_insecure_default_password("my-secure-p@ssw0rd-2026"));
        assert!(!is_insecure_default_password(
            "correct-horse-battery-staple"
        ));
        assert!(!is_insecure_default_password("Tr0ub4dor&3"));
    }

    #[test]
    fn test_whitespace_password_not_flagged() {
        // Passwords with leading/trailing whitespace are not in the list
        assert!(!is_insecure_default_password(" admin"));
        assert!(!is_insecure_default_password("admin "));
        assert!(!is_insecure_default_password(" password "));
    }

    // -----------------------------------------------------------------------
    // run_server signature check
    // -----------------------------------------------------------------------

    #[test]
    fn test_run_server_accepts_none_token() {
        // Verify that run_server compiles with None (console mode).
        // We cannot actually run it in a unit test because it needs a database,
        // but confirming the function signature accepts Option<CancellationToken>
        // ensures the refactor is correct.
        fn _assert_callable(token: Option<CancellationToken>) {
            drop(run_server(token));
        }
    }

    #[test]
    fn test_run_server_accepts_some_token() {
        // Verify that run_server compiles with Some(token) (Windows Service mode).
        fn _assert_callable_with_token() {
            let token = CancellationToken::new();
            drop(run_server(Some(token)));
        }
    }

    // -----------------------------------------------------------------------
    // AK_ENV_FILE logic
    // -----------------------------------------------------------------------

    /// A TLS rollback set only in AK_ENV_FILE reaches the provider install
    /// (#6731): run_server loads the env file first.
    #[test]
    fn tls_rollback_in_ak_env_file_reaches_the_provider_install() {
        let dir = tempfile::tempdir().expect("tempdir");
        let env_file = dir.path().join("ak.env");
        std::fs::write(&env_file, "AK_TLS_PQ=off\n").expect("write env file");
        std::env::remove_var("AK_TLS_PQ");
        std::env::remove_var("AK_TLS_PROVIDER");
        std::env::set_var("AK_ENV_FILE", &env_file);

        let selection = load_env_and_install_tls_provider().expect("install");
        assert_eq!(
            selection.kind,
            artifact_keeper_backend::tls_provider::ProviderKind::AwsLcRs
        );
        assert!(!selection.pq, "AK_TLS_PQ=off from the env file was ignored");
        assert_eq!(selection.kx_groups_label(), "X25519,secp256r1,secp384r1");

        std::env::remove_var("AK_ENV_FILE");
        std::env::remove_var("AK_TLS_PQ");
    }

    #[test]
    fn test_ak_env_file_var_is_checked() {
        // The AK_ENV_FILE environment variable should be read by the startup
        // logic. We verify the env var lookup works (the actual file loading
        // is tested implicitly by dotenvy).
        let saved = std::env::var("AK_ENV_FILE").ok();

        std::env::set_var("AK_ENV_FILE", "/tmp/nonexistent-test-env-file");
        assert_eq!(
            std::env::var("AK_ENV_FILE").unwrap(),
            "/tmp/nonexistent-test-env-file"
        );

        // dotenvy::from_path on a nonexistent file returns Err, which is
        // handled gracefully by the .ok() call in run_server.
        let result = dotenvy::from_path("/tmp/nonexistent-test-env-file");
        assert!(result.is_err());

        // Restore
        if let Some(v) = saved {
            std::env::set_var("AK_ENV_FILE", v);
        } else {
            std::env::remove_var("AK_ENV_FILE");
        }
    }

    // NOTE: windows_service.rs is behind #[cfg(windows)] and cannot be
    // unit-tested on macOS/Linux. It is compile-checked on Windows CI and
    // tested manually via `--install` / `--uninstall` / `--service` flags.

    // -----------------------------------------------------------------------
    // GHSA-8523 -- the initial admin password must NOT be echoed to logs by
    // default (it lands in log aggregators); operators opt IN explicitly.
    // -----------------------------------------------------------------------

    // These two tests mutate the same process-wide env var; serialize them so
    // parallel execution can't observe each other's toggle.
    static LOG_PW_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn admin_banner_hides_password_by_default() {
        let _guard = LOG_PW_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let saved = std::env::var("ARTIFACT_KEEPER_LOG_ADMIN_PASSWORD").ok();
        std::env::remove_var("ARTIFACT_KEEPER_LOG_ADMIN_PASSWORD");

        let secret = "S3cr3t-Plaintext-Pw!";
        let line =
            admin_banner_password_line(std::path::Path::new("/data/admin.password"), Some(secret));
        assert!(
            !line.contains(secret),
            "default banner must NOT contain the plaintext password, got: {line:?}"
        );
        assert!(
            line.contains("see file"),
            "default banner should point at the file instead"
        );

        if let Some(v) = saved {
            std::env::set_var("ARTIFACT_KEEPER_LOG_ADMIN_PASSWORD", v);
        }
    }

    #[test]
    fn admin_banner_echoes_password_when_opted_in() {
        let _guard = LOG_PW_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let saved = std::env::var("ARTIFACT_KEEPER_LOG_ADMIN_PASSWORD").ok();
        std::env::set_var("ARTIFACT_KEEPER_LOG_ADMIN_PASSWORD", "true");

        let secret = "S3cr3t-Plaintext-Pw!";
        let line =
            admin_banner_password_line(std::path::Path::new("/data/admin.password"), Some(secret));
        assert!(
            line.contains(secret),
            "opt-in banner must echo the plaintext password, got: {line:?}"
        );
        // Case-insensitive toggle, matching the other env flags.
        std::env::set_var("ARTIFACT_KEEPER_LOG_ADMIN_PASSWORD", "TRUE");
        assert!(admin_banner_password_line(
            std::path::Path::new("/data/admin.password"),
            Some(secret)
        )
        .contains(secret));

        if let Some(v) = saved {
            std::env::set_var("ARTIFACT_KEEPER_LOG_ADMIN_PASSWORD", v);
        } else {
            std::env::remove_var("ARTIFACT_KEEPER_LOG_ADMIN_PASSWORD");
        }
    }

    // -----------------------------------------------------------------------
    // GHSA-8523 -- the admin password file is created private (0o600) with no
    // world-readable TOCTOU window (atomic temp-create + rename).
    // -----------------------------------------------------------------------

    #[cfg(unix)]
    #[test]
    fn admin_password_file_is_written_private_and_atomic() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("admin.password");
        let secret = "unit-test-generated-pw";

        write_admin_password_file(&target, secret).unwrap();

        // Final file exists at exactly mode 0o600 -- never world/group readable.
        let mode = std::fs::metadata(&target).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o600,
            "admin password file must be 0o600, got {mode:o}"
        );

        let contents = std::fs::read_to_string(&target).unwrap();
        assert!(contents.contains(secret), "file must contain the password");
        assert!(
            contents.contains("ONE-TIME SETUP"),
            "file must keep the setup instructions"
        );

        // The temp file was renamed (not left behind): the only entry is target.
        let entries: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(
            entries,
            vec![std::ffi::OsString::from("admin.password")],
            "no leftover temp file should remain in the directory"
        );
    }

    #[cfg(unix)]
    #[test]
    fn write_file_private_replaces_existing_target_at_0o600() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("secret.txt");
        // Seed a pre-existing, world-readable file at the target path.
        std::fs::write(&target, b"old").unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).unwrap();

        write_file_private(&target, b"new-private-bytes").unwrap();

        let mode = std::fs::metadata(&target).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "replacement must be 0o600, got {mode:o}");
        assert_eq!(std::fs::read(&target).unwrap(), b"new-private-bytes");
    }

    // -----------------------------------------------------------------------
    // Regression: issue #1129 -- the repair function knows where to find the
    // current 073 migration text and computes a SHA-384 over it. We can't run
    // the DB-touching half as a unit test, but we can assert that the file is
    // wired into the binary and the checksum routine matches sqlx's algorithm.
    // -----------------------------------------------------------------------

    #[test]
    fn migration_073_text_is_embedded_in_binary() {
        // The repair function uses include_str! to embed the migration text.
        // If someone deletes or renames 073_account_lockout.sql without
        // updating the path, the binary won't compile, so this assertion is
        // mostly future-proofing: confirm the embedded text is non-empty and
        // matches the expected schema change.
        let embedded = include_str!("../migrations/073_account_lockout.sql");
        assert!(!embedded.is_empty());
        assert!(embedded.contains("failed_login_attempts"));
        assert!(embedded.contains("locked_until"));
    }

    #[test]
    fn migration_073_checksum_matches_sqlx_algorithm() {
        // sqlx records each migration's SHA-384 checksum in _sqlx_migrations.
        // The repair function recomputes that hash to detect drift; verify the
        // algorithm here so a future sqlx upgrade that switches algorithms
        // doesn't silently break the repair path.
        use sha2::{Digest, Sha384};
        let embedded = include_str!("../migrations/073_account_lockout.sql");
        let mut hasher = Sha384::new();
        hasher.update(embedded.as_bytes());
        let hash = hasher.finalize();
        assert_eq!(hash.len(), 48, "SHA-384 produces 48 bytes");
    }

    #[tokio::test]
    async fn disabled_plugins_skip_runtime_directory_and_database_loading() {
        let temp_dir = tempfile::tempdir().unwrap();
        let plugins_dir = temp_dir.path().join("must-not-be-created");
        let pool = sqlx::PgPool::connect_lazy("postgres://fake:fake@127.0.0.1:1/fake").unwrap();
        let config = Config {
            plugins_enabled: false,
            ..Default::default()
        };
        let services = initialize_wasm_plugins_if_enabled(&config, pool, plugins_dir.clone())
            .await
            .expect("disabled plugins must not initialize runtime state");
        assert!(services.is_none());
        assert!(!plugins_dir.exists());
    }

    /// #6639: two replicas on one database, each with its own `PLUGINS_DIR`.
    /// A plugin installed through A must load on B, which never saw the file,
    /// and on A again after A restarts without its file; no replica may mark
    /// it `error` for all.
    #[tokio::test]
    async fn a_plugin_installed_through_one_replica_loads_on_every_replica_6639() {
        use std::io::Write;
        let Some(iso) = artifact_keeper_backend::testing::try_isolated_pool().await else {
            return;
        };
        let (dir_a, dir_b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let (_, service_a) =
            initialize_wasm_plugins(iso.pool.clone(), dir_a.path().into(), false, None, false)
                .await
                .expect("replica A starts");

        // The smallest valid WASM component, in a plugin ZIP.
        let manifest = "[plugin]\nname = \"replica-6639\"\nversion = \"1.0.0\"\n\n\
                        [format]\nkey = \"replica-6639\"\ndisplay_name = \"Replica\"\n\
                        extensions = [\".r6639\"]\n";
        let mut zip_bytes = std::io::Cursor::new(Vec::new());
        {
            let mut zip = zip::ZipWriter::new(&mut zip_bytes);
            let opts = zip::write::SimpleFileOptions::default();
            zip.start_file("plugin.toml", opts).unwrap();
            zip.write_all(manifest.as_bytes()).unwrap();
            zip.start_file("plugin.wasm", opts).unwrap();
            zip.write_all(b"\0asm\x0d\x00\x01\x00").unwrap();
            zip.finish().unwrap();
        }
        let id = service_a
            .install_from_zip(&zip_bytes.into_inner())
            .await
            .expect("install through A")
            .plugin_id;
        // Each replica has its own disk: B cannot read A's file.
        std::fs::remove_dir_all(dir_a.path()).unwrap();

        let (registry_b, _) =
            initialize_wasm_plugins(iso.pool.clone(), dir_b.path().into(), false, None, false)
                .await
                .expect("replica B starts");
        let (registry_a, _) =
            initialize_wasm_plugins(iso.pool.clone(), dir_a.path().into(), false, None, false)
                .await
                .expect("replica A restarts without its file");
        let status: String = sqlx::query_scalar("SELECT status::text FROM plugins WHERE id = $1")
            .bind(id)
            .fetch_one(&iso.pool)
            .await
            .unwrap();

        assert!(
            registry_b.get_by_id(id).await.is_some(),
            "B loads the plugin"
        );
        assert!(
            registry_a.get_by_id(id).await.is_some(),
            "restarted A loads it"
        );
        assert_eq!(status, "active", "no replica marks it error for all");
    }

    /// The default (`PLUGINS_ENABLED` unset) still builds the runtime: the
    /// registry and service come back and the plugins directory is created,
    /// exactly as before the gate existed (#4650).
    #[tokio::test]
    async fn enabled_plugins_initialize_runtime_and_create_directory() {
        let Some(iso) = artifact_keeper_backend::testing::try_isolated_pool().await else {
            return;
        };
        let temp_dir = tempfile::tempdir().unwrap();
        let plugins_dir = temp_dir.path().join("plugins");
        let config = Config::default();
        assert!(config.plugins_enabled, "the runtime is on by default");
        let services =
            initialize_wasm_plugins_if_enabled(&config, iso.pool.clone(), plugins_dir.clone())
                .await
                .expect("enabled plugins initialize the runtime");
        assert!(services.is_some());
        assert!(plugins_dir.is_dir());
    }

    // -----------------------------------------------------------------
    // Process environment helpers
    // -----------------------------------------------------------------

    /// Unset every variable in `owned`, then set `pairs`. Startup reads its
    /// configuration from the process environment; nextest runs every test
    /// in its own process, so this cannot race another test.
    fn set_only_env(owned: &[&str], pairs: &[(&str, &str)]) {
        for name in owned {
            std::env::remove_var(name);
        }
        for (name, value) in pairs {
            std::env::set_var(name, value);
        }
    }

    // -----------------------------------------------------------------
    // run_server: boot the real server against an isolated database
    //
    // One boot per test: run_server installs the rustls provider and the
    // Prometheus recorder, both process-global and install-once, so each boot
    // relies on nextest's process-per-test isolation (CLAUDE.md).
    // -----------------------------------------------------------------

    /// A loopback port that was free a moment ago.
    fn free_port() -> u16 {
        std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|l| l.local_addr())
            .expect("ephemeral port")
            .port()
    }

    /// One in-process boot: the isolated database it runs on and the
    /// environment run_server reads, pointed at a temp directory.
    struct Boot {
        iso: artifact_keeper_backend::testing::IsolatedDb,
        dir: tempfile::TempDir,
        http: SocketAddr,
        grpc: SocketAddr,
        client: reqwest::Client,
    }

    impl Boot {
        /// `extra` is applied last, so it overrides the defaults. `None` when
        /// no database is configured (skip, or fail under AK_TESTS_REQUIRE_DB).
        async fn prepare(extra: &[(&str, String)]) -> Option<Self> {
            let iso = artifact_keeper_backend::testing::try_isolated_pool().await?;
            let mut db_url = url::Url::parse(&std::env::var("DATABASE_URL").ok()?).ok()?;
            db_url.set_path(&format!("/{}", iso.name));
            let dir = tempfile::tempdir().expect("tempdir");
            let path = |name: &str| dir.path().join(name).to_string_lossy().into_owned();
            // AK_ENV_FILE is loaded before Config, without overriding the
            // process environment; the peer name proves it was read.
            let env_file = path("boot.env");
            std::fs::write(&env_file, "PEER_INSTANCE_NAME=from-ak-env-file\n").expect("env file");
            let http: SocketAddr = ([127, 0, 0, 1], free_port()).into();
            let grpc: SocketAddr = ([127, 0, 0, 1], free_port()).into();
            let defaults = [
                ("DATABASE_URL", db_url.to_string()),
                (
                    "JWT_SECRET",
                    "boot-test-jwt-secret-at-least-32-bytes".into(),
                ),
                ("BIND_ADDRESS", http.to_string()),
                ("GRPC_PORT", grpc.port().to_string()),
                ("GRPC_BIND_IP", "127.0.0.1".into()),
                ("STORAGE_PATH", path("storage")),
                ("SCAN_WORKSPACE_PATH", path("scan")),
                ("PLUGINS_DIR", path("plugins")),
                ("AK_ENV_FILE", env_file),
                ("DATABASE_MAX_CONNECTIONS", "8".into()),
                ("DATABASE_MIN_CONNECTIONS", "1".into()),
                ("SHUTDOWN_DRAIN_SECS", "0".into()),
            ];
            for (name, value) in defaults.iter().chain(extra) {
                std::env::set_var(name, value);
            }
            let client = reqwest::Client::builder()
                .no_proxy()
                .build()
                .expect("client");
            Some(Self {
                iso,
                dir,
                http,
                grpc,
                client,
            })
        }

        fn url(&self, path: &str) -> String {
            format!("http://{}{}", self.http, path)
        }

        /// Spawn run_server and wait until its HTTP listener answers.
        async fn start(
            &self,
            token: Option<CancellationToken>,
        ) -> tokio::task::JoinHandle<Result<()>> {
            let server = tokio::spawn(run_server(token));
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(180);
            loop {
                assert!(!server.is_finished(), "run_server returned before serving");
                if let Ok(resp) = self.client.get(self.url("/livez")).send().await {
                    assert!(resp.status().is_success(), "/livez: {}", resp.status());
                    return server;
                }
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "run_server did not start serving"
                );
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
        }

        /// Run a boot that must refuse to start, and return why.
        async fn startup_error(&self) -> String {
            let outcome = tokio::time::timeout(
                std::time::Duration::from_secs(180),
                run_server(Some(CancellationToken::new())),
            )
            .await
            .expect("a refused startup returns");
            match outcome {
                Ok(()) => panic!("startup was expected to fail"),
                Err(e) => e.to_string(),
            }
        }

        /// The response's `Access-Control-Allow-Origin` for `origin`.
        async fn allowed_origin(&self, origin: &str) -> Option<String> {
            let resp = self
                .client
                .get(self.url("/livez"))
                .header("Origin", origin)
                .send()
                .await
                .expect("livez");
            resp.headers()
                .get("access-control-allow-origin")
                .map(|v| v.to_str().unwrap_or_default().to_string())
        }
    }

    /// run_server returns `Ok` once its shutdown completes.
    async fn assert_stops_cleanly(server: tokio::task::JoinHandle<Result<()>>) {
        let result = tokio::time::timeout(std::time::Duration::from_secs(120), server)
            .await
            .expect("run_server stops after the shutdown request")
            .expect("run_server does not panic");
        assert!(result.is_ok(), "run_server failed: {:?}", result.err());
    }

    /// A stand-in for an HTTP dependency (OpenSearch, S3) answering every
    /// request with `status` and `body`.
    async fn stub_server(status: u16, body: serde_json::Value) -> wiremock::MockServer {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::any())
            .respond_with(wiremock::ResponseTemplate::new(status).set_body_json(body))
            .mount(&server)
            .await;
        server
    }

    async fn seed_remote_repo(pool: &sqlx::PgPool, key: &str, storage_backend: &str) {
        sqlx::query(
            "INSERT INTO repositories (key, name, format, repo_type, storage_path, \
                                       storage_backend, upstream_url) \
             VALUES ($1, $1, 'generic', 'remote', '/tmp/' || $1, $2, 'https://upstream.example.com')",
        )
        .bind(key)
        .bind(storage_backend)
        .execute(pool)
        .await
        .expect("seed remote repository");
    }

    /// Azure configured against a closed loopback port: nothing leaves the
    /// host whatever a background job tries.
    fn azure_env(access_key: &str) -> [(&'static str, String); 4] {
        [
            ("AZURE_STORAGE_ENDPOINT", "http://127.0.0.1:9".into()),
            ("AZURE_STORAGE_ACCOUNT", "akboot".into()),
            ("AZURE_STORAGE_CONTAINER", "artifacts".into()),
            ("AZURE_STORAGE_ACCESS_KEY", access_key.into()),
        ]
    }

    fn b64(bytes: &[u8]) -> String {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD.encode(bytes)
    }

    /// The console entrypoint path: no token, so run_server binds itself to
    /// SIGTERM/Ctrl+C. Every optional integration is switched on, the
    /// development CORS policy is in force, and SIGTERM stops it cleanly.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn run_server_serves_every_listener_and_stops_on_sigterm() {
        // Installed first, so the process never takes SIGTERM's default
        // action (exit) whatever run_server has registered by then.
        let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("SIGTERM handler");
        let search = stub_server(
            200,
            serde_json::json!({"count": 0, "acknowledged": true, "status": "green"}),
        )
        .await;
        let metrics: SocketAddr = ([127, 0, 0, 1], free_port()).into();
        let mut extra = vec![
            ("ENVIRONMENT", "development".to_string()),
            (
                "CORS_ORIGINS",
                "http://localhost:3000, http://ui.test:4000".into(),
            ),
            ("METRICS_PORT", metrics.port().to_string()),
            ("METRICS_BIND_IP", "127.0.0.1".into()),
            ("GRPC_REFLECTION_ENABLED", "true".into()),
            ("OPENSEARCH_URL", search.uri()),
            ("AK_SSRF_ALLOW_PRIVATE_CIDRS", "10.0.0.0/8".into()),
            ("RATE_LIMIT_TRUSTED_PROXY_CIDRS", "10.0.0.0/8".into()),
            ("WEBHOOKS_V2_PRODUCER_ENABLED", "true".into()),
            ("AK_WEBHOOK_SECRET_KEY", b64(&[7u8; 32])),
            ("DEPENDENCY_TRACK_ENABLED", "true".into()),
            ("DEPENDENCY_TRACK_URL", search.uri()),
            ("DEPENDENCY_TRACK_API_KEY", "dt-key".into()),
            ("SCAN_QUEUE_ENABLED", "true".into()),
            ("SCAN_WORKER_ENABLED", "true".into()),
            (
                "SCAN_WORKER_TRIVY_ADAPTER_URL",
                "http://127.0.0.1:9/adapter".into(),
            ),
            ("HTTP_LISTEN_BACKLOG", "4000000".into()),
            ("STORAGE_QUOTA_BYTES", "1099511627776".into()),
            // GCS asked for but misconfigured: recorded as a skipped backend.
            ("GCS_BUCKET", "ak-boot".into()),
            ("GCS_PRIVATE_KEY", "not-a-key".into()),
            ("OIDC_ISSUER", "https://issuer.example.com".into()),
            ("OIDC_CLIENT_ID", "ak-boot".into()),
            ("OIDC_CLIENT_SECRET", "oidc-boot-secret".into()),
            ("LDAP_URL", "ldap://dc.local:389".into()),
            ("LDAP_BASE_DN", "dc=example,dc=com".into()),
            // A broken *_FILE secret is logged and treated as unset.
            ("GITHUB_TOKEN_FILE", "/nonexistent/github-token".into()),
        ];
        extra.extend(azure_env(&b64(b"azure-key")));
        let Some(boot) = Boot::prepare(&extra).await else {
            return;
        };
        let server = boot.start(None).await;

        let health = boot
            .client
            .get(boot.url("/health"))
            .send()
            .await
            .expect("health");
        // The misconfigured GCS backend was skipped at startup, which /health
        // reports as a deployment-level degradation (#4530).
        assert_eq!(health.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);
        let health: serde_json::Value = health.json().await.expect("health body");
        assert_eq!(
            health["checks"]["database"]["status"], "healthy",
            "{health}"
        );
        assert!(
            health["skipped_storage_backends"]
                .to_string()
                .contains("gcs"),
            "{health}"
        );
        for (origin, allowed) in [
            ("http://ui.test:4000", true),
            ("http://192.168.1.20:3000", true),
            ("http://localhost:5173", true),
            ("https://evil.example", false),
            ("file:///etc/passwd", false),
        ] {
            assert_eq!(
                boot.allowed_origin(origin).await.is_some(),
                allowed,
                "development CORS for {origin}"
            );
        }
        let scrape = boot
            .client
            .get(format!("http://{metrics}/metrics"))
            .send()
            .await
            .expect("metrics listener");
        assert!(
            scrape.status().is_success(),
            "/metrics: {}",
            scrape.status()
        );
        tokio::net::TcpStream::connect(boot.grpc)
            .await
            .expect("gRPC listener accepts connections");

        // Startup side effects: first-boot admin, env-bootstrapped SSO, the
        // peer name from AK_ENV_FILE and the search index check.
        assert!(boot.dir.path().join("storage/admin.password").is_file());
        use artifact_keeper_backend::services::auth_config_service::AuthConfigService;
        assert_eq!(
            AuthConfigService::list_oidc(&boot.iso).await.unwrap().len(),
            1
        );
        assert_eq!(
            AuthConfigService::list_ldap(&boot.iso).await.unwrap().len(),
            1
        );
        let peer_name: String = sqlx::query_scalar("SELECT name FROM peer_instance_identity")
            .fetch_one(&boot.iso.pool)
            .await
            .expect("peer identity");
        assert_eq!(peer_name, "from-ak-env-file");
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(60);
        while !search
            .received_requests()
            .await
            .unwrap_or_default()
            .iter()
            .any(|r| r.url.path().ends_with("/_count"))
        {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the empty-index check never reached OpenSearch"
            );
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }

        // SAFETY: signals this process, whose SIGTERM handler is installed.
        assert_eq!(unsafe { libc::kill(libc::getpid(), libc::SIGTERM) }, 0);
        sigterm.recv().await;
        assert_stops_cleanly(server).await;
    }

    /// The embedded entrypoint (Windows service) path on a deployment whose
    /// default backend has no proxy-cache arm: remote repositories are cached
    /// on the filesystem facade and the ones pinned elsewhere are reported;
    /// production CORS honours only CORS_ORIGINS; broken optional backends and
    /// an unreachable search cluster do not stop the boot.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn run_server_on_azure_with_production_cors_stops_on_its_token() {
        let search = stub_server(500, serde_json::json!({"error": "down"})).await;
        let mut extra = vec![
            ("ENVIRONMENT", "production".to_string()),
            (
                "CORS_ORIGINS",
                "https://a.example, https://b.example".into(),
            ),
            ("SKIP_MIGRATIONS", "true".into()),
            ("OPENSEARCH_URL", search.uri()),
            ("UPSTREAM_ALLOW_PRIVATE_IPS", "true".into()),
            ("WEBHOOK_ALLOW_PRIVATE_IPS", "true".into()),
            ("STORAGE_BACKEND", "azure".into()),
            ("PLUGINS_ENABLED", "false".into()),
            // Additional backends configured but broken: both skipped.
            ("S3_BUCKET", "ak-boot".into()),
            ("S3_PUBLIC_ENDPOINT", "not a url".into()),
            ("GCS_BUCKET", "ak-boot".into()),
            ("GCS_PRIVATE_KEY", "not-a-pem".into()),
            ("GCS_PROJECT_ID", "ak-boot".into()),
            ("GCS_SERVICE_ACCOUNT_EMAIL", "ak@ak-boot.iam.example".into()),
        ];
        extra.extend(azure_env(&b64(b"azure-key")));
        let Some(boot) = Boot::prepare(&extra).await else {
            return;
        };
        seed_remote_repo(&boot.iso, "boot-remote-azure", "azure").await;
        seed_remote_repo(&boot.iso, "boot-remote-fs", "filesystem").await;
        let token = CancellationToken::new();
        let server = boot.start(Some(token.clone())).await;

        assert_eq!(
            boot.allowed_origin("https://b.example").await.as_deref(),
            Some("https://b.example")
        );
        assert_eq!(boot.allowed_origin("http://192.168.1.20:3000").await, None);

        token.cancel();
        assert_stops_cleanly(server).await;
    }

    /// S3 as the default backend: the boot-time connectivity probe failing is
    /// a warning, not a refusal, and so are an unusable OpenSearch URL and a
    /// broken additional Azure backend.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn run_server_on_s3_survives_a_failing_startup_probe() {
        let s3 = stub_server(500, serde_json::json!({})).await;
        let mut extra = vec![
            ("STORAGE_BACKEND", "s3".to_string()),
            ("S3_BUCKET", "ak-boot".into()),
            ("S3_ENDPOINT", s3.uri()),
            ("S3_REGION", "us-east-1".into()),
            ("AWS_ACCESS_KEY_ID", "boot-access".into()),
            ("AWS_SECRET_ACCESS_KEY", "boot-secret".into()),
            ("OPENSEARCH_URL", "not a url".into()),
            ("PLUGINS_ENABLED", "false".into()),
        ];
        extra.extend(azure_env("%%% not base64 %%%"));
        let Some(boot) = Boot::prepare(&extra).await else {
            return;
        };
        let token = CancellationToken::new();
        let server = boot.start(Some(token.clone())).await;
        token.cancel();
        assert_stops_cleanly(server).await;
    }

    /// Two explicitly configured listeners on one address refuse startup
    /// (#6213) instead of serving on whichever bound first.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn run_server_refuses_two_listeners_on_one_address() {
        let port = free_port();
        let Some(boot) = Boot::prepare(&[
            ("BIND_ADDRESS", format!("127.0.0.1:{port}")),
            ("GRPC_PORT", port.to_string()),
            ("PLUGINS_ENABLED", "false".into()),
        ])
        .await
        else {
            return;
        };
        let err = boot.startup_error().await;
        assert!(err.contains("Listener configuration"), "{err}");
    }

    /// #6591: with SKIP_MIGRATIONS=true a binary that embeds a migration the
    /// database has not applied refuses to start instead of serving on the
    /// older schema.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn run_server_with_skip_migrations_refuses_a_database_behind_it_6591() {
        let Some(boot) = Boot::prepare(&[
            ("SKIP_MIGRATIONS", "true".into()),
            ("PLUGINS_ENABLED", "false".into()),
        ])
        .await
        else {
            return;
        };
        let latest = artifact_keeper_backend::MIGRATOR
            .iter()
            .map(|m| m.version)
            .max()
            .expect("migrations");
        sqlx::query("DELETE FROM _sqlx_migrations WHERE version = $1")
            .bind(latest)
            .execute(&boot.iso.pool)
            .await
            .expect("unrecord the latest migration");
        let err = boot.startup_error().await;
        assert!(err.contains("SKIP_MIGRATIONS=true"), "{err}");
        assert!(err.contains(&format!("[{latest}]")), "{err}");
    }

    /// A default backend without a proxy-cache arm whose filesystem facade
    /// cannot be created, with remote repositories configured, refuses to
    /// start rather than black-holing their traffic (#2670, #3923).
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn run_server_fails_closed_when_the_proxy_cache_cannot_start() {
        let blocked = tempfile::NamedTempFile::new().expect("a regular file");
        let mut extra = vec![
            ("STORAGE_BACKEND", "azure".to_string()),
            // Nothing can be created under a regular file.
            (
                "STORAGE_PATH",
                blocked
                    .path()
                    .join("storage")
                    .to_string_lossy()
                    .into_owned(),
            ),
            ("SKIP_ADMIN_PROVISIONING", "true".into()),
            ("PLUGINS_ENABLED", "false".into()),
        ];
        extra.extend(azure_env(&b64(b"azure-key")));
        let Some(boot) = Boot::prepare(&extra).await else {
            return;
        };
        seed_remote_repo(&boot.iso, "boot-remote-blackhole", "filesystem").await;
        let err = boot.startup_error().await;
        assert!(err.contains("Refusing to start"), "{err}");
    }

    // -----------------------------------------------------------------
    // Bootstrap helpers, one database each
    // -----------------------------------------------------------------

    const OIDC_ENV: &[&str] = &[
        "OIDC_NAME",
        "OIDC_ISSUER",
        "OIDC_CLIENT_ID",
        "OIDC_CLIENT_SECRET",
        "OIDC_CLIENT_SECRET_FILE",
        "OIDC_ADMIN_GROUP",
        "OIDC_ALLOWED_SIGNING_ALGS",
    ];

    /// Every reconcile the OIDC env bootstrap can make, boot after boot on
    /// one database: create, admin-group set/changed/cleared/unchanged,
    /// skip beside a provider of another name, and disable once the
    /// environment no longer yields a request (here through a broken
    /// `OIDC_CLIENT_SECRET_FILE`, which is logged and treated as unset).
    #[tokio::test]
    async fn bootstrap_oidc_from_env_reconciles_on_every_boot() {
        use artifact_keeper_backend::services::auth_config_service::AuthConfigService;
        let Some(iso) = artifact_keeper_backend::testing::try_isolated_pool().await else {
            return;
        };
        std::env::set_var("JWT_SECRET", "boot-test-jwt-secret-at-least-32-bytes");
        let base = [
            ("OIDC_ISSUER", "https://issuer.example.com"),
            ("OIDC_CLIENT_ID", "ak-boot"),
            ("OIDC_CLIENT_SECRET", "oidc-boot-secret"),
        ];

        set_only_env(OIDC_ENV, &[]);
        bootstrap_oidc_from_env(&iso).await.expect("nothing to do");
        assert!(AuthConfigService::list_oidc(&iso).await.unwrap().is_empty());

        // (OIDC_ADMIN_GROUP, persisted admin group afterwards)
        for (group, expected) in [
            (Some("admins"), Some("admins")),
            (Some("ops"), Some("ops")),
            (None, None),
            (None, None),
            (Some("admins"), Some("admins")),
        ] {
            let mut env = base.to_vec();
            env.extend(group.map(|g| ("OIDC_ADMIN_GROUP", g)));
            set_only_env(OIDC_ENV, &env);
            bootstrap_oidc_from_env(&iso).await.expect("reconcile");
            let providers = AuthConfigService::list_oidc(&iso).await.unwrap();
            assert_eq!(providers.len(), 1, "one env-managed provider");
            assert!(providers[0].is_enabled);
            assert_eq!(
                providers[0].attribute_mapping["admin_group"].as_str(),
                expected,
                "OIDC_ADMIN_GROUP={group:?}"
            );
        }

        // #6810: a valid OIDC_ALLOWED_SIGNING_ALGS is stored, an invalid one
        // stops the boot and leaves the stored restriction in place, and
        // unsetting it removes the restriction
        let pool = &iso;
        let stored_algs = move || async move {
            AuthConfigService::list_oidc(pool).await.unwrap()[0].attribute_mapping
                ["allowed_signing_algs"]
                .clone()
        };
        let mut env = base.to_vec();
        env.push(("OIDC_ALLOWED_SIGNING_ALGS", "RS384, PS384"));
        set_only_env(OIDC_ENV, &env);
        bootstrap_oidc_from_env(&iso).await.expect("valid algs");
        assert_eq!(stored_algs().await, serde_json::json!(["RS384", "PS384"]));
        for invalid in ["rs256", ",", "HS256"] {
            let mut env = base.to_vec();
            env.push(("OIDC_ALLOWED_SIGNING_ALGS", invalid));
            set_only_env(OIDC_ENV, &env);
            assert!(
                bootstrap_oidc_from_env(&iso).await.is_err(),
                "OIDC_ALLOWED_SIGNING_ALGS={invalid:?} must stop the boot"
            );
            assert_eq!(
                stored_algs().await,
                serde_json::json!(["RS384", "PS384"]),
                "{invalid:?}"
            );
        }
        set_only_env(OIDC_ENV, &base);
        bootstrap_oidc_from_env(&iso).await.expect("unset algs");
        assert_eq!(stored_algs().await, serde_json::Value::Null);

        let mut env = base.to_vec();
        env.push(("OIDC_NAME", "corp-sso"));
        set_only_env(OIDC_ENV, &env);
        bootstrap_oidc_from_env(&iso).await.expect("skip");
        assert_eq!(AuthConfigService::list_oidc(&iso).await.unwrap().len(), 1);

        set_only_env(
            OIDC_ENV,
            &[
                ("OIDC_ISSUER", "https://issuer.example.com"),
                ("OIDC_CLIENT_ID", "ak-boot"),
                ("OIDC_CLIENT_SECRET_FILE", "/nonexistent/oidc-secret"),
            ],
        );
        bootstrap_oidc_from_env(&iso).await.expect("disable");
        let providers = AuthConfigService::list_oidc(&iso).await.unwrap();
        set_only_env(OIDC_ENV, &[]);
        assert!(!providers[0].is_enabled, "env-seeded provider is disabled");
    }

    /// #7506: the admin API does not return the env ownership marker, and an
    /// admin replace built from what it returns (the Terraform provider's PUT)
    /// does not stop the next boot from removing a claim `OIDC_*` set
    #[tokio::test]
    async fn bootstrap_oidc_removes_an_env_claim_after_an_admin_replace_7506() {
        use artifact_keeper_backend::services::auth_config_service::{
            AuthConfigService, UpdateOidcConfigRequest,
        };
        let Some(iso) = artifact_keeper_backend::testing::try_isolated_pool().await else {
            return;
        };
        std::env::set_var("JWT_SECRET", "boot-test-jwt-secret-at-least-32-bytes");
        let owned = [OIDC_ENV, &["OIDC_GROUPS_CLAIM"]].concat();
        let base = [
            ("OIDC_ISSUER", "https://issuer.example.com"),
            ("OIDC_CLIENT_ID", "ak-boot"),
            ("OIDC_CLIENT_SECRET", "oidc-boot-secret"),
        ];

        let mut env = base.to_vec();
        env.push(("OIDC_GROUPS_CLAIM", "groups"));
        set_only_env(&owned, &env);
        bootstrap_oidc_from_env(&iso).await.expect("create");
        let provider = AuthConfigService::list_oidc(&iso).await.unwrap().remove(0);
        assert!(
            provider.attribute_mapping.get("env_owned_keys").is_none(),
            "{}",
            provider.attribute_mapping
        );

        let mut mapping = provider.attribute_mapping.clone();
        mapping["email_claim"] = serde_json::json!("mail");
        let replace: UpdateOidcConfigRequest = serde_json::from_value(serde_json::json!({
            "attribute_mapping": mapping,
            "attribute_mapping_replace": true,
        }))
        .unwrap();
        AuthConfigService::update_oidc(&iso, provider.id, replace)
            .await
            .expect("admin replace");

        set_only_env(&owned, &base);
        bootstrap_oidc_from_env(&iso).await.expect("reconcile");
        let mapping = AuthConfigService::get_oidc(&iso, provider.id)
            .await
            .unwrap()
            .attribute_mapping;
        set_only_env(&owned, &[]);
        assert_eq!(mapping, serde_json::json!({"email_claim": "mail"}));
    }

    const LDAP_ENV: &[&str] = &["LDAP_NAME", "LDAP_URL", "LDAP_BASE_DN"];

    /// The LDAP env bootstrap: nothing set, create, reconcile, skip beside a
    /// provider of another name, and disable once LDAP_* is removed.
    #[tokio::test]
    async fn bootstrap_ldap_from_env_reconciles_on_every_boot() {
        use artifact_keeper_backend::services::auth_config_service::AuthConfigService;
        let Some(iso) = artifact_keeper_backend::testing::try_isolated_pool().await else {
            return;
        };
        std::env::set_var("JWT_SECRET", "boot-test-jwt-secret-at-least-32-bytes");
        let base = [
            ("LDAP_URL", "ldap://dc.local:389"),
            ("LDAP_BASE_DN", "dc=example,dc=com"),
        ];
        let named = [base[0], base[1], ("LDAP_NAME", "corp-ldap")];
        // (environment, enabled providers afterwards, all providers afterwards)
        for (env, enabled, total) in [
            (&[][..], 0, 0),
            (&base[..], 1, 1),
            (&base[..], 1, 1),
            (&named[..], 1, 1),
            (&[][..], 0, 1),
        ] {
            set_only_env(LDAP_ENV, env);
            bootstrap_ldap_from_env(&iso).await.expect("reconcile");
            let providers = AuthConfigService::list_ldap(&iso).await.unwrap();
            assert_eq!(providers.len(), total, "{env:?}");
            assert_eq!(
                providers.iter().filter(|p| p.is_enabled).count(),
                enabled,
                "{env:?}"
            );
        }
    }

    /// The peer identity is created once and reconciled from config on every
    /// later boot (#2832).
    #[tokio::test]
    async fn init_peer_identity_is_stable_and_follows_config() {
        let Some(iso) = artifact_keeper_backend::testing::try_isolated_pool().await else {
            return;
        };
        let mut config = Config {
            peer_instance_name: "first-name".into(),
            ..Default::default()
        };
        let id = init_peer_identity(&iso, &config).await.expect("create");
        config.peer_instance_name = "renamed".into();
        assert_eq!(init_peer_identity(&iso, &config).await.expect("update"), id);
        let name: String = sqlx::query_scalar("SELECT name FROM peer_instance_identity")
            .fetch_one(&iso.pool)
            .await
            .expect("identity");
        assert_eq!(name, "renamed");
    }

    /// An active plugin whose module cannot be loaded does not stop startup,
    /// and its shared status is left alone: another replica may load it
    /// (#6639; before, this replica marked it `error` for all).
    #[tokio::test]
    async fn plugin_that_fails_to_load_at_startup_keeps_its_status_6639() {
        let Some(iso) = artifact_keeper_backend::testing::try_isolated_pool().await else {
            return;
        };
        let dir = tempfile::tempdir().unwrap();
        let id: uuid::Uuid = sqlx::query_scalar(
            "INSERT INTO plugins (name, version, display_name, status, plugin_type, source_type, \
                                  wasm_path) \
             VALUES ('boot-broken', '1.0.0', 'Broken', 'active', 'format_handler', 'wasm_zip', \
                     '/nonexistent/boot-broken.wasm') \
             RETURNING id",
        )
        .fetch_one(&iso.pool)
        .await
        .expect("seed plugin");
        let (registry, _) = initialize_wasm_plugins_if_enabled(
            &Config::default(),
            iso.pool.clone(),
            dir.path().join("plugins"),
        )
        .await
        .expect("a broken plugin does not fail startup")
        .expect("plugins are enabled");
        assert!(registry.get_by_id(id).await.is_none(), "it is not loaded");
        let status: String =
            sqlx::query_scalar("SELECT status::text FROM plugins WHERE name = 'boot-broken'")
                .fetch_one(&iso.pool)
                .await
                .expect("status");
        assert_eq!(status, "active", "the shared status is not changed");
    }

    /// Remote repositories on a filesystem proxy-cache facade are reported,
    /// never fatal (#3923).
    #[tokio::test]
    async fn unservable_remote_repositories_are_reported_not_fatal() {
        let Some(iso) = artifact_keeper_backend::testing::try_isolated_pool().await else {
            return;
        };
        warn_unservable_remote_repositories(&iso, "azure")
            .await
            .expect("no remote repositories");
        seed_remote_repo(&iso, "unservable-azure", "azure").await;
        seed_remote_repo(&iso, "servable-fs", "filesystem").await;
        warn_unservable_remote_repositories(&iso, "azure")
            .await
            .expect("reported, not fatal");
        assert_eq!(count_remote_repositories(&iso).await.unwrap(), 2);
    }

    const ADMIN_ENV: &[&str] = &[
        "SKIP_ADMIN_PROVISIONING",
        "ADMIN_PASSWORD",
        "ADMIN_PASSWORD_FILE",
        INITIAL_ADMIN_PASSWORD_ENV,
        INITIAL_ADMIN_PASSWORD_FILE_ENV,
        "DEMO_MODE",
    ];

    async fn admin_state(pool: &sqlx::PgPool) -> Option<(String, bool)> {
        sqlx::query_as(
            "SELECT password_hash, must_change_password FROM users WHERE username = 'admin'",
        )
        .fetch_optional(pool)
        .await
        .expect("read admin")
    }

    /// The provisioning branches the other tests do not reach, in boot order
    /// on one database: opting out, an unusable ADMIN_PASSWORD_FILE, a weak
    /// preset, an unwritable password file, a federated `admin`, a final
    /// ADMIN_PASSWORD, that password later edited to a well-known default,
    /// a restart with the password file present, and one where it can no
    /// longer be regenerated.
    #[tokio::test]
    async fn provision_admin_user_covers_every_startup_outcome() {
        let Some(iso) = artifact_keeper_backend::testing::try_isolated_pool().await else {
            return;
        };
        let pool = &iso.pool;
        let dir = tempfile::tempdir().unwrap();
        let storage = dir.path().join("storage");
        let storage = storage.to_str().unwrap();
        let blocked_file = dir.path().join("regular-file");
        std::fs::write(&blocked_file, "").unwrap();
        let blocked = blocked_file.join("storage");
        let blocked = blocked.to_str().unwrap();
        let missing = dir.path().join("missing-secret");
        let missing = missing.to_str().unwrap();
        let policy = PasswordPolicyConfig::default();

        // Refused or skipped: nothing is created.
        for (env, path, ok) in [
            (&[("SKIP_ADMIN_PROVISIONING", "TRUE")][..], storage, true),
            (&[("ADMIN_PASSWORD_FILE", missing)][..], storage, false),
            (&[(INITIAL_ADMIN_PASSWORD_ENV, "admin")][..], storage, false),
            (&[][..], blocked, false),
        ] {
            set_only_env(ADMIN_ENV, env);
            let outcome = provision_admin_user(pool, path, &policy).await;
            assert_eq!(outcome.is_ok(), ok, "{env:?} at {path}");
            assert!(!outcome.unwrap_or(false), "{env:?}");
            assert!(admin_state(pool).await.is_none(), "{env:?}");
        }

        // A federated account holds `admin`, and a local account still
        // carries a federated id (#2875): neither is overwritten.
        sqlx::query(
            "INSERT INTO users (username, email, password_hash, auth_provider, external_id, \
                                is_admin) \
             VALUES ('admin', 'sso-admin@test.local', 'federated-hash', 'oidc', 'sso|admin', true), \
                    ('merged', 'merged@test.local', 'merged-hash', 'local', 'sso|merged', false)",
        )
        .execute(pool)
        .await
        .expect("seed federated rows");
        set_only_env(ADMIN_ENV, &[]);
        assert!(!provision_admin_user(pool, storage, &policy).await.unwrap());
        assert_eq!(admin_state(pool).await.unwrap().0, "federated-hash");
        sqlx::query("DELETE FROM users WHERE username IN ('admin', 'merged')")
            .execute(pool)
            .await
            .unwrap();

        // A final ADMIN_PASSWORD: created, no gate.
        set_only_env(ADMIN_ENV, &[("ADMIN_PASSWORD", "Final-Admin-Pass-1!")]);
        assert!(!provision_admin_user(pool, storage, &policy).await.unwrap());
        assert!(!admin_state(pool).await.unwrap().1);

        // Edited afterwards to a well-known default: ignored, since it is not
        // the account's password (#7430).
        set_only_env(ADMIN_ENV, &[("ADMIN_PASSWORD", "admin")]);
        assert!(!provision_admin_user(pool, storage, &policy).await.unwrap());
        let (hash, must_change) = admin_state(pool).await.unwrap();
        assert!(!must_change);

        // Setup pending, password file present: kept as is.
        sqlx::query(
            "UPDATE users SET must_change_password = true, setup_pending = true \
             WHERE username = 'admin'",
        )
        .execute(pool)
        .await
        .unwrap();
        let password_file = std::path::Path::new(storage).join("admin.password");
        std::fs::write(&password_file, "kept\n").unwrap();
        set_only_env(ADMIN_ENV, &[]);
        assert!(provision_admin_user(pool, storage, &policy).await.unwrap());
        assert_eq!(std::fs::read_to_string(&password_file).unwrap(), "kept\n");

        // Setup pending, file missing and not writable: the old hash stays.
        assert!(provision_admin_user(pool, blocked, &policy).await.unwrap());
        assert_eq!(admin_state(pool).await.unwrap().0, hash);

        // First boot with a well-known ADMIN_PASSWORD: gate armed and the
        // password file written.
        sqlx::query("DELETE FROM users WHERE username = 'admin'")
            .execute(pool)
            .await
            .unwrap();
        let fresh = dir.path().join("fresh");
        set_only_env(ADMIN_ENV, &[("ADMIN_PASSWORD", "changeme")]);
        let armed = provision_admin_user(pool, fresh.to_str().unwrap(), &policy)
            .await
            .unwrap();
        set_only_env(ADMIN_ENV, &[]);
        assert!(armed);
        assert!(fresh.join("admin.password").is_file());
    }

    // -----------------------------------------------------------------
    // #7430: a restart while the built-in admin has a password change
    // pending. Each test boots an instance as run_server does, acts on it
    // through the real routes and boots it again.
    // -----------------------------------------------------------------

    const CHOSEN_7430: &str = "Chosen-By-The-Admin-7430!";
    const FINAL_7430: &str = "Final-Admin-Pass-7430!";
    const PRESET_7430: &str = "Bootstrap-7430!x";

    /// One instance, on its own database and storage folder.
    struct Instance {
        iso: artifact_keeper_backend::testing::IsolatedDb,
        dir: tempfile::TempDir,
        config: Config,
        app: Router,
    }

    /// What a restart did, and what an anonymous `GET /v2/` answers after it.
    #[derive(Debug, PartialEq)]
    struct Restart {
        armed: bool,
        password_replaced: bool,
        password_file_written: bool,
        docker: u16,
    }

    /// Nothing changed, and the instance is open.
    const UNNOTICED: Restart = Restart {
        armed: false,
        password_replaced: false,
        password_file_written: false,
        docker: 401,
    };

    /// Nothing changed, and the instance is locked for everybody.
    const LOCKED: Restart = Restart {
        armed: true,
        docker: 403,
        ..UNNOTICED
    };

    impl Instance {
        /// The first boot, with only `env` set. `None` when no database is
        /// configured.
        async fn first_boot(env: &[(&str, &str)]) -> Option<Self> {
            let iso = artifact_keeper_backend::testing::try_isolated_pool().await?;
            let dir = tempfile::tempdir().expect("tempdir");
            let config = Config {
                storage_path: dir.path().to_string_lossy().into_owned(),
                password_expiry_days: 30,
                ..Default::default()
            };
            set_only_env(ADMIN_ENV, env);
            let mut instance = Self {
                iso,
                dir,
                config,
                app: Router::new(),
            };
            instance.boot().await;
            Some(instance)
        }

        /// Provision, then serve with the setup gate as provisioning says.
        async fn boot(&mut self) -> bool {
            use artifact_keeper_backend::storage::{
                filesystem::FilesystemStorage, StorageRegistry,
            };
            let policy = PasswordPolicyConfig::from_config(&self.config);
            let armed = provision_admin_user(&self.iso, &self.config.storage_path, &policy)
                .await
                .expect("provision_admin_user");
            let state = api::AppState::new(
                self.config.clone(),
                self.iso.pool.clone(),
                Arc::new(FilesystemStorage::new(&self.config.storage_path)),
                Arc::new(StorageRegistry::new(
                    Default::default(),
                    "filesystem".into(),
                )),
            );
            state
                .setup_required
                .store(armed, std::sync::atomic::Ordering::Relaxed);
            self.app = api::routes::create_router(Arc::new(state));
            armed
        }

        async fn restart(&mut self) -> Restart {
            let (hash, file) = (self.password_hash().await, self.password_file());
            let armed = self.boot().await;
            Restart {
                armed,
                password_replaced: self.password_hash().await != hash,
                password_file_written: self.password_file() != file,
                docker: self.get("/v2/", None).await.0,
            }
        }

        async fn restart_twice(&mut self) -> [Restart; 2] {
            [self.restart().await, self.restart().await]
        }

        async fn password_hash(&self) -> String {
            admin_state(&self.iso).await.expect("admin exists").0
        }

        fn password_file(&self) -> Option<String> {
            std::fs::read_to_string(self.dir.path().join("admin.password")).ok()
        }

        /// The generated password an operator reads from `admin.password`.
        fn written_password(&self) -> String {
            let file = self.password_file().expect("admin.password");
            file.lines().next().expect("a first line").to_string()
        }

        async fn sql(&self, statement: &'static str) {
            sqlx::raw_sql(statement)
                .execute(&self.iso.pool)
                .await
                .expect(statement);
        }

        async fn send(
            &self,
            method: &str,
            path: &str,
            token: Option<&str>,
            body: serde_json::Value,
        ) -> (u16, serde_json::Value) {
            use tower::ServiceExt;
            let mut request = axum::http::Request::builder()
                .method(method)
                .uri(path)
                .header("content-type", "application/json");
            if let Some(token) = token {
                request = request.header("authorization", format!("Bearer {token}"));
            }
            let request = request
                .body(axum::body::Body::from(body.to_string()))
                .expect("request");
            let response = self.app.clone().oneshot(request).await.expect("response");
            let status = response.status().as_u16();
            // streaming-invariant: test harness exempt (small JSON answers).
            #[allow(clippy::disallowed_methods)]
            let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
                .await
                .expect("body");
            (status, serde_json::from_slice(&bytes).unwrap_or_default())
        }

        async fn get(&self, path: &str, token: Option<&str>) -> (u16, serde_json::Value) {
            self.send("GET", path, token, serde_json::Value::Null).await
        }

        async fn sign_in(&self, password: &str) -> (u16, serde_json::Value) {
            let credentials = serde_json::json!({"username": "admin", "password": password});
            self.send("POST", "/api/v1/auth/login", None, credentials)
                .await
        }

        /// Sign in as `admin` with `password` and replace it by `new`.
        async fn change_password(&self, password: &str, new: &str) {
            let (status, session) = self.sign_in(password).await;
            assert_eq!(status, 200, "sign-in: {session}");
            let (status, answer) = self
                .send(
                    "POST",
                    "/api/v1/users/me/password",
                    session["access_token"].as_str(),
                    serde_json::json!({"current_password": password, "new_password": new}),
                )
                .await;
            assert_eq!(status, 200, "password change: {answer}");
        }

        /// Finish the setup of a first boot that generated a password.
        async fn finish_setup(&self) {
            self.change_password(&self.written_password(), CHOSEN_7430)
                .await;
        }

        /// A session of `admin2`, a second local administrator.
        async fn admin2(&self) -> String {
            let user: artifact_keeper_backend::models::user::User = sqlx::query_as(
                "INSERT INTO users (username, email, password_hash, auth_provider, is_admin, \
                                    password_changed_at, privileges_changed_at) \
                 VALUES ('admin2', 'admin2@test.local', 'x', 'local', true, \
                         NOW() - INTERVAL '1 minute', NOW() - INTERVAL '1 minute') \
                 ON CONFLICT (username) DO UPDATE SET email = EXCLUDED.email \
                 RETURNING *",
            )
            .fetch_one(&self.iso.pool)
            .await
            .expect("admin2");
            AuthService::new(self.iso.pool.clone(), Arc::new(self.config.clone()))
                .generate_session_tokens(&user)
                .expect("admin2 session")
                .access_token
        }

        /// `admin2` calls `/api/v1/users/{id of admin}{action}`.
        async fn admin2_on_admin(
            &self,
            method: &str,
            action: &str,
            body: serde_json::Value,
        ) -> serde_json::Value {
            let id: uuid::Uuid =
                sqlx::query_scalar("SELECT id FROM users WHERE username = 'admin'")
                    .fetch_one(&self.iso.pool)
                    .await
                    .expect("admin id");
            let path = format!("/api/v1/users/{id}{action}");
            let (status, answer) = self
                .send(method, &path, Some(&self.admin2().await), body)
                .await;
            assert_eq!(status, 200, "{method} {action}: {answer}");
            answer
        }

        /// `admin2` resets the password of `admin`; returns the temporary one.
        async fn reset(&self) -> String {
            let answer = self
                .admin2_on_admin("POST", "/password/reset", serde_json::Value::Null)
                .await;
            answer["temporary_password"]
                .as_str()
                .expect("temporary password")
                .to_string()
        }

        async fn force_change(&self) {
            self.admin2_on_admin("POST", "/force-password-change", serde_json::Value::Null)
                .await;
        }

        async fn set_active(&self, active: bool) {
            self.admin2_on_admin("PATCH", "", serde_json::json!({ "is_active": active }))
                .await;
        }
    }

    #[tokio::test]
    async fn restart_after_a_reset_7430() {
        let Some(mut ak) = Instance::first_boot(&[]).await else {
            return;
        };
        ak.finish_setup().await;
        ak.reset().await;
        assert_eq!(ak.restart_twice().await, [UNNOTICED; 2]);
    }

    /// The same restart as each party sees it: nobody else is refused, and
    /// `admin` signs in with the temporary password and has to change it.
    #[tokio::test]
    async fn restart_after_a_reset_concerns_only_that_account_7430() {
        let Some(mut ak) = Instance::first_boot(&[]).await else {
            return;
        };
        ak.finish_setup().await;
        let temporary = ak.reset().await;
        ak.boot().await;

        let (docker, refusal) = ak.get("/v2/", None).await;
        let (users, _) = ak.get("/api/v1/users", Some(&ak.admin2().await)).await;
        assert_eq!((docker, users), (401, 200), "{refusal}");

        let (status, session) = ak.sign_in(&temporary).await;
        assert_eq!(status, 200, "the temporary password signs in: {session}");
        assert_eq!(session["must_change_password"], true);
        let token = session["access_token"].as_str();
        assert_eq!(ak.get("/api/v1/users", token).await.0, 428);

        ak.change_password(&temporary, CHOSEN_7430).await;
        let (_, session) = ak.sign_in(CHOSEN_7430).await;
        assert_eq!(session["must_change_password"], false);
        let token = session["access_token"].as_str();
        assert_eq!(ak.get("/api/v1/users", token).await.0, 200);
    }

    #[tokio::test]
    async fn restart_after_a_reset_with_the_password_file_present_7430() {
        let Some(mut ak) = Instance::first_boot(&[]).await else {
            return;
        };
        let file = ak.password_file().expect("admin.password");
        ak.finish_setup().await;
        std::fs::write(ak.dir.path().join("admin.password"), file).expect("put it back");
        ak.reset().await;
        assert_eq!(ak.restart_twice().await, [UNNOTICED; 2]);
    }

    #[tokio::test]
    async fn restart_after_a_forced_change_7430() {
        let Some(mut ak) = Instance::first_boot(&[]).await else {
            return;
        };
        ak.finish_setup().await;
        ak.force_change().await;
        assert_eq!(ak.restart_twice().await, [UNNOTICED; 2]);
    }

    #[tokio::test]
    async fn restart_after_the_password_expired_7430() {
        let Some(mut ak) = Instance::first_boot(&[]).await else {
            return;
        };
        ak.finish_setup().await;
        ak.sql(
            "UPDATE users SET created_at = NOW() - INTERVAL '50 days', \
                              password_changed_at = NOW() - INTERVAL '40 days' \
             WHERE username = 'admin'",
        )
        .await;
        let (_, session) = ak.sign_in(CHOSEN_7430).await;
        assert_eq!(session["must_change_password"], true, "expired: {session}");
        assert_eq!(ak.restart_twice().await, [UNNOTICED; 2]);
    }

    /// A final ADMIN_PASSWORD: there never was a setup to finish.
    #[tokio::test]
    async fn restart_after_a_reset_of_the_env_password_7430() {
        let Some(mut ak) = Instance::first_boot(&[("ADMIN_PASSWORD", FINAL_7430)]).await else {
            return;
        };
        ak.reset().await;
        assert_eq!(ak.restart_twice().await, [UNNOTICED; 2]);
    }

    #[tokio::test]
    async fn restart_after_a_forced_change_of_the_env_password_7430() {
        let Some(mut ak) = Instance::first_boot(&[("ADMIN_PASSWORD", FINAL_7430)]).await else {
            return;
        };
        ak.force_change().await;
        assert_eq!(ak.restart_twice().await, [UNNOTICED; 2]);
    }

    /// Only the variable still holds the well-known password.
    #[tokio::test]
    async fn restart_after_the_well_known_env_password_was_changed_7430() {
        let Some(mut ak) = Instance::first_boot(&[("ADMIN_PASSWORD", "admin1234")]).await else {
            return;
        };
        ak.change_password("admin1234", CHOSEN_7430).await;
        assert_eq!(ak.restart_twice().await, [UNNOTICED; 2]);
    }

    #[tokio::test]
    async fn restart_after_a_reset_of_the_preset_password_7430() {
        let preset = [(INITIAL_ADMIN_PASSWORD_ENV, PRESET_7430)];
        let Some(mut ak) = Instance::first_boot(&preset).await else {
            return;
        };
        ak.change_password(PRESET_7430, CHOSEN_7430).await;
        ak.reset().await;
        assert_eq!(ak.restart_twice().await, [UNNOTICED; 2]);
    }

    /// Reactivating an admin re-arms the gate at once (#3723), but only for a
    /// setup.
    #[tokio::test]
    async fn reactivation_after_a_reset_7430() {
        let Some(mut ak) = Instance::first_boot(&[]).await else {
            return;
        };
        ak.finish_setup().await;
        ak.set_active(false).await;
        ak.reset().await;
        ak.set_active(true).await;
        let (docker, refusal) = ak.get("/v2/", None).await;
        assert_eq!(docker, 401, "without a restart: {refusal}");
        assert_eq!(ak.restart_twice().await, [UNNOTICED; 2]);
    }

    /// Deleted, and created again with a generated password by `admin2`.
    #[tokio::test]
    async fn restart_after_admin_was_created_again_7430() {
        let Some(mut ak) = Instance::first_boot(&[]).await else {
            return;
        };
        ak.finish_setup().await;
        ak.admin2_on_admin("DELETE", "", serde_json::Value::Null)
            .await;
        let (status, created) = ak
            .send(
                "POST",
                "/api/v1/users",
                Some(&ak.admin2().await),
                serde_json::json!({
                    "username": "admin", "email": "again@test.local", "is_admin": true
                }),
            )
            .await;
        assert_eq!(status, 200, "{created}");
        assert_eq!(ak.restart_twice().await, [UNNOTICED; 2]);
    }

    /// Setup ended by clearing the flag in SQL, so no handler ever ran.
    #[tokio::test]
    async fn restart_after_the_flag_was_cleared_by_hand_and_a_forced_change_7430() {
        let Some(mut ak) = Instance::first_boot(&[]).await else {
            return;
        };
        ak.sql("UPDATE users SET must_change_password = false WHERE username = 'admin'")
            .await;
        ak.force_change().await;
        assert_eq!(ak.restart_twice().await, [UNNOTICED; 2]);
    }

    // The other half: a setup nobody finished stays locked.

    /// Restart, find the instance locked with the credential it had, and
    /// finish the setup with it.
    async fn stays_locked_until_changed(ak: &mut Instance, password: &str) {
        assert_eq!(ak.restart().await, LOCKED);
        let (status, refusal) = ak.get("/api/v1/repositories", None).await;
        assert_eq!(status, 403);
        assert_eq!(refusal["error"], "SETUP_REQUIRED", "{refusal}");
        ak.change_password(password, CHOSEN_7430).await;
        assert_eq!(ak.get("/v2/", None).await.0, 401, "setup is finished");
    }

    #[tokio::test]
    async fn unfinished_setup_stays_locked_7430() {
        let Some(mut ak) = Instance::first_boot(&[]).await else {
            return;
        };
        let password = ak.written_password();
        assert_eq!(ak.restart_twice().await, [LOCKED; 2]);
        stays_locked_until_changed(&mut ak, &password).await;
        assert_eq!(ak.restart().await, UNNOTICED, "finished for good");
    }

    #[tokio::test]
    async fn unfinished_setup_with_a_lost_password_file_gets_a_new_password_7430() {
        let Some(mut ak) = Instance::first_boot(&[]).await else {
            return;
        };
        let lost = ak.written_password();
        std::fs::remove_file(ak.dir.path().join("admin.password")).expect("lose it");
        let regenerated = Restart {
            password_replaced: true,
            password_file_written: true,
            ..LOCKED
        };
        assert_eq!(ak.restart().await, regenerated);
        assert_eq!(ak.sign_in(&lost).await.0, 401, "the lost password is void");
        let password = ak.written_password();
        stays_locked_until_changed(&mut ak, &password).await;
    }

    #[tokio::test]
    async fn unfinished_setup_with_a_preset_password_stays_locked_7430() {
        let preset = [(INITIAL_ADMIN_PASSWORD_ENV, PRESET_7430)];
        let Some(mut ak) = Instance::first_boot(&preset).await else {
            return;
        };
        stays_locked_until_changed(&mut ak, PRESET_7430).await;
    }

    #[tokio::test]
    async fn unfinished_setup_with_a_well_known_password_stays_locked_7430() {
        let Some(mut ak) = Instance::first_boot(&[("ADMIN_PASSWORD", "admin1234")]).await else {
            return;
        };
        stays_locked_until_changed(&mut ak, "admin1234").await;
    }

    /// Demo mode lets a well-known password through; leaving it locks.
    #[tokio::test]
    async fn leaving_demo_mode_with_a_well_known_password_locks_7430() {
        let demo = [("ADMIN_PASSWORD", "admin"), ("DEMO_MODE", "true")];
        let Some(mut ak) = Instance::first_boot(&demo).await else {
            return;
        };
        assert_eq!(ak.restart().await, UNNOTICED, "still in demo mode");
        set_only_env(ADMIN_ENV, &demo[..1]);
        stays_locked_until_changed(&mut ak, "admin").await;
    }

    /// The same after someone forced a change in demo mode, which says nothing
    /// about the password itself.
    #[tokio::test]
    async fn a_forced_change_does_not_excuse_a_well_known_password_7430() {
        let demo = [("ADMIN_PASSWORD", "admin"), ("DEMO_MODE", "true")];
        let Some(mut ak) = Instance::first_boot(&demo).await else {
            return;
        };
        ak.force_change().await;
        assert_eq!(ak.restart().await, UNNOTICED, "still in demo mode");
        set_only_env(ADMIN_ENV, &demo[..1]);
        stays_locked_until_changed(&mut ak, "admin").await;
    }

    /// Nobody could make the change while `admin` is deactivated, so the gate
    /// waits until it is reactivated (#3723).
    #[tokio::test]
    async fn a_well_known_password_of_a_deactivated_admin_locks_on_reactivation_7430() {
        let demo = [("ADMIN_PASSWORD", "admin"), ("DEMO_MODE", "true")];
        let Some(mut ak) = Instance::first_boot(&demo).await else {
            return;
        };
        ak.set_active(false).await;
        set_only_env(ADMIN_ENV, &demo[..1]);
        assert_eq!(ak.restart_twice().await, [UNNOTICED; 2]);
        ak.set_active(true).await;
        assert_eq!(ak.get("/v2/", None).await.0, 403);
    }

    /// A replica on the previous release does not know the marker: when setup
    /// is finished through it, the marker stays behind.
    #[tokio::test]
    async fn a_marker_left_by_the_previous_release_is_cleared_7430() {
        let Some(mut ak) = Instance::first_boot(&[]).await else {
            return;
        };
        ak.sql("UPDATE users SET must_change_password = false WHERE username = 'admin'")
            .await;
        assert_eq!(ak.restart().await, UNNOTICED);
        // The next change it forces is an ordinary one.
        ak.sql("UPDATE users SET must_change_password = true WHERE username = 'admin'")
            .await;
        assert_eq!(ak.restart().await, UNNOTICED);
    }

    /// Restored as backup_service does it, from a backup without the marker.
    #[tokio::test]
    async fn restart_after_a_restore_from_an_older_backup_7430() {
        let Some(mut ak) = Instance::first_boot(&[]).await else {
            return;
        };
        ak.finish_setup().await;
        ak.reset().await;
        ak.sql(
            "CREATE TABLE backup AS SELECT to_jsonb(u) - 'setup_pending' AS admin \
                 FROM users u WHERE username = 'admin'; \
             DELETE FROM users WHERE username = 'admin'; \
             INSERT INTO users SELECT restored.* \
                 FROM backup, jsonb_populate_record(NULL::users, admin) AS restored",
        )
        .await;
        assert_eq!(ak.restart_twice().await, [UNNOTICED; 2]);
    }

    /// Another replica finishes the setup while this one starts: the password
    /// chosen there is not replaced by a generated one.
    #[tokio::test]
    async fn a_start_while_setup_is_being_finished_keeps_the_new_password_7430() {
        let Some(ak) = Instance::first_boot(&[]).await else {
            return;
        };
        std::fs::remove_file(ak.dir.path().join("admin.password")).expect("not on this replica");
        let mut change = ak.iso.pool.begin().await.expect("begin");
        let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *change)
            .await
            .expect("pid");
        sqlx::query(
            "UPDATE users SET password_hash = 'chosen', must_change_password = false, \
                              setup_pending = false \
             WHERE username = 'admin'",
        )
        .execute(&mut *change)
        .await
        .expect("change on the other replica");

        let policy = PasswordPolicyConfig::from_config(&ak.config);
        let start = provision_admin_user(&ak.iso, &ak.config.storage_path, &policy);
        let commit = async {
            let waiting = "SELECT EXISTS(SELECT 1 FROM pg_stat_activity \
                                         WHERE $1 = ANY(pg_blocking_pids(pid)))";
            while !sqlx::query_scalar::<_, bool>(waiting)
                .bind(pid)
                .fetch_one(&ak.iso.pool)
                .await
                .expect("who waits")
            {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
            change.commit().await.expect("commit");
        };
        let limit = std::time::Duration::from_secs(60);
        let (armed, ()) = tokio::time::timeout(limit, async { tokio::join!(start, commit) })
            .await
            .expect("the start waits for the change");

        assert_eq!(ak.password_hash().await, "chosen");
        assert!(!armed.expect("provision_admin_user"));
        assert_eq!(ak.password_file(), None);
    }

    /// The way back in when the password of `admin` is lost and there is no
    /// other admin, as docs/two-factor-and-passwords.md describes it.
    #[tokio::test]
    async fn a_lost_admin_password_can_be_replaced_7430() {
        let preset = [(INITIAL_ADMIN_PASSWORD_ENV, PRESET_7430)];
        let Some(mut ak) = Instance::first_boot(&preset).await else {
            return;
        };
        ak.change_password(PRESET_7430, CHOSEN_7430).await;
        ak.sql(
            "UPDATE users SET must_change_password = true, setup_pending = true \
             WHERE username = 'admin';",
        )
        .await;
        assert_eq!(ak.restart().await, LOCKED, "a preset: none is generated");
        set_only_env(ADMIN_ENV, &[]);
        ak.boot().await;
        let password = ak.written_password();
        stays_locked_until_changed(&mut ak, &password).await;
        assert_eq!(ak.restart().await, UNNOTICED);
    }

    /// Migration 497 on a database of the previous release: it marks a setup
    /// that nobody finished, and no other pending change.
    #[tokio::test]
    async fn migration_497_marks_only_an_unfinished_setup_7430() {
        const MIGRATION: &str = include_str!("../migrations/497_users_setup_pending.sql");
        // `admin` as the previous release provisions it.
        const PROVISIONED: &str = "ALTER TABLE users DROP COLUMN setup_pending; \
             INSERT INTO users (username, email, password_hash, is_admin, must_change_password, \
                                auth_provider) \
             VALUES ('admin', 'admin@localhost', 'x', true, true, 'local')";
        // What can have happened since.
        const SIGNED_IN: &str = "UPDATE users SET last_login_at = NOW() WHERE username = 'admin'";
        const PASSWORD_SET: &str = "UPDATE users SET password_changed_at = \
             created_at + INTERVAL '1 second' WHERE username = 'admin'";
        // `admin` is older than migration 076, which added the column.
        const BEFORE_076: &str = "UPDATE users SET created_at = created_at - INTERVAL '1 year', \
             password_changed_at = (SELECT installed_on FROM _sqlx_migrations \
                                    WHERE version = 76) \
             WHERE username = 'admin'";
        const FLAG_CLEARED: &str =
            "UPDATE users SET must_change_password = false WHERE username = 'admin'";
        const DEMOTED: &str = "UPDATE users SET is_admin = false WHERE username = 'admin'";
        const RENAMED: &str = "UPDATE users SET username = 'root' WHERE username = 'admin'";
        const FEDERATED: &str = "UPDATE users SET auth_provider = 'oidc', external_id = 'sub-1' \
             WHERE username = 'admin'";
        const LOCAL_ADMIN: &str = "INSERT INTO users (username, email, is_admin) \
             VALUES ('admin2', 'admin2@test.local', true)";
        const SSO_ADMIN: &str = "INSERT INTO users (username, email, auth_provider, external_id, \
                                                    is_admin) \
             VALUES ('sso', 'sso@test.local', 'oidc', 'sub-2', true)";
        const REPOSITORY: &str = "INSERT INTO repositories (key, name, format, repo_type, \
                                                            storage_path) \
             VALUES ('r', 'r', 'generic', 'local', '/r')";

        let Some(iso) = artifact_keeper_backend::testing::try_isolated_pool().await else {
            return;
        };
        for (since, pending) in [
            (&[][..], true),
            (&[SIGNED_IN], true),
            // An SSO-only instance that provisioned `admin` later.
            (&[SSO_ADMIN, REPOSITORY], true),
            (&[BEFORE_076], true),
            (&[BEFORE_076, SIGNED_IN, REPOSITORY], false),
            (&[BEFORE_076, PASSWORD_SET], false),
            // Changed or reset, and flagged again.
            (&[PASSWORD_SET], false),
            // A final ADMIN_PASSWORD, then a forced change or an expiry.
            (&[SIGNED_IN, REPOSITORY], false),
            (&[LOCAL_ADMIN], false),
            (&[FLAG_CLEARED], false),
            (&[DEMOTED], false),
            (&[RENAMED], false),
            (&[FEDERATED], false),
        ] {
            let mut tx = iso.pool.begin().await.expect("begin");
            for statement in [&[PROVISIONED], since].concat() {
                sqlx::raw_sql(statement)
                    .execute(&mut *tx)
                    .await
                    .expect(statement);
            }
            for run in ["first run", "second run"] {
                sqlx::raw_sql(MIGRATION)
                    .execute(&mut *tx)
                    .await
                    .expect("migration 497");
                let marked: Vec<String> =
                    sqlx::query_scalar("SELECT username FROM users WHERE setup_pending")
                        .fetch_all(&mut *tx)
                        .await
                        .expect("marked users");
                let expected: &[&str] = if pending { &["admin"] } else { &[] };
                assert_eq!(marked, expected, "{since:?}, {run}");
            }
            tx.rollback().await.expect("rollback");
        }
    }

    #[test]
    fn write_file_private_fails_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        // No parent directory: the temp file cannot be created.
        assert!(write_file_private(&dir.path().join("missing/admin.password"), b"x").is_err());
        // A directory in the way: the rename fails and the temp file goes.
        let occupied = dir.path().join("occupied");
        std::fs::create_dir(&occupied).unwrap();
        assert!(write_file_private(&occupied, b"x").is_err());
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    /// The test harness's argv names none of the subcommands, so all return.
    #[test]
    fn subcommands_are_not_run_without_their_argument() {
        run_healthcheck_subcommand_if_requested();
        run_tls_probe_subcommand_if_requested();
        run_db_migrate_subcommand_if_requested();
    }
}
// warm cache benchmark
// sqlx-cli benchmark
// coverage benchmark
