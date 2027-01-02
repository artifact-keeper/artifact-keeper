//! Route definitions for the API.

use axum::{
    extract::{DefaultBodyLimit, Request, State},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::get,
    Router,
};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;
use utoipa_swagger_ui::SwaggerUi;

use crate::error::AppError;

use super::handlers;
use super::middleware::auth::{
    admin_middleware, auth_middleware, basic_csrf_middleware, csrf_middleware,
    optional_auth_middleware, repo_visibility_middleware, repository_download_auth_middleware,
    RepoVisibilityState,
};
use super::middleware::client_ip::{self, client_ip_context_middleware};
use super::middleware::demo::demo_guard;
use super::middleware::guest_access::{guest_access_guard, GuestAccessState};
use super::middleware::nul_path::nul_path_guard;
use super::middleware::rate_limit::{
    login_rate_limit_middleware, rate_limit_by_ip_middleware, rate_limit_middleware,
    registry_rate_limit_middleware, CidrRange, LoginRateLimitAudit, LoginRateLimitState,
    RateLimitExemptions, RateLimitState, RateLimiter, RegistryRateLimitState,
};
use super::middleware::setup::setup_guard;
use super::middleware::tracing::correlation_id_with_proxies_middleware;
use super::middleware::upload_guard::{
    per_principal_upload_admission, upload_progress_deadline, ProgressPolicy, UploadAdmission,
};
use super::SharedState;
use crate::services::auth_service::AuthService;

/// Periodically drop expired keys from a limiter's in-memory map.
fn spawn_rate_limiter_cleanup(limiters: Vec<Arc<RateLimiter>>) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(60));
        loop {
            interval.tick().await;
            for limiter in &limiters {
                limiter.cleanup_expired().await;
            }
        }
    });
}

/// Warn at startup when the registry per-IP bucket is on without trusted
/// proxy CIDRs (#6401). Behind an ingress or load balancer every request then
/// carries the proxy's address, so ALL anonymous registry traffic shares one
/// IP bucket deployment-wide and one anonymous client can exhaust it for
/// everyone else's anonymous pulls. Authenticated callers are not charged to
/// the IP bucket in that setup, only to their own principal bucket.
fn warn_if_registry_ip_bucket_is_shared(config: &crate::config::Config) {
    if config.rate_limit_enabled && config.rate_limit_trusted_proxy_cidrs.is_empty() {
        tracing::warn!(
            per_ip_per_window = config.rate_limit_registry_per_ip_per_window,
            window_secs = config.rate_limit_window_secs,
            "Registry rate limiting is enabled but RATE_LIMIT_TRUSTED_PROXY_CIDRS is empty: \
             behind a reverse proxy or load balancer every anonymous package/OCI request \
             is charged to one shared per-IP bucket (RATE_LIMIT_REGISTRY_PER_IP_PER_MIN). \
             Set RATE_LIMIT_TRUSTED_PROXY_CIDRS to your proxy ranges so clients are \
             attributed by X-Forwarded-For."
        );
    }
}

/// Create the main API router
pub fn create_router(state: SharedState) -> Router {
    // Build OpenAPI spec once at startup
    let openapi = super::openapi::build_openapi();

    // Build repo-visibility state used by all format-handler routes.
    // This middleware performs optional auth + private-repo gating in a
    // single pass so that every format handler is protected by default.
    let vis_auth_service = Arc::new(AuthService::new(
        state.db.clone(),
        Arc::new(state.config.clone()),
    ));
    // Register this long-lived AuthService's token cache with the global
    // invalidation registry so user deactivations (issue #931) flush its
    // cached API-token validations immediately rather than waiting for the
    // 5-minute TTL.
    vis_auth_service.register_for_global_flush();
    let vis_state = RepoVisibilityState {
        auth_service: vis_auth_service,
        db: state.db.clone(),
        repo_cache: state.repo_cache.clone(),
        repo_miss_cache: state.repo_miss_cache.clone(),
        permission_service: state.permission_service.clone(),
    };

    // All native-protocol format handlers share the repo visibility
    // middleware: anonymous users can only access public repositories.

    let wasm_proxy_routes = if state.config.plugins_enabled {
        Router::new().nest("/ext", handlers::wasm_proxy::router())
    } else {
        Router::new()
    };
    // One in-flight upload budget per principal, shared by every upload
    // surface below (GHSA-9f9r-c4w8-rjv9).
    let upload_admission = UploadAdmission::new(state.config.upload_max_in_flight_per_principal);

    // Rate-limit policy pieces are built before the format router so its
    // limiter can share the exemption set and trusted-proxy policy with the
    // management API and `/v2/token` (#6401). The OCI content limiter reuses
    // the same policy from the router assembly below.
    let rate_limit_exemptions = Arc::new(RateLimitExemptions::with_cidrs(
        state.config.rate_limit_exempt_usernames.clone(),
        state.config.rate_limit_exempt_service_accounts,
        state.config.rate_limit_trusted_cidrs.clone(),
    ));
    let rate_limit_trusted_proxies = Arc::new(state.config.rate_limit_trusted_proxy_cidrs.clone());
    let client_ip_config = Arc::new(client_ip::ClientIpConfig {
        trusted_proxies: state.config.rate_limit_trusted_proxy_cidrs.clone(),
        xff_trusted_for_authz: state.config.xff_trusted_for_authz,
    });
    let mut login_rate_limit_state = build_login_rate_limit_state(
        &state.config,
        &rate_limit_exemptions,
        &rate_limit_trusted_proxies,
    );
    // #4677: a refused login leaves a `LOGIN_RATE_LIMITED` audit row (once
    // per source IP per window) instead of no trace at all.
    login_rate_limit_state.audit = Some(Arc::new(LoginRateLimitAudit::new(state.db.clone())));

    // The `/v2/token` state has the larger per-(username, IP) bucket package
    // clients need, and shares the login limiter's global backstop. LDAP
    // Basic-auth passthrough (#3830) draws from THIS state: a directory bind
    // must spend the same budget as the OCI credential exchange, and the
    // format routes had no login budget before the passthrough.
    let token_exchange_rate_limit_state =
        build_token_exchange_rate_limit_state(&login_rate_limit_state, &state.config);
    crate::services::ldap_basic_auth::install_rate_limit(token_exchange_rate_limit_state.clone());
    // HTTP Basic `username:password` on the format routes and the management
    // API (#5485): failed verifications are budgeted per (username, IP), and
    // the timing pad draws on the login endpoint's per-IP failure budget.
    crate::api::middleware::rate_limit::install_basic_password_budget(
        build_basic_password_rate_limit_state(&login_rate_limit_state, &state.config),
    );

    // Dedicated request-rate buckets for native package routes and OCI (#6401).
    // They are separate from the `/api/v1` bucket so a package-client burst
    // cannot spend the management API budget, and from each other's limiter
    // names so refusals remain attributable in the rejection metric.
    let registry_principal_limiter = Arc::new(
        RateLimiter::new(
            state.config.rate_limit_registry_per_window,
            state.config.rate_limit_window_secs,
        )
        .named("registry_principal"),
    );
    let registry_ip_limiter = Arc::new(
        RateLimiter::new(
            state.config.rate_limit_registry_per_ip_per_window,
            state.config.rate_limit_window_secs,
        )
        .named("registry_ip"),
    );
    let registry_rate_limit_state = RegistryRateLimitState {
        principal: Arc::clone(&registry_principal_limiter),
        ip: Arc::clone(&registry_ip_limiter),
        exemptions: Arc::clone(&rate_limit_exemptions),
        enabled: state.config.rate_limit_enabled,
        trusted_proxies: Arc::clone(&rate_limit_trusted_proxies),
    };
    let oci_registry_rate_limit_state = handlers::oci_v2::OciRegistryRateLimitState {
        registry: registry_rate_limit_state.clone(),
        shared: state.clone(),
    };
    warn_if_registry_ip_bucket_is_shared(&state.config);
    spawn_rate_limiter_cleanup(vec![
        Arc::clone(&registry_principal_limiter),
        Arc::clone(&registry_ip_limiter),
    ]);

    let format_routes = Router::new()
        .nest("/general", handlers::general::router())
        .nest("/npm", handlers::npm::router())
        .nest("/maven", handlers::maven::router())
        .nest("/pypi", handlers::pypi::router())
        .nest("/debian", handlers::debian::router())
        .nest("/nuget", handlers::nuget::router())
        .nest("/rpm", handlers::rpm::router())
        .nest("/cargo", handlers::cargo::router())
        // `/api/cargo` alias (#3000): the documented / generated cargo client
        // config points the sparse registry index at
        // `sparse+{base}/api/cargo/{repo}/`, so cargo fetches
        // `/api/cargo/{repo}/config.json` (and the sparse index files) under
        // the `/api` prefix. Without this alias every such request 404s and
        // `cargo publish` fails with "config.json not found".
        .nest("/api/cargo", handlers::cargo::router())
        .nest("/gems", handlers::rubygems::router())
        .nest("/lfs", handlers::gitlfs::router())
        .nest("/pub", handlers::pub_registry::router())
        .nest("/go", handlers::goproxy::router())
        .nest("/helm", handlers::helm::router())
        // `/api/helm` alias (#2941): the ChartMuseum `cm-push` plugin builds
        // its push URL as `{host}/api{repo_path}/charts`, so for a repo URL of
        // `{host}/helm/{repo}` it POSTs to `/api/helm/{repo}/charts` rather
        // than this registry's native `/helm/{repo}/api/charts`. Mounting the
        // upload/delete handlers under the plugin's shape makes a plain
        // `helm cm-push chart.tgz <repo-url>` work without `--context-path`.
        .nest("/api/helm", handlers::helm::cm_push_router())
        .nest("/composer", handlers::composer::router())
        .nest("/conan", handlers::conan::router())
        .nest("/alpine", handlers::alpine::router())
        .nest("/pacman", handlers::pacman::router())
        // Keep Conda upload routes in sync with is_byte_transfer_request below.
        .nest("/conda", handlers::conda::router())
        .nest("/conda/t", handlers::conda::token_router())
        // rattler (pixi `auth login --conda-token`) puts the token in FRONT of
        // the whole path: `/t/<TOKEN>/conda/<repo_key>/...`.
        .nest("/t", handlers::conda::rattler_token_router())
        .nest("/swift", handlers::swift::router())
        .nest(
            handlers::terraform::MOUNT_PREFIX,
            handlers::terraform::router(),
        )
        .nest("/cocoapods", handlers::cocoapods::router())
        .nest("/hex", handlers::hex::router())
        .nest("/huggingface", handlers::huggingface::router())
        .nest(handlers::mcp::MOUNT_PREFIX, handlers::mcp::router())
        .nest("/jetbrains", handlers::jetbrains::router())
        .nest("/agentplugins", handlers::agent_plugins::router())
        .nest("/chef", handlers::chef::router())
        .nest("/puppet", handlers::puppet::router())
        .nest("/ansible", handlers::ansible::router())
        .nest("/cran", handlers::cran::router())
        .nest("/bazel", handlers::bazel::router())
        .nest("/ivy", handlers::sbt::router())
        .nest("/vscode", handlers::vscode::router())
        .nest("/proto", handlers::protobuf::router())
        .nest("/incus", handlers::incus::router())
        // `lxc` is the same wire protocol and same handler as `incus`; the
        // `IncusHandler` accepts both `format='incus'` and `format='lxc'`
        // repositories (see `resolve_incus_repo`). Without this alias,
        // repositories created with `format: lxc` 404 on every request
        // because no `/lxc/*` route existed (#1272). The SimpleStreams index
        // served via this prefix currently references `/incus/...` download
        // URLs; making those URLs prefix-aware is tracked as a follow-up.
        .nest("/lxc", handlers::incus::router())
        // `/<format>/<repo_key>/` itself, for every format above (#7621)
        .merge(handlers::repository_root::router())
        .merge(wasm_proxy_routes)
        // Instance quotas (storage, upload size, download transfer): an
        // upload is refused before its body is read, a download is counted
        // and refused at the transfer limit. Inside the visibility
        // middleware, so an unauthenticated caller still gets its 401 first.
        .layer(middleware::from_fn_with_state(
            state.clone(),
            crate::services::quota::http::upload_admission,
        ))
        .layer(middleware::from_fn_with_state(
            state.transfer_meter.clone(),
            crate::services::quota::http::transfer_meter,
        ))
        // Per-principal in-flight upload cap (GHSA-9f9r-c4w8-rjv9). Layered
        // inside the visibility middleware so it sees the caller's identity.
        .layer(middleware::from_fn_with_state(
            upload_admission.clone(),
            per_principal_upload_admission,
        ))
        // The visibility middleware refuses an anonymous write before its
        // body is read, but a few protocol POSTs are anonymous reads of a
        // public repository (npm audit, the BSR read RPCs, the LFS batch,
        // ...), some under a larger limit of their own. Inside the
        // visibility layer, which records the caller, a request without a
        // credential is held to the control limit (GHSA-4qv6-f2v2-mx56).
        .layer(middleware::from_fn_with_state(
            control_body_limit_from_env(),
            limit_anonymous_body,
        ))
        // Registry request-rate limiter (#6401). Applied INSIDE the visibility
        // layer (which is last/outermost) so the auth extension it populates is
        // already present and authenticated callers key by principal.
        .layer(middleware::from_fn_with_state(
            registry_rate_limit_state.clone(),
            registry_rate_limit_middleware,
        ))
        .layer(middleware::from_fn_with_state(
            vis_state,
            repo_visibility_middleware,
        ));

    // No upload-sized limit is layered here: the format routes also carry
    // logins, locks, tags and other small documents. A handler that receives
    // artifact bytes takes `UploadBody` or `UploadMultipart`, which apply
    // `MAX_UPLOAD_SIZE` themselves, or streams `Body` under its own cap; a
    // plain `Bytes`, `Json` or `Multipart` gets the control-route default
    // below unless its route declares a limit.

    // Swagger UI and the OpenAPI document are unauthenticated and together
    // publish the whole API surface map, so they are strictly opt-in (#3489).
    // The old gate mounted them whenever `ENVIRONMENT` was not `production` —
    // and the code default is `development` — so any deployment that never set
    // the variable served them to anonymous callers. `ENABLE_SWAGGER=true` is
    // now the only switch (see `Config::swagger_enabled`).
    let swagger_enabled = state.config.swagger_enabled;

    let mut router = Router::new()
        // Health endpoints (no auth required)
        .route("/health", get(handlers::health::health_check))
        .route("/healthz", get(handlers::health::health_check))
        .route("/ready", get(handlers::health::readiness_check))
        .route("/readyz", get(handlers::health::readiness_check))
        .route("/livez", get(handlers::health::liveness_check))
        // Host-level Terraform/OpenTofu service discovery. Clients look this
        // up per host, so it cannot live under `/terraform/{repo}`; it 404s
        // unless `TERRAFORM_DEFAULT_REPO` is configured.
        .route(
            "/.well-known/terraform.json",
            get(handlers::terraform::host_service_discovery),
        );

    // Only mount Swagger UI and the OpenAPI spec when explicitly enabled
    if swagger_enabled {
        router = router.merge(SwaggerUi::new("/swagger-ui").url("/api/v1/openapi.json", openapi));
    }

    let mut router = router
        // API v1 routes
        .nest(
            "/api/v1",
            api_v1_routes(
                state.clone(),
                rate_limit_exemptions,
                rate_limit_trusted_proxies.clone(),
                login_rate_limit_state.clone(),
                upload_admission,
            ),
        )
        // Device Authorization Grant (#3461): the browser approval page. 404
        // unless DEVICE_AUTH_ENABLED=true.
        .merge(
            handlers::device::device_page_router().route_layer(middleware::from_fn_with_state(
                state.clone(),
                handlers::device::require_device_auth_enabled,
            )),
        )
        // Docker Registry V2 API (OCI Distribution Spec)
        // The version ping is not behind the content limiter (#6401): see
        // `oci_rate_limit_bypassed`.
        .route("/v2/", handlers::oci_v2::version_check_handler())
        // `/v2/token` shares the login limiter's global backstop and failed-
        // verify pad budget (#4020) but has its own, larger per-(username, IP)
        // bucket: an OCI client re-exchanges credentials for every scope it
        // touches, so a single push + sign + verify spends more than the ten
        // interactive logins the login bucket allows.
        .nest(
            "/v2",
            handlers::oci_v2::router(Some(token_exchange_rate_limit_state))
                // Inner rate-limit layer so the quota pre-check's verified OCI
                // credential can be reused instead of verifying a Basic
                // password twice (#6401, #5485).
                .layer(middleware::from_fn_with_state(
                    oci_registry_rate_limit_state,
                    handlers::oci_v2::oci_registry_rate_limit_middleware,
                ))
                .layer(middleware::from_fn_with_state(
                    state.clone(),
                    crate::services::quota::http::upload_admission,
                ))
                .layer(middleware::from_fn_with_state(
                    state.transfer_meter.clone(),
                    crate::services::quota::http::transfer_meter,
                ))
                // Outermost: a cross-site mutation riding the `Basic`
                // credential a browser cached is refused before any quota or
                // rate-limit work (GHSA-755g-4f83-vxj7). `/v2` sits outside
                // both CSRF layers and reads `Basic` itself.
                .layer(middleware::from_fn(basic_csrf_middleware)),
        )
        // #5253: the MCP registry's credential exchange (`/mcp/{repo}/v0/auth/*`);
        // the OIDC assertion in the body is the credential, so it sits outside
        // the repository visibility middleware.
        .merge(handlers::mcp_edges::public_router())
        // All native-protocol format handler routes (repo visibility enforced)
        .merge(format_routes);

    // Default request-body limit for every route that does not declare one
    // of its own (GHSA-4qv6-f2v2-mx56): CONTROL_BODY_LIMIT_BYTES, 1 MiB
    // unless the operator raises it. This used to be
    // `DefaultBodyLimit::disable()`, so any route that set no limit (the
    // unauthenticated `/api/v1/auth` routes among them) buffered a body of
    // any size. Artifact bytes are received through extractors that apply
    // `MAX_UPLOAD_SIZE` themselves (`handlers::upload_body`), or on a router
    // with a larger limit of its own (`/v2`, `/uploads`, plugin install); an
    // inner `DefaultBodyLimit` overrides this one, so a new route gets the
    // small default unless it asks for more.
    router = router.layer(DefaultBodyLimit::max(control_body_limit_from_env()));

    // Quota refusals in the route's native envelope (OCI on `/v2`, npm's
    // `error` on `/npm`), and a body limit's plain-text 413 as the JSON
    // upload-size refusal.
    router = router.layer(middleware::from_fn_with_state(
        state.config.max_upload_size_bytes,
        crate::services::quota::http::quota_envelope,
    ));

    // Apply guest-access guard (issue #850). When guest access is disabled,
    // unauthenticated requests are rejected with 401 (with an allowlist for
    // login/setup/health and the OCI credential-exchange endpoint `/v2/token`;
    // the OCI *content* surface is gated like any other, #3854). The guard
    // performs its own token
    // resolution so it can run as a global outer layer regardless of which
    // inner auth middleware (if any) the matched route uses.
    //
    // Register this long-lived AuthService's token cache with the global
    // invalidation registry so a deactivation (issue #931 / #1371) flushes
    // its cached API-token validations immediately. Without this the guard
    // would keep accepting a deactivated user's API token from its own cache
    // even though the inner auth_service rejects it, because the guard runs
    // FIRST and its `pass/fail` decision is what produces the 401 here when
    // `guest_access_enabled=false`.
    let guest_auth_service = Arc::new(AuthService::new(
        state.db.clone(),
        Arc::new(state.config.clone()),
    ));
    guest_auth_service.register_for_global_flush();
    let guest_access_state = GuestAccessState {
        // The same handle the admin settings endpoint writes through (#867),
        // so a flip is enforced on the next request, without a restart.
        policy: state.guest_access_policy.clone(),
        auth_service: guest_auth_service,
    };
    router = router.layer(middleware::from_fn_with_state(
        guest_access_state,
        guest_access_guard,
    ));

    // Apply setup guard (locks API until admin password is changed)
    router = router.layer(middleware::from_fn_with_state(state.clone(), setup_guard));

    // Apply demo mode guard if enabled
    if state.config.demo_mode {
        tracing::info!("Demo mode enabled — write operations will be blocked");
        router = router.layer(middleware::from_fn_with_state(state.clone(), demo_guard));
    }

    // #3622/#3673: reject a NUL byte in the decoded request path or raw query
    // string. A single shared boundary rather than ~40 per-handler checks:
    // `%00` in any wildcard path segment (or in the repository key, or in any
    // query parameter) decodes to a `\0` that Postgres rejects at the wire
    // protocol, so it must be a 400 here and never an anonymous 500 from a
    // handler's first query. Layered inside correlation-id so the refusal
    // still carries X-Correlation-ID, and outside the routing table so it
    // covers every surface at once.
    router = router.layer(middleware::from_fn(nul_path_guard));

    // #5941: replay a bodiless GET/HEAD once when it answered 5xx after
    // losing its database connection (a switchover or failover). Outside the
    // setup, guest-access and auth layers, so a credential lookup that lost
    // its connection is replayed too; inside correlation-id and client-IP, so
    // the replay keeps the request's id and address. DATABASE_READ_RETRY=false
    // leaves it out.
    //
    // It is inside the database admission gate (#4182), so a replayed request
    // keeps its admission slot through the 250-500 ms pause and the replay.
    // Deliberately: it bounds a request to one slot for at most one replay,
    // and the gate's permit is held by the outer layer's future, so handing
    // it back would mean moving the admission gate inside correlation-id and
    // client-IP, which changes what a shed request has done. Re-acquiring
    // after the pause would also put the replay behind the burst of new
    // requests a failover causes, where it would most likely be shed with
    // 503 POOL_EXHAUSTED. The slot sits idle for the pause only during a
    // failover, when the pool itself is reconnecting.
    if crate::api::middleware::db_read_retry::enabled_from_env() {
        router = router.layer(middleware::from_fn(
            crate::api::middleware::db_read_retry::db_read_retry,
        ));
    }

    // Correlation ID middleware (runs first on every request after the global
    // backstop below). Extracts or generates a correlation ID and sets the
    // X-Correlation-ID response header. A gateway's `x-request-id` becomes the
    // correlation ID only from a trusted-proxy peer (#4677).
    router = router.layer(middleware::from_fn_with_state(
        rate_limit_trusted_proxies.clone(),
        correlation_id_with_proxies_middleware,
    ));

    // Client-IP context (#3888/#1849). Resolves the request's client
    // address once, in two trust grades, and scopes them as a request
    // task-local so consumers observe the same address without signature
    // threading: the best-effort grade (rate-limit keying, upload guard,
    // telemetry — TCP peer authoritative, `X-Forwarded-For` believed only
    // for trusted-proxy peers per `RATE_LIMIT_TRUSTED_PROXY_CIDRS`, the
    // same policy the rate limiter keys on) and the authorization grade
    // (IP-conditioned permission gates, auth-audit attribution — XFF-derived
    // ONLY under the operator's `XFF_TRUSTED_FOR_AUTHZ` assertion, failing
    // closed to "unknown" behind trusted proxies without it). Runs on every
    // route.
    router = router.layer(middleware::from_fn_with_state(
        client_ip_config,
        client_ip_context_middleware,
    ));

    // Database admission gate (#4182). At most DATABASE_REQUEST_CONCURRENCY
    // requests run their handler phase while the pool is busy; past it a
    // request waits at most DATABASE_REQUEST_ACQUIRE_WAIT_MS for a permit
    // and is otherwise answered 503 POOL_EXHAUSTED + Retry-After at once,
    // instead of queueing on the pool with the whole burst. Outside every
    // middleware that reads the database (setup, guest access, visibility,
    // auth), so a shed request has done no work; probes are never gated.
    // Fairness (#6344): a share of the slots is kept for requests presenting
    // a credential, and a client at its share yields to a waiting one.
    if let Some(gate) = crate::api::middleware::db_admission::DbAdmission::new(
        state.db.clone(),
        state.config.database_request_wait_ms(),
        state.config.database_request_slots(),
        crate::api::middleware::db_admission::Fairness {
            credentialed_reserve_percent: state
                .config
                .database_request_credentialed_reserve_percent,
            client_share_percent: state.config.database_request_client_share_percent,
            trusted_proxies: state.config.rate_limit_trusted_proxy_cidrs.clone(),
        },
    ) {
        router = router.layer(middleware::from_fn_with_state(
            gate,
            crate::api::middleware::db_admission::db_admission_gate,
        ));
    }

    // Defense-in-depth backstop (outermost layer). A router-wide load-shed +
    // concurrency limit (+ optional request timeout) so that NO request path —
    // even one that runs an unbounded CPU-bound operation (bcrypt,
    // decompression) on a worker thread — can pin every worker and starve the
    // accept loop. Excess concurrent requests are shed with 503 + Retry-After
    // instead of queueing; a request exceeding the global timeout is aborted
    // with 503. Both limits are config-driven with generous defaults and a `0`
    // sentinel that disables the respective layer (see config.rs). Layered
    // OUTSIDE correlation-id (after `with_state`) so shedding happens before
    // any real work.
    let max_concurrency = state.config.global_max_concurrency;
    let request_timeout_secs = state.config.global_request_timeout_secs;
    let progress = ProgressPolicy::from_config(&state.config);
    apply_global_backstop(
        apply_upload_progress_deadline(router.with_state(state), progress),
        max_concurrency,
        request_timeout_secs,
    )
}

/// Give every byte-transfer upload body a progress deadline
/// (GHSA-9f9r-c4w8-rjv9). These routes are exempt from the wall-clock
/// request timeout (#3263), so without it a client that stops sending holds
/// its global permit for as long as it keeps the socket open. `None` (window
/// 0) leaves the router unchanged.
fn apply_upload_progress_deadline(router: Router, policy: Option<ProgressPolicy>) -> Router {
    match policy {
        Some(policy) => router.layer(middleware::from_fn_with_state(
            policy,
            upload_progress_deadline,
        )),
        None => router,
    }
}

/// The 503 the global concurrency backstop sheds with: byte-for-byte what the
/// `tower` `LoadShedLayer` + `HandleErrorLayer` pair it replaced produced, so
/// clients and dashboards keying off the message do not break.
/// `Retry-After` is attached by `AppError`'s `IntoResponse`.
fn overloaded_response() -> Response {
    AppError::ServiceUnavailable("Server overloaded, please retry: service overloaded".to_string())
        .into_response()
}

/// Liveness and readiness probes. They do no work beyond what their handlers
/// bound themselves, and an orchestrator that cannot reach them restarts or
/// drains a replica that is merely busy, so they are never shed by the
/// global concurrency backstop (GHSA-9f9r-c4w8-rjv9).
const PROBE_PATHS: &[&str] = &["/health", "/healthz", "/ready", "/readyz", "/livez"];

pub(crate) fn is_probe_path(path: &str) -> bool {
    PROBE_PATHS.contains(&path)
}

/// Router-wide load-shed concurrency limit: hold one permit from `permits`
/// for the life of the request, and answer 503 at once when none is free
/// (no queueing). Health and readiness probes bypass it.
///
/// Replaces `tower`'s `LoadShedLayer` + `GlobalConcurrencyLimitLayer`, which
/// cannot exempt a route: with every permit held (for instance by slow
/// uploads, GHSA-9f9r-c4w8-rjv9) they refused the probes as well.
async fn global_concurrency_backstop(
    State(permits): State<Arc<Semaphore>>,
    req: Request,
    next: Next,
) -> Response {
    if is_probe_path(req.uri().path()) {
        return next.run(req).await;
    }
    match permits.try_acquire_owned() {
        Ok(_permit) => next.run(req).await,
        Err(_) => {
            record_backstop_shed("global_concurrency");
            overloaded_response()
        }
    }
}

/// Counter of requests the router-wide backstop answered `503` itself, by
/// `reason` (`global_concurrency`, `request_timeout`). Before #4182 these
/// sheds were the one kind of 503 no metric counted, so a fleet shed by
/// `GLOBAL_MAX_CONCURRENCY` looked like an unexplained 5xx rate.
pub(crate) const BACKSTOP_SHED_METRIC: &str = "ak_http_requests_shed_total";

fn record_backstop_shed(reason: &'static str) {
    metrics::counter!(BACKSTOP_SHED_METRIC, "reason" => reason).increment(1);
}

/// Native-protocol path prefixes whose own routers already declare that they
/// carry artifact-sized bodies (`DefaultBodyLimit::disable()` for incus/lxc,
/// streamed object uploads bounded by `MAX_UPLOAD_SIZE` for Git LFS). See
/// [`is_byte_transfer_request`].
const BYTE_TRANSFER_PREFIXES: &[&str] = &["/incus/", "/lxc/", "/lfs/"];

/// Whether `path` is an artifact **byte transfer** — a request whose duration is
/// dominated by streaming artifact bytes over the network rather than by server
/// work (#3263).
///
/// The global request timeout ([`Config::global_request_timeout_secs`]) is a
/// wall-clock cap over the *whole* request, and `tower`'s timeout clock starts
/// when the request arrives — so it also bounds the time the client spends
/// uploading (or downloading) the body. On these routes that turns a duration
/// cap into an effective *size* cap: a 90 MB upload over a 3 Mbit/s link takes
/// longer than the 120 s default and is aborted mid-body, while the same upload
/// on a fast link succeeds. Worse, the 503 is emitted while the client is still
/// writing, so the connection is reset and the client never reads the status at
/// all (`curl: (56) Recv failure: Connection was reset`) — the exact report in
/// #3263. `MAX_UPLOAD_SIZE` does not help because the limit being hit is time,
/// not bytes.
///
/// Byte-transfer routes are therefore exempted from the timeout. Their body size
/// is still bounded by `MAX_UPLOAD_SIZE` (enforced mid-stream by the stager), and
/// the load-shed + `GLOBAL_MAX_CONCURRENCY` limiter still bounds how many may run
/// at once — so the "no path can pin every worker" backstop is preserved for the
/// paths it was written for (bcrypt, decompression, and other server-side work).
/// What the timeout used to bound for them, a client that stops sending, is
/// bounded instead by the upload progress deadline and the per-principal
/// in-flight cap in [`crate::api::middleware::upload_guard`]
/// (GHSA-9f9r-c4w8-rjv9).
///
/// Pure (`&str` in, `bool` out) so the whole route table is unit-testable
/// without a router, a server, or a clock.
pub(crate) fn is_byte_transfer_path(path: &str) -> bool {
    // OCI blob / manifest transfer (`docker push` / `docker pull`).
    if path.starts_with("/v2/") && (path.contains("/blobs/") || path.contains("/manifests/")) {
        return true;
    }

    // Resumable chunked upload-session API (`/api/v1/uploads`, `.../{id}`,
    // `.../{id}/complete`).
    if path == "/api/v1/uploads" || path.starts_with("/api/v1/uploads/") {
        return true;
    }

    // Native protocols that already opt out of (or far above) the body limit.
    if BYTE_TRANSFER_PREFIXES.iter().any(|p| path.starts_with(p)) {
        return true;
    }

    // Conan recipe and package files (`.../files/<name>`), uploaded and
    // downloaded whole: a multi-GB `conan_package.tgz` was cut off at the
    // timeout mid-body (#4329). The `.../files` listings stay bounded.
    if path.starts_with("/conan/") && path.contains("/files/") {
        return true;
    }

    // Repo-scoped artifact bytes:
    //   PUT/POST/GET/DELETE /api/v1/repositories/{key}/artifacts[/{path}]
    //   GET                 /api/v1/repositories/{key}/download/{path}
    // Repository keys never contain `/`, so the first segment after the prefix
    // is the key and the remainder identifies the route.
    if let Some(rest) = path.strip_prefix("/api/v1/repositories/") {
        if let Some((_key, tail)) = rest.split_once('/') {
            if tail == "artifacts"
                || tail.starts_with("artifacts/")
                || tail.starts_with("download/")
            {
                return true;
            }
        }
    }

    false
}

/// Classify artifact transfers for the global timeout and upload guards.
/// Conda exemptions match package PUT and POST requests on all three mounts.
pub(crate) fn is_byte_transfer_request(method: &axum::http::Method, path: &str) -> bool {
    use axum::http::Method;

    if is_byte_transfer_path(path) {
        return true;
    }

    if *method == Method::PUT {
        // Maven stages the upload with a size limit. Keep reads on the same
        // route subject to the global timeout (#7438). Like parse_coordinates,
        // allow extra slashes between the repository and the artifact path.
        if let Some(rest) = path.strip_prefix("/maven/") {
            return rest.split_once('/').is_some_and(|(repo, file)| {
                !repo.is_empty() && !file.is_empty() && !file.ends_with('/')
            });
        }

        // Peer OCI PUTs are streamed, like native registry uploads. Use the same
        // progress deadline and per-principal admission limit (#7034).
        if let Some(rest) = path.strip_prefix("/api/v1/repositories/") {
            if let Some((repo, tail)) = rest.split_once('/') {
                let digest = tail
                    .strip_prefix("oci/blobs/")
                    .or_else(|| tail.strip_prefix("oci/manifests/"));
                if !repo.is_empty() && digest.is_some_and(|id| !id.is_empty() && !id.contains('/'))
                {
                    return true;
                }
            }
        }
    }

    // Conda package uploads can take longer than the request deadline (#6568).
    // Strip the upload suffix first so a plain channel named `t` also works.
    let channel = match *method {
        Method::PUT => {
            let Some((subdir_path, filename)) = path.rsplit_once('/') else {
                return false;
            };
            let Some((channel, subdir)) = subdir_path.rsplit_once('/') else {
                return false;
            };
            if subdir.is_empty() || !handlers::conda::is_conda_package(filename) {
                return false;
            }
            channel
        }
        Method::POST => {
            let Some(channel) = path.strip_suffix("/upload") else {
                return false;
            };
            channel
        }
        _ => return false,
    };
    let Some((prefix, repo)) = channel.rsplit_once('/') else {
        return false;
    };
    if repo.is_empty() {
        return false;
    }

    prefix == "/conda"
        || prefix
            .strip_prefix("/conda/t/")
            .or_else(|| prefix.strip_prefix("/t/")?.strip_suffix("/conda"))
            .is_some_and(|token| !token.is_empty() && !token.contains('/'))
}

/// The exact 503 body the timeout backstop has always produced. Kept as a
/// helper so the hand-rolled timeout below is byte-for-byte compatible with
/// the `HandleErrorLayer` mapping of `tower`'s `Elapsed` error.
fn request_timed_out_response() -> Response {
    AppError::ServiceUnavailable("Server overloaded, please retry: request timed out".to_string())
        .into_response()
}

/// Router-wide request timeout that skips artifact byte transfers (#3263).
///
/// Replaces the previous `tower::timeout::TimeoutLayer`: `Timeout` cannot be
/// made conditional on the request, and applying it to upload/download routes
/// silently converts the duration cap into a size cap (see
/// [`is_byte_transfer_request`]).
async fn conditional_request_timeout(
    State(timeout): State<Duration>,
    req: Request,
    next: Next,
) -> Response {
    if is_byte_transfer_request(req.method(), req.uri().path()) {
        return next.run(req).await;
    }
    // A scan gate has to answer inside what is left of this clock (#5231).
    let answer_by = tokio::time::Instant::now()
        + crate::api::handlers::proxy_scan_inflight::answer_within(timeout.as_secs())
            .unwrap_or(timeout);
    let request = crate::api::handlers::proxy_scan_inflight::REQUEST_ANSWER_BY
        .scope(answer_by, next.run(req));
    match tokio::time::timeout(timeout, request).await {
        Ok(response) => response,
        Err(_) => {
            record_backstop_shed("request_timeout");
            request_timed_out_response()
        }
    }
}

/// Wrap `router` in the outermost defense-in-depth backstop. Each layer is
/// applied only when its config value is non-zero (`0` disables it), so the
/// behaviour is identical to the unpatched router when both are disabled.
///
/// The load-shed + concurrency limiter stays the outermost layer (a shed must
/// happen before any work), and health and readiness probes bypass it
/// (GHSA-9f9r-c4w8-rjv9). The request timeout is applied just inside it as an
/// axum middleware rather than a `TimeoutLayer` so it can skip artifact byte
/// transfers — see [`is_byte_transfer_request`] and #3263.
fn apply_global_backstop(
    router: Router,
    max_concurrency: usize,
    request_timeout_secs: u64,
) -> Router {
    let router = if request_timeout_secs == 0 {
        router
    } else {
        router.layer(middleware::from_fn_with_state(
            Duration::from_secs(request_timeout_secs),
            conditional_request_timeout,
        ))
    };

    if max_concurrency == 0 {
        return router;
    }

    router.layer(middleware::from_fn_with_state(
        Arc::new(Semaphore::new(max_concurrency)),
        global_concurrency_backstop,
    ))
}

/// Construct the login rate-limit state shared by `/api/v1/auth/login` and
/// the OCI `/v2/token` credential exchange (#4020).
///
/// Both surfaces verify user passwords, so they draw from the SAME limiter
/// instances: the per-(username, IP) budget, the global shedding backstop,
/// and the per-IP failed-login pad budget (#3504). A password guess against
/// one endpoint spends the other's budget too. Called once by
/// [`create_router`], which clones the result into `api_v1_routes` and into
/// `oci_v2::router`.
fn build_login_rate_limit_state(
    config: &crate::config::Config,
    exemptions: &Arc<RateLimitExemptions>,
    trusted_proxies: &Arc<Vec<CidrRange>>,
) -> LoginRateLimitState {
    // Global shedding backstop for the login path. The login limiter keys
    // per-(username, IP); this single-bucket backstop bounds the total login
    // volume per window (and therefore the size of the per-key map) so a
    // username-cycling attacker cannot exhaust memory via unbounded distinct
    // keys. Sized far above any legitimate concurrent-login volume so real
    // users never reach it; it sheds rather than starves.
    let backstop = Arc::new(
        RateLimiter::new(
            config.rate_limit_login_global_per_window,
            config.rate_limit_window_secs,
        )
        .named("login_global"),
    );
    // Dedicated tight per-(username, IP) bucket for the login endpoint. The
    // login handler bcrypt-verifies the submitted password (and does so even
    // for locked accounts), so borrowing the loose general-auth budget lets a
    // single client drive a burst of verifies that saturates CPU. This budget
    // sheds excess login attempts as 429 in the middleware layer, before the
    // verifier runs. Default: 10 attempts / 15 minutes per (username, IP).
    let limiter = Arc::new(
        RateLimiter::new(
            config.rate_limit_login_per_window,
            config.rate_limit_login_window_secs,
        )
        .named("login"),
    );
    // Per-source-IP budget for the login bcrypt timing pad (#3504). The bucket
    // above is keyed per-(username, IP), so cycling usernames gets a fresh one
    // every request; this one accrues against the source IP. It gates the pad,
    // never the request — an exhausted budget makes logins run unpadded, it
    // does not refuse them — and it is not reset by a success, so the bound is
    // exactly N padded verifies per IP per window. Default: 30 failures /
    // 5 minutes per IP; 0 disables it.
    let failed_by_ip = Arc::new(RateLimiter::new(
        config.rate_limit_login_failed_per_ip_per_window,
        config.rate_limit_login_failed_per_ip_window_secs,
    ));
    LoginRateLimitState {
        inner: RateLimitState {
            limiter,
            exemptions: Arc::clone(exemptions),
            enabled: config.rate_limit_enabled,
            trusted_proxies: Arc::clone(trusted_proxies),
        },
        backstop,
        failed_by_ip,
        // Wired by `create_router`, which owns the database pool (#4677).
        audit: None,
    }
}

/// Environment variable for the `/v2/token` per-(username, IP) budget.
pub(crate) const TOKEN_EXCHANGE_PER_WINDOW_ENV: &str = "RATE_LIMIT_TOKEN_EXCHANGE_PER_WINDOW";

/// Default `/v2/token` per-(username, IP) budget per login window.
pub(crate) const DEFAULT_TOKEN_EXCHANGE_PER_WINDOW: u32 = 300;

/// Parse the `/v2/token` budget; unset, unparseable or zero means the default.
pub(crate) fn token_exchange_per_window(raw: Option<&str>) -> u32 {
    raw.and_then(|v| v.trim().parse::<u32>().ok())
        .filter(|v| *v > 0)
        .unwrap_or(DEFAULT_TOKEN_EXCHANGE_PER_WINDOW)
}

/// Environment variable for the request-body limit of every route that does
/// not declare one of its own (GHSA-4qv6-f2v2-mx56).
pub(crate) const CONTROL_BODY_LIMIT_ENV: &str = "CONTROL_BODY_LIMIT_BYTES";

/// Default request-body limit of every route that does not declare one of
/// its own: the management API's JSON, form and small binary bodies.
/// Handlers that receive artifact bytes (`handlers::upload_body`'s
/// `UploadBody` and `UploadMultipart`, and those that stream `Body`) apply
/// `MAX_UPLOAD_SIZE` instead; `/v2`, `/api/v1/uploads` and plugin install
/// declare their own larger limit.
pub(crate) const DEFAULT_CONTROL_BODY_LIMIT_BYTES: usize = 1024 * 1024;

/// Body limit of the sign-in, token-exchange and setup routes under
/// `/api/v1/auth` and `/api/v1/setup`, most of which answer anonymous
/// callers. Their bodies are a few hundred bytes; the SAML assertion consumer
/// service, which receives a whole signed IdP response, declares a larger
/// limit of its own (`sso::SAML_ACS_BODY_LIMIT_BYTES`).
pub(crate) const AUTH_BODY_LIMIT_BYTES: usize = 64 * 1024;

/// Parse [`CONTROL_BODY_LIMIT_ENV`]; unset, unparseable or zero means the
/// default. There is deliberately no value that removes the limit.
pub(crate) fn control_body_limit_bytes(raw: Option<&str>) -> usize {
    raw.and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|v| *v > 0)
        .unwrap_or(DEFAULT_CONTROL_BODY_LIMIT_BYTES)
}

/// The body limit of an artifact transfer surface: `MAX_UPLOAD_SIZE`, where
/// `0` means no limit.
pub(crate) fn upload_body_limit(upload_limit: u64) -> DefaultBodyLimit {
    match usize::try_from(upload_limit) {
        Ok(0) | Err(_) => DefaultBodyLimit::disable(),
        Ok(limit) => DefaultBodyLimit::max(limit),
    }
}

/// [`control_body_limit_bytes`] of the process environment.
fn control_body_limit_from_env() -> usize {
    control_body_limit_bytes(std::env::var(CONTROL_BODY_LIMIT_ENV).ok().as_deref())
}

/// Cap the body of a request that carries no credential at `limit` bytes,
/// whatever the route's own limit. Layered inside `optional_auth_middleware`
/// on the `/api/v1/repositories` nest, which holds the artifact upload
/// routes, on `/api/v1/builds`, whose artifact-list route takes more
/// than the default, and inside `repo_visibility_middleware` on the format
/// routes: every write there needs a credential, so an anonymous caller has
/// no use for a larger body (GHSA-4qv6-f2v2-mx56).
/// Wrapping the body itself also bounds handlers that read `Body` directly.
async fn limit_anonymous_body(State(limit): State<usize>, req: Request, next: Next) -> Response {
    let authenticated = matches!(
        req.extensions()
            .get::<Option<crate::api::middleware::auth::AuthExtension>>(),
        Some(Some(_))
    );
    if authenticated {
        return next.run(req).await;
    }
    let (parts, body) = req.into_parts();
    let body = axum::body::Body::new(http_body_util::Limited::new(body, limit));
    next.run(Request::from_parts(parts, body)).await
}

/// The `/v2/token` limiter: the login state with its per-(username, IP)
/// bucket swapped for a larger one ([`TOKEN_EXCHANGE_PER_WINDOW_ENV`], default
/// [`DEFAULT_TOKEN_EXCHANGE_PER_WINDOW`] per `rate_limit_login_window_secs`).
///
/// The global backstop and the per-IP failed-verify pad budget stay SHARED
/// with `/api/v1/auth/login` (#4020), so the two surfaces together still bound
/// total verification volume and padded failures per source IP; only the
/// per-key bucket is separate. A container client exchanges credentials once
/// per repository scope and per tool (podman push, cosign sign, cosign verify,
/// skopeo), so ten per fifteen minutes made one ordinary build 429.
fn build_token_exchange_rate_limit_state(
    login: &LoginRateLimitState,
    config: &crate::config::Config,
) -> LoginRateLimitState {
    let mut state = login_state_with_own_bucket(login, config, "token");
    // Its own once-per-window audit memory (#4677), so a `/v2/token` refusal
    // is not swallowed by a login refusal from the same address.
    state.audit = login
        .audit
        .as_ref()
        .map(|audit| Arc::new(audit.for_another_surface()));
    state
}

/// `login` with its per-(username, IP) bucket replaced by a fresh one named
/// `name`, holding [`TOKEN_EXCHANGE_PER_WINDOW_ENV`] units per
/// `rate_limit_login_window_secs`, with its expired entries swept every
/// minute. The global backstop and the per-IP failed-login budget stay shared.
fn login_state_with_own_bucket(
    login: &LoginRateLimitState,
    config: &crate::config::Config,
    name: &'static str,
) -> LoginRateLimitState {
    let limiter = Arc::new(
        RateLimiter::new(
            token_exchange_per_window(std::env::var(TOKEN_EXCHANGE_PER_WINDOW_ENV).ok().as_deref()),
            config.rate_limit_login_window_secs,
        )
        .named(name),
    );
    {
        let cleanup = Arc::clone(&limiter);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(60));
            loop {
                interval.tick().await;
                cleanup.cleanup_expired().await;
            }
        });
    }
    let mut state = login.clone();
    state.inner.limiter = limiter;
    state
}

/// The Basic-password budget (#5485, see
/// `rate_limit::BasicPasswordBudget`): the login state with its
/// per-(username, IP) bucket swapped for one that counts only FAILED Basic
/// password verifications, sized like the `/v2/token` bucket
/// ([`TOKEN_EXCHANGE_PER_WINDOW_ENV`]) over `rate_limit_login_window_secs`.
///
/// A separate bucket, not the login one: package managers retry a rejected
/// credential many times per build, and ten failures per fifteen minutes would
/// keep a user who fixed a stale password in `.netrc` locked out of the web
/// login too. The per-IP failed-login budget that gates the timing pad stays
/// SHARED with `/api/v1/auth/login` and `/v2/token`.
fn build_basic_password_rate_limit_state(
    login: &LoginRateLimitState,
    config: &crate::config::Config,
) -> LoginRateLimitState {
    let mut state = login_state_with_own_bucket(login, config, "basic_password");
    // Refusals here are not login-endpoint refusals; they are counted in
    // `ak_rate_limit_rejections_total{limiter="basic_password"}` instead.
    state.audit = None;
    state
}

/// API v1 routes.
///
/// `exemptions`, `trusted_proxies`, and `login_rate_limit_state` are built by
/// [`create_router`] and passed in so the login limiter state can ALSO gate
/// the OCI `/v2/token` exchange (#4020), which is mounted outside this
/// router: both password-verification surfaces share the same limiter
/// instances, so a guess against one spends the other's budget.
fn api_v1_routes(
    state: SharedState,
    exemptions: Arc<RateLimitExemptions>,
    trusted_proxies: Arc<Vec<CidrRange>>,
    login_rate_limit_state: LoginRateLimitState,
    upload_admission: Arc<UploadAdmission>,
) -> Router<SharedState> {
    // Create an AuthService for middleware use
    let auth_service = Arc::new(AuthService::new(
        state.db.clone(),
        Arc::new(state.config.clone()),
    ));
    // Register the middleware AuthService's token cache for global flush
    // on user deactivation (issue #931).
    auth_service.register_for_global_flush();

    let upload_limit = state.config.max_upload_size_bytes;
    let control_body_limit = control_body_limit_from_env();

    let plugin_routes = if state.config.plugins_enabled {
        Router::new()
            .nest(
                "/plugins",
                handlers::plugins::router().layer(middleware::from_fn_with_state(
                    auth_service.clone(),
                    auth_middleware,
                )),
            )
            // Plugin install uploads a WASM package or a ZIP, so the admin
            // nest is a transfer surface: the artifact upload limit, not the
            // control-route default (GHSA-4qv6-f2v2-mx56).
            .nest(
                "/plugins",
                handlers::plugins::admin_router()
                    .layer(upload_body_limit(upload_limit))
                    .layer(middleware::from_fn_with_state(
                        auth_service.clone(),
                        admin_middleware,
                    )),
            )
            .nest(
                "/formats",
                handlers::plugins::format_router().layer(middleware::from_fn_with_state(
                    auth_service.clone(),
                    optional_auth_middleware,
                )),
            )
            .nest(
                "/formats",
                handlers::plugins::format_admin_router().layer(middleware::from_fn_with_state(
                    auth_service.clone(),
                    admin_middleware,
                )),
            )
    } else {
        Router::new()
    };

    // Rate limiters, driven by Config fields. The exemption set and trusted
    // reverse-proxy policy arrive from `create_router` (see the doc comment
    // above) so they stay identical to the policy `/v2/token` sees; only the
    // endpoint limiters are built here.

    let auth_rate_limiter = Arc::new(
        RateLimiter::new(
            state.config.rate_limit_auth_per_window,
            state.config.rate_limit_window_secs,
        )
        .named("auth"),
    );
    let api_rate_limiter = Arc::new(
        RateLimiter::new(
            state.config.rate_limit_api_per_window,
            state.config.rate_limit_window_secs,
        )
        .named("api"),
    );
    let search_rate_limiter = Arc::new(
        RateLimiter::new(
            state.config.rate_limit_search_per_window,
            state.config.rate_limit_window_secs,
        )
        .named("search"),
    );
    // Stricter per-IP bucket for endpoints that mint presigned download
    // URLs. See #1053.
    let presign_rate_limiter = Arc::new(
        RateLimiter::new(
            state.config.rate_limit_presign_per_window,
            state.config.rate_limit_window_secs,
        )
        .named("presign"),
    );
    // Stricter per-user bucket for self-password-change attempts. The
    // handler bcrypt-verifies the current password, so an attacker who
    // already holds the victim's JWT can otherwise drive ~`api/min`
    // password guesses through this endpoint and CPU-grind the bcrypt
    // verifier. Default: 5 attempts / 15 minutes per user. See #1026.
    let password_change_rate_limiter = Arc::new(
        RateLimiter::new(
            state.config.rate_limit_password_change_per_window,
            state.config.rate_limit_password_change_window_secs,
        )
        .named("password_change"),
    );
    // Device Authorization Grant (#3461). Starting a flow is unauthenticated
    // and writes a row, so it gets its own tight per-IP bucket
    // (DEVICE_AUTH_CODE_REQUESTS_PER_WINDOW, default 10). Token polling gets
    // a bucket sized like the other public auth endpoints but separate from
    // theirs, so a polling CLI never spends a user's refresh/logout budget;
    // per-code pacing is enforced by `slow_down` itself. The signed-in
    // verify/approve/deny calls get a per-user bucket of the same size, also
    // separate from refresh/logout.
    let device_code_rate_limiter = Arc::new(
        RateLimiter::new(
            state.config.device_auth.code_requests_per_window,
            state.config.rate_limit_window_secs,
        )
        .named("device_code"),
    );
    let device_token_rate_limiter = Arc::new(
        RateLimiter::new(
            state.config.rate_limit_auth_per_window,
            state.config.rate_limit_window_secs,
        )
        .named("device_token"),
    );
    // The public SSO routes get a per-IP bucket of their own
    // (RATE_LIMIT_SSO_PER_MIN, default the auth size), so a burst of SSO
    // sign-ins behind one address never spends the refresh/logout/TOTP
    // budget: the web client signs a user out when a refresh is refused
    // (GHSA-xr4h-42j7-f7g9 review). The CI OIDC exchange likewise gets its
    // own bucket of the auth size.
    let sso_rate_limiter = Arc::new(
        RateLimiter::new(
            state.config.rate_limit_sso_per_window,
            state.config.rate_limit_window_secs,
        )
        .named("sso"),
    );
    let ci_token_rate_limiter = Arc::new(
        RateLimiter::new(
            state.config.rate_limit_auth_per_window,
            state.config.rate_limit_window_secs,
        )
        .named("ci_token"),
    );
    let device_approval_rate_limiter = Arc::new(
        RateLimiter::new(
            state.config.rate_limit_auth_per_window,
            state.config.rate_limit_window_secs,
        )
        .named("device_approval"),
    );
    // Failed user-code budgets (per user and per IP) for verify/approve/deny.
    // Always on: see `DeviceApprovalThrottle`.
    let device_approval_throttle = handlers::device::DeviceApprovalThrottle::new(
        &state.config.device_auth,
        Arc::clone(&trusted_proxies),
    );

    // Master on/off switch (#1602). When disabled, every rate-limit layer
    // short-circuits before touching its limiter so no request is limited.
    let rate_limit_enabled = state.config.rate_limit_enabled;
    if !rate_limit_enabled {
        tracing::warn!(
            "Rate limiting is DISABLED (RATE_LIMIT_ENABLED=false); no requests will be rate limited"
        );
    }

    let auth_rate_limit_state = RateLimitState {
        limiter: Arc::clone(&auth_rate_limiter),
        exemptions: Arc::clone(&exemptions),
        enabled: rate_limit_enabled,
        trusted_proxies: Arc::clone(&trusted_proxies),
    };
    // Separate state for the unauthenticated TOTP second-factor endpoint
    // (`/auth/totp/verify`). Shares the `auth_rate_limiter` window so the
    // 2FA code is no more brute-forceable than the password it backs (#1820).
    let totp_rate_limit_state = RateLimitState {
        limiter: Arc::clone(&auth_rate_limiter),
        exemptions: Arc::clone(&exemptions),
        enabled: rate_limit_enabled,
        trusted_proxies: Arc::clone(&trusted_proxies),
    };
    let api_rate_limit_state = RateLimitState {
        limiter: Arc::clone(&api_rate_limiter),
        exemptions: Arc::clone(&exemptions),
        enabled: rate_limit_enabled,
        trusted_proxies: Arc::clone(&trusted_proxies),
    };
    let search_rate_limit_state = RateLimitState {
        limiter: Arc::clone(&search_rate_limiter),
        exemptions: Arc::clone(&exemptions),
        enabled: rate_limit_enabled,
        trusted_proxies: Arc::clone(&trusted_proxies),
    };
    let presign_rate_limit_state = RateLimitState {
        limiter: Arc::clone(&presign_rate_limiter),
        exemptions: Arc::clone(&exemptions),
        enabled: rate_limit_enabled,
        trusted_proxies: Arc::clone(&trusted_proxies),
    };
    let password_change_rate_limit_state = RateLimitState {
        limiter: Arc::clone(&password_change_rate_limiter),
        exemptions: Arc::clone(&exemptions),
        enabled: rate_limit_enabled,
        trusted_proxies: Arc::clone(&trusted_proxies),
    };
    let device_code_rate_limit_state = RateLimitState {
        limiter: Arc::clone(&device_code_rate_limiter),
        exemptions: Arc::clone(&exemptions),
        enabled: rate_limit_enabled,
        trusted_proxies: Arc::clone(&trusted_proxies),
    };
    let device_token_rate_limit_state = RateLimitState {
        limiter: Arc::clone(&device_token_rate_limiter),
        exemptions: Arc::clone(&exemptions),
        enabled: rate_limit_enabled,
        trusted_proxies: Arc::clone(&trusted_proxies),
    };
    let sso_rate_limit_state = RateLimitState {
        limiter: Arc::clone(&sso_rate_limiter),
        exemptions: Arc::clone(&exemptions),
        enabled: rate_limit_enabled,
        trusted_proxies: Arc::clone(&trusted_proxies),
    };
    let ci_token_rate_limit_state = RateLimitState {
        limiter: Arc::clone(&ci_token_rate_limiter),
        exemptions: Arc::clone(&exemptions),
        enabled: rate_limit_enabled,
        trusted_proxies: Arc::clone(&trusted_proxies),
    };
    let device_approval_rate_limit_state = RateLimitState {
        limiter: Arc::clone(&device_approval_rate_limiter),
        exemptions: Arc::clone(&exemptions),
        enabled: rate_limit_enabled,
        trusted_proxies: Arc::clone(&trusted_proxies),
    };

    // Spawn periodic cleanup of expired rate-limiter entries to prevent
    // unbounded HashMap growth from unique client IPs over time.
    {
        let auth_cleanup = Arc::clone(&auth_rate_limiter);
        let api_cleanup = Arc::clone(&api_rate_limiter);
        let search_cleanup = Arc::clone(&search_rate_limiter);
        let presign_cleanup = Arc::clone(&presign_rate_limiter);
        let login_global_cleanup = Arc::clone(&login_rate_limit_state.backstop);
        let login_cleanup = Arc::clone(&login_rate_limit_state.inner.limiter);
        let login_failed_ip_cleanup = Arc::clone(&login_rate_limit_state.failed_by_ip);
        let password_change_cleanup = Arc::clone(&password_change_rate_limiter);
        let device_code_cleanup = Arc::clone(&device_code_rate_limiter);
        let device_token_cleanup = Arc::clone(&device_token_rate_limiter);
        let device_approval_cleanup = Arc::clone(&device_approval_rate_limiter);
        let sso_cleanup = Arc::clone(&sso_rate_limiter);
        let ci_token_cleanup = Arc::clone(&ci_token_rate_limiter);
        let device_throttle_cleanup = device_approval_throttle.clone();
        let device_db = state.db.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(60));
            loop {
                interval.tick().await;
                auth_cleanup.cleanup_expired().await;
                api_cleanup.cleanup_expired().await;
                search_cleanup.cleanup_expired().await;
                presign_cleanup.cleanup_expired().await;
                login_global_cleanup.cleanup_expired().await;
                login_cleanup.cleanup_expired().await;
                login_failed_ip_cleanup.cleanup_expired().await;
                password_change_cleanup.cleanup_expired().await;
                device_code_cleanup.cleanup_expired().await;
                device_token_cleanup.cleanup_expired().await;
                device_approval_cleanup.cleanup_expired().await;
                sso_cleanup.cleanup_expired().await;
                ci_token_cleanup.cleanup_expired().await;
                device_throttle_cleanup.cleanup_expired().await;
                // Delete expired device authorizations (and audit approvals
                // nobody redeemed). Runs whether or not the grant is enabled,
                // so disabling it also drains the table.
                handlers::device::sweep_expired_sessions(device_db.clone()).await;
            }
        });
    }

    Router::new()
        // System configuration. The endpoint is reachable without auth so
        // frontends can discover login/upload affordances pre-authentication,
        // but it runs through `optional_auth_middleware` so the handler can
        // tell whether the caller is an admin. Security-posture fields
        // (scanner/auth-provider/permission/plugin-signing/storage state) are
        // redacted for anonymous and non-admin callers and only returned to
        // admins — anonymous callers should not be able to fingerprint the
        // instance's defensive configuration.
        .nest(
            "/system",
            handlers::system_config::router().layer(middleware::from_fn_with_state(
                auth_service.clone(),
                optional_auth_middleware,
            )),
        )
        // Active maintenance banners (#2155): public, no auth, and on the
        // guest-access allowlist so the login page can show them.
        .nest("/banners", handlers::banners::public_router())
        // Setup status (public, no auth)
        .nest(
            "/setup",
            handlers::auth::setup_router().layer(DefaultBodyLimit::max(AUTH_BODY_LIMIT_BYTES)),
        )
        // Auth routes - split into login / logout / public / protected (rate
        // limited). /login carries the per-(username, IP) login limiter so a
        // junk flood against one identity/origin cannot lock out other
        // accounts; /logout and /refresh (no `username` field) keep the plain
        // IP-keyed limiter.
        .nest(
            "/auth",
            handlers::auth::login_router()
                .layer(DefaultBodyLimit::max(AUTH_BODY_LIMIT_BYTES))
                .layer(middleware::from_fn_with_state(
                    login_rate_limit_state.clone(),
                    login_rate_limit_middleware,
                )),
        )
        // LDAP password login (#5485): the same login limiter as /auth/login
        // (per-(username, IP) bucket, global backstop, per-IP failed-login
        // budget), so a guess against either spends the other's budget.
        .nest(
            "/auth/sso",
            handlers::sso::ldap_login_router()
                .layer(DefaultBodyLimit::max(AUTH_BODY_LIMIT_BYTES))
                .layer(middleware::from_fn_with_state(
                    login_rate_limit_state,
                    login_rate_limit_middleware,
                )),
        )
        // /logout stays public (an expired-access-token caller must still be
        // able to log out) but runs through `optional_auth_middleware` so a
        // presented Bearer token populates `AuthExtension` and the handler's
        // refresh-token-family revocation + `AuditAction::Logout` branch
        // actually executes (GHSA-965p-gcgh-67vf / #1807). Mounted without
        // the middleware, that branch was dead code and refresh tokens
        // survived logout. Layer order mirrors /search: the limiter is the
        // inner layer, optional auth the outer, so the limiter can key
        // authenticated callers per-user.
        .nest(
            "/auth",
            handlers::auth::logout_router()
                .layer(DefaultBodyLimit::max(AUTH_BODY_LIMIT_BYTES))
                .layer(middleware::from_fn_with_state(
                    auth_rate_limit_state.clone(),
                    rate_limit_middleware,
                ))
                .layer(middleware::from_fn_with_state(
                    auth_service.clone(),
                    optional_auth_middleware,
                )),
        )
        .nest(
            "/auth",
            handlers::auth::public_router()
                .layer(DefaultBodyLimit::max(AUTH_BODY_LIMIT_BYTES))
                .layer(middleware::from_fn_with_state(
                    auth_rate_limit_state.clone(),
                    rate_limit_middleware,
                )),
        )
        // SSO callbacks and the code exchange. The SAML ACS route declares a
        // larger limit of its own for the IdP's signed response.
        // The public SSO routes (provider list, OIDC and SAML login and
        // callback, code exchange) are limited per IP (GHSA-xr4h-42j7-f7g9).
        // `/exchange` hands out an SSO user's TOTP pending token, and the
        // callbacks drive provider round trips and assertion checks, so an
        // unlimited nest was both a second-factor and a load surface. Their
        // bucket is their own, not the refresh/logout/TOTP one.
        .nest(
            "/auth/sso",
            handlers::sso::router()
                .layer(DefaultBodyLimit::max(AUTH_BODY_LIMIT_BYTES))
                .layer(middleware::from_fn_with_state(
                    sso_rate_limit_state,
                    rate_limit_middleware,
                )),
        )
        // CI OIDC token exchange (public, no auth: the JWT is the
        // credential). Limited per IP like the other public auth routes, in
        // a bucket of its own; it verifies a JWT and may fetch the issuer's
        // keys.
        .nest(
            "/auth/ci",
            handlers::ci_auth::router()
                .layer(DefaultBodyLimit::max(AUTH_BODY_LIMIT_BYTES))
                .layer(middleware::from_fn_with_state(
                    ci_token_rate_limit_state,
                    rate_limit_middleware,
                )),
        )
        // Device Authorization Grant (RFC 8628, #3461). Every route answers
        // 404 unless DEVICE_AUTH_ENABLED=true. Bodies are tiny, so cap them
        // well below the global upload limit these routes would otherwise
        // inherit: /code and /token buffer an unauthenticated body.
        .nest(
            "/auth/device",
            Router::new()
                // Public client endpoints: per-IP limiters, 429s re-shaped
                // into the RFC 6749 §5.2 error body.
                .merge(
                    Router::new()
                        .route(
                            "/code",
                            axum::routing::post(handlers::device::create_device_code),
                        )
                        .layer(middleware::from_fn_with_state(
                            device_code_rate_limit_state,
                            rate_limit_middleware,
                        ))
                        .layer(middleware::from_fn(
                            handlers::device::oauth_rate_limit_response,
                        )),
                )
                .merge(
                    Router::new()
                        .route(
                            "/token",
                            axum::routing::post(handlers::device::poll_device_token),
                        )
                        .layer(middleware::from_fn_with_state(
                            device_token_rate_limit_state,
                            rate_limit_middleware,
                        ))
                        .layer(middleware::from_fn(
                            handlers::device::oauth_rate_limit_response,
                        )),
                )
                // Signed-in user endpoints: session auth (with its CSRF
                // contract), a per-user request budget, and the failed-code
                // throttle the handlers consult.
                .merge(
                    handlers::device::approval_router()
                        .layer(axum::Extension(device_approval_throttle))
                        .layer(middleware::from_fn_with_state(
                            device_approval_rate_limit_state,
                            rate_limit_middleware,
                        ))
                        .layer(middleware::from_fn_with_state(
                            auth_service.clone(),
                            auth_middleware,
                        )),
                )
                .layer(DefaultBodyLimit::max(16 * 1024))
                .route_layer(middleware::from_fn_with_state(
                    state.clone(),
                    handlers::device::require_device_auth_enabled,
                )),
        )
        .nest(
            "/auth",
            handlers::auth::protected_router()
                .layer(DefaultBodyLimit::max(AUTH_BODY_LIMIT_BYTES))
                .layer(middleware::from_fn_with_state(
                    auth_service.clone(),
                    auth_middleware,
                )),
        )
        // TOTP 2FA routes. The public `/verify` endpoint is the second-factor
        // exchange; rate-limit it like `/auth` above so the 6-digit code and
        // backup codes cannot be brute-forced (#1820).
        .nest(
            "/auth/totp",
            handlers::totp::public_router()
                .layer(DefaultBodyLimit::max(AUTH_BODY_LIMIT_BYTES))
                .layer(middleware::from_fn_with_state(
                    totp_rate_limit_state,
                    rate_limit_middleware,
                )),
        )
        .nest(
            "/auth/totp",
            handlers::totp::protected_router()
                // `/disable` checks the account password, so it shares the
                // per-user password-change bucket with `/users/me/password`
                // (GHSA-xr4h-42j7-f7g9 review): a stolen session gets the
                // same few guesses at the password on either route.
                .merge(
                    handlers::totp::disable_router().layer(middleware::from_fn_with_state(
                        password_change_rate_limit_state.clone(),
                        rate_limit_middleware,
                    )),
                )
                .layer(DefaultBodyLimit::max(AUTH_BODY_LIMIT_BYTES))
                .layer(middleware::from_fn_with_state(
                    auth_service.clone(),
                    auth_middleware,
                )),
        )
        // Repository routes with optional auth middleware. The download
        // route (`/:key/download/*path`) carries an additional stricter
        // per-IP rate limit (#1053) on top of the general API limit
        // because it mints presigned URLs at O(1) memory cost per
        // request - an attacker can drive much higher concurrency on
        // this path than on memory-buffered endpoints.
        .nest(
            "/repositories",
            handlers::repositories::router()
                .merge(handlers::age_gate::repo_config_routes())
                // Repository-scoped age-gate review queue (#4238):
                // GET/POST /repositories/{key}/age-gate/reviews[/{id}[/...]].
                // Gated inside the handlers on the repository `admin` action,
                // so a repository's own admins operate its gate without being
                // instance admins. The instance-wide queue stays at
                // /admin/age-gate behind `admin_middleware`.
                .merge(handlers::age_gate::repo_review_routes())
                // Per-repo storage GC (web #708): the UI's per-repo storage
                // panel calls POST /repositories/{key}/storage-gc. Admin-gated
                // inside the handler.
                .merge(handlers::storage_gc::repo_router())
                // Image builder + inspector (container repositories):
                // GET/POST /repositories/{key}/image-builds, .../image-inspect.
                .merge(handlers::image_builds::repo_router())
                // Proxy-cache SBOM: GET /repositories/{key}/security/proxy-sbom.
                // Lives in the sbom handler because it shares the document
                // generators; mounted here because the path is repo-scoped.
                .merge(handlers::sbom::proxy_repo_router())
                // Stored environments (#4054):
                // POST/GET /repositories/{key}/environments,
                // GET/DELETE /repositories/{key}/environments/{id}.
                .merge(handlers::environments::repo_router())
                // Bulk artifact presence check for air-gap imports (#3427):
                // POST /repositories/{key}/artifacts-missing.
                .merge(handlers::artifact_presence::repo_router())
                // Per-Remote proxy-cache cap and usage (#4660):
                // GET/PUT/DELETE /repositories/{key}/proxy-cache-cap.
                .merge(handlers::proxy_cache_cap::repo_router())
                // Precomputed RPM repodata (#4544):
                // POST /repositories/{key}/rpm/repodata/rebuild.
                .merge(handlers::rpm::repo_router())
                // Remote MCP registries (#5253): upstream catalog, approval
                // queue, pins, bulk approval, sync:
                // /repositories/{key}/mcp/{catalog,sync}[/...].
                .merge(handlers::mcp_remote::repo_router())
                // MCP server health roll-up (#5253):
                // GET /repositories/{key}/mcp/servers/{name}/versions/{v}/health.
                .merge(handlers::mcp_health::repo_router())
                // `GET /repositories/{key}/download/{path}` is NOT merged
                // here: it is nested separately below with its own
                // authentication layer (#4654).
                // Artifact uploads are refused over a quota or the size
                // limit before the body is read.
                .layer(middleware::from_fn_with_state(
                    state.clone(),
                    crate::services::quota::http::upload_admission,
                ))
                // Inside the auth layer below, so it sees the caller
                // (GHSA-9f9r-c4w8-rjv9).
                .layer(middleware::from_fn_with_state(
                    upload_admission.clone(),
                    per_principal_upload_admission,
                ))
                // No upload-sized limit on the nest: its JSON routes keep the
                // control-route default, and the artifact uploads apply
                // `MAX_UPLOAD_SIZE` in their extractor or while streaming.
                // It is optional auth: a caller with no credential is held to
                // the control limit on those too (GHSA-4qv6-f2v2-mx56).
                .layer(middleware::from_fn_with_state(
                    control_body_limit,
                    limit_anonymous_body,
                ))
                .layer(middleware::from_fn_with_state(
                    auth_service.clone(),
                    optional_auth_middleware,
                )),
        )
        // Repository delete jobs (#4311): GET /repository-deletions/{id}.
        .nest(
            "/repository-deletions",
            handlers::repositories::deletion_router().layer(middleware::from_fn_with_state(
                auth_service.clone(),
                optional_auth_middleware,
            )),
        )
        // The generic download route, `GET /repositories/{key}/download/{path}`,
        // takes the format routes' authentication contract rather than the
        // management API's (#4654): an API token is accepted as the Basic
        // password, and an anonymous request on a non-public repository is
        // challenged with 401 so wget / curl / Maven send the credential on
        // their retry. It is nested at the same prefix as a SEPARATE router so
        // it does not sit under the `optional_auth_middleware` layer above,
        // which would refuse the token-as-Basic-password (#2809) before this
        // layer ran. The stricter per-IP presign-mint limiter (#1053) stays
        // with it.
        .nest(
            "/repositories",
            handlers::repositories::download_router()
                .layer(middleware::from_fn_with_state(
                    state.transfer_meter.clone(),
                    crate::services::quota::http::transfer_meter,
                ))
                .layer(middleware::from_fn_with_state(
                    presign_rate_limit_state,
                    rate_limit_by_ip_middleware,
                ))
                .layer(middleware::from_fn_with_state(
                    RepoVisibilityState {
                        auth_service: auth_service.clone(),
                        db: state.db.clone(),
                        repo_cache: state.repo_cache.clone(),
                        repo_miss_cache: state.repo_miss_cache.clone(),
                        permission_service: state.permission_service.clone(),
                    },
                    repository_download_auth_middleware,
                )),
        )
        // Artifact routes (standalone by ID) with optional auth.
        //
        // `package_analysis` is merged in here rather than given its own nest
        // so it inherits exactly this `optional_auth_middleware` layer: the
        // handler takes `Extension<Option<AuthExtension>>` and rejects the
        // `None` arm itself, which is what lets it 401 an anonymous caller
        // *before* `check_artifact_visibility` can short-circuit Ok on a
        // public repository (#4033).
        .nest(
            "/artifacts",
            handlers::artifacts::router()
                .merge(handlers::package_analysis::router())
                .layer(middleware::from_fn_with_state(
                    auth_service.clone(),
                    optional_auth_middleware,
                )),
        )
        // User-management routes are split across two `/users` nests by
        // authorization model. The combined story spans #1250 (self-service
        // password change must reach a non-admin's own user-id) and #1257
        // (the same split is needed for the token CRUD + GET /:id paths,
        // which the admin_middleware was 403'ing for non-admin self-action).
        //
        //   * auth_middleware nest (first nest below):
        //     - `self_password_router`   : POST /:id/password
        //                                  (rate-limited, #1026)
        //     - `self_or_admin_router`   : GET /:id, GET/POST /:id/tokens,
        //                                  DELETE /:id/tokens/:token_id
        //     Each handler enforces `auth.user_id != id && !auth.is_admin`
        //     (or `change_password`'s ownership check), so widening the
        //     middleware here does NOT let one non-admin act on another.
        //     Defense-in-depth `if !auth.is_admin` guards are present on
        //     the admin handlers in the second nest below.
        //
        //   * admin_middleware nest (second nest):
        //     - `router`                 : list / create / update / delete /
        //                                  role-management
        //     - `admin_password_router`  : reset / force-change / TOTP reset
        //                                  (rate-limited, #1026)
        .nest(
            "/users",
            handlers::users::self_password_router()
                .layer(middleware::from_fn_with_state(
                    password_change_rate_limit_state.clone(),
                    rate_limit_middleware,
                ))
                .merge(handlers::users::self_or_admin_router())
                // Canonical self-service aliases (#1313): `/users/me/*` for the
                // caller's own record/tokens. Rides `auth_middleware` (Nest A),
                // NOT the password-change rate-limit layer above (that layer is
                // scoped to `self_password_router`, which owns `/me/password`).
                .merge(handlers::users::self_router())
                .layer(DefaultBodyLimit::max(1024 * 1024)) // 1 MB
                .layer(middleware::from_fn_with_state(
                    auth_service.clone(),
                    auth_middleware,
                )),
        )
        .nest(
            "/users",
            handlers::users::router()
                .merge(handlers::users::admin_password_router().layer(
                    middleware::from_fn_with_state(
                        password_change_rate_limit_state,
                        rate_limit_middleware,
                    ),
                ))
                .layer(DefaultBodyLimit::max(1024 * 1024)) // 1 MB
                .layer(middleware::from_fn_with_state(
                    auth_service.clone(),
                    admin_middleware,
                )),
        )
        // Profile routes (authenticated user context) with auth middleware
        .nest(
            "/profile",
            handlers::profile::router()
                .layer(DefaultBodyLimit::max(1024 * 1024)) // 1 MB
                .layer(middleware::from_fn_with_state(
                    auth_service.clone(),
                    auth_middleware,
                )),
        )
        // Group routes with optional auth middleware
        // (list/get are public, mutating endpoints check auth in handlers)
        .nest(
            "/groups",
            handlers::groups::router()
                .layer(DefaultBodyLimit::max(1024 * 1024)) // 1 MB
                .layer(middleware::from_fn_with_state(
                    auth_service.clone(),
                    optional_auth_middleware,
                )),
        )
        // Permission routes with auth middleware.
        //
        // The permission handlers declare `Extension<Option<AuthExtension>>`
        // and do their own authorization (require_auth + require_scope /
        // require_admin). `auth_middleware` now injects BOTH the bare
        // `AuthExtension` and an `Option<AuthExtension>` (see its body), so
        // either extractor shape resolves. Before that fix the
        // `Option<AuthExtension>` extractor failed during request extraction
        // with HTTP 500 ("Missing request extension: Extension of type
        // Option<AuthExtension>") before the in-handler scope check ran, so a
        // read-scope service-account token got 500 instead of the canonical
        // 403 on POST /api/v1/permissions. Hard auth (401 for anonymous) is
        // preserved because auth_middleware still rejects unauthenticated
        // requests up front. See #1438 (B10).
        .nest(
            "/permissions",
            handlers::permissions::router()
                .layer(DefaultBodyLimit::max(1024 * 1024)) // 1 MB
                .layer(middleware::from_fn_with_state(
                    auth_service.clone(),
                    auth_middleware,
                )),
        )
        // Project routes (#2472). Same shape as /permissions: hard auth (401
        // for anonymous) via auth_middleware, admin gating inside the
        // handlers, and a small body cap for the JSON CRUD payloads.
        .nest(
            "/projects",
            handlers::projects::router()
                .layer(DefaultBodyLimit::max(1024 * 1024)) // 1 MB
                .layer(middleware::from_fn_with_state(
                    auth_service.clone(),
                    auth_middleware,
                )),
        )
        // Build routes with optional auth. `POST /:id/artifacts` takes up to
        // BUILD_ARTIFACTS_BODY_LIMIT_BYTES; a caller with no credential is
        // held to the control limit (GHSA-4qv6-f2v2-mx56).
        .nest(
            "/builds",
            handlers::builds::router()
                .layer(middleware::from_fn_with_state(
                    control_body_limit,
                    limit_anonymous_body,
                ))
                .layer(middleware::from_fn_with_state(
                    auth_service.clone(),
                    optional_auth_middleware,
                )),
        )
        // Package routes with optional auth
        .nest(
            "/packages",
            handlers::packages::router().layer(middleware::from_fn_with_state(
                auth_service.clone(),
                optional_auth_middleware,
            )),
        )
        // Tree browser routes with optional auth
        .nest(
            "/tree",
            handlers::tree::router().layer(middleware::from_fn_with_state(
                auth_service.clone(),
                optional_auth_middleware,
            )),
        )
        // Search routes with optional auth and dedicated rate limiting (300 req/min).
        //
        // Layer ORDER matters: Tower applies the LAST `.layer()` as the
        // OUTERMOST wrapper (it runs first on the request path). The rate-limit
        // middleware keys authenticated callers by `user:<id>` and falls back to
        // `ip:<addr>` only when no `AuthExtension` is present. For that per-user
        // keying to work, `optional_auth_middleware` must run BEFORE the limiter
        // so the auth extension is populated when the limiter reads it.
        //
        // Therefore the limiter is applied FIRST here (making it the inner layer)
        // and the auth middleware LAST (the outer layer). The previous order had
        // them reversed, so the limiter ran before auth was set and keyed EVERY
        // search request by source IP — collapsing all callers (authenticated and
        // anonymous alike) behind a shared egress IP into a single 300/min bucket
        // and defeating the per-user design (a fleet-wide search outage under
        // load). See `search_rate_limit_layer_runs_after_auth`.
        .nest(
            "/search",
            handlers::search::router()
                .layer(middleware::from_fn_with_state(
                    search_rate_limit_state,
                    rate_limit_middleware,
                ))
                .layer(middleware::from_fn_with_state(
                    auth_service.clone(),
                    optional_auth_middleware,
                )),
        )
        // Peer instance routes with auth middleware
        .nest(
            "/peers",
            handlers::peers::router()
                .merge(handlers::peer_instance_labels::peer_labels_router())
                .nest("/:id/transfer", handlers::transfer::router())
                .nest("/:id/connections", handlers::peer::peer_router())
                .nest("/:id/chunks", handlers::peer::chunk_router())
                // The handler extracts the peer id from this path segment.
                // Merging the router at `/peers` instead matched
                // `/peers/network-profile` and produced a 500 PathRejection
                // (#4884).
                .nest("/:id", handlers::peer::network_profile_router())
                .layer(middleware::from_fn_with_state(
                    auth_service.clone(),
                    auth_middleware,
                )),
        )
        // Sync policy routes with auth middleware
        .nest(
            "/sync-policies",
            handlers::sync_policies::router()
                .layer(DefaultBodyLimit::max(1024 * 1024)) // 1 MB
                .layer(middleware::from_fn_with_state(
                    auth_service.clone(),
                    auth_middleware,
                )),
        )
        // Admin routes with admin middleware (requires is_admin)
        .nest(
            "/admin",
            {
                let admin =
                    handlers::admin::router().route("/metrics", get(handlers::health::metrics));
                #[cfg(feature = "profiling")]
                let admin = admin
                    .route("/memory-stats", get(handlers::health::memory_stats))
                    .route("/heap-profile", get(handlers::health::heap_profile));
                #[cfg(all(feature = "profiling", not(target_os = "windows")))]
                let admin = admin.route("/cpu-profile", get(handlers::health::cpu_profile));
                admin
            }
            .nest("/analytics", handlers::analytics::router())
            .nest("/lifecycle", handlers::lifecycle::router())
            .nest("/storage-gc", handlers::storage_gc::router())
            // Artifact trash (#2072): list + restore soft-deleted artifacts.
            .nest("/trash", handlers::trash::router())
            // Storage scrub (#3910) and repository storage reindex (#1570):
            // admin-only, gated by this block's admin_middleware.
            .merge(handlers::storage_integrity::router())
            .nest("/search", handlers::search::admin_router())
            // Blast-radius reports expose download attribution (who pulled a
            // vulnerable artifact) — this nest MUST stay inside the /admin
            // block so admin_middleware gates it (#2364).
            .nest("/security", handlers::admin_security::router())
            .nest("/telemetry", handlers::telemetry::router())
            .nest("/monitoring", handlers::monitoring::router())
            .nest("/sso", handlers::sso_admin::router())
            .nest("/ci-oidc", handlers::ci_auth_admin::router())
            // #5253: MCP namespace proofs (admin-initiated DNS/HTTP checks).
            .nest(
                "/mcp/namespace-proofs",
                handlers::mcp_namespace_proofs::router(),
            )
            .nest("/smtp", handlers::smtp::router())
            // Maintenance banner CRUD (#2155); the public read is `/banners`.
            .nest("/banners", handlers::banners::admin_router())
            .nest("/age-gate", handlers::age_gate::admin_router())
            .nest("/holds", handlers::download_holds::admin_router())
            // Admin quality-checks list-all (#2419). Kept inside the `/admin`
            // block so `admin_middleware` gates it; the artifact-scoped
            // `/quality/checks` (auth-only, 400s without artifact_id) is the
            // separate #2334 contract and is unchanged.
            .nest("/quality-checks", handlers::quality_gates::admin_router())
            // Config-as-code export / plan / apply (#5292).
            .nest("/config", handlers::admin_config::router())
            .layer(DefaultBodyLimit::max(1024 * 1024)) // 1 MB
            .layer(middleware::from_fn_with_state(
                auth_service.clone(),
                admin_middleware,
            )),
        )
        .merge(plugin_routes)
        // Public webhook JWKS (#921): receivers verify `v2=` signatures
        // against it without credentials. No auth layer; also exempt from the
        // guest-access guard (`guest_access::is_allowlisted`).
        .nest("/webhooks", handlers::webhooks::public_router())
        // Webhook routes with auth middleware
        .nest(
            "/webhooks",
            handlers::webhooks::router()
                .layer(DefaultBodyLimit::max(1024 * 1024)) // 1 MB
                .layer(middleware::from_fn_with_state(
                    auth_service.clone(),
                    auth_middleware,
                )),
        )
        // Domain event stream (SSE) with auth middleware
        .nest(
            "/events",
            handlers::events::router().layer(middleware::from_fn_with_state(
                auth_service.clone(),
                auth_middleware,
            )),
        )
        // Signing key management routes with auth middleware
        .nest(
            "/signing",
            handlers::signing::router().layer(middleware::from_fn_with_state(
                auth_service.clone(),
                auth_middleware,
            )),
        )
        // Security routes with auth middleware
        .nest(
            "/security",
            handlers::security::router().layer(middleware::from_fn_with_state(
                auth_service.clone(),
                auth_middleware,
            )),
        )
        // SBOM routes with auth middleware
        .nest(
            "/sbom",
            handlers::sbom::router().layer(middleware::from_fn_with_state(
                auth_service.clone(),
                auth_middleware,
            )),
        )
        // Warm a conda Remote's proxy cache from a stored environment
        // (#4184): POST/GET /conda/{repo}/warm, GET/DELETE
        // /conda/{repo}/warm/{id}. Repository write (or admin) on {repo}.
        .nest(
            "/conda",
            handlers::conda_warm::router().layer(middleware::from_fn_with_state(
                auth_service.clone(),
                auth_middleware,
            )),
        )
        // Stored-environment reverse index (#4054):
        // GET /environments/lookup?purl=... answers "which stored
        // environments contain this component" across every repository the
        // caller may read.
        .nest(
            "/environments",
            handlers::environments::router().layer(middleware::from_fn_with_state(
                auth_service.clone(),
                auth_middleware,
            )),
        )
        // #1784: axum 0.7 nest matches `/sbom` (no slash) against the inner `/`
        // route but does NOT match the trailing-slash form `/sbom/`, which 404'd
        // with an empty body instead of behaving like the list endpoint. Add an
        // explicit redirect from the trailing-slash form to the canonical path
        // so clients that append a slash still reach the list handler.
        .route(
            "/sbom/",
            get(|| async { axum::response::Redirect::permanent("/api/v1/sbom") }),
        )
        // CEP-27 attestation trust policy (#4033): any authenticated caller.
        .nest(
            "/attestations",
            handlers::attestations::router().layer(middleware::from_fn_with_state(
                auth_service.clone(),
                auth_middleware,
            )),
        )
        // Promotion routes with auth middleware (staging -> release workflow)
        .nest(
            "/promotion",
            handlers::promotion::router().layer(middleware::from_fn_with_state(
                auth_service.clone(),
                auth_middleware,
            )),
        )
        // Auto-promotion rules with auth middleware
        .nest(
            "/promotion-rules",
            handlers::promotion_rules::router().layer(middleware::from_fn_with_state(
                auth_service.clone(),
                auth_middleware,
            )),
        )
        // Promotion approval workflow routes with auth middleware
        .nest(
            "/approval",
            handlers::approval::router().layer(middleware::from_fn_with_state(
                auth_service.clone(),
                auth_middleware,
            )),
        )
        // Quarantine management routes with auth middleware
        .nest(
            "/quarantine",
            handlers::quarantine::router().layer(middleware::from_fn_with_state(
                auth_service.clone(),
                auth_middleware,
            )),
        )
        // Quality gates and health scoring routes with auth middleware
        .nest(
            "/quality",
            handlers::quality_gates::router().layer(middleware::from_fn_with_state(
                auth_service.clone(),
                auth_middleware,
            )),
        )
        // MCP approval-queue count across the Remote MCP repositories the
        // caller can read (#5253): GET /mcp/pending-summary.
        .nest(
            "/mcp",
            handlers::mcp_remote::summary_router().layer(middleware::from_fn_with_state(
                auth_service.clone(),
                auth_middleware,
            )),
        )
        // MCP introspection worker API (#5253): claim/complete jobs with an
        // `mcp:introspect` token. The worker is a separate process.
        .nest(
            "/mcp/introspection",
            handlers::mcp_capabilities::worker_router().layer(middleware::from_fn_with_state(
                auth_service.clone(),
                auth_middleware,
            )),
        )
        // Package curation routes with auth middleware
        .nest(
            "/curation",
            handlers::curation::router().layer(middleware::from_fn_with_state(
                auth_service.clone(),
                auth_middleware,
            )),
        )
        // Dependency-Track proxy routes require admin (#2321 G1).
        //
        // Every `dependency_track` handler binds `_auth` and performs no
        // per-handler authorization, so under `auth_middleware` ANY authenticated
        // user could list projects/findings and PUT vulnerability analyses on the
        // external Dependency-Track instance. This is an administrative
        // integration surface (same tier as the other proxy/integration routers),
        // so gate the whole nest with `admin_middleware` — which also emits the
        // `PermissionDenied` audit event on rejection for free.
        .nest(
            "/dependency-track",
            handlers::dependency_track::router().layer(middleware::from_fn_with_state(
                auth_service.clone(),
                admin_middleware,
            )),
        )
        // Remote instance management & proxy routes with auth middleware.
        // The global body limit is disabled above, so apply a route-scoped
        // request-body limit here (default 32 MiB, env-tunable via
        // REMOTE_PROXY_BODY_LIMIT_BYTES) to bound the proxy request path. The
        // limit is on the REQUEST body only — proxied response downloads stream
        // through with no ceiling.
        .nest(
            "/instances",
            handlers::remote_instances::router()
                .layer(DefaultBodyLimit::max(
                    handlers::remote_instances::proxy_body_limit_bytes(),
                ))
                .layer(middleware::from_fn_with_state(
                    auth_service.clone(),
                    auth_middleware,
                )),
        )
        // Service account management routes with auth middleware
        .nest(
            "/service-accounts",
            handlers::service_accounts::router().layer(middleware::from_fn_with_state(
                auth_service.clone(),
                auth_middleware,
            )),
        )
        // Migration routes with admin middleware.
        //
        // Migration is an instance-provisioning operator workflow: a job imports
        // whole repositories, users, groups and permissions from an external
        // source and bulk-writes them into named target repositories (some of
        // which the job itself creates). Under `auth_middleware` the handlers
        // gated only on per-user ownership of the SOURCE connection, so ANY
        // authenticated non-admin could register a source, point a job at
        // arbitrary target repositories and bulk-populate/poison them — there was
        // no target-repo write authorization and no admin gate (#2603 G2).
        //
        // Because a migration provisions instance-wide resources (and can create
        // the very repos it writes to), the coherent authorization boundary is a
        // global admin — the same tier as the other integration/provisioning
        // surfaces (`/dependency-track`, `/plugins`, `/admin/*`). Gating the whole
        // nest with `admin_middleware` also makes the authorization decision run
        // BEFORE the handler body, so a non-admin is rejected before any source
        // connection is SSRF-validated, encrypted, decrypted or dialed. A global
        // admin can write every repository (admin bypass in
        // `check_repository_action`), so the legitimate operator migration path
        // into any target repo still succeeds.
        .nest(
            "/migrations",
            handlers::migration::router().layer(middleware::from_fn_with_state(
                auth_service.clone(),
                admin_middleware,
            )),
        )
        // Content bundles (#2464): an export reads whole repositories and an
        // import provisions content into them, so the whole nest is global
        // admin only, the same tier and reasoning as `/migrations` above.
        .nest(
            "/bundles",
            handlers::bundles::router().layer(middleware::from_fn_with_state(
                auth_service.clone(),
                admin_middleware,
            )),
        )
        // Chunked/resumable upload routes with auth middleware
        .nest(
            "/uploads",
            handlers::upload::router()
                .layer(middleware::from_fn_with_state(
                    state.clone(),
                    crate::services::quota::http::upload_admission,
                ))
                // Inside the auth layer, so it sees the caller
                // (GHSA-9f9r-c4w8-rjv9).
                .layer(middleware::from_fn_with_state(
                    upload_admission,
                    per_principal_upload_admission,
                ))
                .layer(middleware::from_fn_with_state(
                    auth_service,
                    auth_middleware,
                )),
        )
        .fallback(api_v1_not_found)
        // Web-UI CSRF contract (#3065): a state-changing request authenticated
        // by the session cookie must carry the `X-Requested-With` header the
        // web UI sends. Applied to the whole nest so it also covers the
        // cookie-writing `/auth/*` routes, which mount no auth middleware.
        // Token- and Basic-authenticated callers (every native package client)
        // are exempt — see `violates_csrf_contract`.
        .layer(middleware::from_fn(csrf_middleware))
        // General API rate limiting (100 req/min per IP/user)
        .layer(middleware::from_fn_with_state(
            api_rate_limit_state,
            rate_limit_middleware,
        ))
}

/// Unknown `/api/v1` paths. Without it they fell through to the format
/// routes and answered `Repository not found` (#5656)
async fn api_v1_not_found() -> AppError {
    AppError::NotFound("Not found".to_string())
}

#[cfg(ak_test_shard = "router")]
#[cfg(test)]
mod tests {
    //! Source-level meta-tests pinning the `lxc` -> `incus` route alias
    //! introduced for #1272. Repositories created with `format: lxc` 404'd
    //! on every request because no `/lxc/*` route existed in the router,
    //! even though the rest of the stack (enum variant, format dispatch,
    //! repo resolver) accepted `lxc`. These assertions read the source of
    //! `create_router` and fail loudly if a future refactor drops the
    //! `/lxc` nest, since a runtime test would need full app state + a DB
    //! fixture to reproduce the regression. The intent is to keep the two
    //! prefixes wired to the same handler until the `lxc` format is either
    //! folded into `incus` or given its own handler with prefix-aware URL
    //! construction (tracked as a follow-up to #1272).
    use super::{
        api_v1_routes, build_login_rate_limit_state, build_token_exchange_rate_limit_state,
        token_exchange_per_window, DEFAULT_TOKEN_EXCHANGE_PER_WINDOW,
    };
    use super::{is_byte_transfer_path, request_timed_out_response};
    use crate::api::middleware::rate_limit::RateLimitExemptions;
    use crate::api::middleware::upload_guard::UploadAdmission;
    use crate::api::{AppState, SharedState};
    use crate::storage::filesystem::FilesystemStorage;
    use crate::storage::{StorageBackend, StorageRegistry};
    use axum::body::Body;
    use axum::http::{Method, Request, StatusCode};
    use axum::Router;
    use sqlx::PgPool;
    use std::sync::Arc;
    use tower::ServiceExt;

    #[test]
    fn token_exchange_budget_defaults_and_parses() {
        assert_eq!(
            token_exchange_per_window(None),
            DEFAULT_TOKEN_EXCHANGE_PER_WINDOW
        );
        assert_eq!(
            token_exchange_per_window(Some("0")),
            DEFAULT_TOKEN_EXCHANGE_PER_WINDOW
        );
        assert_eq!(
            token_exchange_per_window(Some("x")),
            DEFAULT_TOKEN_EXCHANGE_PER_WINDOW
        );
        assert_eq!(token_exchange_per_window(Some(" 50 ")), 50);
    }

    /// `/v2/token` gets its own per-(username, IP) bucket, sized above the
    /// login bucket, while the global backstop and failed-verify pad budget
    /// stay shared with `/api/v1/auth/login` (#4020).
    #[tokio::test]
    async fn token_exchange_limiter_shares_the_backstop_but_not_the_bucket() {
        let config = crate::config::Config::test_config();
        let exemptions = Arc::new(RateLimitExemptions::with_cidrs(
            Vec::new(),
            false,
            Vec::new(),
        ));
        let proxies = Arc::new(Vec::new());
        let login = build_login_rate_limit_state(&config, &exemptions, &proxies);
        let token = build_token_exchange_rate_limit_state(&login, &config);
        assert!(Arc::ptr_eq(&login.backstop, &token.backstop));
        assert!(Arc::ptr_eq(&login.failed_by_ip, &token.failed_by_ip));
        assert!(!Arc::ptr_eq(&login.inner.limiter, &token.inner.limiter));
    }

    /// #4676: the production limiters carry the names their refusals are
    /// counted under in `ak_rate_limit_rejections_total{limiter}`.
    #[tokio::test]
    async fn production_login_limiters_are_named_for_the_rejection_counter() {
        let config = crate::config::Config::test_config();
        let exemptions = Arc::new(RateLimitExemptions::with_cidrs(
            Vec::new(),
            false,
            Vec::new(),
        ));
        let proxies = Arc::new(Vec::new());
        let login = build_login_rate_limit_state(&config, &exemptions, &proxies);
        let token = build_token_exchange_rate_limit_state(&login, &config);
        assert_eq!(login.inner.limiter.name(), "login");
        assert_eq!(login.backstop.name(), "login_global");
        assert_eq!(token.inner.limiter.name(), "token");
        for name in [
            "auth",
            "api",
            "registry_principal",
            "registry_ip",
            "search",
            "presign",
            "password_change",
            "device_code",
            "device_token",
            "device_approval",
        ] {
            assert!(
                ROUTES_RS_SRC.contains(&format!(".named(\"{name}\")")),
                "the {name} limiter must be named for ak_rate_limit_rejections_total"
            );
        }
    }

    const ROUTES_RS_SRC: &str = include_str!("routes.rs");

    /// The source text following the first occurrence of `marker`, which
    /// must occur exactly once so the ordering checks below cannot anchor on
    /// an import, a doc comment or a different route.
    fn after_unique_marker<'a>(src: &'a str, marker: &str) -> &'a str {
        let first = src
            .find(marker)
            .unwrap_or_else(|| panic!("`{marker}` not found in routes.rs"));
        assert!(
            src[first + marker.len()..].find(marker).is_none(),
            "`{marker}` must occur exactly once in routes.rs"
        );
        &src[first + marker.len()..]
    }

    /// The call named by the `.layer(` that follows `src`'s start, i.e. the
    /// next layer applied outside the one just matched.
    fn next_layer_call(src: &str) -> &str {
        let next = src
            .find(".layer(")
            .expect("another .layer( must follow the limiter");
        let rest = &src[next..];
        &rest[..rest.find("\n        ))").unwrap_or(rest.len())]
    }

    /// The registry limiter must sit inside the visibility/auth layer:
    /// Tower applies the last `.layer()` first, so a source-order regression
    /// would key package routes by IP and collapse all users behind one egress
    /// address (#6401). Anchored on the layer call itself; the next `.layer(`
    /// in source order is the one that wraps it.
    #[test]
    fn registry_limiter_runs_after_visibility_auth() {
        let after = after_unique_marker(
            ROUTES_RS_SRC,
            concat!(
                ".layer(middleware::from_fn_with_state(\n",
                "            registry_rate_limit_state.clone(),\n",
                "            registry_rate_limit_middleware,\n",
                "        ))",
            ),
        );
        let wrapper = next_layer_call(after);
        assert!(
            wrapper.contains("repo_visibility_middleware"),
            "the layer right outside the registry limiter must be the visibility \
             middleware, found: {wrapper}"
        );
    }

    /// The OCI limiter must sit inside the quota pre-check so the credential
    /// the pre-check verified can be reused by both limiter and handler (#6401).
    #[test]
    fn oci_registry_limiter_runs_inside_quota_precheck() {
        let after = after_unique_marker(
            ROUTES_RS_SRC,
            concat!(
                ".layer(middleware::from_fn_with_state(\n",
                "                    oci_registry_rate_limit_state,\n",
                "                    handlers::oci_v2::oci_registry_rate_limit_middleware,\n",
                "                ))",
            ),
        );
        let next = after
            .find(".layer(")
            .expect("another .layer( must follow the OCI limiter");
        let rest = &after[next..];
        let wrapper = &rest[..rest.find("\n                ))").unwrap_or(rest.len())];
        assert!(
            wrapper.contains("crate::services::quota::http::upload_admission"),
            "the layer right outside the OCI limiter must be the quota pre-check, \
             found: {wrapper}"
        );
    }

    /// The registry limiters through the production router (#6401): with a
    /// 1/min budget the second anonymous request to a native format route and
    /// to an OCI blob is refused, while the `/v2/` ping stays unlimited so a
    /// spent shared IP bucket cannot fail `docker login`. Fails if either
    /// limiter layer is dropped from `create_router`.
    #[tokio::test]
    async fn registry_limiters_refuse_through_the_production_router_6401() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let limited = |pool: sqlx::PgPool| {
            tdh::build_state_with(pool, "/tmp/registry-rate-limit-6401", |c| {
                c.rate_limit_enabled = true;
                c.rate_limit_registry_per_window = 1;
                c.rate_limit_registry_per_ip_per_window = 1;
                c.rate_limit_trusted_proxy_cidrs = Vec::new();
                c.rate_limit_trusted_cidrs = Vec::new();
            })
        };
        let anon = |uri: &str| {
            Request::builder()
                .uri(uri)
                .header("x-forwarded-for", "203.0.113.61")
                .body(Body::empty())
                .unwrap()
        };

        // Native format route: a public PyPI repository, so the visibility
        // layer lets the anonymous caller through to the limiter.
        let (repo_id, key, dir) = tdh::create_repo(&pool, "local", "pypi").await;
        tdh::publish_repo(&pool, repo_id).await;
        let app = super::create_router(limited(pool.clone()));
        let pypi = format!("/pypi/{key}/simple/");
        let (first, _) = tdh::send(app.clone(), anon(&pypi)).await;
        let (second, _) = tdh::send(app.clone(), anon(&pypi)).await;
        let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await;
        let _ = std::fs::remove_dir_all(&dir);
        assert_ne!(first, StatusCode::TOO_MANY_REQUESTS, "first PyPI request");
        assert_eq!(
            second,
            StatusCode::TOO_MANY_REQUESTS,
            "the second PyPI request must be refused by the registry limiter"
        );

        // OCI content route. The handler's own answer (401 challenge, 404)
        // does not matter; only the limiter in front of it does.
        let app = super::create_router(limited(pool.clone()));
        let blob = "/v2/ratelimit-6401/blobs/sha256:\
                    0000000000000000000000000000000000000000000000000000000000000000";
        let (first, _) = tdh::send(app.clone(), anon(blob)).await;
        let (second, body) = tdh::send(app.clone(), anon(blob)).await;
        assert_ne!(first, StatusCode::TOO_MANY_REQUESTS, "first blob request");
        assert_eq!(
            second,
            StatusCode::TOO_MANY_REQUESTS,
            "the second blob request must be refused by the OCI limiter"
        );
        let json: serde_json::Value = serde_json::from_slice(&body).expect("OCI error body");
        assert_eq!(json["errors"][0]["code"], "TOOMANYREQUESTS");

        // The IP bucket is spent; the version ping must still answer.
        for _ in 0..3 {
            let (status, _) = tdh::send(app.clone(), anon("/v2/")).await;
            assert_ne!(
                status,
                StatusCode::TOO_MANY_REQUESTS,
                "the /v2/ ping must not be charged to the content limiter"
            );
        }
    }

    fn plugin_test_state(plugins_enabled: bool) -> SharedState {
        let pool = PgPool::connect_lazy("postgres://fake:fake@127.0.0.1:1/fake")
            .expect("connect_lazy should not fail");
        let storage: Arc<dyn StorageBackend> =
            Arc::new(FilesystemStorage::new("/tmp/test-plugin-routes"));
        let registry = Arc::new(StorageRegistry::new(
            std::collections::HashMap::new(),
            "filesystem".to_string(),
        ));
        let mut config = crate::config::Config::test_config();
        config.plugins_enabled = plugins_enabled;
        Arc::new(AppState::new(config, pool, storage, registry))
    }

    fn plugin_test_router(plugins_enabled: bool) -> Router {
        let state = plugin_test_state(plugins_enabled);
        let exemptions = Arc::new(RateLimitExemptions::with_cidrs(
            Vec::new(),
            false,
            Vec::new(),
        ));
        let trusted_proxies = Arc::new(Vec::new());
        let login = build_login_rate_limit_state(&state.config, &exemptions, &trusted_proxies);
        let uploads = UploadAdmission::new(state.config.upload_max_in_flight_per_principal);
        api_v1_routes(state.clone(), exemptions, trusted_proxies, login, uploads).with_state(state)
    }

    #[test]
    fn lxc_route_is_registered_alongside_incus() {
        assert!(
            ROUTES_RS_SRC.contains(".nest(\"/incus\", handlers::incus::router())"),
            "incus route registration missing -- the lxc alias test below \
             would otherwise be vacuously true; refactor needs to update \
             this meta-test to match the new shape"
        );
        assert!(
            ROUTES_RS_SRC.contains(".nest(\"/lxc\", handlers::incus::router())"),
            "/lxc route alias missing; lxc-format repositories will 404 \
             on every request (regression of #1272)"
        );
    }

    #[test]
    fn lxc_and_incus_share_the_same_handler() {
        // Pin the invariant that both prefixes mount the same router. If
        // someone splits them into separate handlers in the future, this
        // test should be updated alongside the routing decision so the
        // intent stays explicit in source.
        let incus_count = ROUTES_RS_SRC.matches("handlers::incus::router()").count();
        assert!(
            incus_count >= 2,
            "expected handlers::incus::router() to be referenced at least \
             twice (once for /incus, once for /lxc); found {incus_count}"
        );
    }

    /// #5485: `POST /api/v1/auth/sso/ldap/:id/login` verifies a directory
    /// password, so it sits behind the same per-(username, IP) login limiter
    /// as `/api/v1/auth/login`. Before the fix it had only the API-wide
    /// limiter, and the eleventh guess in a window still reached the
    /// directory. Driven through the production router.
    #[tokio::test]
    async fn ldap_login_is_behind_the_login_rate_limiter_5485() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let state = tdh::build_state(pool, "/tmp/ldap-login-limiter-5485");
        let per_window = state.config.rate_limit_login_per_window;
        assert!(state.config.rate_limit_enabled && per_window > 0);
        let app = super::create_router(state);
        // An unknown provider: the handler answers 404 before any bind, so
        // the test needs no directory.
        let uri = format!("/api/v1/auth/sso/ldap/{}/login", uuid::Uuid::new_v4());
        let username = format!("ldap-5485-{}", uuid::Uuid::new_v4().simple());
        let attempt = || {
            Request::builder()
                .method(Method::POST)
                .uri(uri.as_str())
                .header("content-type", "application/json")
                .header("x-forwarded-for", "203.0.113.55")
                .body(Body::from(format!(
                    r#"{{"username":"{username}","password":"guess"}}"#
                )))
                .unwrap()
        };

        for n in 0..per_window {
            let (status, _) = tdh::send(app.clone(), attempt()).await;
            assert_ne!(
                status,
                StatusCode::TOO_MANY_REQUESTS,
                "attempt {n} is inside the login budget"
            );
        }
        let (status, _) = tdh::send(app.clone(), attempt()).await;
        assert_eq!(
            status,
            StatusCode::TOO_MANY_REQUESTS,
            "the LDAP login must be refused once the per-(username, IP) login budget is spent"
        );
    }

    /// #4884: `network_profile_router()` was merged at `/peers` instead of
    /// nested under `/:id`, so axum routed `PUT /api/v1/peers/network-profile`
    /// to a handler whose `Path<Uuid>` then rejected the zero-argument path
    /// with a raw 500 extractor error. Exercise the production router so the
    /// mount shape, the sanitized 400, and the unknown-peer 404 are pinned
    /// together; a hand-built `/:id` nest (as the handler unit tests use)
    /// would mask the regression.
    #[tokio::test]
    async fn peer_network_profile_route_is_mounted_under_peer_id_4884() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let state = tdh::build_state(pool.clone(), "/tmp/peers-network-profile-4884");
        let (admin_id, _) = tdh::create_user(&pool).await;
        sqlx::query("UPDATE users SET is_admin = TRUE WHERE id = $1")
            .bind(admin_id)
            .execute(&pool)
            .await
            .expect("promote test user to admin");
        let peer_id = tdh::register_test_peer(&pool, "network-profile-4884", "route").await;
        let bearer = tdh::bearer_for(&state, admin_id).await;
        let app = super::create_router(state);
        let put_profile = |uri: String, body: &'static str| {
            Request::builder()
                .method(Method::PUT)
                .uri(uri)
                .header("authorization", bearer.as_str())
                .header("content-type", "application/json")
                .body(Body::from(body))
                .unwrap()
        };

        let (status, body) = tdh::send(
            app.clone(),
            put_profile(
                format!("/api/v1/peers/{peer_id}/network-profile"),
                r#"{"max_bandwidth_bps":123456}"#,
            ),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::OK,
            "PUT /peers/:id/network-profile must reach the handler: {}",
            String::from_utf8_lossy(&body)
        );
        let stored: Option<i64> =
            sqlx::query_scalar("SELECT max_bandwidth_bps FROM peer_instances WHERE id = $1")
                .bind(peer_id)
                .fetch_one(&pool)
                .await
                .expect("read stored network profile");
        assert_eq!(stored, Some(123456));

        // The old, miswired path must never reach the handler again. It is a
        // method mismatch on `GET/DELETE /peers/:id` (or no route at all), but
        // crucially not the old 500 with axum's PathRejection text.
        let (status, body) = tdh::send(
            app.clone(),
            put_profile(
                "/api/v1/peers/network-profile".to_string(),
                r#"{"max_bandwidth_bps":1}"#,
            ),
        )
        .await;
        assert!(
            status == StatusCode::METHOD_NOT_ALLOWED || status == StatusCode::NOT_FOUND,
            "the pre-#4884 miswired path must not route to the handler; got {status}: {}",
            String::from_utf8_lossy(&body)
        );
        assert!(
            !String::from_utf8_lossy(&body).contains("Wrong number of path arguments"),
            "an extractor error must not leak through the production router"
        );

        // A syntactically invalid id is a normal 400, not a raw PathRejection.
        let (status, body) = tdh::send(
            app.clone(),
            put_profile(
                "/api/v1/peers/not-a-uuid/network-profile".to_string(),
                r#"{"max_bandwidth_bps":1}"#,
            ),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let error: serde_json::Value = serde_json::from_slice(&body).expect("error body is JSON");
        assert_eq!(error["code"], "VALIDATION_ERROR");
        assert_eq!(error["message"], "Invalid peer id");

        // The documented endpoint still reports an unknown peer as 404
        // instead of accepting a no-op UPDATE.
        let (status, _) = tdh::send(
            app,
            put_profile(
                format!("/api/v1/peers/{}/network-profile", uuid::Uuid::new_v4()),
                r#"{"max_bandwidth_bps":1}"#,
            ),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        let _ = sqlx::query("DELETE FROM peer_instances WHERE id = $1")
            .bind(peer_id)
            .execute(&pool)
            .await;
        tdh::cleanup_user(&pool, admin_id).await;
    }

    #[test]
    fn logout_route_runs_through_optional_auth_middleware() {
        // GHSA-965p-gcgh-67vf: mounted on the public router with only the
        // rate limiter, /auth/logout never saw an `AuthExtension`, so the
        // handler's refresh-token-family revocation + `AuditAction::Logout`
        // branch was dead code and refresh tokens survived logout. The logout
        // nest must layer `optional_auth_middleware` (while staying public)
        // and keep its rate limiter. A runtime test would need full app state
        // + a DB fixture, so pin the routing decision in source (mirrors
        // `plugin_install_and_lifecycle_require_admin`).
        let logout_nest = ROUTES_RS_SRC
            .split("handlers::auth::logout_router()")
            .nth(1)
            .expect("logout_router() must be nested under /auth");
        let nest_body = logout_nest
            .split(".nest(")
            .next()
            .expect("logout nest must be followed by other route registrations");
        assert!(
            nest_body.contains("optional_auth_middleware"),
            "/auth/logout must run through optional_auth_middleware so the \
             revocation branch executes (regression of GHSA-965p-gcgh-67vf)"
        );
        assert!(
            nest_body.contains("rate_limit_middleware"),
            "/auth/logout must keep the plain IP-keyed rate limiter"
        );
    }

    #[test]
    fn download_router_carries_its_own_auth_layer_not_optional_auth() {
        // #4654: `GET /repositories/{key}/download/{path}` must be mounted
        // under `repository_download_auth_middleware` (token-as-Basic-password
        // accepted, anonymous callers challenged with 401) and must NOT sit
        // under the `/repositories` nest's `optional_auth_middleware`, which
        // would refuse the Basic token (#2809) before the download layer ran.
        // The per-IP presign-mint limiter (#1053) has to move with it. A
        // runtime test needs full app state; pin the routing decision in
        // source like `logout_route_runs_through_optional_auth_middleware`.
        // Only the production half of the file: this test's own text names
        // the function too.
        let production_src = ROUTES_RS_SRC
            .split("#[cfg(test)]")
            .next()
            .expect("routes.rs has a test module");
        assert_eq!(
            production_src
                .matches("handlers::repositories::download_router()")
                .count(),
            1,
            "download_router() must be mounted exactly once"
        );
        let after = production_src
            .split("handlers::repositories::download_router()")
            .nth(1)
            .expect("download_router() must be mounted");
        // Code only: the comments around the mount (and on the nest that
        // follows it) name both middlewares when explaining the split.
        let mount: String = after
            .split(".nest(")
            .next()
            .expect("download mount must be followed by other route registrations")
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            mount.contains("repository_download_auth_middleware"),
            "the download route must be layered with repository_download_auth_middleware (#4654)"
        );
        assert!(
            !mount.contains("optional_auth_middleware"),
            "the download route must not be layered with optional_auth_middleware (#4654)"
        );
        assert!(
            mount.contains("rate_limit_by_ip_middleware"),
            "the download route must keep its per-IP presign-mint limiter (#1053)"
        );
    }

    #[test]
    fn sbom_trailing_slash_is_handled() {
        // Regression for #1784: axum 0.7's `.nest("/sbom", ...)` resolves the
        // no-slash form `/sbom` (against the inner `/` route) but 404's the
        // trailing-slash form `/sbom/` with an empty body. The fix registers an
        // explicit redirect route for the trailing-slash form. A runtime test
        // would need full app state + a DB; pin the routing decision in source.
        assert!(
            ROUTES_RS_SRC.contains(".nest(\n            \"/sbom\","),
            "sbom nest registration missing; the trailing-slash redirect test \
             below would otherwise be vacuously true"
        );
        assert!(
            ROUTES_RS_SRC.contains(".route(\n            \"/sbom/\","),
            "/sbom/ trailing-slash redirect missing; GET /api/v1/sbom/ will \
             404 with an empty body instead of reaching the list handler \
             (regression of #1784)"
        );
        assert!(
            ROUTES_RS_SRC.contains("Redirect::permanent(\"/api/v1/sbom\")"),
            "/sbom/ route must redirect to the canonical /api/v1/sbom path"
        );
    }

    #[test]
    fn plugin_install_and_lifecycle_require_admin() {
        // Installing a plugin loads arbitrary WASM, and enabling/disabling or
        // uninstalling one changes the running plugin set. These routes must be
        // mounted via `plugins::admin_router` under `admin_middleware`, not the
        // plain `auth_middleware` (which any authenticated user passes). A
        // regression here re-opens the supply-chain path where a non-admin can
        // drive the WASM plugin installer.
        let admin_nest = ROUTES_RS_SRC
            .split("handlers::plugins::admin_router()")
            .nth(1)
            .expect("plugins::admin_router() must be nested under /plugins");
        // The nest immediately following admin_router() must wire admin_middleware.
        let next_middleware = admin_nest
            .split("from_fn_with_state")
            .nth(1)
            .expect("admin_router() nest must attach a middleware layer");
        assert!(
            next_middleware.contains("admin_middleware"),
            "plugin install + lifecycle routes must be gated by admin_middleware"
        );
    }

    #[tokio::test]
    async fn disabled_plugins_have_no_runtime_state_or_routes() {
        let state = plugin_test_state(false);
        assert!(state.plugin_registry.is_none());
        assert!(state.wasm_plugin_service.is_none());

        let app = plugin_test_router(false);
        for (method, uri) in [
            (Method::GET, "/plugins"),
            (Method::POST, "/plugins/install/zip"),
            (Method::GET, "/formats"),
            (Method::POST, "/formats/example/enable"),
            (Method::GET, "/ext/example/repository/index"),
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method.clone())
                        .uri(uri)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::NOT_FOUND, "{method} {uri}");
        }
    }

    #[tokio::test]
    async fn enabled_plugins_retain_management_routes() {
        let response = plugin_test_router(true)
            .oneshot(
                Request::builder()
                    .uri("/plugins")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[test]
    fn plugin_routes_are_conditionally_mounted() {
        assert!(
            ROUTES_RS_SRC
                .contains("let plugin_routes = if state.config.plugins_enabled"),
            "plugin management and format-handler routes must be controlled by the process-level gate"
        );
        assert!(ROUTES_RS_SRC.contains(".merge(plugin_routes)"));
        assert!(
            ROUTES_RS_SRC.contains("let wasm_proxy_routes = if state.config.plugins_enabled"),
            "the WASM protocol proxy must be controlled by the same process-level gate"
        );
        assert!(ROUTES_RS_SRC.contains(".merge(wasm_proxy_routes)"));
    }

    #[test]
    fn dependency_track_nest_requires_admin() {
        // #2321 G1: every `dependency_track` handler binds `_auth` and performs
        // NO per-handler authorization, so under `auth_middleware` any
        // authenticated user could list projects/findings and PUT vulnerability
        // analyses on the external Dependency-Track instance. The nest must be
        // gated by `admin_middleware`. A runtime test would need full app state
        // + a DB fixture, so pin the routing decision in source (mirrors
        // `plugin_install_and_lifecycle_require_admin`).
        let dt_nest = ROUTES_RS_SRC
            .split("handlers::dependency_track::router()")
            .nth(1)
            .expect("dependency_track::router() must be nested under /dependency-track");
        let next_middleware = dt_nest
            .split("from_fn_with_state")
            .nth(1)
            .expect("dependency_track nest must attach a middleware layer");
        assert!(
            next_middleware.contains("admin_middleware"),
            "dependency-track proxy routes must be gated by admin_middleware, \
             not auth_middleware (regression of #2321 G1)"
        );
        // Guard against the assertion going vacuously true if the nest is
        // dropped: the prefix must still be registered.
        assert!(
            ROUTES_RS_SRC.contains("\"/dependency-track\","),
            "/dependency-track nest registration missing"
        );
    }

    #[test]
    fn bundles_nest_requires_admin() {
        // #2464: bundle export reads whole repositories and import writes
        // into them; both are operator workflows gated like `/migrations`.
        let nest = ROUTES_RS_SRC
            .split("handlers::bundles::router()")
            .nth(1)
            .expect("bundles::router() must be nested under /bundles");
        let next_middleware = nest
            .split("from_fn_with_state")
            .nth(1)
            .expect("bundles nest must attach a middleware layer");
        assert!(
            next_middleware.contains("admin_middleware"),
            "bundle routes must be gated by admin_middleware, not auth_middleware"
        );
        assert!(
            ROUTES_RS_SRC.contains("\"/bundles\","),
            "/bundles nest registration missing"
        );
    }

    #[test]
    fn migration_nest_requires_admin() {
        // #2603 G2: the `/migrations` handlers gated only on per-user ownership
        // of the source connection, never on admin and never on target-repo
        // write authz. A migration is an instance-provisioning operator workflow
        // (imports repos/users/groups/permissions and bulk-writes named target
        // repositories, some of which it creates), so the whole nest must be
        // gated by `admin_middleware`, not `auth_middleware` — otherwise any
        // authenticated non-admin could point a job at arbitrary repositories and
        // populate/poison them. A runtime test would need full app state + a DB
        // fixture, so pin the routing decision in source (mirrors
        // `dependency_track_nest_requires_admin` / `plugin_install_and_lifecycle_require_admin`).
        let mig_nest = ROUTES_RS_SRC
            .split("handlers::migration::router()")
            .nth(1)
            .expect("migration::router() must be nested under /migrations");
        let next_middleware = mig_nest
            .split("from_fn_with_state")
            .nth(1)
            .expect("migration nest must attach a middleware layer");
        assert!(
            next_middleware.contains("admin_middleware"),
            "migration source/job routes must be gated by admin_middleware, \
             not auth_middleware (regression of #2603 G2)"
        );
        // Guard against the assertion going vacuously true if the nest is
        // dropped: the prefix must still be registered.
        assert!(
            ROUTES_RS_SRC.contains("\"/migrations\","),
            "/migrations nest registration missing"
        );
    }

    // -----------------------------------------------------------------
    // #3263: the global request timeout must not bound artifact byte
    // transfers. `tower`'s timeout clock covers the time the client spends
    // streaming the body, so applying it to upload/download routes turns the
    // duration cap into an effective size cap: uploads that take longer than
    // GLOBAL_REQUEST_TIMEOUT_SECS (120 s default) are aborted mid-body and the
    // client sees a connection reset instead of a status. Reproduced on 1.7.x
    // by uploading at a rate that pushes the body past 120 s — 503 at exactly
    // the timeout, with and without a Caddy reverse proxy in front.
    // -----------------------------------------------------------------

    /// The exact route from the #3263 report.
    #[test]
    fn generic_artifact_upload_is_a_byte_transfer() {
        assert!(is_byte_transfer_path(
            "/api/v1/repositories/generic-local/artifacts/test/big-file.zip"
        ));
    }

    #[test]
    fn every_artifact_byte_route_is_exempt() {
        let exempt = [
            // Repo-scoped artifact bytes: collection form (multipart upload /
            // listing), nested paths of any depth, and the download sibling.
            "/api/v1/repositories/generic-local/artifacts",
            "/api/v1/repositories/generic-local/artifacts/a/b/c/d.bin",
            "/api/v1/repositories/generic-local/download/a/b/c.bin",
            // Resumable chunked upload-session API.
            "/api/v1/uploads",
            "/api/v1/uploads/0191d0f0-0000-7000-8000-000000000000",
            "/api/v1/uploads/0191d0f0-0000-7000-8000-000000000000/complete",
            // OCI blob / manifest transfer (docker push / pull).
            "/v2/library/nginx/blobs/sha256:abc",
            "/v2/library/nginx/blobs/uploads/0191d0f0",
            "/v2/library/nginx/manifests/latest",
            // Native protocols whose routers already declare multi-GB bodies.
            "/incus/images-local/1.0/images/abc",
            "/lxc/images-local/1.0/images/abc",
            "/lfs/repo/objects/abc",
        ];
        for path in exempt {
            assert!(
                is_byte_transfer_path(path),
                "{path} must be exempt from the global request timeout"
            );
        }
    }

    #[test]
    fn only_native_maven_puts_are_byte_transfers_7438() {
        let jar = "/maven/releases/org/example/lib/1.0/lib-1.0.jar";
        for path in [
            jar,
            "/maven/releases//lib.jar",
            "/maven/releases//org/example/lib/1.0/lib-1.0.jar",
        ] {
            assert!(
                super::is_byte_transfer_request(&Method::PUT, path),
                "{path}"
            );
        }
        for method in [Method::GET, Method::HEAD, Method::POST, Method::DELETE] {
            assert!(!super::is_byte_transfer_request(&method, jar), "{method}");
        }
        for path in [
            "/maven/releases",
            "/maven/releases/",
            "/maven//lib.jar",
            "/maven/releases//",
            "/maven/releases/org/example/",
            "/maven-other/releases/lib.jar",
            "/api/v1/maven/releases/lib.jar",
        ] {
            assert!(
                !super::is_byte_transfer_request(&Method::PUT, path),
                "{path}"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn maven_puts_use_the_progress_deadline_7438() {
        use axum::body::Bytes;
        use axum::routing::put;
        use futures::{stream, StreamExt};
        use std::time::Duration;

        let router = Router::new().nest(
            "/maven",
            Router::new().route(
                "/:repo/*path",
                put(|body: Bytes| async move {
                    assert_eq!(body.as_ref(), b"abc");
                    StatusCode::CREATED
                }),
            ),
        );
        let policy = super::ProgressPolicy {
            window: Duration::from_secs(2),
            min_progress_bytes: 1,
        };
        let app = super::apply_global_backstop(
            super::apply_upload_progress_deadline(router, Some(policy)),
            0,
            1,
        );
        let upload = |body| {
            Request::put("/maven/releases/org/example/lib/1.0/lib-1.0.jar")
                .body(body)
                .unwrap()
        };

        // Each chunk arrives within the progress window, but the body takes
        // three seconds to finish under a one-second global timeout.
        let paced = stream::iter(b"abc").then(|&byte| async move {
            tokio::time::sleep(Duration::from_secs(1)).await;
            Ok::<_, std::io::Error>(Bytes::from(vec![byte]))
        });
        let response = app
            .clone()
            .oneshot(upload(Body::from_stream(paced)))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);

        let stalled = stream::pending::<Result<Bytes, std::io::Error>>();
        let response = app
            .oneshot(upload(Body::from_stream(stalled)))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::REQUEST_TIMEOUT);
    }

    #[tokio::test]
    async fn maven_puts_share_the_per_principal_upload_limit_7438() {
        use axum::body::Bytes;
        use axum::http::header::RETRY_AFTER;
        use axum::middleware::from_fn_with_state;
        use axum::routing::put;

        let maven = Router::new()
            .route(
                "/:repo/*path",
                put(|_: Bytes| async { StatusCode::CREATED }),
            )
            .layer(from_fn_with_state(
                UploadAdmission::new(1),
                super::per_principal_upload_admission,
            ));
        let app = Router::new().nest("/maven", maven);
        let upload = |body| {
            Request::put("/maven/releases/org/example/lib/1.0/lib-1.0.jar")
                .body(body)
                .unwrap()
        };

        // Both requests share the anonymous principal. Poll the first until
        // the handler is waiting for its body, keeping the only slot in use.
        let pending = futures::stream::pending::<Result<Bytes, std::io::Error>>();
        let mut first = Box::pin(app.clone().oneshot(upload(Body::from_stream(pending))));
        assert!(futures::poll!(&mut first).is_pending());

        let second = app
            .clone()
            .oneshot(upload(Body::from("second")))
            .await
            .unwrap();
        assert_eq!(second.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(second.headers().contains_key(RETRY_AFTER));

        drop(first);
        let retry = app.oneshot(upload(Body::from("retry"))).await.unwrap();
        assert_eq!(retry.status(), StatusCode::CREATED);
    }

    #[test]
    fn conda_package_puts_are_byte_transfers() {
        use axum::http::Method;

        for path in [
            "/conda/local/linux-64/package.conda",
            "/conda/t/linux-64/package.conda",
            "/conda/t/example/local/noarch/package.tar.bz2",
            "/t/example/conda/local/linux-64/package.conda",
        ] {
            assert!(
                super::is_byte_transfer_request(&Method::PUT, path),
                "{path}"
            );
            assert!(
                !super::is_byte_transfer_request(&Method::GET, path),
                "{path}"
            );
            assert!(
                !super::is_byte_transfer_request(&Method::DELETE, path),
                "{path}"
            );
        }
        for path in [
            "/conda/local/linux-64/repodata.json",
            "/conda/local/linux-64/package.conda/attestation",
            "/conda/local/linux-64/package.conda/extra",
            "/api/v1/conda/local/linux-64/package.conda",
        ] {
            assert!(
                !super::is_byte_transfer_request(&Method::PUT, path),
                "{path}"
            );
        }
    }

    #[test]
    fn conda_package_posts_are_byte_transfers() {
        use axum::http::Method;

        for path in [
            "/conda/local/upload",
            "/conda/t/upload",
            "/conda/t/example/local/upload",
            "/t/example/conda/local/upload",
        ] {
            assert!(
                super::is_byte_transfer_request(&Method::POST, path),
                "{path}"
            );
            assert!(
                !super::is_byte_transfer_request(&Method::GET, path),
                "{path}"
            );
            assert!(
                !super::is_byte_transfer_request(&Method::PUT, path),
                "{path}"
            );
        }
        for path in [
            "/conda/local/warm",
            "/conda/local/notices.json",
            "/conda/local/upload/extra",
            "/conda/local/noarch/upload",
            "/conda//upload",
            "/conda/t//local/upload",
            "/t/example/other/local/upload",
            "/api/v1/conda/local/upload",
        ] {
            assert!(
                !super::is_byte_transfer_request(&Method::POST, path),
                "{path}"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn conda_uploads_bypass_the_global_request_timeout() {
        use axum::http::{Method, StatusCode};
        use axum::routing::{post, put};
        use tower::ServiceExt;

        async fn delayed_response() -> StatusCode {
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            StatusCode::OK
        }

        let rattler = axum::Router::new()
            .route(
                "/:token/conda/:repo/:subdir/:file",
                put(delayed_response).get(delayed_response),
            )
            .route("/:token/conda/:repo/upload", post(delayed_response));
        let router = axum::Router::new()
            .route(
                "/conda/:repo/:subdir/:file",
                put(delayed_response).get(delayed_response),
            )
            .route("/conda/:repo/upload", post(delayed_response))
            .nest("/t", rattler);
        let app = super::apply_global_backstop(router, 0, 1);
        for (method, path, expected) in [
            (
                Method::PUT,
                "/conda/local/linux-64/package.conda",
                StatusCode::OK,
            ),
            (Method::POST, "/conda/local/upload", StatusCode::OK),
            (
                Method::GET,
                "/conda/local/linux-64/repodata.json",
                StatusCode::SERVICE_UNAVAILABLE,
            ),
            (
                Method::PUT,
                "/t/example/conda/local/noarch/package.tar.bz2",
                StatusCode::OK,
            ),
            (
                Method::POST,
                "/t/example/conda/local/upload",
                StatusCode::OK,
            ),
            (
                Method::GET,
                "/t/example/conda/local/noarch/package.tar.bz2",
                StatusCode::SERVICE_UNAVAILABLE,
            ),
        ] {
            let req = axum::http::Request::builder()
                .method(method.clone())
                .uri(path)
                .body(axum::body::Body::empty())
                .unwrap();
            let response = app.clone().oneshot(req).await.unwrap();
            assert_eq!(response.status(), expected, "{method} {path}");
        }
    }

    /// The exemption is a scalpel, not a switch: everything that is *not* an
    /// artifact byte transfer keeps the defense-in-depth timeout, so a handler
    /// running unbounded server-side work (bcrypt, decompression, a wedged
    /// upstream call) is still aborted at the configured deadline.
    #[test]
    fn non_byte_transfer_routes_keep_the_timeout() {
        for path in [
            "/api/v1/auth/login",
            "/api/v1/repositories",
            "/api/v1/repositories/generic-local",
            // Sibling repo sub-resources that are plain JSON, not bytes.
            "/api/v1/repositories/generic-local/storage",
            "/api/v1/repositories/generic-local/members",
            "/api/v1/repositories/generic-local/routing-rules",
            "/api/v1/users",
            "/api/v1/search",
            // `/v2/` itself (the auth challenge) is metadata, not a transfer.
            "/v2/",
            "/v2/_catalog",
            "/health",
            // Prefix look-alikes must not match by accident.
            "/api/v1/uploadsomething",
            "/incus-something/x",
            "/lfsx/objects/abc",
        ] {
            assert!(
                !is_byte_transfer_path(path),
                "{path} must stay under the global request timeout"
            );
        }
    }

    #[test]
    fn oci_replication_puts_use_upload_progress_limits_7034() {
        use axum::http::Method;
        let prefix = "/api/v1/repositories/local/oci";
        for path in [
            format!("{prefix}/blobs/sha256%3Aabc"),
            format!("{prefix}/manifests/sha256:abc"),
        ] {
            assert!(super::is_byte_transfer_request(&Method::PUT, &path));
            assert!(!super::is_byte_transfer_request(&Method::GET, &path));
            assert!(!super::is_byte_transfer_request(&Method::POST, &path));
        }
        for path in [
            format!("{prefix}/blobs/"),
            format!("{prefix}/manifests/sha256:abc/extra"),
            format!("{prefix}/tags/latest"),
        ] {
            assert!(!super::is_byte_transfer_request(&Method::PUT, &path));
        }
    }

    /// GHSA-9f9r-c4w8-rjv9: health and readiness must answer while every
    /// global request permit is held. Slow uploads used to be able to hold all
    /// of them, after which the load-shed layer refused `/health` and
    /// `/ready` with 503 too and an orchestrator restarted a healthy replica.
    /// Other routes are still shed while the pool is full.
    #[tokio::test]
    async fn health_and_readiness_answer_while_the_global_pool_is_full() {
        use axum::http::StatusCode;
        use axum::routing::get;
        use tower::ServiceExt;

        let release = std::sync::Arc::new(tokio::sync::Notify::new());
        let entered = std::sync::Arc::new(tokio::sync::Notify::new());
        let (hold, held) = (release.clone(), entered.clone());
        let router = axum::Router::new()
            .route("/health", get(|| async { "ok" }))
            .route("/healthz", get(|| async { "ok" }))
            .route("/ready", get(|| async { "ok" }))
            .route("/readyz", get(|| async { "ok" }))
            .route("/livez", get(|| async { "ok" }))
            .route("/other", get(|| async { "other" }))
            .route(
                "/slow",
                get(move || {
                    let (hold, held) = (hold.clone(), held.clone());
                    async move {
                        held.notify_one();
                        hold.notified().await;
                        "slow"
                    }
                }),
            );
        let app = super::apply_global_backstop(router, 1, 120);
        let get_req = |p: &str| {
            axum::http::Request::builder()
                .uri(p)
                .body(axum::body::Body::empty())
                .unwrap()
        };

        // Hold the only permit.
        let holder = tokio::spawn(app.clone().oneshot(get_req("/slow")));
        entered.notified().await;

        for probe in ["/health", "/healthz", "/ready", "/readyz", "/livez"] {
            let resp = app.clone().oneshot(get_req(probe)).await.unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::OK,
                "{probe} while the pool is full"
            );
        }
        let shed = app.clone().oneshot(get_req("/other")).await.unwrap();
        assert_eq!(
            shed.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "other routes are still shed while the pool is full"
        );
        // #4647: the shed is a status a retrying client can act on, not a
        // dropped connection.
        assert!(
            shed.headers().contains_key(axum::http::header::RETRY_AFTER),
            "a shed request carries Retry-After"
        );

        release.notify_one();
        let held = holder.await.unwrap().unwrap();
        assert_eq!(held.status(), StatusCode::OK);
        let after = app.oneshot(get_req("/other")).await.unwrap();
        assert_eq!(after.status(), StatusCode::OK, "the permit is released");
    }

    /// #4182: every 503 the backstop answers itself is counted by reason, so
    /// a fleet shed by `GLOBAL_MAX_CONCURRENCY` (or cut by the request
    /// timeout) shows up in metrics instead of as an unexplained 5xx rate.
    #[tokio::test]
    async fn backstop_sheds_are_counted_by_reason() {
        use axum::http::StatusCode;
        use axum::routing::get;
        use metrics_util::debugging::{DebugValue, DebuggingRecorder};
        use tower::ServiceExt;

        let recorder = DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();
        let _guard = metrics::set_default_local_recorder(&recorder);

        let release = std::sync::Arc::new(tokio::sync::Notify::new());
        let entered = std::sync::Arc::new(tokio::sync::Notify::new());
        let (hold, held) = (release.clone(), entered.clone());
        let router = axum::Router::new()
            .route("/other", get(|| async { "other" }))
            .route(
                "/slow",
                get(move || {
                    let (hold, held) = (hold.clone(), held.clone());
                    async move {
                        held.notify_one();
                        hold.notified().await;
                        "slow"
                    }
                }),
            )
            .route(
                "/stuck",
                get(|| async {
                    tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                    "late"
                }),
            );
        let get_req = |p: &str| {
            axum::http::Request::builder()
                .uri(p)
                .body(axum::body::Body::empty())
                .unwrap()
        };

        // One permit, held: the next two requests are shed.
        let app = super::apply_global_backstop(router.clone(), 1, 120);
        let holder = tokio::spawn(app.clone().oneshot(get_req("/slow")));
        entered.notified().await;
        for _ in 0..2 {
            let shed = app.clone().oneshot(get_req("/other")).await.unwrap();
            assert_eq!(shed.status(), StatusCode::SERVICE_UNAVAILABLE);
        }
        release.notify_one();
        assert_eq!(holder.await.unwrap().unwrap().status(), StatusCode::OK);

        // A one-second request timeout cuts the five-second handler.
        let timed = super::apply_global_backstop(router, 0, 1);
        let cut = timed.oneshot(get_req("/stuck")).await.unwrap();
        assert_eq!(cut.status(), StatusCode::SERVICE_UNAVAILABLE);

        // A snapshot drains every counter, so take exactly one.
        let snapshot = snapshotter.snapshot().into_vec();
        let counted = |reason: &str| {
            snapshot
                .iter()
                .find(|(key, ..)| {
                    key.key().name() == super::BACKSTOP_SHED_METRIC
                        && key
                            .key()
                            .labels()
                            .any(|l| l.key() == "reason" && l.value() == reason)
                })
                .map(|(.., value)| match value {
                    DebugValue::Counter(n) => *n,
                    other => panic!("expected a counter, got {other:?}"),
                })
                .unwrap_or(0)
        };
        assert_eq!(counted("global_concurrency"), 2);
        assert_eq!(counted("request_timeout"), 1);
    }

    /// GHSA-9f9r-c4w8-rjv9 end to end, through the production router and a
    /// real database: a repository writer opens Git LFS uploads that send one
    /// byte and then nothing, the advisory's attack.
    ///
    /// * the writer's uploads beyond its per-principal cap get 429 at once;
    /// * `/health` and `/ready` keep answering 200 while they are held;
    /// * each stalled upload ends with 408 once its progress window passes,
    ///   instead of holding its global permit for as long as the socket stays
    ///   open;
    /// * a normal upload by the same writer then succeeds, streamed through
    ///   the scratch disk, and the object is stored with the right digest.
    #[tokio::test]
    async fn stalled_lfs_uploads_are_bounded_and_health_stays_up() {
        use crate::api::handlers::test_db_helpers as tdh;
        use axum::body::Body;
        use axum::http::StatusCode;
        use futures::StreamExt;
        use sha2::{Digest, Sha256};
        use tower::ServiceExt;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_id, repo_key, dir) = tdh::create_repo(&pool, "local", "gitlfs").await;
        let (user_id, _name) = tdh::create_user(&pool).await;
        tdh::grant_repo_access(&pool, repo_id, user_id).await;
        // The progress window starts when the handler first reads the body
        // (`ProgressDeadlineBody`), so it only has to outlast the third
        // request below, not the time the held uploads take to authenticate.
        const WINDOW_SECS: u64 = 4;
        let state = tdh::build_state_with(pool.clone(), dir.to_string_lossy().as_ref(), |c| {
            c.upload_progress_window_secs = WINDOW_SECS;
            c.upload_min_progress_bytes = 1024;
            c.upload_max_in_flight_per_principal = 2;
            c.global_max_concurrency = 8;
        });
        let bearer = tdh::bearer_for(&state, user_id).await;
        let app = super::create_router(state);
        let put = |oid: String, body: Body| {
            axum::http::Request::builder()
                .method("PUT")
                .uri(format!("/lfs/{repo_key}/objects/{oid}"))
                .header("authorization", bearer.as_str())
                .header("content-type", "application/octet-stream")
                .body(body)
                .unwrap()
        };
        // A body that sends one byte and then nothing. Its first poll means
        // the handler is reading it, i.e. the upload has passed the
        // per-principal admission and holds a slot; it reports that on
        // `entered`.
        let (entered_tx, mut entered_rx) = tokio::sync::mpsc::unbounded_channel::<()>();
        let stalled_body = || {
            let entered = entered_tx.clone();
            Body::from_stream(
                futures::stream::once(async move {
                    let _ = entered.send(());
                    Ok::<_, std::io::Error>(bytes::Bytes::from_static(b"x"))
                })
                .chain(futures::stream::pending()),
            )
        };
        let oid = |n: u8| format!("{n:064x}");
        let started = tokio::time::Instant::now();

        // Two stalled uploads take the writer's two slots.
        let held: Vec<_> = (1..=2)
            .map(|n| tokio::spawn(app.clone().oneshot(put(oid(n), stalled_body()))))
            .collect();

        // Wait until both hold their slots (they authenticate first, which
        // takes as long as the database does), then a third is refused at
        // once. Waiting on the uploads themselves rather than on the clock
        // keeps a slow runner from sending the third before the first two
        // are admitted (it used to poll for a fixed 1.5 s and then got 422
        // from the LFS handler instead of 429).
        for _ in 0..2 {
            tokio::time::timeout(std::time::Duration::from_secs(30), entered_rx.recv())
                .await
                .expect("both stalled uploads must reach the handler")
                .expect("the entered channel stays open");
        }
        let third = app
            .clone()
            .oneshot(put(oid(3), Body::from("y")))
            .await
            .unwrap()
            .status();
        let health = app
            .clone()
            .oneshot(tdh::get("/health".into()))
            .await
            .unwrap();
        let ready = app
            .clone()
            .oneshot(tdh::get("/ready".into()))
            .await
            .unwrap();

        // The stalled uploads end on their own.
        let mut stalled = Vec::new();
        for h in held {
            let resp = tokio::time::timeout(std::time::Duration::from_secs(10), h)
                .await
                .expect("a stalled upload must not be held indefinitely")
                .unwrap()
                .unwrap();
            stalled.push(resp.status());
        }

        // A real upload by the same writer now succeeds.
        let content = vec![42u8; 300 * 1024];
        let real_oid = format!("{:x}", Sha256::digest(&content));
        let chunks: Vec<Result<bytes::Bytes, std::io::Error>> = content
            .chunks(64 * 1024)
            .map(|c| Ok(bytes::Bytes::copy_from_slice(c)))
            .collect();
        let real = app
            .clone()
            .oneshot(put(
                real_oid.clone(),
                Body::from_stream(futures::stream::iter(chunks)),
            ))
            .await
            .unwrap();
        let real_status = real.status();
        let stored: Option<(i64, String)> = sqlx::query_as(
            "SELECT size_bytes, checksum_sha256 FROM artifacts \
             WHERE repository_id = $1 AND path = $2 AND is_deleted = false",
        )
        .bind(repo_id)
        .bind(format!("lfs/objects/{}/{}", &real_oid[..2], real_oid))
        .fetch_optional(&pool)
        .await
        .expect("read the stored object");

        tdh::cleanup(&pool, repo_id, user_id).await;
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(
            third,
            StatusCode::TOO_MANY_REQUESTS,
            "upload beyond the cap"
        );
        assert_eq!(
            health.status(),
            StatusCode::OK,
            "/health while uploads are held"
        );
        assert_eq!(
            ready.status(),
            StatusCode::OK,
            "/ready while uploads are held"
        );
        assert_eq!(
            stalled,
            vec![StatusCode::REQUEST_TIMEOUT, StatusCode::REQUEST_TIMEOUT],
            "stalled uploads end with 408"
        );
        assert!(started.elapsed() >= std::time::Duration::from_secs(WINDOW_SECS));
        assert_eq!(real_status, StatusCode::OK, "a real upload still works");
        assert_eq!(stored, Some((300 * 1024, real_oid)));
    }

    /// Regression guard on the mechanism, not just the predicate: a
    /// `tower::timeout::TimeoutLayer` cannot be made conditional on the
    /// request, so re-introducing one over the whole router would silently
    /// restore the #3263 size cap.
    #[test]
    fn global_timeout_is_not_an_unconditional_tower_layer() {
        assert!(
            // Split so this needle does not match its own source line.
            !ROUTES_RS_SRC.contains(concat!("Timeout", "Layer::new")),
            "the router-wide timeout must stay conditional \
             (see is_byte_transfer_request / #3263); a blanket TimeoutLayer \
             re-imposes a wall-clock cap on artifact uploads and downloads"
        );
        assert!(
            ROUTES_RS_SRC.contains("conditional_request_timeout"),
            "conditional timeout middleware missing"
        );
    }

    /// The 503 emitted on a genuine timeout must stay byte-for-byte what the
    /// `HandleErrorLayer` mapping produced, so clients and dashboards keying
    /// off the message do not break.
    #[test]
    fn timeout_response_shape_is_unchanged() {
        let response = request_timed_out_response();
        assert_eq!(
            response.status(),
            axum::http::StatusCode::SERVICE_UNAVAILABLE
        );
        let legacy = handle_backstop_error_message("request timed out");
        assert_eq!(legacy, "Server overloaded, please retry: request timed out");
    }

    /// Mirror of `handle_backstop_error`'s formatting, exercised so the
    /// message the conditional timeout hard-codes cannot drift from the
    /// load-shed branch that still goes through `HandleErrorLayer`.
    fn handle_backstop_error_message(err: &str) -> String {
        format!("Server overloaded, please retry: {err}")
    }

    /// Drive the production router and report how the two Swagger surfaces
    /// answer an anonymous caller for a given `swagger_enabled` config.
    async fn swagger_route_responses(
        pool: sqlx::PgPool,
        swagger_enabled: bool,
    ) -> (
        (axum::http::StatusCode, bytes::Bytes),
        (axum::http::StatusCode, bytes::Bytes),
    ) {
        use crate::api::handlers::test_db_helpers as tdh;
        let state = tdh::build_state_with(pool, "/tmp/swagger-3489", |c| {
            c.swagger_enabled = swagger_enabled;
        });
        let app = super::create_router(state);
        let ui = tdh::send(app.clone(), tdh::get("/swagger-ui/".to_string())).await;
        let spec = tdh::send(app, tdh::get("/api/v1/openapi.json".to_string())).await;
        (ui, spec)
    }

    /// #2155 / #867 through the production router: with guest access off,
    /// the public banner list still answers anonymous callers (the login page
    /// shows it) while the admin banner and runtime-settings surfaces stay
    /// gated; and a runtime flip of the policy handle the router was built
    /// with is enforced on the next request, without rebuilding anything.
    #[tokio::test]
    async fn banners_public_and_guest_toggle_live_through_the_router() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::guest_access_policy::GuestAccessPolicy;
        use axum::http::StatusCode;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };

        let state = tdh::build_state_with(pool.clone(), "/tmp/banners-router-2155", |c| {
            c.guest_access_enabled = false;
            c.guest_access_env_pinned = true;
        });
        let app = super::create_router(state);
        let get = |p: &str| tdh::get(p.to_string());
        let (code, body) = tdh::send(app.clone(), get("/api/v1/banners")).await;
        assert_eq!(code, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert!(parsed["banners"].is_array());
        for gated in [
            "/api/v1/admin/banners",
            "/api/v1/admin/settings/system",
            "/api/v1/repositories",
        ] {
            let (code, _) = tdh::send(app.clone(), get(gated)).await;
            assert_eq!(code, StatusCode::UNAUTHORIZED, "{gated}");
        }

        // Runtime flip, no router rebuild. A private setting key keeps this
        // off the real row.
        let (admin, _) = tdh::create_user(&pool).await;
        let key = format!("test.guest_access.{}", uuid::Uuid::new_v4());
        let mut inner = (*tdh::build_state(pool.clone(), "/tmp/guest-toggle-867")).clone();
        let policy = std::sync::Arc::new(GuestAccessPolicy::new(
            Some(pool.clone()),
            key.clone(),
            None,
            true,
        ));
        inner.guest_access_policy = policy.clone();
        let app = super::create_router(std::sync::Arc::new(inner));
        let (open, _) = tdh::send(app.clone(), get("/api/v1/repositories")).await;
        let (_, cfg) = tdh::send(app.clone(), get("/api/v1/system/config")).await;
        let cfg: serde_json::Value = serde_json::from_slice(&cfg).unwrap();
        policy.store(false, admin).await.expect("flip off");
        let (closed, _) = tdh::send(app.clone(), get("/api/v1/repositories")).await;
        let (_, cfg_after) = tdh::send(app.clone(), get("/api/v1/system/config")).await;
        let cfg_after: serde_json::Value = serde_json::from_slice(&cfg_after).unwrap();

        sqlx::query("DELETE FROM system_settings WHERE key = $1")
            .bind(&key)
            .execute(&pool)
            .await
            .expect("cleanup setting");
        tdh::cleanup_user(&pool, admin).await;

        assert_eq!(open, StatusCode::OK);
        assert_eq!(cfg["guest_access_enabled"], true);
        assert_eq!(closed, StatusCode::UNAUTHORIZED);
        assert_eq!(
            cfg_after["guest_access_enabled"], false,
            "/system/config must report the runtime value"
        );
    }

    /// The two new admin surfaces (#2155 banner CRUD, #867 runtime settings)
    /// must be gated by the admin block, not merely by the guest guard: an
    /// authenticated NON-admin gets 403, and an anonymous caller with guests
    /// ON gets 401. Pins that `/admin/banners` did not land in the public
    /// `/banners` nest by mistake.
    #[tokio::test]
    async fn admin_banners_and_runtime_settings_refuse_non_admins() {
        use crate::api::handlers::test_db_helpers as tdh;
        use axum::body::Body;
        use axum::http::{Request, StatusCode};
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let state = tdh::build_state_with(pool.clone(), "/tmp/admin-gate-867-2155", |c| {
            c.guest_access_enabled = true;
            c.guest_access_env_pinned = true;
        });
        let (user_id, _) = tdh::create_user(&pool).await;
        let bearer = tdh::bearer_for(&state, user_id).await;
        let app = super::create_router(state);
        let req = |method: &str, uri: &str, body: serde_json::Value, auth: Option<&str>| {
            let mut b = Request::builder()
                .method(method)
                .uri(uri)
                .header("content-type", "application/json");
            if let Some(a) = auth {
                b = b.header("authorization", a);
            }
            b.body(Body::from(body.to_string())).unwrap()
        };
        let calls = [
            (
                "POST",
                "/api/v1/admin/banners",
                serde_json::json!({"title": "t", "message": "m"}),
            ),
            (
                "PATCH",
                "/api/v1/admin/settings/system",
                serde_json::json!({"guest_access_enabled": false}),
            ),
            (
                "GET",
                "/api/v1/admin/settings/system",
                serde_json::json!({}),
            ),
        ];
        let mut results = Vec::new();
        for (method, uri, body) in calls.iter() {
            let (as_user, _) =
                tdh::send(app.clone(), req(method, uri, body.clone(), Some(&bearer))).await;
            let (anon, _) = tdh::send(app.clone(), req(method, uri, body.clone(), None)).await;
            results.push((*method, *uri, as_user, anon));
        }
        tdh::cleanup_user(&pool, user_id).await;
        for (method, uri, as_user, anon) in results {
            assert_eq!(as_user, StatusCode::FORBIDDEN, "non-admin {method} {uri}");
            assert_eq!(anon, StatusCode::UNAUTHORIZED, "anonymous {method} {uri}");
        }
    }

    /// #3489: Swagger UI and the OpenAPI document must not be mounted unless
    /// the operator opted in. On `main` the gate was `ENVIRONMENT ==
    /// "development"` with a code default of `development`, so both surfaces
    /// answered anonymous callers on every deployment that had not set
    /// `ENVIRONMENT=production`.
    #[tokio::test]
    async fn swagger_routes_are_absent_by_default_3489() {
        let Some(pool) = crate::api::handlers::test_db_helpers::try_pool().await else {
            return;
        };
        let ((ui_status, _), (spec_status, spec_body)) = swagger_route_responses(pool, false).await;
        assert_eq!(
            ui_status,
            axum::http::StatusCode::NOT_FOUND,
            "/swagger-ui/ must not be served without ENABLE_SWAGGER=true"
        );
        // Unmatched paths under `/api/v1` are refused by that nest's auth
        // layer before routing, so the spec URL answers 401 rather than 404;
        // either way no document may come back.
        assert!(
            !spec_status.is_success(),
            "/api/v1/openapi.json must not be served without ENABLE_SWAGGER=true, got {spec_status}"
        );
        assert!(
            !String::from_utf8_lossy(&spec_body).contains("\"paths\""),
            "/api/v1/openapi.json returned an OpenAPI document to an anonymous caller"
        );
    }

    /// The positive half: `ENABLE_SWAGGER=true` still mounts both surfaces,
    /// so the opt-in is a real switch and the negative test above is not
    /// passing because the routes were removed outright.
    #[tokio::test]
    async fn swagger_routes_are_mounted_when_enabled_3489() {
        let Some(pool) = crate::api::handlers::test_db_helpers::try_pool().await else {
            return;
        };
        let ((ui_status, _), (spec_status, spec_body)) = swagger_route_responses(pool, true).await;
        assert!(
            ui_status.is_success(),
            "/swagger-ui/ must be served with ENABLE_SWAGGER=true, got {ui_status}"
        );
        assert!(
            spec_status.is_success(),
            "/api/v1/openapi.json must be served with ENABLE_SWAGGER=true, got {spec_status}"
        );
        assert!(
            String::from_utf8_lossy(&spec_body).contains("\"paths\""),
            "ENABLE_SWAGGER=true must serve the real OpenAPI document"
        );
    }

    /// #921: the webhook JWKS answers an anonymous caller even with guest
    /// access disabled (receivers hold no credentials), while the rest of
    /// `/api/v1/webhooks` stays gated.
    #[tokio::test]
    async fn webhook_jwks_is_public_with_guest_access_disabled_921() {
        let Some(pool) = crate::api::handlers::test_db_helpers::try_pool().await else {
            return;
        };
        use crate::api::handlers::test_db_helpers as tdh;
        // Env-pinned so the runtime `system_settings` row (#867) cannot turn
        // the guard back on underneath this test.
        let state = tdh::build_state_with(pool, "/tmp/jwks-921", |c| {
            c.guest_access_enabled = false;
            c.guest_access_env_pinned = true;
        });
        let app = super::create_router(state);
        let (status, body, headers) =
            tdh::send_with_headers(app.clone(), tdh::get("/api/v1/webhooks/jwks".to_string()))
                .await;
        assert_eq!(status, axum::http::StatusCode::OK);
        assert_eq!(
            headers
                .get(axum::http::header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("public, max-age=300")
        );
        let doc: serde_json::Value = serde_json::from_slice(&body).expect("JWKS is JSON");
        assert!(
            doc["keys"].is_array(),
            "JWKS must carry a keys array: {doc}"
        );
        let (list_status, _) = tdh::send(app, tdh::get("/api/v1/webhooks".to_string())).await;
        assert_eq!(list_status, axum::http::StatusCode::UNAUTHORIZED);
    }

    /// #5656: an unknown `/api/v1` path answers a plain `Not found`, not the
    /// format routes' `Repository not found`, for a signed-in caller and an
    /// anonymous one
    #[tokio::test]
    async fn unknown_api_v1_path_is_not_found_without_repository_5656() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let state = tdh::build_state(pool.clone(), "/tmp/api-not-found-5656");
        let (user_id, _) = tdh::create_user(&pool).await;
        let bearer = tdh::bearer_for(&state, user_id).await;
        let app = super::create_router(state);

        let mut signed_in = tdh::get("/api/v1/nonexistent".to_string());
        signed_in.headers_mut().insert(
            axum::http::header::AUTHORIZATION,
            bearer.parse().expect("header value"),
        );
        let anonymous = tdh::get("/api/v1/nonexistent".to_string());
        for (who, request) in [("signed in", signed_in), ("anonymous", anonymous)] {
            let (status, body) = tdh::send(app.clone(), request).await;
            let body = String::from_utf8_lossy(&body);
            assert_eq!(status, axum::http::StatusCode::NOT_FOUND, "{who}: {body}");
            assert!(!body.contains("Repository"), "{who}: {body}");
            assert!(body.contains("Not found"), "{who}: {body}");
        }

        sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(user_id)
            .execute(&pool)
            .await
            .expect("delete user");
    }

    // -----------------------------------------------------------------------
    // Request-body limits (GHSA-4qv6-f2v2-mx56). Every route that declares no
    // limit of its own gets the control-route default; the sign-in and token
    // routes under `/api/v1/auth` get 64 KiB (512 KiB for the SAML ACS).
    // -----------------------------------------------------------------------

    const BODY_CHUNK: usize = 64 * 1024;

    /// A streamed body of `total` bytes in 64 KiB chunks of spaces, with no
    /// Content-Length, so only a streaming limit can stop it. The returned
    /// counter says how many bytes the server polled.
    fn counting_body(total: usize) -> (Body, Arc<std::sync::atomic::AtomicUsize>) {
        use futures::StreamExt;
        let chunk = bytes::Bytes::from(vec![b' '; BODY_CHUNK]);
        let polled = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = polled.clone();
        let stream = futures::stream::iter(0..total / BODY_CHUNK).map(move |_| {
            counter.fetch_add(BODY_CHUNK, std::sync::atomic::Ordering::SeqCst);
            Ok::<_, std::io::Error>(chunk.clone())
        });
        (Body::from_stream(stream), polled)
    }

    /// Send `method uri` with a streamed body of `total` bytes and return the
    /// status (`None` if the request did not answer within 10 s) and the
    /// number of body bytes the server polled.
    async fn send_counted(
        app: &Router,
        method: Method,
        uri: &str,
        content_type: &str,
        authorization: Option<&str>,
        total: usize,
    ) -> (Option<StatusCode>, usize) {
        let (body, polled) = counting_body(total);
        let mut req = Request::builder()
            .method(method)
            .uri(uri)
            .header("content-type", content_type);
        if let Some(value) = authorization {
            req = req.header("authorization", value);
        }
        let req = req.body(body).expect("request");
        let answer =
            tokio::time::timeout(std::time::Duration::from_secs(10), app.clone().oneshot(req))
                .await;
        let status = answer.ok().map(|r| r.expect("infallible").status());
        (status, polled.load(std::sync::atomic::Ordering::SeqCst))
    }

    #[test]
    fn control_body_limit_defaults_and_parses() {
        use super::{control_body_limit_bytes, DEFAULT_CONTROL_BODY_LIMIT_BYTES};
        assert_eq!(DEFAULT_CONTROL_BODY_LIMIT_BYTES, 1024 * 1024);
        for unset in [None, Some(""), Some("0"), Some("-1"), Some("1MiB")] {
            assert_eq!(
                control_body_limit_bytes(unset),
                DEFAULT_CONTROL_BODY_LIMIT_BYTES,
                "{unset:?}"
            );
        }
        assert_eq!(control_body_limit_bytes(Some(" 4194304 ")), 4 * 1024 * 1024);
    }

    /// The sign-in and token-exchange routes, which answer anonymous
    /// callers, stop reading an oversized body at their limit and answer
    /// 413; so does an anonymous body on the `/api/v1/repositories` nest.
    /// `/v2/token` had its 8 KiB limit already and is the control.
    #[tokio::test]
    async fn unauthenticated_routes_refuse_oversized_bodies() {
        use super::{AUTH_BODY_LIMIT_BYTES, DEFAULT_CONTROL_BODY_LIMIT_BYTES};
        use crate::api::handlers::sso::SAML_ACS_BODY_LIMIT_BYTES;
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        const TOTAL: usize = 8 * 1024 * 1024;
        // Public repositories for the format routes below: anonymous reads
        // reach their handlers, anonymous writes are refused before them.
        let mut public = std::collections::HashMap::new();
        let mut repo_ids = Vec::new();
        for format in ["npm", "protobuf", "conan", "pypi", "docker", "mcp"] {
            let (repo_id, key, _) = tdh::create_repo(&pool, "local", format).await;
            sqlx::query("UPDATE repositories SET visibility = 'public' WHERE id = $1")
                .bind(repo_id)
                .execute(&pool)
                .await
                .expect("make repository public");
            public.insert(format, key);
            repo_ids.push(repo_id);
        }
        let state = tdh::build_state_with(pool.clone(), "/tmp/control-body-limit", |c| {
            c.guest_access_enabled = true;
            c.guest_access_env_pinned = true;
        });
        let app = super::create_router(state);

        let id = uuid::Uuid::new_v4();
        let json = "application/json";
        let form = "application/x-www-form-urlencoded";
        // (uri, content type, limit, whether the answer is 413). The login
        // limiter on /auth/login and the LDAP login reads at most 64 KiB to
        // key its bucket and hands the handler an empty body when the body
        // is larger, and /auth/logout takes an optional body, so those
        // three are held to the byte bound only.
        let cases: Vec<(String, &str, usize, bool)> = vec![
            ("/v2/token".into(), form, 8 * 1024, true),
            (
                "/api/v1/auth/login".into(),
                json,
                AUTH_BODY_LIMIT_BYTES,
                false,
            ),
            (
                "/api/v1/auth/logout".into(),
                json,
                AUTH_BODY_LIMIT_BYTES,
                false,
            ),
            (
                "/api/v1/auth/refresh".into(),
                json,
                AUTH_BODY_LIMIT_BYTES,
                true,
            ),
            (
                "/api/v1/auth/ci/token".into(),
                json,
                AUTH_BODY_LIMIT_BYTES,
                true,
            ),
            (
                "/api/v1/auth/sso/exchange".into(),
                json,
                AUTH_BODY_LIMIT_BYTES,
                true,
            ),
            (
                format!("/api/v1/auth/sso/ldap/{id}/login"),
                json,
                AUTH_BODY_LIMIT_BYTES,
                false,
            ),
            (
                format!("/api/v1/auth/sso/saml/{id}/acs"),
                form,
                SAML_ACS_BODY_LIMIT_BYTES,
                true,
            ),
            (
                "/api/v1/auth/totp/verify".into(),
                json,
                AUTH_BODY_LIMIT_BYTES,
                true,
            ),
            (
                "/api/v1/repositories".into(),
                json,
                DEFAULT_CONTROL_BODY_LIMIT_BYTES,
                true,
            ),
            // Format routes. npm audit and the BSR read RPCs are anonymous
            // reads of a public repository and read up to their own limits
            // (MAX_UPLOAD_SIZE, 4 MiB) before this fix.
            (
                format!("/npm/{}/-/npm/v1/security/advisories/bulk", public["npm"]),
                json,
                DEFAULT_CONTROL_BODY_LIMIT_BYTES,
                true,
            ),
            (
                format!("/npm/{}/-/npm/v1/security/audits/quick", public["npm"]),
                json,
                DEFAULT_CONTROL_BODY_LIMIT_BYTES,
                true,
            ),
            (
                format!(
                    "/proto/{}/buf.registry.module.v1.ModuleService/GetModules",
                    public["protobuf"]
                ),
                json,
                DEFAULT_CONTROL_BODY_LIMIT_BYTES,
                true,
            ),
            // Sign-in and publish endpoints of the formats: the visibility
            // middleware answers an anonymous write 401 before the body, so
            // these are held to the byte bound (and stay well under it).
            (
                format!("/conan/{}/v2/users/authenticate", public["conan"]),
                json,
                AUTH_BODY_LIMIT_BYTES,
                false,
            ),
            (
                format!("/npm/{}/-/user/org.couchdb.user:sweep", public["npm"]),
                json,
                AUTH_BODY_LIMIT_BYTES,
                false,
            ),
            (
                format!("/pypi/{}/", public["pypi"]),
                "multipart/form-data; boundary=sweep",
                AUTH_BODY_LIMIT_BYTES,
                false,
            ),
            (
                format!("/v2/{}/img/blobs/uploads/", public["docker"]),
                "application/octet-stream",
                AUTH_BODY_LIMIT_BYTES,
                false,
            ),
            (
                format!("/mcp/{}/v0.1/auth/github-oidc", public["mcp"]),
                json,
                crate::api::handlers::mcp_edges::AUTH_BODY_MAX,
                false,
            ),
        ];

        let mut failures = Vec::new();
        for (uri, ctype, limit, want_413) in &cases {
            // npm's legacy login (`adduser`) is a PUT; everything else a POST.
            let method = if uri.contains("/-/user/") {
                Method::PUT
            } else {
                Method::POST
            };
            let (status, read) = send_counted(&app, method.clone(), uri, ctype, None, TOTAL).await;
            eprintln!(
                "{method} {uri} with a {TOTAL}-byte streamed body -> {status:?}; read {read}"
            );
            if read > limit + BODY_CHUNK
                || (*want_413 && status != Some(StatusCode::PAYLOAD_TOO_LARGE))
            {
                failures.push(format!(
                    "{uri} -> {status:?} after reading {read} bytes (limit {limit})"
                ));
            }
        }
        for repo_id in repo_ids {
            let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
                .bind(repo_id)
                .execute(&pool)
                .await;
        }
        assert!(
            failures.is_empty(),
            "these routes read past their body limit or did not answer 413: {failures:#?}"
        );
    }

    /// Routes allowed to read more than the control-route default from the
    /// caller this test sends as, with the reason. Everything else under
    /// `/api/v1`, and every route a new change adds there, must stop at the
    /// default. `authenticated` is false for the anonymous pass.
    fn larger_body_allowed(authenticated: bool, path: &str) -> Option<&'static str> {
        if path == "/api/v1/uploads" || path.starts_with("/api/v1/uploads/") {
            return Some("chunked upload sessions: 256 MiB per chunk");
        }
        if path == "/api/v1/instances" || path.starts_with("/api/v1/instances/") {
            return Some("remote-instance proxy: REMOTE_PROXY_BODY_LIMIT_BYTES");
        }
        match path {
            // The artifact upload routes of this nest are not named: they
            // refuse this caller, who may not write, before reading.
            "/api/v1/repositories/:key/artifacts-missing" if authenticated => {
                Some("presence check: PRESENCE_BODY_LIMIT")
            }
            "/api/v1/repositories/:key/environments" if authenticated => {
                Some("lockfile upload: DEFAULT_MAX_LOCKFILE_BYTES")
            }
            "/api/v1/repositories/:key/cache/seed" | "/api/v1/repositories/:key/allowlist"
                if authenticated =>
            {
                Some("list of up to 10,000 entries: LIST_BODY_LIMIT_BYTES")
            }
            "/api/v1/builds/:id/artifacts" if authenticated => {
                Some("build artifact list: BUILD_ARTIFACTS_BODY_LIMIT_BYTES")
            }
            // Admin only: the user pass cannot reach these handlers, so they
            // are named for the record and the anonymous pass still checks
            // that the 401 comes before any body is read.
            "/api/v1/admin/config/import" if authenticated => {
                Some("config-as-code import: CONFIG_IMPORT_BODY_LIMIT_BYTES")
            }
            "/api/v1/migrations" if authenticated => {
                Some("migration job: CREATE_MIGRATION_BODY_LIMIT_BYTES")
            }
            "/api/v1/sbom/environment" => Some("lockfile upload: DEFAULT_MAX_LOCKFILE_BYTES"),
            "/api/v1/security/findings/external" => {
                Some("external findings: EXTERNAL_FINDINGS_BODY_LIMIT_BYTES")
            }
            _ => None,
        }
    }

    /// A request URI that reaches `path`: each `:param` a UUID (so typed path
    /// extractors accept it and the body is reached), each `*rest` two
    /// segments.
    fn probe_uri(path: &str) -> String {
        let id = uuid::Uuid::nil().to_string();
        path.split('/')
            .map(|seg| {
                if seg.starts_with(':') {
                    id.clone()
                } else if seg.starts_with('*') {
                    "a/b".to_string()
                } else {
                    seg.to_string()
                }
            })
            .collect::<Vec<_>>()
            .join("/")
    }

    /// Every `/api/v1` route in the built router (enumerated the way the
    /// route inventory does, so a new route is covered without editing this
    /// test) stops reading a body at the control-route default, both for an
    /// anonymous caller and for a signed-in non-admin user, unless
    /// [`larger_body_allowed`] names it. This also catches a handler that
    /// takes `Body` or `Request` directly, which `DefaultBodyLimit` does not
    /// bound.
    ///
    /// Not covered: routes whose middleware refuses the caller before the
    /// handler (admin-only nests for the user pass, the authenticated nests
    /// for the anonymous pass), and handlers whose path or query extractor
    /// refuses the probe URI first. Admin-only nests are left out on purpose:
    /// an admin sweep would run their state-changing handlers against the
    /// shared test database; they carry an explicit 1 MiB limit or the
    /// upload limit. The minimum-count check (144 of the requests answered
    /// 413 when this was written) keeps the sweep from passing vacuously.
    #[tokio::test]
    async fn every_api_route_stops_reading_at_the_control_body_limit() {
        use super::DEFAULT_CONTROL_BODY_LIMIT_BYTES as LIMIT;
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let state = tdh::build_state_with(pool.clone(), "/tmp/control-body-limit-sweep", |c| {
            c.guest_access_env_pinned = true;
            c.rate_limit_enabled = false;
        });
        let (user_id, _) = tdh::create_user(&pool).await;
        let bearer = tdh::bearer_for(&state, user_id).await;
        let app = super::create_router(state);

        let (routes, _) = crate::api::route_inventory::enumerate(&app);
        let routes: Vec<_> = routes
            .into_iter()
            .filter(|r| r.path == "/api/v1" || r.path.starts_with("/api/v1/"))
            .filter(|r| r.method != "OTHER")
            .collect();
        assert!(
            routes.len() > 400,
            "only {} /api/v1 routes found",
            routes.len()
        );

        let mut failures = Vec::new();
        let mut refused_413 = 0usize;
        let mut statuses = std::collections::BTreeMap::<(&str, String), usize>::new();
        for (who, authorization) in [("anonymous", None), ("user", Some(bearer.as_str()))] {
            for route in &routes {
                if larger_body_allowed(authorization.is_some(), &route.path).is_some() {
                    continue;
                }
                // Signing out revokes the sweep's own session; the anonymous
                // pass and `unauthenticated_routes_refuse_oversized_bodies`
                // cover the route.
                if authorization.is_some() && route.path == "/api/v1/auth/logout" {
                    continue;
                }
                let method = match route.method.as_str() {
                    "ANY" | "FALLBACK" => Method::POST,
                    m => Method::from_bytes(m.as_bytes()).expect("method"),
                };
                let uri = probe_uri(&route.path);
                let (status, read) = send_counted(
                    &app,
                    method.clone(),
                    &uri,
                    "application/json",
                    authorization,
                    LIMIT + 4 * BODY_CHUNK,
                )
                .await;
                if status == Some(StatusCode::PAYLOAD_TOO_LARGE) {
                    refused_413 += 1;
                }
                let entry = statuses
                    .entry((who, format!("{method} {status:?}")))
                    .or_default();
                *entry += 1;
                if read > LIMIT + BODY_CHUNK {
                    failures.push(format!(
                        "{who}: {method} {uri} ({}) -> {status:?} after reading {read} bytes",
                        route.path
                    ));
                }
            }
        }
        sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(user_id)
            .execute(&pool)
            .await
            .expect("delete user");

        eprintln!(
            "{refused_413} requests answered 413; by caller, method and status: {statuses:?}"
        );
        assert!(
            failures.is_empty(),
            "{} route(s) read more than the {LIMIT}-byte control body limit. A route \
             that has to accept larger bodies must declare its own limit and be named \
             in `larger_body_allowed`:\n{}",
            failures.len(),
            failures.join("\n")
        );
        assert!(
            refused_413 >= 120,
            "only {refused_413} requests reached a body extractor and answered 413; \
             the sweep is not exercising the routes"
        );
    }

    /// The control and admin routes that legitimately take more than the
    /// control-route default read a body past it from the caller they serve
    /// (the body is not JSON, so the handler answers 400 after the read and
    /// changes nothing), and an anonymous caller is still held to the
    /// default on the optional-auth build nest.
    #[tokio::test]
    async fn larger_body_routes_read_past_the_default_for_their_callers() {
        use super::DEFAULT_CONTROL_BODY_LIMIT_BYTES as LIMIT;
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let state = tdh::build_state_with(pool.clone(), "/tmp/control-body-limit-larger", |c| {
            c.guest_access_env_pinned = true;
            c.rate_limit_enabled = false;
        });
        let (admin_id, _) = tdh::create_user(&pool).await;
        sqlx::query("UPDATE users SET is_admin = true WHERE id = $1")
            .bind(admin_id)
            .execute(&pool)
            .await
            .expect("promote admin");
        let (user_id, _) = tdh::create_user(&pool).await;
        let admin = tdh::bearer_for(&state, admin_id).await;
        let user = tdh::bearer_for(&state, user_id).await;
        let app = super::create_router(state);

        const TOTAL: usize = 4 * 1024 * 1024;
        let build = format!("/api/v1/builds/{}/artifacts", uuid::Uuid::nil());
        let cases: Vec<(&str, Option<&str>, bool)> = vec![
            // `mode` is required before the body is read; `plan` writes nothing.
            (
                "/api/v1/admin/config/import?mode=plan",
                Some(admin.as_str()),
                true,
            ),
            ("/api/v1/migrations", Some(admin.as_str()), true),
            (build.as_str(), Some(user.as_str()), true),
            (build.as_str(), None, false),
        ];
        let mut failures = Vec::new();
        for (uri, authorization, larger) in &cases {
            let (status, read) = send_counted(
                &app,
                Method::POST,
                uri,
                "application/json",
                *authorization,
                TOTAL,
            )
            .await;
            let who = if authorization.is_some() {
                "signed in"
            } else {
                "anonymous"
            };
            eprintln!("{who}: POST {uri} with a {TOTAL}-byte body -> {status:?}; read {read}");
            let ok = if *larger {
                read == TOTAL && status == Some(StatusCode::BAD_REQUEST)
            } else {
                read <= LIMIT + BODY_CHUNK && status == Some(StatusCode::PAYLOAD_TOO_LARGE)
            };
            if !ok {
                failures.push(format!(
                    "{who}: {uri} -> {status:?} after reading {read} bytes"
                ));
            }
        }
        for id in [admin_id, user_id] {
            sqlx::query("DELETE FROM users WHERE id = $1")
                .bind(id)
                .execute(&pool)
                .await
                .expect("delete user");
        }
        assert!(failures.is_empty(), "{failures:#?}");
    }

    /// A request URI that reaches format route `path` on a repository: the
    /// `:repo_key` segment is the key `repo_for` gives for the route's format
    /// prefix, a `:token` is a junk credential, any other `:param` a UUID
    /// (`@:scope` keeps its `@`), each `*rest` two segments.
    fn format_probe_uri(path: &str, repo_for: &dyn Fn(&str) -> String) -> String {
        let segments: Vec<&str> = path.trim_start_matches('/').split('/').collect();
        let prefix = match segments.as_slice() {
            ["api", second, ..] => *second,
            ["t", _, third, ..] => *third,
            [first, ..] => *first,
            [] => "",
        };
        let id = uuid::Uuid::nil().to_string();
        let mapped: Vec<String> = segments
            .iter()
            .map(|seg| {
                if *seg == ":repo_key" {
                    repo_for(prefix)
                } else if *seg == ":token" {
                    "not-a-token".to_string()
                } else if seg.starts_with("@:") {
                    "@scope".to_string()
                } else if seg.starts_with(':') {
                    id.clone()
                } else if seg.starts_with('*') {
                    "a/b".to_string()
                } else {
                    seg.to_string()
                }
            })
            .collect();
        format!("/{}", mapped.join("/"))
    }

    /// The format routes that read more than the control-route default from a
    /// caller who may write: the ones that receive artifact bytes, and the few
    /// documents with a larger limit of their own.
    const LARGER_FORMAT_ROUTES: &[&str] = &[
        "PUT /agentplugins/:repo_key/:name/:version/:file",
        "PUT /alpine/:repo_key/:branch/:repository/:arch/:filename",
        "POST /alpine/:repo_key/upload",
        "POST /ansible/:repo_key/api/v3/artifacts/collections/",
        "PUT /api/cargo/:repo_key/api/v1/crates/new",
        "POST /api/helm/:repo_key/charts",
        "PUT /bazel/:repo_key/*path",
        "PUT /cargo/:repo_key/api/v1/crates/new",
        "POST /chef/:repo_key/api/v1/cookbooks",
        "POST /cocoapods/:repo_key/pods",
        "POST /composer/:repo_key/api/packages",
        "PUT /composer/:repo_key/api/packages",
        "PUT /conan/:repo_key/v2/conans/:name/:version/:user/:channel/revisions/:revision/files/*file_path",
        "PUT /conan/:repo_key/v2/conans/:name/:version/:user/:channel/revisions/:revision/packages/:package_id/revisions/:pkg_revision/files/*file_path",
        "PUT /conda/:repo_key/:subdir/:filename",
        "POST /conda/:repo_key/upload",
        "PUT /conda/t/:token/:repo_key/:subdir/:filename",
        "POST /conda/t/:token/:repo_key/upload",
        "PUT /cran/:repo_key/src/contrib/:filename",
        "PUT /debian/:repo_key/pool/:component/*path",
        "POST /debian/:repo_key/upload",
        "POST /gems/:repo_key/api/v1/gems",
        "PUT /go/:repo_key/*path",
        "POST /helm/:repo_key/api/charts",
        "POST /hex/:repo_key/publish",
        "POST /huggingface/:repo_key/api/models/:model_id/upload/:revision",
        "POST /huggingface/:repo_key/api/models/:namespace/:name/upload/:revision",
        "PUT /incus/:repo_key/images/:product/:version/:filename",
        "POST /incus/:repo_key/images/:product/:version/:filename/uploads",
        "PATCH /incus/:repo_key/uploads/:uuid",
        "PUT /incus/:repo_key/uploads/:uuid",
        "PUT /ivy/:repo_key/*path",
        "POST /jetbrains/:repo_key/plugin/uploadPlugin",
        "PUT /lfs/:repo_key/objects/:oid",
        "PUT /lxc/:repo_key/images/:product/:version/:filename",
        "POST /lxc/:repo_key/images/:product/:version/:filename/uploads",
        "PATCH /lxc/:repo_key/uploads/:uuid",
        "PUT /lxc/:repo_key/uploads/:uuid",
        "PUT /maven/:repo_key/*path",
        "PUT /mcp/:repo_key/v0.1/servers/:ns/:name/versions/:version/bundles/:file",
        "PUT /mcp/:repo_key/v0.1/servers/:ns/versions/:version/bundles/:file",
        "PUT /mcp/:repo_key/v0/servers/:ns/:name/versions/:version/bundles/:file",
        "PUT /mcp/:repo_key/v0/servers/:ns/versions/:version/bundles/:file",
        // npm audit: MAX_AUDIT_REQUEST_BODY_BYTES.
        "POST /npm/:repo_key/-/npm/v1/security/advisories/bulk",
        "POST /npm/:repo_key/-/npm/v1/security/audits/quick",
        "PUT /npm/:repo_key/:package",
        "PUT /npm/:repo_key/@:scope/:package",
        // npm unpublish: MAX_UNPUBLISH_PACKUMENT_BYTES.
        "PUT /npm/:repo_key/:package/-rev/:rev",
        "PUT /npm/:repo_key/@:scope/:package/-rev/:rev",
        "PUT /npm/:repo_key/@:scope/:package/:version",
        "PUT /nuget/:repo_key/api/v2/package",
        "PUT /nuget/:repo_key/api/v2/package/",
        "PUT /pacman/:repo_key/:filename",
        "POST /pub/:repo_key/api/packages/versions/newUpload",
        "POST /puppet/:repo_key/v3/releases",
        "POST /pypi/:repo_key/",
        "PUT /rpm/:repo_key/*upstream_path",
        "PUT /rpm/:repo_key/packages/*path",
        "POST /rpm/:repo_key/upload",
        "PUT /swift/:repo_key/:scope/:name/*version_path",
        "PUT /t/:token/conda/:repo_key/:subdir/:filename",
        "POST /t/:token/conda/:repo_key/upload",
        "PUT /terraform/:repo_key/v1/modules/:namespace/:name/:provider/:version",
        "PUT /terraform/:repo_key/v1/providers/:namespace/:type_name/:version/:os/:arch",
        "POST /vscode/:repo_key/api/extensions",
    ];

    /// Whether a caller who may write is allowed more than the control-route
    /// default on this route: [`LARGER_FORMAT_ROUTES`], and three prefixes
    /// with their own limits on every route (OCI, the Buf registry RPCs, the
    /// format plugins).
    fn larger_format_body_allowed(method: &Method, path: &str) -> bool {
        ["/v2", "/proto/", "/ext/"]
            .iter()
            .any(|prefix| path.starts_with(prefix))
            || LARGER_FORMAT_ROUTES.contains(&format!("{method} {path}").as_str())
    }

    /// Every route outside `/api/v1` (the format routes, `/v2`, the MCP and
    /// device edges), enumerated from the built router, stops reading a body
    /// at the control-route default when it targets an existing public
    /// repository of the route's format: for an anonymous caller always, for
    /// an owner of the repository unless [`larger_format_body_allowed`] says
    /// otherwise. Anonymous writes are refused by
    /// `repo_visibility_middleware` before the handler, but a few protocol
    /// POSTs are anonymous reads on a public repository (GHSA-4qv6-f2v2-mx56).
    /// Each route is sent a JSON, an octet-stream and a multipart body, since
    /// an extractor may refuse a content type before it reads.
    #[tokio::test]
    async fn every_format_route_stops_reading_at_the_control_body_limit() {
        use super::DEFAULT_CONTROL_BODY_LIMIT_BYTES as LIMIT;
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        // One public repository per format whose routes are prefix-specific
        // enough to matter; every other prefix uses the generic one.
        let formats = [
            ("npm", "npm"),
            ("pypi", "pypi"),
            ("lfs", "gitlfs"),
            ("vscode", "vscode"),
            ("proto", "protobuf"),
            ("mcp", "mcp"),
            ("conan", "conan"),
            ("v2", "docker"),
            ("cargo", "cargo"),
            ("helm", "helm"),
            ("maven", "maven"),
            ("generic", "generic"),
        ];
        let (owner_id, _) = tdh::create_user(&pool).await;
        let mut repos = std::collections::HashMap::new();
        let mut repo_ids = Vec::new();
        for (prefix, format) in formats {
            let (id, key, _) = tdh::create_repo(&pool, "local", format).await;
            sqlx::query("UPDATE repositories SET visibility = 'public' WHERE id = $1")
                .bind(id)
                .execute(&pool)
                .await
                .expect("make repository public");
            tdh::grant_repo_role(&pool, id, owner_id, "repository-owner").await;
            repos.insert(prefix, key);
            repo_ids.push(id);
        }
        let repo_for = |prefix: &str| -> String {
            repos
                .get(prefix)
                .unwrap_or_else(|| &repos["generic"])
                .clone()
        };
        let state = tdh::build_state_with(pool.clone(), "/tmp/format-body-limit-sweep", |c| {
            c.guest_access_enabled = true;
            c.guest_access_env_pinned = true;
            c.rate_limit_enabled = false;
        });
        let owner = tdh::bearer_for(&state, owner_id).await;
        let app = super::create_router(state);

        let (routes, _) = crate::api::route_inventory::enumerate(&app);
        let mut probes: Vec<(Method, String, String)> = routes
            .into_iter()
            .filter(|r| r.path != "/api/v1" && !r.path.starts_with("/api/v1/"))
            .filter(|r| r.method != "OTHER")
            .map(|r| {
                let method = match r.method.as_str() {
                    "ANY" | "FALLBACK" => Method::POST,
                    m => Method::from_bytes(m.as_bytes()).expect("method"),
                };
                (method, format_probe_uri(&r.path, &repo_for), r.path)
            })
            .collect();
        // `/v2` is one fallback in the inventory; name its write surfaces.
        let oci = repo_for("v2");
        let upload = uuid::Uuid::nil();
        let digest = format!("sha256:{}", "0".repeat(64));
        for (method, uri) in [
            (Method::POST, format!("/v2/{oci}/img/blobs/uploads/")),
            (
                Method::PATCH,
                format!("/v2/{oci}/img/blobs/uploads/{upload}"),
            ),
            (
                Method::PUT,
                format!("/v2/{oci}/img/blobs/uploads/{upload}?digest={digest}"),
            ),
            (Method::PUT, format!("/v2/{oci}/img/manifests/latest")),
            (Method::POST, "/v2/token".to_string()),
        ] {
            probes.push((method, uri, "/v2 (named)".to_string()));
        }
        assert!(probes.len() > 300, "only {} probes", probes.len());

        let mut failures = Vec::new();
        let mut statuses = std::collections::BTreeMap::<(&str, String), usize>::new();
        let mut refused_413 = std::collections::BTreeMap::<&str, usize>::new();
        for (who, authorization) in [("anonymous", None), ("owner", Some(owner.as_str()))] {
            for (method, uri, path) in &probes {
                if authorization.is_some() && larger_format_body_allowed(method, path) {
                    continue;
                }
                for ctype in [
                    "application/json",
                    "application/octet-stream",
                    "multipart/form-data; boundary=sweep",
                ] {
                    let (status, read) = send_counted(
                        &app,
                        method.clone(),
                        uri,
                        ctype,
                        authorization,
                        LIMIT + 4 * BODY_CHUNK,
                    )
                    .await;
                    if status == Some(StatusCode::PAYLOAD_TOO_LARGE) {
                        *refused_413.entry(who).or_default() += 1;
                    }
                    *statuses.entry((who, format!("{status:?}"))).or_default() += 1;
                    if read > LIMIT + BODY_CHUNK {
                        failures.push(format!(
                            "{who}: {method} {uri} ({path}, {ctype}) -> {status:?} after \
                             reading {read} bytes"
                        ));
                    }
                }
            }
        }
        for id in repo_ids {
            tdh::cleanup(&pool, id, owner_id).await;
        }
        eprintln!(
            "{} probes; answered 413: {refused_413:?}; statuses: {statuses:?}",
            probes.len()
        );
        assert!(
            failures.is_empty(),
            "{} request(s) read more than the {LIMIT}-byte control body limit. A route that \
             receives artifact bytes takes `UploadBody` or `UploadMultipart` and is named in \
             `LARGER_FORMAT_ROUTES`:\n{}",
            failures.len(),
            failures.join("\n")
        );
        for (who, floor) in [("anonymous", 40), ("owner", 20)] {
            let refused = refused_413.get(who).copied().unwrap_or(0);
            assert!(
                refused >= floor,
                "only {refused} {who} requests reached a body extractor and answered 413; \
                 the sweep is not exercising the routes"
            );
        }
    }

    /// Uploads are not held to the control-route default: for a caller who
    /// may write, the artifact API and format routes of each extractor kind
    /// (streamed `Body`, `UploadBody`, `UploadMultipart`) read a body several
    /// times that size to its end. The body is spaces, so most of them then
    /// refuse it as a package; what counts is that all of it was read.
    /// The npm documents with limits of their own stop at those.
    #[tokio::test]
    async fn upload_routes_read_past_the_control_body_limit() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (owner_id, _) = tdh::create_user(&pool).await;
        let mut repos = std::collections::HashMap::new();
        let mut repo_ids = Vec::new();
        for format in ["generic", "npm", "helm", "pypi"] {
            let (id, key, _) = tdh::create_repo(&pool, "local", format).await;
            tdh::grant_repo_role(&pool, id, owner_id, "repository-owner").await;
            repos.insert(format, key);
            repo_ids.push(id);
        }
        let state = tdh::build_state_with(pool.clone(), "/tmp/upload-body-limit", |c| {
            c.rate_limit_enabled = false;
        });
        let owner = tdh::bearer_for(&state, owner_id).await;
        let app = super::create_router(state);

        const MIB: usize = 1024 * 1024;
        let octets = "application/octet-stream";
        let form = "multipart/form-data; boundary=sweep";
        let (generic, npm) = (&repos["generic"], &repos["npm"]);
        // (method, uri, content type, bytes sent, bytes read at most)
        let cases: Vec<(Method, String, &str, usize, usize)> = vec![
            (
                Method::PUT,
                format!("/api/v1/repositories/{generic}/artifacts/dir/big.bin"),
                octets,
                4 * MIB,
                4 * MIB,
            ),
            (
                Method::POST,
                format!("/api/v1/repositories/{generic}/artifacts"),
                form,
                4 * MIB,
                4 * MIB,
            ),
            (
                Method::POST,
                format!("/api/v1/repositories/{generic}/artifacts/dir/form.bin"),
                form,
                4 * MIB,
                4 * MIB,
            ),
            (
                Method::PUT,
                format!("/npm/{npm}/pkg"),
                octets,
                4 * MIB,
                4 * MIB,
            ),
            (
                Method::POST,
                format!("/debian/{generic}/upload"),
                octets,
                4 * MIB,
                4 * MIB,
            ),
            (
                Method::PUT,
                format!("/debian/{generic}/pool/main/a.deb"),
                octets,
                4 * MIB,
                4 * MIB,
            ),
            (
                Method::POST,
                format!("/cocoapods/{generic}/pods"),
                octets,
                4 * MIB,
                4 * MIB,
            ),
            (
                Method::PUT,
                format!("/alpine/{generic}/v3/main/x86_64/a.apk"),
                octets,
                4 * MIB,
                4 * MIB,
            ),
            (
                Method::PUT,
                format!("/ivy/{generic}/org/mod/1.0/mod.jar"),
                octets,
                4 * MIB,
                4 * MIB,
            ),
            (
                Method::POST,
                format!("/helm/{}/api/charts", repos["helm"]),
                form,
                4 * MIB,
                4 * MIB,
            ),
            (
                Method::POST,
                format!("/pypi/{}/", repos["pypi"]),
                form,
                4 * MIB,
                4 * MIB,
            ),
            (
                Method::PUT,
                format!("/npm/{npm}/pkg/-rev/1-a"),
                octets,
                4 * MIB,
                4 * MIB,
            ),
            (
                Method::POST,
                format!("/npm/{npm}/-/npm/v1/security/advisories/bulk"),
                octets,
                20 * MIB,
                16 * MIB,
            ),
            (
                Method::POST,
                format!("/npm/{npm}/-/npm/v1/security/audits/quick"),
                octets,
                20 * MIB,
                16 * MIB,
            ),
        ];
        let mut failures = Vec::new();
        for (method, uri, ctype, total, limit) in &cases {
            let (status, read) = send_counted(
                &app,
                method.clone(),
                uri,
                ctype,
                Some(owner.as_str()),
                *total,
            )
            .await;
            eprintln!("{method} {uri} with {total} bytes -> {status:?}; read {read}");
            let refused = status == Some(StatusCode::PAYLOAD_TOO_LARGE);
            let ok = if total > limit {
                refused && read <= limit + BODY_CHUNK
            } else {
                !refused && read == *total
            };
            if !ok {
                failures.push(format!("{method} {uri} -> {status:?} after {read} bytes"));
            }
        }
        for id in repo_ids {
            tdh::cleanup(&pool, id, owner_id).await;
        }
        assert!(failures.is_empty(), "{failures:#?}");
    }

    // -----------------------------------------------------------------------
    // IAM route guard (#4214).
    // Non-enforcing: reads the OpenAPI declarations and the assembled router,
    // and changes no request behavior.
    // -----------------------------------------------------------------------
    mod iam_route_guard {
        use crate::api::authz::registry::{compare_with_live, RouteKey, RouteRegistry};
        use crate::api::authz::route_inventory::{
            assert_matches_baseline, enumerate_routes, live_api_v1_routes,
        };
        use crate::api::handlers::repository_labels::repo_labels_router;
        use crate::api::route_inventory::full_router;
        use axum::{routing::get, Router};
        use std::collections::BTreeSet;

        const PROBE: &str = "/api/v1/zz-guard-probe";

        fn probe_key() -> RouteKey {
            ("GET".to_string(), PROBE.to_string())
        }

        /// The production router plus one route nobody declared.
        fn router_with_probe() -> Router {
            full_router().route(PROBE, get(|| async {}))
        }

        fn registry() -> RouteRegistry {
            RouteRegistry::from_api_doc(&crate::api::openapi::build_openapi()).unwrap_or_else(
                |errors| {
                    let lines: Vec<String> = errors.iter().map(|e| e.to_string()).collect();
                    panic!("invalid authorization declarations:\n{}", lines.join("\n"))
                },
            )
        }

        /// Routes under `/:key/labels` of the repositories nest.
        fn label_routes(routes: BTreeSet<RouteKey>) -> BTreeSet<RouteKey> {
            let root = "/api/v1/repositories/:key/labels";
            routes
                .into_iter()
                .filter(|(_, path)| {
                    path.strip_prefix(root)
                        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
                })
                .collect()
        }

        /// The guard: declarations and the live router agree in both directions,
        /// and the undeclared remainder is exactly the reviewed baseline.
        #[tokio::test]
        async fn api_v1_declarations_match_the_live_router() {
            let live = live_api_v1_routes(&full_router());
            assert!(
                live.len() >= 200,
                "route enumeration found only {} /api/v1 routes",
                live.len()
            );
            let coverage = compare_with_live(&registry(), &live);
            assert!(
                coverage.stale.is_empty(),
                "declared operations with no live route: {:#?}",
                coverage.stale
            );
            assert_matches_baseline(&coverage.uncovered);
        }

        /// Every route of the label router is declared, and every declaration
        /// under its paths is served. Other modules' declarations are ignored.
        #[tokio::test]
        async fn label_declarations_match_the_label_router() {
            let nest = |router| Router::new().nest("/api/v1/repositories", router);
            let declared = label_routes(registry().declared_keys());
            assert_eq!(enumerate_routes(&nest(repo_labels_router())), declared);
            assert!(declared.is_subset(&live_api_v1_routes(&full_router())));

            // Negative control: an extra route must break the equality.
            let extra = repo_labels_router().route("/:key/labels-extra", get(|| async {}));
            assert_ne!(enumerate_routes(&nest(extra)), declared);
        }

        #[tokio::test]
        async fn an_added_route_is_detected_as_uncovered() {
            let registry = registry();
            let before = compare_with_live(&registry, &live_api_v1_routes(&full_router()));
            let after = compare_with_live(&registry, &live_api_v1_routes(&router_with_probe()));
            let added: Vec<_> = after.uncovered.difference(&before.uncovered).collect();
            assert_eq!(added, [&probe_key()]);
        }

        #[tokio::test]
        async fn a_stale_declaration_is_detected() {
            let registry = registry();
            // A router that serves none of the declared routes.
            let coverage = compare_with_live(&registry, &[probe_key()].into());
            assert_eq!(coverage.stale, registry.declared_keys());
        }

        /// Uses a route of its own, so it holds when the baseline is empty.
        #[tokio::test]
        async fn annotating_a_route_shrinks_the_uncovered_set() {
            let live = live_api_v1_routes(&router_with_probe());
            let before = compare_with_live(&registry(), &live).uncovered;
            assert!(before.contains(&probe_key()));

            // The same document with the route declared, as an annotation would.
            let mut doc = serde_json::to_value(crate::api::openapi::build_openapi()).unwrap();
            doc["paths"][PROBE] =
                serde_json::json!({"get": {"x-auth-requirement": "authenticated"}});
            let declared = RouteRegistry::from_openapi(&doc).unwrap();
            let after = compare_with_live(&declared, &live).uncovered;

            let removed: Vec<_> = before.difference(&after).collect();
            assert_eq!(removed, [&probe_key()]);
            assert!(after.is_subset(&before));
        }
    }
}
