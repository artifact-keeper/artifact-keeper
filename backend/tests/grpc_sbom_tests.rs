//! Integration tests for gRPC SBOM services.
//!
//! These tests verify the gRPC SBOM, CVE History, and Security Policy services
//! end to end, through the SAME authenticated interceptor contract production
//! wires in `main.rs`. Every production RPC calls `authorize_grpc_scope` as its
//! first line and fails closed (`Unauthenticated`) when no `GrpcPrincipal` was
//! stamped into the request extensions (added in #2500). The test server here
//! therefore registers each service `with_interceptor(..)` using the real
//! `AuthInterceptor`, and each client attaches a signed access-token Bearer
//! credential, so the principal is stamped exactly as it is at runtime.
//!
//! The interceptor is built with `db = None`: in that documented test mode it
//! trusts the signed token's `is_admin` / `scopes` claims instead of consulting
//! the live DB role, which lets a test mint a full-scope admin principal (or a
//! deliberately restricted one) without provisioning a `users` row.

mod common;

use artifact_keeper_backend::{
    grpc::{
        auth_interceptor::AuthInterceptor,
        generated::{
            cve_history_service_client::CveHistoryServiceClient,
            cve_history_service_server::CveHistoryServiceServer,
            sbom_service_client::SbomServiceClient, sbom_service_server::SbomServiceServer,
            security_policy_service_client::SecurityPolicyServiceClient,
            security_policy_service_server::SecurityPolicyServiceServer,
            CheckLicenseComplianceRequest, ConvertSbomRequest, CveStatus,
            DeleteLicensePolicyRequest, DeleteSbomRequest, GenerateSbomRequest,
            GetCveHistoryRequest, GetCveTrendsRequest, GetLicensePolicyRequest,
            GetSbomByArtifactRequest, GetSbomComponentsRequest, GetSbomRequest,
            LicensePolicy as ProtoLicensePolicy, ListLicensePoliciesRequest, ListSbomsRequest,
            PolicyAction, RegenerateSbomRequest, RetroactiveScanRequest, SbomFormat,
            UpdateCveStatusRequest, UpsertLicensePolicyRequest,
        },
        sbom_server::{CveHistoryGrpcServer, SbomGrpcServer, SecurityPolicyGrpcServer},
    },
    services::auth_service::{AuthService, Claims},
};
use jsonwebtoken::{encode, EncodingKey, Header};
use sqlx::PgPool;
use std::fmt::Write as _;
use tokio::net::TcpListener;
use tonic::transport::{Channel, Server};
use tonic::{Code, Request};
use uuid::Uuid;

/// Shared HS256 secret for the test interceptor and every minted token. It only
/// has to be internally consistent: the interceptor is created with this secret
/// and the client tokens are signed with it.
const TEST_JWT_SECRET: &str = "grpc-sbom-integration-test-secret";

/// Mint a signed access-token JWT for the test plane.
///
/// `is_admin` sets the admin floor the interceptor enforces, and `scopes` sets
/// the action-scope ceiling the interceptor and each method evaluate. Passing
/// `scopes = None` mirrors an interactive/full token (no scope restriction), so
/// `mint_admin_token()` yields a full-scope admin principal.
fn mint_token(is_admin: bool, scopes: Option<Vec<String>>) -> String {
    let now = chrono::Utc::now().timestamp();
    let claims = Claims {
        sub: uuid::Uuid::new_v4(),
        username: "grpc-test".to_string(),
        email: "grpc-test@test.local".to_string(),
        is_admin,
        is_service_account: false,
        allowed_repo_ids: None,
        iat: now,
        iat_ms: Some(now.saturating_mul(1000)),
        exp: now + 3600,
        token_type: "access".to_string(),
        jti: None,
        family_id: None,
        root_family_id: None,
        scan_pull_repo: None,
        scopes,
        session: false,
    };
    encode(
        &Header::default(),
        &claims,
        &EncodingKey::from_secret(TEST_JWT_SECRET.as_bytes()),
    )
    .expect("failed to encode test JWT")
}

/// Full-scope admin token: passes the admin floor and every per-method scope.
fn mint_admin_token() -> String {
    mint_token(true, None)
}

/// Wrap a request message in a `tonic::Request` carrying an `authorization`
/// Bearer credential, so the interceptor authenticates it and stamps the
/// principal.
fn authed_request<T>(msg: T, token: &str) -> Request<T> {
    let mut req = Request::new(msg);
    req.metadata_mut().insert(
        "authorization",
        format!("Bearer {}", token)
            .parse()
            .expect("valid metadata value"),
    );
    req
}

/// Wrap a request message with a full-scope admin credential. Used by the
/// success-path tests.
fn admin_request<T>(msg: T) -> Request<T> {
    authed_request(msg, &mint_admin_token())
}

/// Start a test gRPC server wired with the production authentication interceptor
/// and return a channel for clients.
///
/// This mirrors the runtime wiring in `main.rs`: each service is registered via
/// `with_interceptor(server, move |req| auth.intercept(req))`, so requests carry
/// a stamped `GrpcPrincipal` and the per-method `authorize_grpc_scope` checks
/// have a principal to authorize. Registering the raw services without this
/// interceptor (as this harness did before) makes every RPC fail closed with
/// `Unauthenticated`.
async fn start_test_server(pool: PgPool) -> Channel {
    // Find an available port
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let sbom_server = SbomGrpcServer::new(pool.clone());
    let cve_history_server = CveHistoryGrpcServer::new(pool.clone());
    let security_policy_server = SecurityPolicyGrpcServer::new(pool);

    // Build the same interceptor production uses. `db = None` selects the
    // documented test mode: the interceptor trusts the signed token's
    // `is_admin` / `scopes` claims rather than consulting a live DB role.
    let auth = AuthInterceptor::new(TEST_JWT_SECRET, None);
    let sbom_auth = auth.clone();
    let cve_auth = auth.clone();
    let policy_auth = auth;

    // Spawn the server in a background task
    tokio::spawn(async move {
        // `Status` is large, so a closure returning `Result<_, Status>` trips
        // `clippy::result_large_err`; production allows it at the same spot.
        #[allow(clippy::result_large_err)]
        let sbom_interceptor = move |req| sbom_auth.intercept(req);
        #[allow(clippy::result_large_err)]
        let cve_interceptor = move |req| cve_auth.intercept(req);
        #[allow(clippy::result_large_err)]
        let policy_interceptor = move |req| policy_auth.intercept(req);

        Server::builder()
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
            ))
            .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener))
            .await
            .expect("gRPC server failed");
    });

    // Give the server a moment to start
    tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;

    // Connect to the server
    Channel::from_shared(format!("http://{}", addr))
        .unwrap()
        .connect()
        .await
        .expect("Failed to connect to test gRPC server")
}

#[tokio::test]
#[ignore] // Requires database
async fn test_sbom_service_generate_sbom_without_artifact() {
    let ctx = common::TestContext::new().await;
    let channel = start_test_server(ctx.pool.clone()).await;

    let mut client = SbomServiceClient::new(channel);

    // Try to generate an SBOM for a non-existent artifact. The caller is a
    // full-scope admin, so this passes authorization and reaches the service.
    let request = admin_request(GenerateSbomRequest {
        artifact_id: uuid::Uuid::new_v4().to_string(),
        format: SbomFormat::Cyclonedx.into(),
        force_regenerate: false,
    });

    let status = client
        .generate_sbom(request)
        .await
        .expect_err("generating an SBOM for a missing artifact must fail");

    // The insert into `sbom_documents` violates the NOT NULL foreign key
    // `artifact_id -> artifacts(id)` (migration 045), which the handler maps to
    // `Status::internal`. Asserting the exact code proves the failure is the
    // intended data error, not an auth failure (Unauthenticated /
    // PermissionDenied) masquerading as a pass, which the previous broad
    // `is_err()` assertion could not distinguish.
    assert_eq!(
        status.code(),
        Code::Internal,
        "expected an Internal (FK violation) failure, got: {status:?}"
    );
}

#[tokio::test]
#[ignore] // Requires database
async fn test_cve_history_get_trends() {
    let ctx = common::TestContext::new().await;
    let channel = start_test_server(ctx.pool.clone()).await;

    let mut client = CveHistoryServiceClient::new(channel);

    // Get global CVE trends
    let request = admin_request(GetCveTrendsRequest {
        repository_id: String::new(),
        days: 30,
    });

    let response = client.get_cve_trends(request).await;

    // Should succeed even with no data
    assert!(response.is_ok());
    let trends = response.unwrap().into_inner();
    assert!(trends.total_cves >= 0);
}

#[tokio::test]
#[ignore] // Requires database
async fn test_security_policy_list_policies() {
    let ctx = common::TestContext::new().await;
    let channel = start_test_server(ctx.pool.clone()).await;

    let mut client = SecurityPolicyServiceClient::new(channel);

    // List all policies
    let request = admin_request(ListLicensePoliciesRequest {
        repository_id: String::new(),
    });

    let response = client.list_license_policies(request).await;

    // Should succeed
    assert!(response.is_ok());
    let policies = response.unwrap().into_inner();
    // We have a default policy from migration
    assert!(!policies.policies.is_empty());
}

#[tokio::test]
#[ignore] // Requires database
async fn test_security_policy_upsert_and_check_compliance() {
    let ctx = common::TestContext::new().await;
    let channel = start_test_server(ctx.pool.clone()).await;

    let mut policy_client = SecurityPolicyServiceClient::new(channel.clone());
    let mut sbom_client = SbomServiceClient::new(channel);

    // Create a test policy
    let policy = ProtoLicensePolicy {
        id: String::new(),
        repository_id: String::new(), // Global policy
        name: format!("test-policy-{}", common::test_id()),
        description: "Test license policy".to_string(),
        allowed_licenses: vec!["MIT".to_string(), "Apache-2.0".to_string()],
        denied_licenses: vec!["GPL-3.0".to_string()],
        allow_unknown: true,
        action: PolicyAction::Warn.into(),
        is_enabled: true,
        created_at: None,
        updated_at: None,
    };

    let request = admin_request(UpsertLicensePolicyRequest {
        policy: Some(policy),
    });

    let response = policy_client.upsert_license_policy(request).await;
    assert!(response.is_ok());
    let created_policy = response.unwrap().into_inner();
    assert!(!created_policy.id.is_empty());

    // Check compliance with allowed licenses
    let request = admin_request(CheckLicenseComplianceRequest {
        licenses: vec!["MIT".to_string(), "Apache-2.0".to_string()],
        repository_id: String::new(),
    });

    let response = sbom_client.check_license_compliance(request).await;
    assert!(response.is_ok());
    let compliance = response.unwrap().into_inner();
    assert!(compliance.compliant);
    assert!(compliance.violations.is_empty());

    // Clean up - delete the test policy
    let delete_request = admin_request(
        artifact_keeper_backend::grpc::generated::DeleteLicensePolicyRequest {
            id: created_policy.id,
        },
    );
    let _ = policy_client.delete_license_policy(delete_request).await;
}

#[tokio::test]
#[ignore] // Requires database
async fn test_security_policy_check_denied_license() {
    let ctx = common::TestContext::new().await;
    let channel = start_test_server(ctx.pool.clone()).await;

    let mut policy_client = SecurityPolicyServiceClient::new(channel.clone());
    let mut sbom_client = SbomServiceClient::new(channel);

    // Create a strict policy with denied licenses
    let policy = ProtoLicensePolicy {
        id: String::new(),
        repository_id: String::new(),
        name: format!("strict-policy-{}", common::test_id()),
        description: "Strict license policy for testing".to_string(),
        allowed_licenses: vec![],
        denied_licenses: vec!["GPL-3.0".to_string(), "AGPL-3.0".to_string()],
        allow_unknown: false,
        action: PolicyAction::Block.into(),
        is_enabled: true,
        created_at: None,
        updated_at: None,
    };

    let request = admin_request(UpsertLicensePolicyRequest {
        policy: Some(policy),
    });

    let response = policy_client.upsert_license_policy(request).await;
    assert!(response.is_ok());
    let created_policy = response.unwrap().into_inner();

    // Check compliance with a denied license
    let request = admin_request(CheckLicenseComplianceRequest {
        licenses: vec!["MIT".to_string(), "GPL-3.0".to_string()],
        repository_id: String::new(),
    });

    let response = sbom_client.check_license_compliance(request).await;
    assert!(response.is_ok());
    let compliance = response.unwrap().into_inner();
    assert!(!compliance.compliant);
    assert!(!compliance.violations.is_empty());
    assert!(compliance.violations.iter().any(|v| v.contains("GPL-3.0")));

    // Clean up
    let delete_request = admin_request(
        artifact_keeper_backend::grpc::generated::DeleteLicensePolicyRequest {
            id: created_policy.id,
        },
    );
    let _ = policy_client.delete_license_policy(delete_request).await;
}

// ---------------------------------------------------------------------------
// Negative-path tests: prove authentication and per-method scope authorization
// are actually enforced over the wire, not just in unit tests. These use the
// same authenticated harness as the success-path tests above.
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore] // Requires database
async fn test_grpc_unauthenticated_without_credential() {
    let ctx = common::TestContext::new().await;
    let channel = start_test_server(ctx.pool.clone()).await;

    let mut client = SecurityPolicyServiceClient::new(channel);

    // No `authorization` metadata at all: the interceptor rejects the request
    // before it reaches the service, so no `GrpcPrincipal` is ever stamped.
    let request = Request::new(ListLicensePoliciesRequest {
        repository_id: String::new(),
    });

    let status = client
        .list_license_policies(request)
        .await
        .expect_err("a request with no credential must be rejected");

    assert_eq!(
        status.code(),
        Code::Unauthenticated,
        "expected Unauthenticated for a missing credential, got: {status:?}"
    );
}

#[tokio::test]
#[ignore] // Requires database
async fn test_grpc_read_only_scope_denied_on_write() {
    let ctx = common::TestContext::new().await;
    let channel = start_test_server(ctx.pool.clone()).await;

    let mut client = SbomServiceClient::new(channel);

    // A read-only principal (admin floor satisfied, but scope ceiling limited to
    // `read:artifacts`) calling a write RPC (`generate_sbom` requires
    // `write:artifacts`). The admin scope ceiling refuses it at the interceptor,
    // before any DB work, so no records are created or need cleanup.
    let read_only = mint_token(true, Some(vec!["read:artifacts".to_string()]));
    let request = authed_request(
        GenerateSbomRequest {
            artifact_id: uuid::Uuid::new_v4().to_string(),
            format: SbomFormat::Cyclonedx.into(),
            force_regenerate: false,
        },
        &read_only,
    );

    let status = client
        .generate_sbom(request)
        .await
        .expect_err("a read-only token must not perform a write RPC");

    assert_eq!(
        status.code(),
        Code::PermissionDenied,
        "expected PermissionDenied for a read-only token on a write RPC, got: {status:?}"
    );
}

// ===========================================================================
// Token ceilings on the gRPC plane
//
// Everything below goes through the production wiring: the real interceptor
// with a live pool, a real client over TCP, and tokens minted the way
// `/v2/token` mints them (an API token validated, then exchanged for a JWT that
// inherits its scopes and repositories). No claim is hand-written.
// ===========================================================================

/// A real backend plane over two repositories, A and B, each with an artifact,
/// a stored SBOM with a component, a scan finding and a license policy, plus one
/// global policy.
struct TokenPlane {
    pool: PgPool,
    auth: AuthService,
    channel: Channel,
    admin_id: Uuid,
    plain_id: Uuid,
    repo_a: Uuid,
    repo_b: Uuid,
    artifact_a: Uuid,
    artifact_b: Uuid,
    sbom_a: Uuid,
    sbom_b: Uuid,
    policy_a: Uuid,
    policy_b: Uuid,
    policy_global: Uuid,
}

async fn insert_scope_user(pool: &PgPool, is_admin: bool) -> Uuid {
    let id = Uuid::new_v4();
    let username = format!("grpc-scope-{}", &id.to_string()[..8]);
    // Backdated with the other credential columns so a token minted right after
    // this insert does not race the credential-change watermark.
    sqlx::query(
        "INSERT INTO users (id, username, email, password_hash, auth_provider, is_admin, \
         is_active, failed_login_attempts, password_changed_at, privileges_changed_at, \
         created_at, updated_at) \
         VALUES ($1, $2, $3, 'unused', 'local', $4, true, 0, NOW() - INTERVAL '60 seconds', \
         NOW() - INTERVAL '60 seconds', NOW() - INTERVAL '60 seconds', \
         NOW() - INTERVAL '60 seconds')",
    )
    .bind(id)
    .bind(&username)
    .bind(format!("{username}@test.local"))
    .bind(is_admin)
    .execute(pool)
    .await
    .expect("insert user");
    id
}

/// One repository with an artifact, an SBOM carrying a component, a completed
/// scan with an acknowledged finding and an inventory package, and a policy.
async fn insert_scope_repo(pool: &PgPool, label: &str) -> (Uuid, Uuid, Uuid, Uuid) {
    let (repo, artifact, sbom, policy, scan) = (
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
    );
    let key = format!("grpc-scope-{label}-{}", &repo.to_string()[..8]);
    let mut sql = String::new();
    write!(
        sql,
        "INSERT INTO repositories (id, key, name, format, repo_type, storage_path, visibility) \
         VALUES ('{repo}', '{key}', '{key}', 'generic', 'local', '/tmp/{key}', 'private'); \
         INSERT INTO artifacts (id, repository_id, path, name, size_bytes, checksum_sha256, \
         content_type, storage_key) VALUES ('{artifact}', '{repo}', 'a.bin', 'a.bin', 1, \
         repeat('a', 64), 'application/octet-stream', 'k-{artifact}'); \
         INSERT INTO sbom_documents (id, artifact_id, repository_id, format, format_version, \
         content, component_count, content_hash) VALUES ('{sbom}', '{artifact}', '{repo}', \
         'cyclonedx', '1.5', '{{\"fixture\":true}}', 1, 'fixture-hash-{label}'); \
         INSERT INTO sbom_components (sbom_id, name) VALUES ('{sbom}', 'component-{label}'); \
         INSERT INTO scan_results (id, artifact_id, repository_id, scan_type, status) VALUES \
         ('{scan}', '{artifact}', '{repo}', 'dependency', 'completed'); \
         INSERT INTO scan_findings (scan_result_id, artifact_id, severity, title, cve_id, \
         affected_component, is_acknowledged, acknowledged_reason) VALUES ('{scan}', \
         '{artifact}', 'critical', 't', 'CVE-2026-0{n}', 'component-{label}', true, \
         'accepted risk {label}'); \
         INSERT INTO scan_packages (scan_result_id, artifact_id, name, version) VALUES \
         ('{scan}', '{artifact}', 'inventory-{label}', '1.0'); \
         INSERT INTO license_policies (id, repository_id, name, allowed_licenses, \
         denied_licenses, action, is_enabled) VALUES ('{policy}', '{repo}', 'policy-{label}', \
         '{{MIT}}', '{{GPL-3.0}}', 'block', true);",
        n = if label == "a" { "111" } else { "222" },
    )
    .unwrap();
    sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
        .execute(pool)
        .await
        .expect("insert repository fixture");
    (repo, artifact, sbom, policy)
}

impl TokenPlane {
    async fn start() -> Self {
        let config = common::test_config_with_default_jwt();
        let pool = common::require_db_pool().await;
        let auth = AuthService::new(pool.clone(), config.clone());
        let admin_id = insert_scope_user(&pool, true).await;
        let plain_id = insert_scope_user(&pool, false).await;
        let (repo_a, artifact_a, sbom_a, policy_a) = insert_scope_repo(&pool, "a").await;
        let (repo_b, artifact_b, sbom_b, policy_b) = insert_scope_repo(&pool, "b").await;
        let policy_global: Uuid = sqlx::query_scalar(
            "INSERT INTO license_policies (repository_id, name, allowed_licenses, \
             denied_licenses, action, is_enabled) VALUES (NULL, $1, '{MIT}', '{GPL-3.0}', \
             'block', true) RETURNING id",
        )
        .bind(format!("grpc-scope-global-{}", Uuid::new_v4()))
        .fetch_one(&pool)
        .await
        .expect("insert global policy");

        let channel = serve_with_live_interceptor(pool.clone(), &config.jwt_secret).await;
        Self {
            pool,
            auth,
            channel,
            admin_id,
            plain_id,
            repo_a,
            repo_b,
            artifact_a,
            artifact_b,
            sbom_a,
            sbom_b,
            policy_a,
            policy_b,
            policy_global,
        }
    }

    /// Mint an API token and exchange it for a JWT, exactly as `/v2/token` does.
    async fn exchanged(&self, owner: Uuid, scopes: &[&str], repos: &[Uuid]) -> String {
        let (raw, token_id) = self
            .auth
            .generate_api_token(
                owner,
                "grpc-scope",
                scopes.iter().map(|s| s.to_string()).collect(),
                None,
            )
            .await
            .expect("mint API token");
        for repo in repos {
            sqlx::query("INSERT INTO api_token_repositories (token_id, repo_id) VALUES ($1, $2)")
                .bind(token_id)
                .bind(repo)
                .execute(&self.pool)
                .await
                .expect("pin token to repository");
        }
        let validated = self
            .auth
            .validate_api_token(&raw)
            .await
            .expect("validate API token");
        let repo_ids: Option<Vec<Uuid>> = validated.allowed_repo_ids.clone().into();
        self.auth
            .generate_tokens_with_scope(&validated.user, Some(validated.scopes.clone()), repo_ids)
            .expect("exchange for a JWT")
            .access_token
    }

    /// An interactive session JWT for `owner` (no scope or repository ceiling).
    async fn session(&self, owner: Uuid) -> String {
        let (raw, _) = self
            .auth
            .generate_api_token(
                owner,
                "grpc-scope-session",
                vec!["read:artifacts".to_string()],
                None,
            )
            .await
            .expect("mint API token");
        let user = self
            .auth
            .validate_api_token(&raw)
            .await
            .expect("validate API token")
            .user;
        self.auth
            .generate_tokens(&user)
            .expect("mint session")
            .access_token
    }

    /// What the calls in these tests could have changed. Of the global license
    /// policies only this fixture's own and the one `UpsertLicensePolicy` would
    /// create, because other tests write global policies at the same time.
    async fn fingerprint(&self) -> String {
        let row: (
            Option<String>,
            Option<String>,
            Option<String>,
            Option<String>,
        ) = sqlx::query_as(
            "SELECT \
             (SELECT string_agg(id::text || format || content_hash, ',' ORDER BY id, format) \
              FROM sbom_documents WHERE artifact_id = ANY($1)), \
             (SELECT string_agg(id::text || name || allowed_licenses::text || action, ',' \
              ORDER BY id) FROM license_policies WHERE id = ANY($2) OR repository_id = ANY($3) \
              OR (repository_id IS NULL AND name = 'grpc-scope-upsert')), \
             (SELECT string_agg(cve_id || is_acknowledged::text, ',' ORDER BY cve_id) \
              FROM scan_findings WHERE artifact_id = ANY($1)), \
             (SELECT string_agg(id::text || status, ',' ORDER BY id) \
              FROM cve_history WHERE artifact_id = ANY($1))",
        )
        .bind(vec![self.artifact_a, self.artifact_b])
        .bind(vec![self.policy_a, self.policy_b, self.policy_global])
        .bind(vec![self.repo_a, self.repo_b])
        .fetch_one(&self.pool)
        .await
        .expect("fingerprint");
        format!("{row:?}")
    }

    /// The synthetic CVE-history id the server emits for an artifact's finding.
    async fn cve_entry(&self, admin: &str, artifact: Uuid) -> String {
        CveHistoryServiceClient::new(self.channel.clone())
            .get_cve_history(authed_request(
                GetCveHistoryRequest {
                    artifact_id: artifact.to_string(),
                    status_filter: 0,
                },
                admin,
            ))
            .await
            .expect("admin reads CVE history")
            .into_inner()
            .entries
            .first()
            .expect("the fixture has a finding")
            .id
            .clone()
    }

    async fn cleanup(self) {
        for sql in [
            "DELETE FROM license_policies WHERE id = ANY($1)",
            "DELETE FROM repositories WHERE id = ANY($2)",
            "DELETE FROM users WHERE id = ANY($3)",
        ] {
            let _ = sqlx::query(sqlx::AssertSqlSafe(sql))
                .bind(vec![self.policy_a, self.policy_b, self.policy_global])
                .bind(vec![self.repo_a, self.repo_b])
                .bind(vec![self.admin_id, self.plain_id])
                .execute(&self.pool)
                .await;
        }
    }
}

/// The production wiring from `main.rs`: every service behind the interceptor,
/// with a live pool so `is_admin` comes from the database.
async fn serve_with_live_interceptor(pool: PgPool, secret: &str) -> Channel {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let sbom_server = SbomGrpcServer::new(pool.clone());
    let cve_history_server = CveHistoryGrpcServer::new(pool.clone());
    let security_policy_server = SecurityPolicyGrpcServer::new(pool.clone());
    let auth = AuthInterceptor::new(secret, Some(pool));
    let sbom_auth = auth.clone();
    let cve_auth = auth.clone();
    let policy_auth = auth;
    tokio::spawn(async move {
        #[allow(clippy::result_large_err)]
        let sbom_interceptor = move |req| sbom_auth.intercept(req);
        #[allow(clippy::result_large_err)]
        let cve_interceptor = move |req| cve_auth.intercept(req);
        #[allow(clippy::result_large_err)]
        let policy_interceptor = move |req| policy_auth.intercept(req);
        Server::builder()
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
            ))
            .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener))
            .await
            .expect("gRPC server failed");
    });
    tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;
    Channel::from_shared(format!("http://{addr}"))
        .unwrap()
        .connect()
        .await
        .expect("connect to the test gRPC server")
}

/// Every RPC the three services expose, with the ids it acts on. `required`
/// is the action scope the method's own check asks for.
#[derive(Clone, Debug)]
enum Rpc {
    GenerateSbom(String),
    GetSbom(String),
    GetSbomByArtifact(String),
    ListSbomsForArtifact(String),
    GetSbomComponents(String),
    ConvertSbom(String),
    DeleteSbom(String),
    RegenerateSbom(String),
    CheckLicenseCompliance(String),
    GetCveHistory(String),
    UpdateCveStatus(String),
    GetCveTrends(String),
    TriggerRetroactiveScan(String),
    GetLicensePolicy(String),
    UpsertLicensePolicy(String),
    DeleteLicensePolicy(String),
    ListLicensePolicies(String),
}

impl Rpc {
    fn required(&self) -> &'static str {
        match self {
            Rpc::GenerateSbom(_)
            | Rpc::RegenerateSbom(_)
            | Rpc::UpdateCveStatus(_)
            | Rpc::TriggerRetroactiveScan(_) => "write:artifacts",
            Rpc::GetSbom(_)
            | Rpc::GetSbomByArtifact(_)
            | Rpc::ListSbomsForArtifact(_)
            | Rpc::GetSbomComponents(_)
            | Rpc::ConvertSbom(_)
            | Rpc::CheckLicenseCompliance(_)
            | Rpc::GetCveHistory(_)
            | Rpc::GetCveTrends(_) => "read:artifacts",
            Rpc::DeleteSbom(_) => "delete:artifacts",
            Rpc::GetLicensePolicy(_) | Rpc::ListLicensePolicies(_) => "read:repositories",
            Rpc::UpsertLicensePolicy(_) => "write:repositories",
            Rpc::DeleteLicensePolicy(_) => "delete:repositories",
        }
    }

    /// Call the method over the wire. The success value is the response's debug
    /// text, so a test can look for what leaked.
    async fn call(&self, channel: &Channel, token: &str) -> Result<String, tonic::Status> {
        let mut sbom = SbomServiceClient::new(channel.clone());
        let mut cve = CveHistoryServiceClient::new(channel.clone());
        let mut policy = SecurityPolicyServiceClient::new(channel.clone());
        macro_rules! go {
            ($client:ident . $method:ident, $msg:expr) => {
                $client
                    .$method(authed_request($msg, token))
                    .await
                    .map(|r| format!("{:?}", r.into_inner()))
            };
        }
        match self.clone() {
            Rpc::GenerateSbom(artifact_id) => go!(
                sbom.generate_sbom,
                GenerateSbomRequest {
                    artifact_id,
                    format: SbomFormat::Spdx.into(),
                    force_regenerate: false,
                }
            ),
            Rpc::GetSbom(id) => go!(sbom.get_sbom, GetSbomRequest { id }),
            Rpc::GetSbomByArtifact(artifact_id) => go!(
                sbom.get_sbom_by_artifact,
                GetSbomByArtifactRequest {
                    artifact_id,
                    format: SbomFormat::Cyclonedx.into(),
                }
            ),
            Rpc::ListSbomsForArtifact(artifact_id) => {
                go!(
                    sbom.list_sboms_for_artifact,
                    ListSbomsRequest { artifact_id }
                )
            }
            Rpc::GetSbomComponents(sbom_id) => go!(
                sbom.get_sbom_components,
                GetSbomComponentsRequest {
                    sbom_id,
                    page_size: 0,
                    page_token: String::new(),
                }
            ),
            Rpc::ConvertSbom(sbom_id) => go!(
                sbom.convert_sbom,
                ConvertSbomRequest {
                    sbom_id,
                    target_format: SbomFormat::Spdx.into(),
                }
            ),
            Rpc::DeleteSbom(id) => go!(sbom.delete_sbom, DeleteSbomRequest { id }),
            Rpc::RegenerateSbom(artifact_id) => go!(
                sbom.regenerate_sbom,
                RegenerateSbomRequest {
                    artifact_id,
                    format: SbomFormat::Cyclonedx.into(),
                }
            ),
            Rpc::CheckLicenseCompliance(repository_id) => go!(
                sbom.check_license_compliance,
                CheckLicenseComplianceRequest {
                    licenses: vec!["GPL-3.0".to_string()],
                    repository_id,
                }
            ),
            Rpc::GetCveHistory(artifact_id) => go!(
                cve.get_cve_history,
                GetCveHistoryRequest {
                    artifact_id,
                    status_filter: 0,
                }
            ),
            Rpc::UpdateCveStatus(id) => go!(
                cve.update_cve_status,
                UpdateCveStatusRequest {
                    id,
                    status: CveStatus::Open.into(),
                    reason: "grpc-scope".to_string(),
                }
            ),
            Rpc::GetCveTrends(repository_id) => go!(
                cve.get_cve_trends,
                GetCveTrendsRequest {
                    repository_id,
                    days: 30,
                }
            ),
            Rpc::TriggerRetroactiveScan(repository_id) => go!(
                cve.trigger_retroactive_scan,
                RetroactiveScanRequest {
                    repository_id,
                    max_artifact_age_days: 90,
                }
            ),
            Rpc::GetLicensePolicy(repository_id) => {
                go!(
                    policy.get_license_policy,
                    GetLicensePolicyRequest { repository_id }
                )
            }
            Rpc::UpsertLicensePolicy(repository_id) => go!(
                policy.upsert_license_policy,
                UpsertLicensePolicyRequest {
                    policy: Some(ProtoLicensePolicy {
                        repository_id,
                        name: "grpc-scope-upsert".to_string(),
                        allowed_licenses: vec!["MIT".to_string()],
                        allow_unknown: true,
                        action: PolicyAction::Allow.into(),
                        is_enabled: true,
                        ..Default::default()
                    }),
                }
            ),
            Rpc::DeleteLicensePolicy(id) => {
                go!(
                    policy.delete_license_policy,
                    DeleteLicensePolicyRequest { id }
                )
            }
            Rpc::ListLicensePolicies(repository_id) => {
                go!(
                    policy.list_license_policies,
                    ListLicensePoliciesRequest { repository_id }
                )
            }
        }
    }
}

/// Every method aimed at one repository's objects.
fn rpcs_on(artifact: Uuid, sbom: Uuid, repo: Uuid, cve: &str, policy: Uuid) -> Vec<Rpc> {
    let (artifact, sbom, repo, policy) = (
        artifact.to_string(),
        sbom.to_string(),
        repo.to_string(),
        policy.to_string(),
    );
    vec![
        Rpc::GenerateSbom(artifact.clone()),
        Rpc::GetSbom(sbom.clone()),
        Rpc::GetSbomByArtifact(artifact.clone()),
        Rpc::ListSbomsForArtifact(artifact.clone()),
        Rpc::GetSbomComponents(sbom.clone()),
        Rpc::ConvertSbom(sbom.clone()),
        Rpc::DeleteSbom(sbom),
        Rpc::RegenerateSbom(artifact.clone()),
        Rpc::CheckLicenseCompliance(repo.clone()),
        Rpc::GetCveHistory(artifact),
        Rpc::UpdateCveStatus(cve.to_string()),
        Rpc::GetCveTrends(repo.clone()),
        Rpc::TriggerRetroactiveScan(repo.clone()),
        Rpc::GetLicensePolicy(repo.clone()),
        Rpc::UpsertLicensePolicy(repo.clone()),
        Rpc::DeleteLicensePolicy(policy),
        Rpc::ListLicensePolicies(repo),
    ]
}

const SIX_SCOPES: [&str; 6] = [
    "read:artifacts",
    "write:artifacts",
    "delete:artifacts",
    "read:repositories",
    "write:repositories",
    "delete:repositories",
];

/// GHSA-vvc3 on the gRPC plane: an admin-owned token whose scope ceiling does
/// not grant `admin` is not an admin, even holding the method's own scope.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore] // Requires database
async fn test_scope_ceiling_narrow_admin_token_is_refused_on_every_method() {
    let p = TokenPlane::start().await;
    let admin = p.session(p.admin_id).await;
    let cve = p.cve_entry(&admin, p.artifact_b).await;
    let before = p.fingerprint().await;

    let mut reached = Vec::new();
    for rpc in rpcs_on(p.artifact_b, p.sbom_b, p.repo_b, &cve, p.policy_b) {
        let token = p.exchanged(p.admin_id, &[rpc.required()], &[]).await;
        match rpc.call(&p.channel, &token).await {
            Err(s) if s.code() == Code::PermissionDenied => {}
            other => reached.push(format!("{rpc:?} -> {other:?}")),
        }
    }
    let after = p.fingerprint().await;
    p.cleanup().await;
    assert!(
        reached.is_empty(),
        "a narrow-scoped admin token reached: {reached:#?}"
    );
    assert_eq!(before, after, "a refused call must change nothing");
}

/// A token restricted to some repositories is not an admin on this plane, as on
/// REST, whatever its scopes: every method refuses it, on its own repository, on
/// another one and instance-wide.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore] // Requires database
async fn test_scope_ceiling_repo_restricted_token_is_refused_on_every_method() {
    let p = TokenPlane::start().await;
    let admin = p.session(p.admin_id).await;
    let cve_a = p.cve_entry(&admin, p.artifact_a).await;
    let cve_b = p.cve_entry(&admin, p.artifact_b).await;
    // A curated row has an id of its own and is resolved separately from the
    // scan-derived ids above.
    let curated_b: Uuid = sqlx::query_scalar(
        "INSERT INTO cve_history (artifact_id, cve_id, status) \
         VALUES ($1, 'CVE-2026-0333', 'acknowledged') RETURNING id",
    )
    .bind(p.artifact_b)
    .fetch_one(&p.pool)
    .await
    .expect("insert curated CVE history row");
    let token = p.exchanged(p.admin_id, &["admin"], &[p.repo_a]).await;
    let before = p.fingerprint().await;

    let mut rpcs = rpcs_on(p.artifact_a, p.sbom_a, p.repo_a, &cve_a, p.policy_a);
    rpcs.extend(rpcs_on(
        p.artifact_b,
        p.sbom_b,
        p.repo_b,
        &cve_b,
        p.policy_b,
    ));
    rpcs.extend([
        Rpc::UpdateCveStatus(curated_b.to_string()),
        Rpc::CheckLicenseCompliance(String::new()),
        Rpc::GetCveTrends(String::new()),
        Rpc::TriggerRetroactiveScan(String::new()),
        Rpc::GetLicensePolicy(String::new()),
        Rpc::UpsertLicensePolicy(String::new()),
        Rpc::DeleteLicensePolicy(p.policy_global.to_string()),
        Rpc::ListLicensePolicies(String::new()),
    ]);
    let mut accepted = Vec::new();
    for rpc in rpcs {
        match rpc.call(&p.channel, &token).await {
            Err(s) if s.code() == Code::PermissionDenied => {}
            other => accepted.push(format!("{rpc:?} -> {other:?}")),
        }
    }
    let after = p.fingerprint().await;
    p.cleanup().await;
    assert!(
        accepted.is_empty(),
        "a repository-restricted token was accepted: {accepted:#?}"
    );
    assert_eq!(before, after, "a refused call must change nothing");
}

/// The controls: who still gets in, and who never did.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore] // Requires database
async fn test_scope_ceiling_controls_session_admin_scope_and_non_admin() {
    let p = TokenPlane::start().await;
    let admin = p.session(p.admin_id).await;
    let cve = p.cve_entry(&admin, p.artifact_b).await;
    let plain_session = p.session(p.plain_id).await;
    let plain_token = p.exchanged(p.plain_id, &SIX_SCOPES, &[]).await;

    let reads = [
        Rpc::GetSbom(p.sbom_b.to_string()),
        Rpc::GetCveHistory(p.artifact_b.to_string()),
        Rpc::GetCveTrends(String::new()),
        Rpc::ListLicensePolicies(String::new()),
        Rpc::GetLicensePolicy(String::new()),
    ];
    for token in [
        admin.clone(),
        p.exchanged(p.admin_id, &["admin"], &[]).await,
        p.exchanged(p.admin_id, &["*"], &[]).await,
    ] {
        for rpc in &reads {
            rpc.call(&p.channel, &token)
                .await
                .unwrap_or_else(|s| panic!("{rpc:?} must pass for a full admin: {s:?}"));
        }
    }

    let before = p.fingerprint().await;
    let mut reached = Vec::new();
    for token in [&plain_session, &plain_token] {
        for rpc in rpcs_on(p.artifact_b, p.sbom_b, p.repo_b, &cve, p.policy_b) {
            match rpc.call(&p.channel, token).await {
                Err(s) if s.code() == Code::PermissionDenied => {}
                other => reached.push(format!("{rpc:?} -> {other:?}")),
            }
        }
    }
    let after = p.fingerprint().await;
    p.cleanup().await;
    assert!(reached.is_empty(), "a non-admin reached: {reached:#?}");
    assert_eq!(before, after);
}
