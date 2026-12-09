//! Optional synchronous operator policy at the shared download gate.

use std::future::Future;
use std::net::IpAddr;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use moka::{future::Cache, Expiry};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use uuid::Uuid;

use crate::config::{DownloadDecisionConfig, DownloadDecisionFailureMode};
use crate::error::{AppError, Result};
use crate::util::request_context::{
    current_client_ip, current_correlation_id, current_principal, RequestPrincipal,
};

use super::{
    audit_service::{audit_fire_and_forget, AuditAction, AuditEntry, ResourceType},
    metrics_service, webhook_signing,
};

#[derive(Clone)]
struct Caller {
    user: Option<RequestPrincipal>,
    client_ip: Option<IpAddr>,
    correlation_id: Option<String>,
}

impl Caller {
    fn current() -> Self {
        Self {
            user: current_principal(),
            client_ip: current_client_ip(),
            correlation_id: current_correlation_id().map(|id| id.into_string()),
        }
    }
}

/// Proxy reads precede format-specific scanning. Capture their caller while
/// authentication is scoped, then decide before releasing a successful response.
pub struct PendingProxyDecision {
    target: Target,
    caller: Caller,
    sha256: Option<String>,
}

tokio::task_local! {
    static PROXY_DOWNLOADS: Mutex<Vec<PendingProxyDecision>>;
}

/// Scope the proxy candidates around a request, preserving scan refusal ordering.
pub async fn with_proxy_scope<F: std::future::Future>(
    future: F,
) -> (F::Output, Vec<PendingProxyDecision>) {
    PROXY_DOWNLOADS
        .scope(Mutex::new(Vec::new()), async {
            let output = future.await;
            let pending = PROXY_DOWNLOADS
                .with(|queue| std::mem::take(&mut *queue.lock().expect("proxy decisions lock")));
            (output, pending)
        })
        .await
}

/// Record a successful proxy read or redirect probe. No work when disabled.
pub(crate) fn note_proxy_download(repository: &str, path: &str) {
    note_proxy_download_with_checksum(repository, path, None);
}

/// Retain a checksum already read from the sidecar for a pre-catalog object.
pub(crate) fn note_proxy_download_with_checksum(
    repository: &str,
    path: &str,
    sha256: Option<&str>,
) {
    note_download(
        repository,
        || Target::Proxy {
            repository: repository.into(),
            path: super::proxy_service::normalize_cache_path(path).into(),
        },
        sha256,
    );
}

/// Stored OCI blobs have their own catalog and bypass proxy-cache readers.
pub(crate) fn note_oci_blob_download(repository: &str, image: &str, digest: &str) {
    note_download(
        repository,
        || Target::OciBlob {
            repository: repository.into(),
            path: format!("v2/{image}/blobs/{digest}"),
            digest: digest.into(),
        },
        digest.strip_prefix("sha256:"),
    );
}

fn note_download(repository: &str, target: impl FnOnce() -> Target, sha256: Option<&str>) {
    let Some(Some(service)) = SERVICE.get() else {
        return;
    };
    if !service.includes_repository(repository) {
        return;
    }
    let _ = PROXY_DOWNLOADS.try_with(|queue| {
        let mut queue = queue.lock().expect("proxy decisions lock");
        let target = target();
        let sha256 = sha256.filter(|value| !value.is_empty());
        if let Some(pending) = queue.iter_mut().find(|pending| pending.target == target) {
            if pending.sha256.is_none() {
                pending.sha256 = sha256.map(str::to_owned);
            }
        } else {
            queue.push(PendingProxyDecision {
                target,
                caller: Caller::current(),
                sha256: sha256.map(str::to_owned),
            });
        }
    });
}

/// Decide all proxy bytes contributing to a successful response before sending
/// its headers, including any presigned location. Failed responses skip this.
pub async fn enforce_pending_proxy(db: &PgPool, pending: Vec<PendingProxyDecision>) -> Result<()> {
    let Some(Some(service)) = SERVICE.get() else {
        return Ok(());
    };
    for pending in pending {
        service
            .enforce_as(db, pending.target, pending.caller, pending.sha256)
            .await?;
    }
    Ok(())
}

static SERVICE: OnceLock<Option<DownloadDecisionService>> = OnceLock::new();
const MAX_RESPONSE_BYTES: usize = 16 * 1024;
const MAX_REASON_CHARS: usize = 1024;
const MAX_TTL_SECONDS: u64 = 86_400;

/// Install once at startup, after configuration validation and before serving.
pub fn initialize(config: &DownloadDecisionConfig) -> Result<()> {
    let service = config
        .url
        .as_ref()
        .map(|_| DownloadDecisionService::new(config.clone()))
        .transpose()?;
    tracing::info!(
        enabled = config.url.is_some(),
        endpoint_scheme = config.url.as_ref().map(url::Url::scheme),
        endpoint_host = config.url.as_ref().and_then(|url| url.host_str()),
        endpoint_port = config.url.as_ref().and_then(url::Url::port_or_known_default),
        endpoint_path = config.url.as_ref().map(url::Url::path),
        timeout_ms = config.timeout_ms,
        failure_mode = ?config.failure_mode,
        cache_ttl_seconds = config.cache_ttl_seconds,
        repositories = ?config.repositories,
        signed = config.secret.is_some(),
        "external download decision configured"
    );
    SERVICE
        .set(service)
        .map_err(|_| AppError::Config("download decision already initialized".into()))
}

/// A single pointer check when disabled; no context, DB or client work.
pub fn enabled() -> bool {
    SERVICE.get().is_some_and(Option::is_some)
}

#[derive(Debug, Clone, Hash, PartialEq, Eq)]
enum Target {
    Artifact(Uuid),
    Proxy {
        repository: String,
        path: String,
    },
    OciBlob {
        repository: String,
        path: String,
        digest: String,
    },
}

#[derive(Debug, Clone, Hash, PartialEq, Eq)]
struct DecisionKey {
    target: Target,
    user: Option<Uuid>,
    client_ip: Option<IpAddr>,
}

#[derive(Clone)]
struct Answer {
    denial: Option<String>,
    ttl: Duration,
}

struct AnswerExpiry;
impl Expiry<DecisionKey, Answer> for AnswerExpiry {
    fn expire_after_create(
        &self,
        _key: &DecisionKey,
        value: &Answer,
        _now: Instant,
    ) -> Option<Duration> {
        Some(value.ttl)
    }
    fn expire_after_read(
        &self,
        _key: &DecisionKey,
        _value: &Answer,
        _now: Instant,
        remaining: Option<Duration>,
        _last_modified_at: Instant,
    ) -> Option<Duration> {
        remaining
    }
    fn expire_after_update(
        &self,
        _key: &DecisionKey,
        value: &Answer,
        _now: Instant,
        _remaining: Option<Duration>,
    ) -> Option<Duration> {
        Some(value.ttl)
    }
}

#[derive(Serialize, sqlx::FromRow)]
struct ArtifactMetadata {
    repository: String,
    repository_type: String,
    format: String,
    artifact_id: Option<Uuid>,
    path: String,
    package: Option<String>,
    version: Option<String>,
    sha256: Option<String>,
}

#[derive(Serialize)]
struct DecisionRequest {
    #[serde(flatten)]
    artifact: ArtifactMetadata,
    user: Option<RequestPrincipal>,
    client_ip: Option<IpAddr>,
    correlation_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Decision {
    Allow,
    Deny,
}

#[derive(Deserialize)]
struct DecisionResponse {
    decision: Decision,
    reason: Option<String>,
    ttl_seconds: Option<u64>,
}

struct DownloadDecisionService {
    config: DownloadDecisionConfig,
    client: reqwest::Client,
    cache: Cache<DecisionKey, Answer>,
    proxy_ids: Cache<Target, Uuid>,
}

impl DownloadDecisionService {
    fn new(config: DownloadDecisionConfig) -> Result<Self> {
        let client = super::http_client::download_decision_client_builder(
            config.url.as_ref().expect("enabled endpoint"),
        )
        .timeout(Duration::from_millis(config.timeout_ms))
        .build()
        .map_err(|_| AppError::Config("could not build download decision HTTP client".into()))?;
        Ok(Self {
            config,
            client,
            proxy_ids: Cache::builder()
                .max_capacity(10_000)
                .time_to_live(Duration::from_secs(MAX_TTL_SECONDS))
                .build(),
            cache: Cache::builder()
                .max_capacity(10_000)
                .expire_after(AnswerExpiry)
                .build(),
        })
    }

    fn includes_repository(&self, key: &str) -> bool {
        self.config.repositories.is_empty()
            || self.config.repositories.iter().any(|repo| repo == key)
    }

    async fn metadata(&self, db: &PgPool, target: &Target) -> Result<Option<ArtifactMetadata>> {
        // Runtime queries deliberately leave the SQLx offline cache unchanged.
        let row = match target {
            Target::Artifact(id) => sqlx::query_as::<_, ArtifactMetadata>(
                "SELECT r.key AS repository, r.repo_type::text AS repository_type, r.format::text AS format, \
                 a.id AS artifact_id, a.path, NULLIF(a.name, '') AS package, a.version, a.checksum_sha256 AS sha256 \
                 FROM artifacts a JOIN repositories r ON r.id = a.repository_id WHERE a.id = $1"
            ).bind(id).fetch_optional(db).await,
            Target::OciBlob { repository, path, digest } => sqlx::query_as::<_, ArtifactMetadata>(
                "SELECT r.key AS repository, r.repo_type::text AS repository_type, r.format::text AS format, \
                 b.id AS artifact_id, $2::text AS path, NULL::text AS package, NULL::text AS version, \
                 CASE WHEN b.digest LIKE 'sha256:%' THEN SUBSTRING(b.digest FROM 8) END AS sha256 \
                 FROM repositories r LEFT JOIN oci_blobs b ON b.repository_id = r.id AND b.digest = $3 \
                 WHERE r.key = $1"
            ).bind(repository).bind(path).bind(digest).fetch_optional(db).await,
            Target::Proxy { repository, path } => sqlx::query_as::<_, ArtifactMetadata>(
                "SELECT r.key AS repository, r.repo_type::text AS repository_type, r.format::text AS format, \
                 p.id AS artifact_id, $2::text AS path, NULL::text AS package, NULL::text AS version, p.checksum_sha256 AS sha256 \
                 FROM repositories r LEFT JOIN proxy_cache_artifacts p ON p.repository_id = r.id AND p.path = $2 \
                 WHERE r.key = $1"
            ).bind(repository).bind(path).fetch_optional(db).await,
        }.map_err(|e| AppError::Database(e.to_string()))?;
        Ok(row)
    }

    async fn call(&self, request: &DecisionRequest) -> std::result::Result<Answer, &'static str> {
        let started = Instant::now();
        let result = self.call_inner(request).await;
        metrics_service::record_download_decision_latency(started.elapsed());
        result
    }

    async fn call_inner(
        &self,
        request: &DecisionRequest,
    ) -> std::result::Result<Answer, &'static str> {
        let body = serde_json::to_vec(request).map_err(|_| "request encoding failed")?;
        let mut builder = self
            .client
            .post(self.config.url.as_ref().expect("enabled endpoint").clone())
            .header(reqwest::header::CONTENT_TYPE, "application/json");
        if let Some(secret) = &self.config.secret {
            builder = builder.header(
                "X-ArtifactKeeper-Signature",
                webhook_signing::render_header(chrono::Utc::now().timestamp(), &body, &[secret]),
            );
        }
        let mut response = builder
            .body(body)
            .send()
            .await
            .map_err(|_| "endpoint request failed or timed out")?;
        if !response.status().is_success() {
            return Err("endpoint returned a non-success status");
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| "endpoint response failed or timed out")?
        {
            if bytes.len().saturating_add(chunk.len()) > MAX_RESPONSE_BYTES {
                return Err("endpoint response too large");
            }
            bytes.extend_from_slice(&chunk);
        }
        let response: DecisionResponse =
            serde_json::from_slice(&bytes).map_err(|_| "invalid endpoint answer")?;
        let denial = match response.decision {
            Decision::Allow => None,
            Decision::Deny => Some(sanitize_reason(
                response.reason.as_deref().unwrap_or("consumption refused"),
            )),
        };
        metrics_service::record_download_decision(if denial.is_some() { "deny" } else { "allow" });
        Ok(Answer {
            denial,
            ttl: Duration::from_secs(
                response
                    .ttl_seconds
                    .unwrap_or(self.config.cache_ttl_seconds)
                    .min(MAX_TTL_SECONDS),
            ),
        })
    }

    async fn load(
        &self,
        db: &PgPool,
        key: &DecisionKey,
        caller: Caller,
        known_sha256: Option<&str>,
    ) -> Result<Answer> {
        let Some(mut artifact) = self.metadata(db, &key.target).await? else {
            if !matches!(key.target, Target::Artifact(_)) {
                return Err(AppError::Internal(
                    "download repository metadata unavailable".into(),
                ));
            }
            return Ok(Answer {
                denial: None,
                ttl: Duration::ZERO,
            });
        };
        if !self.includes_repository(&artifact.repository) {
            return Ok(Answer {
                denial: None,
                ttl: Duration::ZERO,
            });
        }
        if let Some(sha256) = known_sha256 {
            artifact.sha256 = Some(sha256.to_owned());
        }
        let request = DecisionRequest {
            artifact,
            user: caller.user,
            client_ip: key.client_ip,
            correlation_id: caller.correlation_id,
        };
        let catalog_id = match &key.target {
            Target::Proxy { .. } | Target::OciBlob { .. } => request.artifact.artifact_id,
            Target::Artifact(_) => None,
        };
        let answer = self
            .call(&request)
            .await
            .map_err(|message| AppError::Internal(message.into()))?;
        if self.config.cache_ttl_seconds != 0 {
            if let Some(id) = catalog_id {
                let mut canonical_key = key.clone();
                canonical_key.target = Target::Artifact(id);
                self.cache.insert(canonical_key, answer.clone()).await;
                self.proxy_ids.insert(key.target.clone(), id).await;
            } else if !matches!(key.target, Target::Artifact(_)) {
                self.proxy_ids.invalidate(&key.target).await;
            }
        }
        Ok(answer)
    }

    async fn answer(
        &self,
        key: &DecisionKey,
        load: impl Future<Output = Result<Answer>>,
    ) -> Answer {
        let result = if self.config.cache_ttl_seconds == 0 {
            load.await
        } else if let Some(answer) = self.cache.get(key).await {
            metrics_service::record_download_decision("cache_hit");
            Ok(answer)
        } else {
            self.cache
                .try_get_with(key.clone(), load)
                .await
                .map_err(|_| AppError::Internal("download decision unavailable".into()))
        };
        match result {
            Ok(answer) => answer,
            Err(_) => {
                let open = self.config.failure_mode == DownloadDecisionFailureMode::Open;
                metrics_service::record_download_decision(if open {
                    "error_open"
                } else {
                    "error_closed"
                });
                tracing::warn!(failure_mode = ?self.config.failure_mode, "external download decision endpoint unavailable");
                if open {
                    return Answer {
                        denial: None,
                        ttl: Duration::ZERO,
                    };
                }
                Answer {
                    denial: Some("decision service unavailable".into()),
                    ttl: Duration::ZERO,
                }
            }
        }
    }

    async fn enforce(&self, db: &PgPool, target: Target) -> Result<()> {
        self.enforce_as(db, target, Caller::current(), None).await
    }

    async fn enforce_as(
        &self,
        db: &PgPool,
        target: Target,
        caller: Caller,
        sha256: Option<String>,
    ) -> Result<()> {
        let user = caller.user.clone();
        let key = DecisionKey {
            target,
            user: user.as_ref().map(|u| u.id),
            client_ip: caller.client_ip,
        };
        let mut cache_key = key.clone();
        if self.config.cache_ttl_seconds != 0 && !matches!(key.target, Target::Artifact(_)) {
            if let Some(id) = self.proxy_ids.get(&key.target).await {
                cache_key.target = Target::Artifact(id);
            }
        }
        let answer = self
            .answer(&cache_key, self.load(db, &key, caller, sha256.as_deref()))
            .await;
        self.finish(db, &key, user, answer).await
    }

    async fn finish(
        &self,
        db: &PgPool,
        key: &DecisionKey,
        user: Option<RequestPrincipal>,
        answer: Answer,
    ) -> Result<()> {
        if let Some(reason) = answer.denial {
            tracing::info!(target = ?key.target, user_id = ?key.user, reason, "external download decision denied");
            let mut entry = AuditEntry::new(AuditAction::PermissionDenied, ResourceType::Artifact)
                .details(
                    serde_json::json!({"source": "external_download_decision", "reason": reason,
                        "repository": match &key.target {
                            Target::Proxy { repository, .. } | Target::OciBlob { repository, .. } => Some(repository),
                            Target::Artifact(_) => None,
                        },
                        "path": match &key.target {
                            Target::Proxy { path, .. } | Target::OciBlob { path, .. } => Some(path),
                            Target::Artifact(_) => None,
                        }}),
                );
            if let Target::Artifact(id) = &key.target {
                entry = entry.resource(*id);
            }
            if let Some(user) = user {
                entry = entry.user(user.id).actor_name(user.username);
            }
            audit_fire_and_forget(db.clone(), entry).await;
            return Err(AppError::Authorization(format!(
                "Artifact download blocked by external decision: {reason}"
            )));
        }
        Ok(())
    }
}

fn sanitize_reason(reason: &str) -> String {
    reason
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_REASON_CHARS)
        .collect()
}

/// Run after the repository's quarantine and scan-policy checks.
pub async fn enforce(db: &PgPool, artifact_id: Uuid) -> Result<()> {
    let Some(Some(service)) = SERVICE.get() else {
        return Ok(());
    };
    service.enforce(db, Target::Artifact(artifact_id)).await
}

/// Proxy caches have their own catalog and can predate its introduction.
pub async fn enforce_proxy(db: &PgPool, repository: &str, path: &str) -> Result<()> {
    let Some(Some(service)) = SERVICE.get() else {
        return Ok(());
    };
    if !service.includes_repository(repository) {
        return Ok(());
    }
    let target = Target::Proxy {
        repository: repository.into(),
        path: path.into(),
    };
    if PROXY_DOWNLOADS.try_with(|_| ()).is_ok() {
        note_proxy_download(repository, path);
        return Ok(());
    }
    service.enforce(db, target).await
}

#[allow(clippy::disallowed_methods)]
// streaming-invariant: test module exempt — bounded error-body assertions are not an artifact path (#1608).
#[cfg(ak_test_shard = "services-1")]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::request_context::{
        with_client_ip_scope, with_correlation_scope, with_principal_scope, CorrelationId,
    };
    use axum::{body::to_bytes, http::StatusCode, response::IntoResponse};
    use wiremock::{
        matchers::{method, path},
        Mock, MockServer, ResponseTemplate,
    };

    fn config(values: &[(&str, &str)]) -> Result<DownloadDecisionConfig> {
        DownloadDecisionConfig::from_values(|key| {
            values
                .iter()
                .find(|(k, _)| *k == key)
                .map(|(_, v)| (*v).to_owned())
        })
    }

    fn service(
        server: &MockServer,
        mode: DownloadDecisionFailureMode,
        ttl: u64,
    ) -> DownloadDecisionService {
        DownloadDecisionService::new(DownloadDecisionConfig {
            url: Some(url::Url::parse(&server.uri()).unwrap()),
            failure_mode: mode,
            timeout_ms: 500,
            cache_ttl_seconds: ttl,
            ..DownloadDecisionConfig::default()
        })
        .unwrap()
    }

    fn request() -> DecisionRequest {
        let caller = Caller::current();
        DecisionRequest {
            artifact: ArtifactMetadata {
                repository: "npm-remote".into(),
                repository_type: "remote".into(),
                format: "npm".into(),
                artifact_id: Some(Uuid::from_u128(1)),
                path: "lodash/-/lodash-4.17.21.tgz".into(),
                package: Some("lodash".into()),
                version: Some("4.17.21".into()),
                sha256: Some("abc123".into()),
            },
            user: caller.user,
            client_ip: caller.client_ip,
            correlation_id: caller.correlation_id,
        }
    }

    fn key(user: Option<Uuid>, ip: Option<IpAddr>) -> DecisionKey {
        DecisionKey {
            target: Target::Artifact(Uuid::from_u128(1)),
            user,
            client_ip: ip,
        }
    }

    async fn ask(service: &DownloadDecisionService, key: &DecisionKey) -> Answer {
        service
            .answer(key, async {
                service
                    .call(&request())
                    .await
                    .map_err(|message| AppError::Internal(message.into()))
            })
            .await
    }

    async fn mount(server: &MockServer, response: ResponseTemplate) {
        Mock::given(method("POST"))
            .and(path("/"))
            .respond_with(response)
            .mount(server)
            .await;
    }

    #[test]
    fn config_defaults_and_disabled_urls() {
        for values in [
            vec![],
            vec![("AK_DOWNLOAD_DECISION_URL", "")],
            vec![("AK_DOWNLOAD_DECISION_URL", "  ")],
        ] {
            let settings = config(&values).unwrap();
            assert!(settings.url.is_none());
            assert_eq!(settings.timeout_ms, 2000);
            assert_eq!(settings.failure_mode, DownloadDecisionFailureMode::Closed);
            assert_eq!(settings.cache_ttl_seconds, 60);
            assert!(settings.secret.is_none());
            assert!(settings.repositories.is_empty());
        }
    }

    #[test]
    fn config_validates_transport_and_bounds_without_echoing_credentials() {
        for endpoint in [
            "https://policy.example.com/check?token=hidden",
            "http://localhost:1234",
            "http://127.0.0.2",
            "http://[::1]",
        ] {
            assert!(
                config(&[("AK_DOWNLOAD_DECISION_URL", endpoint)]).is_ok(),
                "{endpoint}"
            );
        }
        for endpoint in [
            "http://policy.example.com",
            "http://localhost.example.com",
            "http://0.0.0.0",
            "ftp://policy.example.com",
            "file:///tmp/policy",
            "not a URL",
            "https://alice:hidden@policy.example.com",
            "https://policy.example.com/#hidden",
        ] {
            let error = config(&[("AK_DOWNLOAD_DECISION_URL", endpoint)])
                .err()
                .unwrap()
                .to_string();
            assert!(error.contains("AK_DOWNLOAD_DECISION_URL"));
            assert!(!error.contains("hidden"));
        }
        for (name, invalid) in [
            ("TIMEOUT_MS", "49"),
            ("TIMEOUT_MS", "30001"),
            ("TIMEOUT_MS", "invalid"),
            ("CACHE_TTL_SECONDS", "86401"),
            ("CACHE_TTL_SECONDS", "-1"),
            ("FAILURE_MODE", "ignore"),
        ] {
            assert!(config(&[(&format!("AK_DOWNLOAD_DECISION_{name}"), invalid)]).is_err());
        }
        let settings = config(&[
            ("AK_DOWNLOAD_DECISION_TIMEOUT_MS", "30000"),
            ("AK_DOWNLOAD_DECISION_FAILURE_MODE", "open"),
            ("AK_DOWNLOAD_DECISION_CACHE_TTL_SECONDS", "0"),
            (
                "AK_DOWNLOAD_DECISION_REPOSITORIES",
                " npm-remote, maven-remote , ,",
            ),
            ("AK_DOWNLOAD_DECISION_SECRET", "test-secret"),
        ])
        .unwrap();
        assert_eq!(settings.timeout_ms, 30000);
        assert_eq!(settings.failure_mode, DownloadDecisionFailureMode::Open);
        assert_eq!(settings.cache_ttl_seconds, 0);
        assert_eq!(settings.repositories, ["npm-remote", "maven-remote"]);
        assert_eq!(settings.secret.as_deref(), Some("test-secret"));
    }

    #[tokio::test]
    async fn feature_off_does_not_touch_database_or_endpoint() {
        let server = MockServer::start().await;
        let db = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgresql://127.0.0.1:1/unused")
            .unwrap();
        assert!(!enabled());
        enforce(&db, Uuid::new_v4()).await.unwrap();
        enforce_proxy(&db, "npm-remote", "lodash").await.unwrap();
        assert!(server.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn allow_and_deny_with_sanitized_visible_reason() {
        let server = MockServer::start().await;
        let service = service(&server, DownloadDecisionFailureMode::Closed, 0);
        mount(
            &server,
            ResponseTemplate::new(200).set_body_json(serde_json::json!({"decision": "allow"})),
        )
        .await;
        assert!(ask(&service, &key(None, None)).await.denial.is_none());
        server.reset().await;
        mount(&server, ResponseTemplate::new(200).set_body_json(serde_json::json!({"decision": "deny", "reason": "CVE-2026-0001\nrequest an exception\u{0}", "ttl_seconds": 300}))).await;
        let answer = ask(&service, &key(None, None)).await;
        assert_eq!(answer.ttl, Duration::from_secs(300));
        let reason = answer.denial.clone().unwrap();
        assert_eq!(reason, "CVE-2026-0001request an exception");
        let db = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgresql://127.0.0.1:1/unused")
            .unwrap();
        let response = service
            .finish(
                &db,
                &key(None, None),
                None,
                Answer {
                    denial: Some(reason.clone()),
                    ttl: answer.ttl,
                },
            )
            .await
            .unwrap_err()
            .into_response();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let body = to_bytes(response.into_body(), 4096).await.unwrap();
        assert!(String::from_utf8_lossy(&body).contains(&reason));
        assert_eq!(
            sanitize_reason(&"é".repeat(2048)).chars().count(),
            MAX_REASON_CHARS
        );
    }

    #[tokio::test]
    async fn endpoint_failures_obey_each_failure_mode_and_are_not_cached() {
        let server = MockServer::start().await;
        for mode in [
            DownloadDecisionFailureMode::Open,
            DownloadDecisionFailureMode::Closed,
        ] {
            for template in [
                ResponseTemplate::new(500),
                ResponseTemplate::new(200)
                    .set_delay(Duration::from_millis(1000))
                    .set_body_json(serde_json::json!({"decision": "allow"})),
                ResponseTemplate::new(200).set_body_string("not JSON"),
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"decision": "unknown"})),
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"decision": "allow", "ttl_seconds": -1})),
                ResponseTemplate::new(200).set_body_string("x".repeat(MAX_RESPONSE_BYTES + 1)),
                ResponseTemplate::new(302)
                    .insert_header("Location", "https://policy.example.com/check"),
            ] {
                server.reset().await;
                mount(&server, template).await;
                let service = service(&server, mode, 60);
                for _ in 0..2 {
                    let answer = ask(&service, &key(None, None)).await;
                    assert_eq!(
                        answer.denial.is_none(),
                        mode == DownloadDecisionFailureMode::Open
                    );
                }
                assert_eq!(server.received_requests().await.unwrap().len(), 2);
            }
        }
    }

    #[tokio::test]
    async fn connection_failure_uses_failure_mode() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);
        for mode in [
            DownloadDecisionFailureMode::Open,
            DownloadDecisionFailureMode::Closed,
        ] {
            let service = DownloadDecisionService::new(DownloadDecisionConfig {
                url: Some(url::Url::parse(&format!("http://{address}/")).unwrap()),
                failure_mode: mode,
                ..DownloadDecisionConfig::default()
            })
            .unwrap();
            assert_eq!(
                ask(&service, &key(None, None)).await.denial.is_none(),
                mode == DownloadDecisionFailureMode::Open
            );
        }
    }

    #[tokio::test]
    async fn signed_request_and_principal_context_are_preserved() {
        let server = MockServer::start().await;
        mount(
            &server,
            ResponseTemplate::new(200).set_body_json(serde_json::json!({"decision": "allow"})),
        )
        .await;
        let mut service = service(&server, DownloadDecisionFailureMode::Closed, 0);
        service.config.secret = Some("test-secret".into());
        let principal = RequestPrincipal {
            id: Uuid::from_u128(2),
            username: "alice".into(),
        };
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        with_principal_scope(
            Some(principal.clone()),
            with_client_ip_scope(
                Some(ip),
                with_correlation_scope(CorrelationId::new("request-123"), async {
                    assert!(ask(&service, &key(Some(principal.id), Some(ip)))
                        .await
                        .denial
                        .is_none());
                }),
            ),
        )
        .await;
        assert!(ask(&service, &key(None, None)).await.denial.is_none());
        let requests = server.received_requests().await.unwrap();
        for received in &requests {
            let header = received
                .headers
                .get("x-artifactkeeper-signature")
                .unwrap()
                .to_str()
                .unwrap();
            let (timestamp, signatures) = webhook_signing::parse_header(header).unwrap();
            assert!(webhook_signing::within_replay_window(
                chrono::Utc::now().timestamp(),
                timestamp,
                300
            ));
            assert_eq!(
                signatures,
                [webhook_signing::compute_v1_signature(
                    "test-secret",
                    timestamp,
                    &received.body
                )]
            );
        }
        let authenticated: serde_json::Value = requests[0].body_json().unwrap();
        assert_eq!(authenticated["user"]["username"], "alice");
        assert_eq!(authenticated["user"]["id"], principal.id.to_string());
        assert_eq!(authenticated["client_ip"], ip.to_string());
        assert_eq!(authenticated["correlation_id"], "request-123");
        assert_eq!(authenticated["package"], "lodash");
        assert_eq!(authenticated["version"], "4.17.21");
        let anonymous: serde_json::Value = requests[1].body_json().unwrap();
        assert!(anonymous["user"].is_null());
        assert!(anonymous["client_ip"].is_null());
        assert!(anonymous["correlation_id"].is_null());
        assert!(!anonymous.as_object().unwrap().contains_key("user_agent"));
    }

    #[tokio::test]
    async fn cache_coalesces_misses_isolates_callers_and_expires() {
        let server = MockServer::start().await;
        mount(
            &server,
            ResponseTemplate::new(200)
                .set_delay(Duration::from_millis(10))
                .set_body_json(serde_json::json!({"decision": "allow", "ttl_seconds": 1})),
        )
        .await;
        let service = service(&server, DownloadDecisionFailureMode::Closed, 60);
        let anonymous = key(None, None);
        let answers = futures::future::join_all((0..20).map(|_| ask(&service, &anonymous))).await;
        assert!(answers.iter().all(|answer| answer.denial.is_none()));
        ask(&service, &anonymous).await;
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
        ask(&service, &key(Some(Uuid::from_u128(2)), None)).await;
        ask(&service, &key(None, Some("203.0.113.7".parse().unwrap()))).await;
        assert_eq!(server.received_requests().await.unwrap().len(), 3);
        tokio::time::sleep(Duration::from_millis(1100)).await;
        ask(&service, &anonymous).await;
        assert_eq!(server.received_requests().await.unwrap().len(), 4);
    }

    #[tokio::test]
    async fn zero_cache_setting_overrides_endpoint_ttl_and_ttl_is_bounded() {
        let server = MockServer::start().await;
        mount(
            &server,
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({"decision": "deny", "ttl_seconds": u64::MAX})),
        )
        .await;
        let service = service(&server, DownloadDecisionFailureMode::Closed, 0);
        for _ in 0..2 {
            assert_eq!(
                ask(&service, &key(None, None)).await.ttl,
                Duration::from_secs(MAX_TTL_SECONDS)
            );
        }
        assert_eq!(server.received_requests().await.unwrap().len(), 2);
    }

    #[test]
    fn repository_filter_is_exact_and_optional() {
        let settings = config(&[("AK_DOWNLOAD_DECISION_REPOSITORIES", "npm-remote")]).unwrap();
        assert_eq!(settings.repositories, ["npm-remote"]);
    }
    #[tokio::test]
    async fn repository_filter_skips_endpoint_and_proxy_lookup() {
        let server = MockServer::start().await;
        let settings = DownloadDecisionConfig {
            url: Some(url::Url::parse(&server.uri()).unwrap()),
            repositories: vec!["maven-remote".into()],
            ..DownloadDecisionConfig::default()
        };
        initialize(&settings).unwrap();
        let db = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgresql://127.0.0.1:1/unused")
            .unwrap();
        enforce_proxy(&db, "npm-remote", "lodash/-/lodash-4.17.21.tgz")
            .await
            .unwrap();
        assert!(server.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn row_gate_quarantine_precedes_endpoint_and_deny_reaches_client() {
        use crate::api::handlers::test_db_helpers::{seed_artifact, Fixture};
        use crate::services::quarantine_service::{
            enforce_download_gate, enforce_download_gate_for_row, enforce_download_gate_rows,
            DownloadGateRow, GateRow,
        };
        let Some(fx) = Fixture::setup("local", "npm").await else {
            return;
        };
        let server = MockServer::start().await;
        initialize(&DownloadDecisionConfig {
            url: Some(url::Url::parse(&server.uri()).unwrap()),
            cache_ttl_seconds: 0,
            ..DownloadDecisionConfig::default()
        })
        .unwrap();
        let id = seed_artifact(
            &fx.state,
            &fx.pool,
            &fx.repo_info("local", None),
            "lodash/-/lodash-4.17.21.tgz",
            "lodash/-/lodash-4.17.21.tgz",
            "lodash",
            "4.17.21",
            "application/octet-stream",
            bytes::Bytes::from_static(b"package"),
            fx.user_id,
        )
        .await;
        sqlx::query("UPDATE artifacts SET quarantine_status = 'quarantined', quarantine_until = NOW() + INTERVAL '1 hour' WHERE id = $1").bind(id).execute(&fx.pool).await.unwrap();
        let error = enforce_download_gate(&fx.pool, id).await.unwrap_err();
        assert_eq!(error.into_response().status(), StatusCode::CONFLICT);
        assert!(server.received_requests().await.unwrap().is_empty());
        sqlx::query(
            "UPDATE artifacts SET quarantine_status = NULL, quarantine_until = NULL WHERE id = $1",
        )
        .bind(id)
        .execute(&fx.pool)
        .await
        .unwrap();
        mount(&server, ResponseTemplate::new(200).set_body_json(serde_json::json!({"decision": "deny", "reason": "request an exception at https://policy.example.com/x"}))).await;
        let row = DownloadGateRow {
            artifact_id: id,
            repository_id: fx.repo_id,
            quarantine_status: None,
            quarantine_until: None,
            scan_policy_applies: false,
        };
        let errors = [
            enforce_download_gate(&fx.pool, id).await.unwrap_err(),
            enforce_download_gate_for_row(&fx.pool, &row)
                .await
                .unwrap_err(),
            enforce_download_gate_rows(
                &fx.pool,
                &[GateRow {
                    artifact_id: id,
                    repository_id: fx.repo_id,
                    quarantine_status: None,
                    quarantine_until: None,
                }],
            )
            .await
            .unwrap_err()
            .1,
        ];
        for error in errors {
            let response = error.into_response();
            assert_eq!(response.status(), StatusCode::FORBIDDEN);
            let body = to_bytes(response.into_body(), 4096).await.unwrap();
            assert!(String::from_utf8_lossy(&body).contains("https://policy.example.com/x"));
        }
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 3);
        let payload: serde_json::Value = requests[0].body_json().unwrap();
        assert_eq!(payload["package"], "lodash");
        assert_eq!(payload["version"], "4.17.21");
        assert_eq!(payload["artifact_id"], id.to_string());
        fx.teardown().await;
    }

    #[tokio::test]
    async fn proxy_response_boundary_preserves_scan_refusal_and_decides_cached_downloads() {
        use crate::api::handlers::test_db_helpers::Fixture;
        let Some(fx) = Fixture::setup("remote", "npm").await else {
            return;
        };
        let server = MockServer::start().await;
        initialize(&DownloadDecisionConfig {
            url: Some(url::Url::parse(&server.uri()).unwrap()),
            ..DownloadDecisionConfig::default()
        })
        .unwrap();
        let principal = RequestPrincipal {
            id: fx.user_id,
            username: "alice".into(),
        };
        let (_, pending) = with_proxy_scope(with_principal_scope(Some(principal), async {
            note_proxy_download(&fx.repo_key, "lodash/-/lodash-4.17.21.tgz");
            note_proxy_download(&fx.repo_key, "lodash/-/lodash-4.17.21.tgz");
            StatusCode::FORBIDDEN
        }))
        .await;
        assert_eq!(pending.len(), 1);
        assert!(server.received_requests().await.unwrap().is_empty());
        // A failed format response discards its pending decisions.
        drop(pending);
        mount(
            &server,
            ResponseTemplate::new(200).set_body_json(
                serde_json::json!({"decision": "deny", "reason": "consumption refused"}),
            ),
        )
        .await;
        for _ in 0..2 {
            let (_, pending) = with_proxy_scope(with_principal_scope(
                Some(RequestPrincipal {
                    id: fx.user_id,
                    username: "alice".into(),
                }),
                async {
                    note_proxy_download(&fx.repo_key, "lodash/-/lodash-4.17.21.tgz");
                    StatusCode::OK
                },
            ))
            .await;
            assert_eq!(
                enforce_pending_proxy(&fx.pool, pending)
                    .await
                    .unwrap_err()
                    .into_response()
                    .status(),
                StatusCode::FORBIDDEN
            );
        }
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 1);
        let payload: serde_json::Value = requests[0].body_json().unwrap();
        assert!(payload["artifact_id"].is_null());
        assert!(payload["package"].is_null());
        assert!(payload["version"].is_null());
        assert_eq!(payload["repository"], fx.repo_key);
        assert_eq!(payload["user"]["username"], "alice");
        fx.teardown().await;
    }
    #[tokio::test]
    async fn proxy_catalog_identity_and_sidecar_checksum_are_preserved() {
        use crate::api::handlers::test_db_helpers::Fixture;
        let Some(fx) = Fixture::setup("remote", "npm").await else {
            return;
        };
        let server = MockServer::start().await;
        mount(
            &server,
            ResponseTemplate::new(200).set_body_json(serde_json::json!({"decision": "allow"})),
        )
        .await;
        let service = service(&server, DownloadDecisionFailureMode::Closed, 60);
        let catalog_id = Uuid::new_v4();
        let path = "lodash/-/lodash-4.17.21.tgz";
        sqlx::query(
            "INSERT INTO proxy_cache_artifacts \
             (id, repository_id, path, storage_key, metadata_key, size_bytes, checksum_sha256) \
             VALUES ($1, $2, $3, $4, $5, 7, $6)",
        )
        .bind(catalog_id)
        .bind(fx.repo_id)
        .bind(path)
        .bind(format!("proxy-cache/{}/{path}/__content__", fx.repo_key))
        .bind(format!(
            "proxy-cache/{}/{path}/__cache_meta__.json",
            fx.repo_key
        ))
        .bind("a".repeat(64))
        .execute(&fx.pool)
        .await
        .unwrap();
        let target = Target::Proxy {
            repository: fx.repo_key.clone(),
            path: path.into(),
        };
        for _ in 0..2 {
            service
                .enforce_as(&fx.pool, target.clone(), Caller::current(), None)
                .await
                .unwrap();
        }
        assert_eq!(service.proxy_ids.get(&target).await, Some(catalog_id));
        assert!(service
            .cache
            .get(&DecisionKey {
                target: Target::Artifact(catalog_id),
                user: None,
                client_ip: None,
            })
            .await
            .is_some());
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 1);
        let payload: serde_json::Value = requests[0].body_json().unwrap();
        assert_eq!(payload["artifact_id"], catalog_id.to_string());
        assert_eq!(payload["sha256"], "a".repeat(64));
        assert!(payload["package"].is_null());
        assert!(payload["version"].is_null());
        assert_eq!(payload["repository_type"], "remote");
        assert_eq!(payload["format"], "npm");
        let older_target = Target::Proxy {
            repository: fx.repo_key.clone(),
            path: "older.tgz".into(),
        };
        service
            .enforce_as(
                &fx.pool,
                older_target,
                Caller::current(),
                Some("b".repeat(64)),
            )
            .await
            .unwrap();
        let requests = server.received_requests().await.unwrap();
        let payload: serde_json::Value = requests[1].body_json().unwrap();
        assert!(payload["artifact_id"].is_null());
        assert_eq!(payload["sha256"], "b".repeat(64));
        sqlx::query("DELETE FROM proxy_cache_artifacts WHERE id = $1")
            .bind(catalog_id)
            .execute(&fx.pool)
            .await
            .unwrap();
        fx.teardown().await;
    }
    #[tokio::test]
    async fn handler_authentication_updates_only_its_request_principal() {
        use crate::util::request_context::record_principal;
        let alice = RequestPrincipal {
            id: Uuid::from_u128(2),
            username: "alice".into(),
        };
        with_principal_scope(None, async {
            assert!(current_principal().is_none());
            record_principal(Some(alice.clone()));
            assert_eq!(current_principal(), Some(alice.clone()));
            with_principal_scope(None, async {
                assert!(current_principal().is_none());
            })
            .await;
            assert_eq!(current_principal(), Some(alice));
            assert!(tokio::spawn(async { current_principal() })
                .await
                .unwrap()
                .is_none());
        })
        .await;
        assert!(current_principal().is_none());
    }
    #[tokio::test]
    async fn stored_oci_blob_uses_catalog_identity_and_digest() {
        use crate::api::handlers::test_db_helpers::Fixture;
        let Some(fx) = Fixture::setup("local", "docker").await else {
            return;
        };
        let server = MockServer::start().await;
        mount(
            &server,
            ResponseTemplate::new(200).set_body_json(serde_json::json!({"decision": "allow"})),
        )
        .await;
        let service = service(&server, DownloadDecisionFailureMode::Closed, 60);
        let id = Uuid::new_v4();
        let sha256 = "a".repeat(64);
        let digest = format!("sha256:{sha256}");
        sqlx::query("INSERT INTO oci_blobs (id, repository_id, digest, size_bytes, storage_key) VALUES ($1, $2, $3, 7, $4)")
            .bind(id).bind(fx.repo_id).bind(&digest).bind(format!("oci/blobs/{digest}"))
            .execute(&fx.pool).await.unwrap();
        let target = Target::OciBlob {
            repository: fx.repo_key.clone(),
            path: format!("v2/example/blobs/{digest}"),
            digest,
        };
        for _ in 0..2 {
            service
                .enforce_as(&fx.pool, target.clone(), Caller::current(), None)
                .await
                .unwrap();
        }
        assert_eq!(service.proxy_ids.get(&target).await, Some(id));
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 1);
        let payload: serde_json::Value = requests[0].body_json().unwrap();
        assert_eq!(payload["artifact_id"], id.to_string());
        assert_eq!(payload["sha256"], sha256);
        assert_eq!(payload["format"], "docker");
        assert!(payload["package"].is_null());
        assert!(payload["version"].is_null());
        sqlx::query("DELETE FROM oci_blobs WHERE id = $1")
            .bind(id)
            .execute(&fx.pool)
            .await
            .unwrap();
        fx.teardown().await;
    }
}
