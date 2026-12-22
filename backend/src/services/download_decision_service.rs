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
    fresh_fill: bool,
}

tokio::task_local! {
    static DECISION_DEADLINE: Mutex<Option<tokio::time::Instant>>;
    static PROXY_DOWNLOADS: Mutex<Vec<PendingProxyDecision>>;
}

/// Share one lazily started decision budget across all gates in a request.
pub(crate) async fn with_decision_budget<F: Future>(future: F) -> F::Output {
    if DECISION_DEADLINE.try_with(|_| ()).is_ok() {
        future.await
    } else {
        DECISION_DEADLINE.scope(Mutex::new(None), future).await
    }
}

/// Scope the proxy candidates around a request, preserving scan refusal ordering.
pub async fn with_proxy_scope<F: std::future::Future>(
    future: F,
) -> (F::Output, Vec<PendingProxyDecision>) {
    with_decision_budget(PROXY_DOWNLOADS.scope(Mutex::new(Vec::new()), async {
        let output = future.await;
        let pending = PROXY_DOWNLOADS
            .with(|queue| std::mem::take(&mut *queue.lock().expect("proxy decisions lock")));
        (output, pending)
    }))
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
        false,
    );
}

/// A new upstream response must never inherit the previous catalog checksum.
pub(crate) fn note_proxy_fill(repository: &str, path: &str, pinned_sha256: Option<&str>) {
    note_download(
        repository,
        || Target::Proxy {
            repository: repository.into(),
            path: super::proxy_service::normalize_cache_path(path).into(),
        },
        pinned_sha256,
        true,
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
        false,
    );
}

fn note_download(
    repository: &str,
    target: impl FnOnce() -> Target,
    sha256: Option<&str>,
    fresh_fill: bool,
) {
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
            if fresh_fill {
                pending.fresh_fill = true;
                pending.sha256 = sha256.map(str::to_owned);
            } else if !pending.fresh_fill && pending.sha256.is_none() {
                pending.sha256 = sha256.map(str::to_owned);
            }
        } else {
            queue.push(PendingProxyDecision {
                target,
                caller: Caller::current(),
                sha256: sha256.map(str::to_owned),
                fresh_fill,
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
    with_decision_budget(async {
        for pending in pending {
            service
                .enforce_content(
                    db,
                    pending.target,
                    pending.caller,
                    pending.sha256,
                    pending.fresh_fill,
                )
                .await?;
        }
        Ok(())
    })
    .await
}

static SERVICE: OnceLock<Option<DownloadDecisionService>> = OnceLock::new();
/// Start of every external refusal message; MCP reads the reason after it.
pub(crate) const REFUSAL_PREFIX: &str = "Artifact download blocked by external decision: ";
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
    sha256: Option<String>,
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

    async fn answer(
        &self,
        key: &DecisionKey,
        load: impl Future<Output = Result<Answer>>,
    ) -> Answer {
        let result = if self.config.cache_ttl_seconds == 0 || key.sha256.is_none() {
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
            Err(_) => self.failure_answer(),
        }
    }

    fn failure_answer(&self) -> Answer {
        let open = self.config.failure_mode == DownloadDecisionFailureMode::Open;
        metrics_service::record_download_decision(if open { "error_open" } else { "error_closed" });
        tracing::warn!(failure_mode = ?self.config.failure_mode, "external download decision endpoint unavailable");
        Answer {
            denial: (!open).then(|| "decision service unavailable".into()),
            ttl: Duration::ZERO,
        }
    }

    fn deadline(&self) -> tokio::time::Instant {
        let new_deadline =
            || tokio::time::Instant::now() + Duration::from_millis(self.config.timeout_ms);
        DECISION_DEADLINE
            .try_with(|deadline| {
                *deadline
                    .lock()
                    .expect("decision deadline lock")
                    .get_or_insert_with(new_deadline)
            })
            .unwrap_or_else(|_| new_deadline())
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
        self.enforce_content(db, target, caller, sha256, false)
            .await
    }

    async fn enforce_content(
        &self,
        db: &PgPool,
        target: Target,
        caller: Caller,
        sha256: Option<String>,
        fresh_fill: bool,
    ) -> Result<()> {
        let user = caller.user.clone();
        let mut key = DecisionKey {
            target,
            user: user.as_ref().map(|u| u.id),
            client_ip: caller.client_ip,
            sha256: None,
        };
        let deadline = self.deadline();
        if tokio::time::Instant::now() >= deadline {
            return self.finish(db, &key, user, self.failure_answer()).await;
        }
        let decision = async {
            let mut artifact = match self.metadata(db, &key.target).await {
                Ok(Some(artifact)) => artifact,
                Ok(None) if matches!(key.target, Target::Artifact(_)) => {
                    return Answer {
                        denial: None,
                        ttl: Duration::ZERO,
                    }
                }
                _ => return self.failure_answer(),
            };
            if !self.includes_repository(&artifact.repository) {
                return Answer {
                    denial: None,
                    ttl: Duration::ZERO,
                };
            }
            if fresh_fill || sha256.is_some() {
                artifact.sha256 = sha256;
            }
            artifact.sha256 = artifact.sha256.filter(|value| !value.is_empty());
            key.sha256.clone_from(&artifact.sha256);
            let request = DecisionRequest {
                artifact,
                user: caller.user,
                client_ip: caller.client_ip,
                correlation_id: caller.correlation_id,
            };
            self.answer(&key, async {
                self.call(&request)
                    .await
                    .map_err(|message| AppError::Internal(message.into()))
            })
            .await
        };
        let answer = tokio::time::timeout_at(deadline, decision)
            .await
            .unwrap_or_else(|_| self.failure_answer());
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
            return Err(AppError::Authorization(format!("{REFUSAL_PREFIX}{reason}")));
        }
        Ok(())
    }
}

/// A proxy statistic held until the response's external decisions allow it.
pub(crate) struct DeferredProxyRecord {
    pub repository_id: Uuid,
    pub path: String,
    pub keys: Option<(String, String)>,
    pub user_id: Option<Uuid>,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
}

tokio::task_local! {
    static PROXY_RECORDS: Mutex<Vec<DeferredProxyRecord>>;
}

pub(crate) async fn with_record_scope<F: Future>(
    future: F,
) -> (F::Output, Vec<DeferredProxyRecord>) {
    PROXY_RECORDS
        .scope(Mutex::new(Vec::new()), async {
            let output = future.await;
            let records = PROXY_RECORDS
                .with(|records| std::mem::take(&mut *records.lock().expect("proxy records lock")));
            (output, records)
        })
        .await
}

pub(crate) fn defer_proxy_record(record: DeferredProxyRecord) -> bool {
    PROXY_RECORDS
        .try_with(|records| records.lock().expect("proxy records lock").push(record))
        .is_ok()
}

impl DeferredProxyRecord {
    pub(crate) async fn record(self, db: &PgPool) {
        let Some(_permit) = super::proxy_catalog::download_record_permit() else {
            tracing::debug!(repository_id = %self.repository_id, path = %self.path, "skipping proxy download record: recorder at its concurrency cap");
            return;
        };
        let result = if let Some((storage, metadata)) = self.keys {
            super::proxy_catalog::record_proxy_download(
                db,
                self.repository_id,
                &self.path,
                &storage,
                &metadata,
                self.user_id,
                self.ip.as_deref(),
                self.user_agent.as_deref(),
            )
            .await
        } else {
            super::proxy_catalog::record_uncached_proxy_download(
                db,
                self.repository_id,
                &self.path,
                self.user_id,
                self.ip.as_deref(),
                self.user_agent.as_deref(),
            )
            .await
        };
        if let Err(error) = result {
            tracing::debug!(%error, "best-effort proxy download record failed");
        }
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
            sha256: Some("abc123".into()),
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
        let (_, pending) = with_proxy_scope(async {
            note_proxy_download("npm-remote", "lodash");
        })
        .await;
        assert!(pending.is_empty());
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
                ResponseTemplate::new(307)
                    .insert_header("Location", format!("{}/redirected", server.uri())),
            ] {
                server.reset().await;
                mount(&server, template).await;
                Mock::given(path("/redirected"))
                    .respond_with(
                        ResponseTemplate::new(200)
                            .set_body_json(serde_json::json!({"decision": "allow"})),
                    )
                    .expect(0)
                    .mount(&server)
                    .await;
                let service = service(&server, mode, 60);
                for _ in 0..2 {
                    let answer = ask(&service, &key(None, None)).await;
                    assert_eq!(
                        answer.denial.is_none(),
                        mode == DownloadDecisionFailureMode::Open
                    );
                }
                let received = server.received_requests().await.unwrap();
                assert_eq!(received.len(), 2);
                assert!(
                    received.iter().all(|request| request.url.path() == "/"),
                    "redirect targets must never be requested"
                );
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

    async fn recorded_repositories(repositories: Vec<String>) -> Vec<PendingProxyDecision> {
        let server = MockServer::start().await;
        initialize(&DownloadDecisionConfig {
            url: Some(url::Url::parse(&server.uri()).unwrap()),
            repositories,
            ..DownloadDecisionConfig::default()
        })
        .unwrap();
        let (_, pending) = with_proxy_scope(async {
            for repo in ["npm-remote", "npm-remote-extra", "other"] {
                note_proxy_download(repo, "package.tgz");
            }
        })
        .await;
        assert!(server.received_requests().await.unwrap().is_empty());
        pending
    }

    #[tokio::test]
    async fn repository_filter_records_only_exact_keys() {
        let pending = recorded_repositories(vec!["npm-remote".into()]).await;
        assert_eq!(pending.len(), 1);
        assert!(
            matches!(&pending[0].target, Target::Proxy { repository, .. } if repository == "npm-remote")
        );
    }

    #[tokio::test]
    async fn empty_repository_filter_records_every_key() {
        assert_eq!(recorded_repositories(vec![]).await.len(), 3);
    }

    #[test]
    fn blank_configuration_values_use_defaults() {
        for blank in ["", "  "] {
            for name in [
                "URL",
                "TIMEOUT_MS",
                "CACHE_TTL_SECONDS",
                "FAILURE_MODE",
                "SECRET",
                "REPOSITORIES",
            ] {
                let settings = config(&[(&format!("AK_DOWNLOAD_DECISION_{name}"), blank)]).unwrap();
                assert!(settings.url.is_none());
                assert_eq!(settings.timeout_ms, 2000);
                assert_eq!(settings.cache_ttl_seconds, 60);
                assert_eq!(settings.failure_mode, DownloadDecisionFailureMode::Closed);
                assert!(settings.secret.is_none());
                assert!(settings.repositories.is_empty());
            }
        }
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
    async fn proxy_content_changes_and_fresh_fills_do_not_reuse_answers() {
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
        assert!(service
            .cache
            .get(&DecisionKey {
                target: target.clone(),
                sha256: Some("a".repeat(64)),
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
        server.reset().await;
        mount(
            &server,
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({"decision": "deny", "reason": "new content"})),
        )
        .await;
        sqlx::query("UPDATE proxy_cache_artifacts SET checksum_sha256 = $2 WHERE id = $1")
            .bind(catalog_id)
            .bind("c".repeat(64))
            .execute(&fx.pool)
            .await
            .unwrap();
        assert!(service
            .enforce_as(&fx.pool, target.clone(), Caller::current(), None)
            .await
            .is_err());
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 1);
        assert_eq!(
            requests[0].body_json::<serde_json::Value>().unwrap()["sha256"],
            "c".repeat(64)
        );
        for _ in 0..2 {
            assert!(service
                .enforce_content(&fx.pool, target.clone(), Caller::current(), None, true)
                .await
                .is_err());
        }
        let requests = server.received_requests().await.unwrap();
        assert_eq!(
            requests.len(),
            3,
            "unknown fills must bypass the answer cache"
        );
        for received in &requests[1..] {
            assert!(received.body_json::<serde_json::Value>().unwrap()["sha256"].is_null());
        }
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
    async fn shared_oci_blob_decisions_keep_each_image_path_in_both_orders() {
        use crate::api::handlers::test_db_helpers::Fixture;
        let Some(fx) = Fixture::setup("local", "docker").await else {
            return;
        };
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(|request: &wiremock::Request| {
                let payload: serde_json::Value = request.body_json().unwrap();
                let denied = payload["path"].as_str().unwrap().contains("/team/a/");
                ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "decision": if denied { "deny" } else { "allow" }, "reason": "image a refused"
                }))
            })
            .mount(&server)
            .await;
        let id = Uuid::new_v4();
        let sha256 = "a".repeat(64);
        let digest = format!("sha256:{sha256}");
        sqlx::query("INSERT INTO oci_blobs (id, repository_id, digest, size_bytes, storage_key) VALUES ($1, $2, $3, 7, $4)")
            .bind(id).bind(fx.repo_id).bind(&digest).bind(format!("oci/blobs/{digest}"))
            .execute(&fx.pool).await.unwrap();
        for order in [["team/a", "team/b"], ["team/b", "team/a"]] {
            let service = service(&server, DownloadDecisionFailureMode::Closed, 60);
            for image in order.into_iter().cycle().take(6) {
                let result = service
                    .enforce_as(
                        &fx.pool,
                        Target::OciBlob {
                            repository: fx.repo_key.clone(),
                            path: format!("v2/{image}/blobs/{digest}"),
                            digest: digest.clone(),
                        },
                        Caller::current(),
                        None,
                    )
                    .await;
                assert_eq!(result.is_err(), image == "team/a", "{image}");
            }
        }
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 4);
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
    #[tokio::test]
    async fn artifact_checksum_update_invalidates_the_cached_answer() {
        use crate::api::handlers::test_db_helpers::{seed_artifact, Fixture};
        let Some(fx) = Fixture::setup("local", "generic").await else {
            return;
        };
        let id = seed_artifact(
            &fx.state,
            &fx.pool,
            &fx.repo_info("local", None),
            "package.bin",
            "package.bin",
            "package",
            "1",
            "application/octet-stream",
            bytes::Bytes::from_static(b"old"),
            fx.user_id,
        )
        .await;
        let server = MockServer::start().await;
        mount(
            &server,
            ResponseTemplate::new(200).set_body_json(serde_json::json!({"decision": "allow"})),
        )
        .await;
        let service = service(&server, DownloadDecisionFailureMode::Closed, 60);
        service
            .enforce(&fx.pool, Target::Artifact(id))
            .await
            .unwrap();
        server.reset().await;
        mount(
            &server,
            ResponseTemplate::new(200).set_body_json(
                serde_json::json!({"decision": "deny", "reason": "replacement refused"}),
            ),
        )
        .await;
        sqlx::query("UPDATE artifacts SET checksum_sha256 = $2 WHERE id = $1")
            .bind(id)
            .bind("b".repeat(64))
            .execute(&fx.pool)
            .await
            .unwrap();
        for _ in 0..2 {
            assert!(service
                .enforce(&fx.pool, Target::Artifact(id))
                .await
                .is_err());
        }
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 1);
        assert_eq!(
            requests[0].body_json::<serde_json::Value>().unwrap()["sha256"],
            "b".repeat(64)
        );
        fx.teardown().await;
    }

    #[tokio::test]
    async fn pending_decisions_share_one_budget_in_both_failure_modes() {
        use crate::api::handlers::test_db_helpers::Fixture;
        let Some(fx) = Fixture::setup("remote", "generic").await else {
            return;
        };
        let server = MockServer::start().await;
        for mode in [
            DownloadDecisionFailureMode::Open,
            DownloadDecisionFailureMode::Closed,
        ] {
            server.reset().await;
            mount(
                &server,
                ResponseTemplate::new(200)
                    .set_delay(Duration::from_secs(2))
                    .set_body_json(serde_json::json!({"decision": "allow"})),
            )
            .await;
            let service = service(&server, mode, 0);
            with_decision_budget(async {
                for path in ["a.bin", "b.bin", "c.bin"] {
                    let result = service
                        .enforce_as(
                            &fx.pool,
                            Target::Proxy {
                                repository: fx.repo_key.clone(),
                                path: path.into(),
                            },
                            Caller::current(),
                            None,
                        )
                        .await;
                    assert_eq!(result.is_ok(), mode == DownloadDecisionFailureMode::Open);
                }
            })
            .await;
            assert_eq!(
                server.received_requests().await.unwrap().len(),
                1,
                "the deadline must prevent later calls"
            );
        }
        fx.teardown().await;
    }

    #[tokio::test]
    async fn row_gate_uses_one_budget_for_all_rows() {
        use crate::api::handlers::test_db_helpers::{seed_artifact, Fixture};
        use crate::services::quarantine_service::{enforce_download_gate_rows, GateRow};
        let Some(fx) = Fixture::setup("local", "generic").await else {
            return;
        };
        let server = MockServer::start().await;
        initialize(&DownloadDecisionConfig {
            url: Some(url::Url::parse(&server.uri()).unwrap()),
            timeout_ms: 500,
            failure_mode: DownloadDecisionFailureMode::Open,
            cache_ttl_seconds: 0,
            ..DownloadDecisionConfig::default()
        })
        .unwrap();
        mount(
            &server,
            ResponseTemplate::new(200)
                .set_delay(Duration::from_secs(2))
                .set_body_json(serde_json::json!({"decision": "allow"})),
        )
        .await;
        let mut ids = Vec::new();
        for path in ["a.bin", "b.bin", "c.bin"] {
            ids.push(
                seed_artifact(
                    &fx.state,
                    &fx.pool,
                    &fx.repo_info("local", None),
                    path,
                    path,
                    "package",
                    "1",
                    "application/octet-stream",
                    bytes::Bytes::from_static(b"package"),
                    fx.user_id,
                )
                .await,
            );
        }
        let rows: Vec<_> = ids
            .into_iter()
            .map(|artifact_id| GateRow {
                artifact_id,
                repository_id: fx.repo_id,
                quarantine_status: None,
                quarantine_until: None,
            })
            .collect();
        enforce_download_gate_rows(&fx.pool, &rows).await.unwrap();
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
        fx.teardown().await;
    }

    async fn assert_upstream_fills_do_not_send_catalog_checksum(streaming: bool) {
        use crate::api::handlers::test_db_helpers as tdh;
        use futures::TryStreamExt;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        drop(pool);
        let endpoint = MockServer::start().await;
        initialize(&DownloadDecisionConfig {
            url: Some(url::Url::parse(&endpoint.uri()).unwrap()),
            ..DownloadDecisionConfig::default()
        })
        .unwrap();
        mount(
            &endpoint,
            ResponseTemplate::new(200).set_body_json(serde_json::json!({"decision": "allow"})),
        )
        .await;
        let (upstream, _guard) = tdh::non_loopback_mock_server().await;
        let _no_proxy = tdh::pin_no_proxy(&upstream);
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"replacement bytes".to_vec()))
            .mount(&upstream)
            .await;
        for stale in [false, true] {
            let fx = tdh::Fixture::setup("remote", "generic").await.unwrap();
            let (state, cache) = tdh::rewire_remote_proxy(&fx, &upstream.uri()).await;
            let repo = crate::services::repository_service::RepositoryService::new(fx.pool.clone())
                .get_by_key(&fx.repo_key)
                .await
                .unwrap();
            let path = "package.bin";
            let prefix = format!("proxy-cache/{}/{path}", fx.repo_key);
            let key = format!("{prefix}/__content__");
            let meta_key = format!("{prefix}/__cache_meta__.json");
            // An old catalog row may survive eviction as well as revalidation.
            sqlx::query("INSERT INTO proxy_cache_artifacts (repository_id, path, storage_key, metadata_key, size_bytes, checksum_sha256) VALUES ($1, $2, $3, $4, 3, $5)")
                .bind(fx.repo_id).bind(path).bind(&key).bind(&meta_key).bind("a".repeat(64)).execute(&fx.pool).await.unwrap();
            if stale {
                let mut metadata: serde_json::Value =
                    serde_json::from_slice(&tdh::fresh_cache_sidecar_bytes()).unwrap();
                metadata["cached_at"] =
                    serde_json::json!(chrono::Utc::now() - chrono::Duration::hours(2));
                metadata["expires_at"] =
                    serde_json::json!(chrono::Utc::now() - chrono::Duration::hours(1));
                metadata["checksum_sha256"] = serde_json::json!("a".repeat(64));
                metadata["size_bytes"] = serde_json::json!(3);
                std::fs::create_dir_all(cache.path().join(&prefix)).unwrap();
                std::fs::write(cache.path().join(&key), b"old").unwrap();
                std::fs::write(
                    cache.path().join(&meta_key),
                    serde_json::to_vec(&metadata).unwrap(),
                )
                .unwrap();
            }
            let proxy = state.proxy_service.as_ref().unwrap();
            if streaming {
                let (result, pending) =
                    with_proxy_scope(proxy.fetch_artifact_streaming(&repo, path)).await;
                let result = result.unwrap();
                enforce_pending_proxy(&fx.pool, pending).await.unwrap();
                let chunks: Vec<bytes::Bytes> = result.body.try_collect().await.unwrap();
                assert_eq!(chunks.concat(), b"replacement bytes");
                tdh::wait_for_cache_commit(cache.path(), b"replacement bytes".len() as u64).await;
            } else {
                let (result, pending) = with_proxy_scope(proxy.fetch_artifact(&repo, path)).await;
                assert_eq!(&result.unwrap().0[..], b"replacement bytes");
                enforce_pending_proxy(&fx.pool, pending).await.unwrap();
            }
            fx.teardown().await;
        }
        let requests = endpoint.received_requests().await.unwrap();
        assert_eq!(requests.len(), 2);
        for request in requests {
            assert!(request.body_json::<serde_json::Value>().unwrap()["sha256"].is_null());
        }
    }

    #[tokio::test]
    async fn streaming_cold_and_revalidated_fills_never_send_previous_checksum() {
        assert_upstream_fills_do_not_send_catalog_checksum(true).await;
    }

    #[tokio::test]
    async fn buffered_cold_and_revalidated_fills_never_send_previous_checksum() {
        assert_upstream_fills_do_not_send_catalog_checksum(false).await;
    }

    #[tokio::test]
    async fn fresh_fill_marker_keeps_pinned_digest_and_ignores_catalog_notes() {
        let server = MockServer::start().await;
        initialize(&DownloadDecisionConfig {
            url: Some(url::Url::parse(&server.uri()).unwrap()),
            ..DownloadDecisionConfig::default()
        })
        .unwrap();
        for pinned in [None, Some("pinned")] {
            let (_, pending) = with_proxy_scope(async {
                note_proxy_download_with_checksum("remote", "path", Some("previous"));
                note_proxy_fill("remote", "path", pinned);
                note_proxy_download_with_checksum("remote", "path", Some("previous"));
            })
            .await;
            assert_eq!(pending.len(), 1);
            assert!(pending[0].fresh_fill);
            assert_eq!(pending[0].sha256.as_deref(), pinned);
        }
    }
    #[tokio::test]
    async fn pending_proxy_queue_shares_one_timeout_budget() {
        use crate::api::handlers::test_db_helpers::Fixture;
        let Some(fx) = Fixture::setup("remote", "generic").await else {
            return;
        };
        let server = MockServer::start().await;
        initialize(&DownloadDecisionConfig {
            url: Some(url::Url::parse(&server.uri()).unwrap()),
            timeout_ms: 500,
            failure_mode: DownloadDecisionFailureMode::Open,
            ..DownloadDecisionConfig::default()
        })
        .unwrap();
        mount(
            &server,
            ResponseTemplate::new(200)
                .set_delay(Duration::from_secs(2))
                .set_body_json(serde_json::json!({"decision": "allow"})),
        )
        .await;
        let (_, pending) = with_proxy_scope(async {
            for path in ["a.bin", "b.bin", "c.bin"] {
                note_proxy_download(&fx.repo_key, path);
            }
        })
        .await;
        assert_eq!(pending.len(), 3);
        enforce_pending_proxy(&fx.pool, pending).await.unwrap();
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
        fx.teardown().await;
    }

    #[tokio::test]
    async fn unknown_checksum_bypasses_cache_reads_and_writes() {
        let server = MockServer::start().await;
        mount(
            &server,
            ResponseTemplate::new(200).set_body_json(serde_json::json!({"decision": "allow"})),
        )
        .await;
        let service = service(&server, DownloadDecisionFailureMode::Closed, 60);
        let mut key = key(None, None);
        key.sha256 = None;
        service
            .cache
            .insert(
                key.clone(),
                Answer {
                    denial: Some("old answer".into()),
                    ttl: Duration::from_secs(60),
                },
            )
            .await;
        for _ in 0..2 {
            assert!(ask(&service, &key).await.denial.is_none());
        }
        assert_eq!(server.received_requests().await.unwrap().len(), 2);
        assert_eq!(
            service.cache.get(&key).await.unwrap().denial.as_deref(),
            Some("old answer")
        );
    }
    #[tokio::test]
    async fn startup_logging_omits_endpoint_path_query_and_secret() {
        let capture = tempfile::NamedTempFile::new().unwrap();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .without_time()
            .with_writer(capture.reopen().unwrap())
            .with_max_level(tracing::Level::INFO)
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            initialize(&DownloadDecisionConfig {
                url: Some(
                    url::Url::parse(
                        "https://policy.example.com:8443/hidden-path?token=hidden-query",
                    )
                    .unwrap(),
                ),
                secret: Some("hidden-signing-secret".into()),
                ..DownloadDecisionConfig::default()
            })
            .unwrap();
        });
        let log = std::fs::read_to_string(capture.path()).unwrap();
        assert!(
            log.contains("https") && log.contains("policy.example.com") && log.contains("8443"),
            "{log}"
        );
        assert!(!log.contains("hidden"), "{log}");
    }
}
