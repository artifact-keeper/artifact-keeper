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

