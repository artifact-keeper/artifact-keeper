//! Webhook management handlers.

use axum::{
    extract::{Extension, Path, Query, State},
    routing::{get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, OpenApi, ToSchema};
use uuid::Uuid;

use crate::api::middleware::auth::AuthExtension;
use crate::api::SharedState;
use crate::error::{AppError, Result};
use crate::models::access_scope::AccessScope;
use crate::services::audit_service::{
    audit_fire_and_forget, AuditAction, AuditEntry, ResourceType,
};
use crate::services::cluster_work::{Claimed, WorkerIdentity};
use crate::services::webhook_payloads::{self, PayloadTemplate};
use crate::services::webhook_secret_crypto;
use crate::services::webhook_signing::SigningMode;
use crate::services::webhook_signing_keys::{
    self, InstanceSigningKey, JwksDocument, SigningKeyError,
};

/// Versions the backend currently knows how to render. Adding a new
/// version is an additive change; removing one is a breaking change.
const SUPPORTED_EVENT_VERSIONS: &[&str] = &["2026-04-01"];

fn validate_event_version(v: &str) -> std::result::Result<(), AppError> {
    if SUPPORTED_EVENT_VERSIONS.contains(&v) {
        Ok(())
    } else {
        Err(AppError::Validation(format!(
            "unsupported event_schema_version '{}', supported: {:?}",
            v, SUPPORTED_EVENT_VERSIONS
        )))
    }
}

/// How many receiver response bytes the three delivery paths keep for
/// troubleshooting (#6403). Request timeouts bound time, not size, so the body
/// needs its own cap. `WEBHOOK_RESPONSE_BODY_MAX_BYTES` overrides it.
const WEBHOOK_RESPONSE_BODY_MAX_BYTES_DEFAULT: usize = 4 * 1024;

fn webhook_response_body_max_bytes() -> usize {
    parse_webhook_response_body_max_bytes(
        std::env::var("WEBHOOK_RESPONSE_BODY_MAX_BYTES")
            .ok()
            .as_deref(),
    )
}

fn parse_webhook_response_body_max_bytes(raw: Option<&str>) -> usize {
    raw.and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|v| *v > 0)
        .unwrap_or(WEBHOOK_RESPONSE_BODY_MAX_BYTES_DEFAULT)
}

fn truncated_response_body_marker(limit: usize, declared_len: Option<u64>) -> String {
    match declared_len {
        Some(total) => format!(" ... [truncated, {limit} of {total} bytes]"),
        None => format!(" ... [truncated, {limit}+ bytes]"),
    }
}

/// Read at most `limit` bytes of a receiver's response for the delivery log.
///
/// Streaming stops at the cap: an oversized body is never fully buffered, and
/// the remainder is left unread when the response is dropped. Status-code
/// handling stays with the caller, so a body read failure only loses the
/// excerpt, never changes the delivery outcome (#6403).
async fn read_bounded_response_body(response: reqwest::Response, limit: usize) -> Option<String> {
    use futures::StreamExt;

    let declared_len = response.content_length();
    let mut stream = response.bytes_stream();
    let mut kept = Vec::new();
    let mut overflow = false;

    loop {
        let Some(chunk) = stream.next().await else {
            break;
        };
        let chunk = chunk.ok()?;
        let remaining = limit - kept.len();
        if chunk.len() > remaining {
            kept.extend_from_slice(&chunk[..remaining]);
            // The cap can be crossed inside one chunk, not only by a chunk
            // arriving after the cap is full.
            overflow = true;
            break;
        }
        kept.extend_from_slice(&chunk);
    }

    let truncated =
        overflow || (kept.len() == limit && declared_len.is_some_and(|total| total > limit as u64));
    let mut body = String::from_utf8_lossy(&kept).into_owned();
    if truncated {
        body.push_str(&truncated_response_body_marker(limit, declared_len));
    }
    Some(body)
}

/// Create webhook routes
pub fn router() -> Router<SharedState> {
    Router::new()
        .route("/", get(list_webhooks).post(create_webhook))
        .route("/:id", get(get_webhook).delete(delete_webhook))
        .route("/:id/enable", post(enable_webhook))
        .route("/:id/disable", post(disable_webhook))
        .route("/:id/test", post(test_webhook))
        .route("/:id/rotate-secret", post(rotate_webhook_secret))
        .route("/:id/deliveries", get(list_deliveries))
        .route("/:id/deliveries/:delivery_id/redeliver", post(redeliver))
}

/// Webhook routes that are reachable without credentials (#921): the JWKS
/// receivers fetch to verify `v2=` signatures. Mounted without the auth
/// layer and exempt from the guest-access guard, like a well-known
/// discovery document.
pub fn public_router() -> Router<SharedState> {
    Router::new().route("/jwks", get(get_webhook_jwks))
}

/// Pure authorization decision for a webhook, given the two ownership
/// anchors stored on the row (`created_by`, `repository_id`) and whether the
/// caller can access that repository.
///
/// A caller may act on a webhook iff they are an admin, they created it
/// (`created_by == user_id`), or it is attached to a repository they can
/// access (`repo_accessible == true`, as decided by
/// `RepositoryService::user_can_access_repo`). A webhook with no
/// `repository_id` (e.g. a global/system webhook) is reachable only by an
/// admin or its creator — closing the cross-user/cross-tenant BOLA where any
/// authenticated principal could act on any webhook by id.
///
/// This is factored out as a pure function so the authorization invariant
/// can be regression-tested without standing up a Postgres harness; the
/// async wrapper supplies the row and the repo-access bit from the DB.
pub fn webhook_access_allowed(
    is_admin: bool,
    user_id: Uuid,
    created_by: Option<Uuid>,
    repository_id: Option<Uuid>,
    repo_accessible: bool,
) -> bool {
    if is_admin {
        return true;
    }
    if created_by == Some(user_id) {
        return true;
    }
    repository_id.is_some() && repo_accessible
}

/// Placeholder every custom header VALUE is replaced with on the read side.
pub const REDACTED_HEADER_VALUE: &str = "***";

/// Redact the values of a webhook's custom `headers` for a read response
/// (#4265 follow-up). Custom headers are how a receiver is usually
/// authenticated (`Authorization: Bearer …`, `X-Api-Key: …`), so returning
/// them verbatim made every webhook READ a credential read: any caller the
/// read gate admits (a repository member with `read`, or a `write:artifacts`
/// token before the scope gate) could lift the receiver's bearer token. The
/// signing secret already had this treatment (`secret_digest`, never the
/// secret). Keys are kept so a reader can still see WHICH headers are set;
/// there is no update endpoint that round-trips the values, so nothing
/// legitimate depends on reading them back.
pub fn redact_header_values(headers: Option<serde_json::Value>) -> Option<serde_json::Value> {
    headers.map(|h| match h {
        serde_json::Value::Object(map) => serde_json::Value::Object(
            map.into_iter()
                .map(|(k, _)| {
                    (
                        k,
                        serde_json::Value::String(REDACTED_HEADER_VALUE.to_string()),
                    )
                })
                .collect(),
        ),
        serde_json::Value::Null => serde_json::Value::Null,
        // Any non-object shape is unexpected; never echo it.
        _ => serde_json::Value::String(REDACTED_HEADER_VALUE.to_string()),
    })
}

/// The webhook `url` as a read response returns it to a caller who is not an
/// effective administrator: scheme, host and port, with everything a receiver
/// may keep a credential in (userinfo, path, query, fragment) replaced by one
/// `***`. For Slack- or Teams-style receivers the path is the credential,
/// which is why this is stricter than [`webhook_url_for_audit`]. Whether
/// anything was masked is not reported separately: only a bare
/// `scheme://host[:port]/` comes back unmasked.
///
/// Webhooks can only be created and changed by administrators, so no one else
/// needs the full value. The caller passes `is_admin` from [`AuthExtension`],
/// which is already false for a token without the `admin` scope and for a
/// token restricted to some repositories.
fn webhook_url_for_reader(raw: String, is_admin: bool) -> String {
    if is_admin {
        return raw;
    }
    let Ok(url) = url::Url::parse(&raw) else {
        return REDACTED_HEADER_VALUE.to_string();
    };
    let Some(host) = url.host_str() else {
        return REDACTED_HEADER_VALUE.to_string();
    };
    let port = url.port().map(|p| format!(":{p}")).unwrap_or_default();
    let bare = matches!(url.path(), "" | "/")
        && url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none();
    let rest = if bare { "" } else { REDACTED_HEADER_VALUE };
    format!("{}://{host}{port}/{rest}", url.scheme())
}

/// A stored delivery's `response_body` as a read response returns it to a
/// caller who is not an effective administrator. A delivery that got no
/// response stores the transport error there, and rows written by earlier
/// releases end it with ` for url (<webhook URL>)`. That tail is dropped.
fn delivery_body_for_reader(
    body: Option<String>,
    response_status: Option<i32>,
    is_admin: bool,
) -> Option<String> {
    let mut body = body?;
    if !is_admin && response_status.is_none() {
        if let Some(start) = body.find(" for url (") {
            body.truncate(start);
        }
    }
    Some(body)
}

/// Does the credential the caller presented reach a webhook anchored on
/// `repository_id`?
///
/// This is the API token's repository scope (#504), NOT an entitlement: an
/// [`AccessScope::Admin`] credential (browser JWT session, unscoped API token,
/// system worker) reaches everything, and the ownership/role decision in
/// [`webhook_access_allowed`] still has to pass on top of it. A
/// [`AccessScope::Restricted`] credential reaches only webhooks attached to a
/// repository in its allowlist -- `Restricted(vec![])` reaches nothing.
///
/// A webhook with no `repository_id` is instance-wide, so it belongs to no
/// repository in any token's allowlist and a scoped credential must not reach
/// it: its `url`, `headers` and `secret_digest` describe an egress target for
/// events from every repository, which is strictly more than the one the token
/// was minted for. Matching the rest of the set-shaped scope layering, this
/// binds for admins too -- `search::intersect_token_scope` narrows the admin
/// "no filter" case exactly the same way (#1803).
///
/// Pure so the confinement invariant is regression-testable without Postgres;
/// the SQL conjunct in [`list_webhooks`] is its set-shaped twin.
pub fn webhook_within_token_scope(token_scope: &AccessScope, repository_id: Option<Uuid>) -> bool {
    match repository_id {
        Some(repo_id) => token_scope.grants(repo_id),
        None => matches!(token_scope, AccessScope::Admin),
    }
}

/// Authorize the caller to act on a specific webhook.
///
/// Webhooks are not globally accessible: the isolation boundary is the
/// repository (per-repo `role_assignments`, plus the fine-grained
/// `permissions` grants `user_can_access_repo` resolves) together with
/// resource ownership (`created_by`), the same model the repository handlers
/// enforce. See [`webhook_access_allowed`] for that decision, and
/// [`webhook_within_token_scope`] for the API-token repository scope (#3715)
/// that is layered under it.
///
/// Denials (and missing rows) return `NotFound` rather than `Forbidden` so
/// the endpoint does not leak the existence of other principals' webhooks,
/// matching the existence-hiding convention used elsewhere. An out-of-scope
/// webhook takes that same exit, so a repository-scoped token cannot read the
/// status code as an existence oracle either.
///
/// # What this gate fronts (#3715, #3901)
///
/// The `TENANT-GATE-ONLY` justification this gate used to carry argued in
/// MANAGEMENT terms, but no management verb relies on it for its decision any
/// more: `create_webhook` goes through `enforce_admin_audited`, and delete /
/// enable / disable / test / rotate-secret / redeliver each call
/// `auth.require_admin()` first. The two READ callers are
/// [`get_webhook`] and [`list_deliveries`], which return a private
/// repository's webhook `url`, `headers`, `secret_digest` and delivery
/// history. (The raw secret is not among them: it is returned once at create
/// or rotation and is unrecoverable afterwards, so what a bad decision here
/// leaks is secret METADATA, not the signing key.) `rotate_webhook_secret` also
/// passes through here after its admin check, for the token-scope term alone,
/// because it hands back the raw secret (#5235).
///
/// #3901 settled the policy question #3708 left open: the by-id read must
/// require the same READ-carrying access as [`list_webhooks`], so this gate
/// asks [`RepoAccess::READ`], not the action-blind tenant term. That fails
/// closed in exactly two places the tenant term fell open:
///
/// * a `{write}`-only fine-grained `permissions` grantee was refused the
///   webhook in the listing but served it -- with its URL and secret
///   metadata -- by id;
/// * a role assignment whose role carries no `read`/`admin` capability
///   (a custom publish-only role) admitted the same read. Built-in roles
///   all carry `read` (admin/developer/reader/repository-owner), so
///   existing members with stock roles are unaffected.
async fn authorize_webhook_access(
    state: &SharedState,
    auth: &AuthExtension,
    id: Uuid,
) -> Result<()> {
    use sqlx::Row;
    let row = sqlx::query("SELECT created_by, repository_id FROM webhooks WHERE id = $1")
        .bind(id)
        .fetch_optional(&state.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?
        .ok_or_else(|| AppError::NotFound("Webhook not found".to_string()))?;

    let created_by: Option<Uuid> = row.get("created_by");
    let repository_id: Option<Uuid> = row.get("repository_id");

    // #3715: the presenting credential's repository scope (#504) binds FIRST,
    // ahead of every ownership and role term below. `get_webhook` and
    // `list_deliveries` hand back the webhook's `url`, `headers` and
    // `secret_digest` and its delivery history; a token minted for repository A
    // must not read those for a webhook on repository B, nor for an
    // instance-wide one, even though its USER may read exactly the same rows
    // with an unscoped credential. That is what makes this token CONFINEMENT
    // rather than a privilege boundary -- the same property `packages.rs` and
    // `search::intersect_token_scope` already hold, which this surface simply
    // never read `allowed_repo_ids` to enforce.
    if !webhook_within_token_scope(&auth.allowed_repo_ids, repository_id) {
        return Err(AppError::NotFound("Webhook not found".to_string()));
    }

    // Only consult the (DB-backed) repo-access check when the cheaper
    // admin/owner checks have not already settled the decision.
    let repo_accessible = if auth.is_admin || created_by == Some(auth.user_id) {
        false
    } else if let Some(repo_id) = repository_id {
        // #3901: the by-id read requires the same READ-carrying access the
        // listing's grant arm carries -- the action-blind `TenantOnly` term
        // used to serve this repository's webhook URL and secret metadata to
        // a `{write}`-only grantee the listing refused. See the function's
        // doc comment for the two fail-closed consequences.
        let repo_service = state.create_repository_service();
        repo_service
            .user_can_access_repo(
                repo_id,
                auth.user_id,
                crate::services::repository_service::RepoAccess::READ,
            )
            .await?
    } else {
        false
    };

    if webhook_access_allowed(
        auth.is_admin,
        auth.user_id,
        created_by,
        repository_id,
        repo_accessible,
    ) {
        Ok(())
    } else {
        Err(AppError::NotFound("Webhook not found".to_string()))
    }
}

/// Webhook event types
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum WebhookEvent {
    ArtifactUploaded,
    ArtifactDeleted,
    RepositoryCreated,
    RepositoryDeleted,
    UserCreated,
    UserDeleted,
    BuildStarted,
    BuildCompleted,
    BuildFailed,
    AgeGateQueued,
    AgeGateApproved,
    AgeGateRejected,
    /// A decided review moved back to `pending` (#2968). Emitted on the
    /// internal bus since reopen shipped; mapped to a webhook so subscribers
    /// that saw `age_gate_approved` / `age_gate_rejected` also see the
    /// decision being voided (#2264 rides this along).
    AgeGateReopened,
}

impl WebhookEvent {
    /// Every event a webhook can subscribe to. The `webhooks.events` column
    /// stores the [`Display`](std::fmt::Display) form of these (e.g.
    /// `artifact_uploaded`); the producer matches deliveries on exactly that
    /// string, so any other name can never fire (#4419).
    pub const ALL: [WebhookEvent; 13] = [
        WebhookEvent::ArtifactUploaded,
        WebhookEvent::ArtifactDeleted,
        WebhookEvent::RepositoryCreated,
        WebhookEvent::RepositoryDeleted,
        WebhookEvent::UserCreated,
        WebhookEvent::UserDeleted,
        WebhookEvent::BuildStarted,
        WebhookEvent::BuildCompleted,
        WebhookEvent::BuildFailed,
        WebhookEvent::AgeGateQueued,
        WebhookEvent::AgeGateApproved,
        WebhookEvent::AgeGateRejected,
        WebhookEvent::AgeGateReopened,
    ];

    /// The subscribable event names, in [`WebhookEvent::ALL`] order.
    pub fn accepted_names() -> Vec<String> {
        Self::ALL.iter().map(ToString::to_string).collect()
    }
}

/// Validate a webhook's subscribed event names (#4419).
///
/// The list must be non-empty and every entry must be one of
/// [`WebhookEvent::accepted_names`]. Before #4419 any string was stored, so a
/// plausible typo such as the EventBus spelling `artifact.uploaded` was
/// accepted and the webhook silently never fired. The rejection names every
/// unknown entry and lists the accepted names so the caller can fix the
/// request without reading the source.
fn validate_webhook_events(events: &[String]) -> Result<()> {
    if events.is_empty() {
        return Err(AppError::Validation(
            "At least one event required".to_string(),
        ));
    }
    let accepted = WebhookEvent::accepted_names();
    let unknown: Vec<&str> = events
        .iter()
        .map(String::as_str)
        .filter(|e| !accepted.iter().any(|a| a == e))
        .collect();
    if unknown.is_empty() {
        return Ok(());
    }
    Err(AppError::Validation(format!(
        "unknown webhook event(s): {}; accepted events: {}",
        unknown.join(", "),
        accepted.join(", ")
    )))
}

impl std::fmt::Display for WebhookEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WebhookEvent::ArtifactUploaded => write!(f, "artifact_uploaded"),
            WebhookEvent::ArtifactDeleted => write!(f, "artifact_deleted"),
            WebhookEvent::RepositoryCreated => write!(f, "repository_created"),
            WebhookEvent::RepositoryDeleted => write!(f, "repository_deleted"),
            WebhookEvent::UserCreated => write!(f, "user_created"),
            WebhookEvent::UserDeleted => write!(f, "user_deleted"),
            WebhookEvent::BuildStarted => write!(f, "build_started"),
            WebhookEvent::BuildCompleted => write!(f, "build_completed"),
            WebhookEvent::BuildFailed => write!(f, "build_failed"),
            WebhookEvent::AgeGateQueued => write!(f, "age_gate_queued"),
            WebhookEvent::AgeGateApproved => write!(f, "age_gate_approved"),
            WebhookEvent::AgeGateRejected => write!(f, "age_gate_rejected"),
            WebhookEvent::AgeGateReopened => write!(f, "age_gate_reopened"),
        }
    }
}

#[derive(Debug, Deserialize, IntoParams)]
pub struct ListWebhooksQuery {
    pub repository_id: Option<Uuid>,
    pub enabled: Option<bool>,
    pub page: Option<u32>,
    pub per_page: Option<u32>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateWebhookRequest {
    pub name: String,
    pub url: String,
    /// Events to subscribe to, at least one. Each must be one of:
    /// `artifact_uploaded`, `artifact_deleted`, `repository_created`,
    /// `repository_deleted`, `user_created`, `user_deleted`,
    /// `build_started`, `build_completed`, `build_failed`,
    /// `age_gate_queued`, `age_gate_approved`, `age_gate_rejected`,
    /// `age_gate_reopened`. Any other name is rejected with HTTP 400.
    pub events: Vec<String>,
    /// Optional caller-supplied secret. When omitted the server generates a
    /// fresh `whsec_*` secret. Either way the raw value is returned in the
    /// 201 response body exactly once and is unrecoverable thereafter.
    pub secret: Option<String>,
    pub repository_id: Option<Uuid>,
    #[schema(value_type = Option<Object>)]
    pub headers: Option<serde_json::Value>,
    /// Payload layout for the target platform (default: generic).
    #[serde(default)]
    pub payload_template: PayloadTemplate,
    /// Pinned event payload version. Defaults to "2026-04-01" when omitted.
    /// Must match a value in `SUPPORTED_EVENT_VERSIONS` or the request is
    /// rejected with HTTP 422.
    pub event_schema_version: Option<String>,
    /// Which signature tokens deliveries carry in
    /// `X-ArtifactKeeper-Signature`: `hmac` (default; `v1=` HMAC tokens
    /// only), `asymmetric` (a `v2=<kid>:<sig>` Ed25519 token only, verified
    /// against `GET /api/v1/webhooks/jwks`), or `both`. The `v2=` signature
    /// covers `"<t>.<webhook_id>.<body>"` and deliveries carry
    /// `X-ArtifactKeeper-Webhook-Id`; receivers must check it is this
    /// webhook's `id`. `asymmetric` and `both` require
    /// `AK_WEBHOOK_SECRET_KEY` (HTTP 422 otherwise). An `asymmetric` webhook
    /// still gets an HMAC secret (stored, returned once, unused by its
    /// deliveries) so that a later switch to `both`/`hmac` needs no rotation.
    #[serde(default)]
    pub signing_mode: SigningMode,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct WebhookResponse {
    pub id: Uuid,
    pub name: String,
    /// Target URL. Only an administrator reads it in full. Anyone else gets
    /// the scheme, host and port, with the rest masked (`https://host/***`),
    /// because it may carry the receiver's credentials.
    pub url: String,
    pub events: Vec<String>,
    pub is_enabled: bool,
    pub repository_id: Option<Uuid>,
    #[schema(value_type = Option<Object>)]
    pub headers: Option<serde_json::Value>,
    pub payload_template: PayloadTemplate,
    /// Pinned event payload version (e.g. "2026-04-01"). Determines the
    /// shape of the rendered payload and the value sent in the
    /// `X-ArtifactKeeper-Event-Version` header.
    pub event_schema_version: String,
    /// Which signature tokens deliveries carry (`hmac`, `asymmetric`, `both`).
    pub signing_mode: SigningMode,
    /// Short non-reversible identifier for the current signing secret
    /// (`whsec_...abcd`), suitable for display in operator UIs. The raw
    /// secret is never returned by GET or LIST.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secret_digest: Option<String>,
    /// True while a previous secret is still accepted by the retry path
    /// during a rotation overlap window.
    #[serde(default)]
    pub secret_rotation_active: bool,
    pub last_triggered_at: Option<chrono::DateTime<chrono::Utc>>,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

/// Response returned exactly once when a webhook is created or its secret
/// is rotated. The raw `secret` value is not retrievable afterwards.
#[derive(Debug, Serialize, ToSchema)]
pub struct WebhookSecretCreatedResponse {
    #[serde(flatten)]
    pub webhook: WebhookResponse,
    /// Raw signing secret. Display this to the operator immediately and
    /// instruct them to record it; the server retains only the encrypted
    /// form and a short digest.
    ///
    /// Absent when the webhook was created without a signing secret. This
    /// happens when no secret was supplied and the deployment has no
    /// `AK_WEBHOOK_SECRET_KEY` configured: rather than fail the create with
    /// a 500, the webhook is stored unsigned and deliveries omit the
    /// signature header. Configure the key and rotate the secret later to
    /// enable signing.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secret: Option<String>,
}

/// Response returned by the rotate-secret endpoint.
///
/// #5235: this is the one place the new secret is ever returned, because a
/// receiver cannot verify after the overlap ends without it. GHSA-qcmj's threat
/// was a NON-ADMIN obtaining a key to forge deliveries, so what keeps this safe
/// is the gate in [`rotate_webhook_secret`], not the absence of the field. The
/// value is never stored in the clear, and no read route returns it.
///
/// `Debug` is written by hand so that logging this struct cannot print it.
#[derive(Serialize, ToSchema)]
pub struct RotateWebhookSecretResponse {
    pub id: Uuid,
    /// Raw signing secret produced by this rotation. Shown exactly once: record
    /// it now, because the server retains only the encrypted form and a digest.
    pub secret: String,
    /// Short, non-reversible identifier for the newly active signing secret.
    pub secret_digest: String,
    /// When the previously active secret stops being accepted.
    pub previous_secret_expires_at: chrono::DateTime<chrono::Utc>,
}

impl std::fmt::Debug for RotateWebhookSecretResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RotateWebhookSecretResponse")
            .field("id", &self.id)
            .field("secret", &"<redacted>")
            .field("secret_digest", &self.secret_digest)
            .field(
                "previous_secret_expires_at",
                &self.previous_secret_expires_at,
            )
            .finish()
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct WebhookListResponse {
    pub items: Vec<WebhookResponse>,
    pub total: i64,
}

/// List webhooks
#[utoipa::path(
    get,
    path = "",
    context_path = "/api/v1/webhooks",
    tag = "webhooks",
    params(ListWebhooksQuery),
    responses(
        (status = 200, description = "List of webhooks", body = WebhookListResponse),
        (status = 500, description = "Internal server error")
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_webhooks(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Query(query): Query<ListWebhooksQuery>,
) -> Result<Json<WebhookListResponse>> {
    // Token action-scope gate (#4265 follow-up): webhooks are repository
    // configuration, and every webhook write already requires admin; a read
    // must at least carry the repository read scope so a `write:artifacts`
    // publish token cannot enumerate receiver URLs. Session auth (`scopes:
    // None`) and `admin`/`*` tokens pass as everywhere else.
    auth.require_scope("read:repositories")?;
    let page = query.page.unwrap_or(1).max(1);
    let per_page = query.per_page.unwrap_or(20).min(100);
    let offset = ((page - 1) * per_page) as i64;

    use sqlx::Row;

    // Scope the listing to webhooks the caller is authorized to see. Admins
    // see everything their credential's repository scope reaches (the `$6`
    // conjunct below); non-admins see only webhooks they created or that are
    // attached to a repository they can access (mirrors
    // `user_can_access_repo`, including the global `repository_id IS NULL`
    // role grant). `$5` is NULL for admins, which disables this predicate.
    let scope_user: Option<Uuid> = if auth.is_admin {
        None
    } else {
        Some(auth.user_id)
    };

    // #3715: layer the presenting API token's repository scope (#504) on top of
    // that visibility set, the set-shaped way `search::intersect_token_scope`
    // does. NULL -- an unscoped credential (browser JWT, unscoped token,
    // system worker) -- disables the conjunct; a scoped token narrows to
    // exactly its allowlist, and an EMPTY allowlist narrows to nothing rather
    // than falling open, because `= ANY('{}')` is false for every row
    // (`AccessScope::Restricted(vec![])` is deny-by-default and must stay so).
    //
    // `repository_id = ANY(...)` is NULL-rejecting, which is the intended
    // answer for an instance-wide webhook (`repository_id IS NULL`): it fronts
    // egress for events from every repository, so it is out of scope for a
    // token minted for one of them -- see `webhook_within_token_scope`, the
    // row-shaped twin of this conjunct.
    //
    // It is a separate conjunct rather than part of `scope_sql` because it
    // must also bind for admins, whose user predicate above is disabled.
    let token_repo_scope: Option<Vec<Uuid>> = match auth.access_scope() {
        AccessScope::Admin => None,
        AccessScope::Restricted(ids) => Some(ids),
    };

    // The scope predicate is parameterized on a single user id whose
    // position differs between the list query ($5) and the count query ($3).
    // It is NULL for admins, which disables the predicate entirely.
    fn scope_sql(user_param: &str) -> String {
        // #3702: the repository arm must resolve BOTH authz stores. The two
        // `role_assignments` arms below never consult the `permissions` table,
        // so a repository the caller reaches only through a fine-grained grant
        // (direct-user, service-account, group, or inherited from the owning
        // project) had no webhooks listed at all, while every other read on
        // that repository worked.
        //
        // The grant arm carries the `read` ACTION, not just the tenant term.
        // `permissions_grant_exists_for` is only the tenant half of the read
        // gate (`actions <> '{}'`); the gate also runs
        // `check_repository_action(.., "read", ..)`, and `write` does not
        // imply `read`. ORing the bare fragment in would list a repository's
        // webhook URLs, event filters and secret metadata to a `{write}`-only
        // publisher the read gate denies. `permissions_read_grant_join_for`
        // (#3701) is the set-driven counterpart narrowed to `read`/`admin`;
        // it is a JOIN rather than a correlated `EXISTS` because the
        // correlated shape measured 56-315 ms per call at 10k repositories.
        //
        // `{u}` is the same user bind the arms above carry, so this adds no
        // new bind; for an admin it is NULL, which matches no `permissions`
        // row (and the `{u}::uuid IS NULL` disjunct has already short-circuited
        // the whole predicate). `repository_id IN (...)` keeps a webhook with
        // no `repository_id` out of this arm, exactly as the role arm does.
        // The subquery aliases `repositories` as `wr`, which no other arm uses.
        let read_grants =
            crate::services::repository_service::permissions_read_grant_join_for("wr", user_param);
        // #4265 follow-up to #3901: the two role arms carry the `read`
        // capability too. The by-id gate asks `check_repository_action(..,
        // "read", ..)`, whose role half is `'read' = ANY(roles.permissions)
        // OR 'admin' = ANY(..)`; an action-blind role arm here listed a
        // webhook to a custom publish-only role that then 404'd by id, so
        // the two disagreed in the fail-closed direction and the fragment's
        // "same read-carrying grant as the listing" was not yet true.
        // Built-in roles all carry `read` (migration 172), so stock members
        // see exactly what they saw before.
        format!(
            "({u}::uuid IS NULL \
             OR created_by = {u} \
             OR repository_id IN ( \
                 SELECT ra.repository_id FROM role_assignments ra \
                 JOIN roles r ON r.id = ra.role_id \
                 WHERE ra.user_id = {u} AND ra.repository_id IS NOT NULL \
                   AND ('read' = ANY(r.permissions) OR 'admin' = ANY(r.permissions)) \
             ) \
             OR EXISTS ( \
                 SELECT 1 FROM role_assignments ra \
                 JOIN roles r ON r.id = ra.role_id \
                 WHERE ra.user_id = {u} AND ra.repository_id IS NULL \
                   AND ('read' = ANY(r.permissions) OR 'admin' = ANY(r.permissions)) \
             ) \
             OR repository_id IN (SELECT wr.id {read_grants}))",
            u = user_param
        )
    }

    let webhooks = sqlx::query(sqlx::AssertSqlSafe(&*format!(
        r#"
        SELECT id, name, url, events, is_enabled, repository_id, headers,
               payload_template, event_schema_version, signing_mode, secret_digest,
               secret_previous_expires_at, last_triggered_at, created_at
        FROM webhooks
        WHERE ($1::uuid IS NULL OR repository_id = $1)
          AND ($2::boolean IS NULL OR is_enabled = $2)
          AND ($6::uuid[] IS NULL OR repository_id = ANY($6))
          AND {scope}
        ORDER BY name
        OFFSET $3
        LIMIT $4
        "#,
        scope = scope_sql("$5"),
    )))
    .bind(query.repository_id)
    .bind(query.enabled)
    .bind(offset)
    .bind(per_page as i64)
    .bind(scope_user)
    .bind(token_repo_scope.clone())
    .fetch_all(&state.db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;

    let total_row = sqlx::query(sqlx::AssertSqlSafe(&*format!(
        r#"
        SELECT COUNT(*) as count
        FROM webhooks
        WHERE ($1::uuid IS NULL OR repository_id = $1)
          AND ($2::boolean IS NULL OR is_enabled = $2)
          AND ($4::uuid[] IS NULL OR repository_id = ANY($4))
          AND {scope}
        "#,
        scope = scope_sql("$3"),
    )))
    .bind(query.repository_id)
    .bind(query.enabled)
    .bind(scope_user)
    .bind(token_repo_scope)
    .fetch_one(&state.db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;
    let total: i64 = total_row.get("count");

    let items = webhooks
        .into_iter()
        .map(|w| {
            let tpl: String = w.get("payload_template");
            let prev_expires: Option<chrono::DateTime<chrono::Utc>> =
                w.get("secret_previous_expires_at");
            WebhookResponse {
                id: w.get("id"),
                name: w.get("name"),
                url: webhook_url_for_reader(w.get("url"), auth.is_admin),
                events: w.get("events"),
                is_enabled: w.get("is_enabled"),
                repository_id: w.get("repository_id"),
                headers: redact_header_values(w.get("headers")),
                payload_template: PayloadTemplate::from_str_lossy(&tpl),
                event_schema_version: w.get("event_schema_version"),
                signing_mode: SigningMode::from_stored(w.get("signing_mode")),
                secret_digest: w.get("secret_digest"),
                secret_rotation_active: prev_expires
                    .map(|e| e > chrono::Utc::now())
                    .unwrap_or(false),
                last_triggered_at: w.get("last_triggered_at"),
                created_at: w.get("created_at"),
            }
        })
        .collect();

    Ok(Json(WebhookListResponse { items, total }))
}

/// Create webhook.
///
/// Generates a fresh signing secret (or accepts a caller-supplied one),
/// encrypts it at rest, and returns the raw secret in the response body
/// **once**. After this call, GET on the webhook returns only
/// `secret_digest`, never the raw secret.
#[utoipa::path(
    post,
    path = "",
    context_path = "/api/v1/webhooks",
    tag = "webhooks",
    request_body = CreateWebhookRequest,
    responses(
        (status = 200, description = "Webhook created. Body includes the raw secret exactly once (omitted when created unsigned).", body = WebhookSecretCreatedResponse),
        (status = 400, description = "Validation error: invalid URL, no events, an event name outside the accepted set (the message lists the accepted names), or an unsupported event_schema_version", body = crate::api::openapi::ErrorResponse),
        (status = 422, description = "Validation error, including: a secret was supplied but AK_WEBHOOK_SECRET_KEY is not configured, so the secret cannot be encrypted at rest (create the webhook without a secret, or have an administrator configure the signing key); or signing_mode asymmetric/both was requested but AK_WEBHOOK_SECRET_KEY is not configured, or cannot decrypt the stored instance signing key (it was changed after the key was created)"),
        (status = 500, description = "Internal server error")
    ),
    security(("bearer_auth" = []))
)]
pub async fn create_webhook(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Json(payload): Json<CreateWebhookRequest>,
) -> Result<Json<WebhookSecretCreatedResponse>> {
    // #2321 G4: creating an outbound webhook provisions an egress target and a
    // signing secret — a global integration/security action, not something any
    // authenticated user should do. Require admin BEFORE URL validation, secret
    // generation, or any DB write, and record the RBAC-deny. Read/list webhook
    // handlers are unchanged (non-admin owners keep their existing read access).
    crate::services::audit_service::enforce_admin_audited(
        // Unrestricted admins only: token scope binds ahead of admin (#3901).
        auth.require_unscoped_admin("this action").is_ok(),
        state.db.clone(),
        auth.user_id,
        crate::services::audit_service::ResourceType::Setting,
        "/api/v1/webhooks",
        "POST",
    )
    .await?;

    // Validate URL (SSRF prevention)
    validate_webhook_url(&payload.url)?;

    // Validate events: non-empty, and every name one the producer emits.
    validate_webhook_events(&payload.events)?;

    let event_version = payload
        .event_schema_version
        .as_deref()
        .unwrap_or("2026-04-01")
        .to_string();
    validate_event_version(&event_version)?;

    // Decide how to handle the signing secret. The key insight (B4): a
    // normal create with no secret and no `AK_WEBHOOK_SECRET_KEY` must
    // succeed without storing any secret rather than 500ing. Encryption
    // is only attempted when a secret is actually going to be stored AND
    // a key is configured. See `prepare_secret_for_storage`.
    let key_configured = webhook_secret_crypto::ensure_configured().is_ok();
    let prepared = prepare_secret_for_storage(
        payload.secret.as_deref(),
        key_configured,
        webhook_secret_crypto::generate_secret,
    )?;

    // Asymmetric signing needs the instance Ed25519 key. Create it now so a
    // misconfigured deployment fails the create with a clear 422 instead of
    // silently delivering unsigned.
    if payload.signing_mode.uses_asymmetric() {
        webhook_signing_keys::ensure_instance_key(&state.db)
            .await
            .map_err(signing_key_error_to_app)?;
    }

    use sqlx::Row;

    let template_str = payload.payload_template.to_string();
    let webhook = sqlx::query(
        r#"
        INSERT INTO webhooks
            (name, url, events, repository_id, headers, payload_template,
             secret_encrypted, secret_digest, event_schema_version, created_by,
             signing_mode)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
        RETURNING id, name, url, events, is_enabled, repository_id, headers,
                  payload_template, event_schema_version, signing_mode, secret_digest,
                  secret_previous_expires_at, last_triggered_at, created_at
        "#,
    )
    .bind(&payload.name)
    .bind(&payload.url)
    .bind(&payload.events)
    .bind(payload.repository_id)
    .bind(&payload.headers)
    .bind(&template_str)
    .bind(prepared.encrypted.as_deref())
    .bind(prepared.digest.as_deref())
    .bind(&event_version)
    .bind(auth.user_id)
    .bind(payload.signing_mode.as_str())
    .fetch_one(&state.db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;

    let tpl: String = webhook.get("payload_template");
    let prev_expires: Option<chrono::DateTime<chrono::Utc>> =
        webhook.get("secret_previous_expires_at");
    let response = WebhookResponse {
        id: webhook.get("id"),
        name: webhook.get("name"),
        url: webhook.get("url"),
        events: webhook.get("events"),
        is_enabled: webhook.get("is_enabled"),
        repository_id: webhook.get("repository_id"),
        headers: webhook.get("headers"),
        payload_template: PayloadTemplate::from_str_lossy(&tpl),
        event_schema_version: webhook.get("event_schema_version"),
        signing_mode: SigningMode::from_stored(webhook.get("signing_mode")),
        secret_digest: webhook.get("secret_digest"),
        secret_rotation_active: prev_expires
            .map(|e| e > chrono::Utc::now())
            .unwrap_or(false),
        last_triggered_at: webhook.get("last_triggered_at"),
        created_at: webhook.get("created_at"),
    };

    audit_webhook_change(
        &state,
        &auth,
        AuditAction::WebhookCreated,
        response.id,
        serde_json::json!({
            "signing_mode": response.signing_mode,
            "signed": prepared.digest.is_some(),
        }),
    )
    .await;

    Ok(Json(WebhookSecretCreatedResponse {
        webhook: response,
        secret: prepared.raw_secret,
    }))
}

/// What a create request should store for the webhook signing secret, and
/// the raw secret (if any) to surface back to the caller exactly once.
///
/// All three fields are `None` together when the webhook is stored without
/// a signing secret.
#[derive(Debug, Default)]
struct PreparedSecret {
    /// Raw secret to return in the 201 body once; `None` when unsigned.
    raw_secret: Option<String>,
    /// AES-GCM ciphertext for the `secret_encrypted` column; `None` when unsigned.
    encrypted: Option<Vec<u8>>,
    /// Display digest for the `secret_digest` column; `None` when unsigned.
    digest: Option<String>,
}

/// Decide what to do with a webhook's signing secret at create time, and
/// perform the encryption when (and only when) a secret will actually be
/// stored.
///
/// Behavior (B4 fix):
/// - Caller supplied a secret, key configured: encrypt and store it.
/// - Caller supplied a secret, NO key configured: return a clear
///   `Validation` (4xx) error, never a bare 500 or a retryable 503. The
///   caller asked to sign but the deployment cannot encrypt the secret at
///   rest; this is a permanent client-side condition, and the secret is
///   never stored in the clear.
/// - No secret supplied, key configured: generate a fresh secret, encrypt
///   and store it (preserves the pre-fix signing-by-default behavior).
/// - No secret supplied, NO key configured: store nothing. The webhook is
///   created unsigned and the create returns 201. This is the path that
///   the release-gate test cluster hits, and the one that previously 500'd.
///
/// `gen_secret` is injected so unit tests can avoid pulling in the CSPRNG
/// and assert on a deterministic value.
fn prepare_secret_for_storage(
    supplied_secret: Option<&str>,
    key_configured: bool,
    gen_secret: impl FnOnce() -> String,
) -> Result<PreparedSecret> {
    // Treat an empty/whitespace-only supplied secret as "no secret".
    let supplied = supplied_secret.filter(|s| !s.trim().is_empty());

    let raw_secret = match (supplied, key_configured) {
        // Caller wants signing but the deployment has no signing key, so the
        // secret cannot be encrypted at rest. This is a permanent client-side
        // condition, not a transient server fault: returning 503 wrongly
        // implies the request is retryable and drives CI retry loops. Surface
        // a clear validation (4xx) error and never store the secret in the
        // clear. Enabling signing is an operator action (see #950).
        (Some(_), false) => {
            return Err(AppError::Validation(
                "webhook secret signing is not enabled on this deployment \
                 (AK_WEBHOOK_SECRET_KEY is unset); create the webhook without \
                 a secret, or ask an administrator to configure the signing key"
                    .to_string(),
            ));
        }
        // Caller supplied a secret and we can encrypt it.
        (Some(s), true) => s.to_string(),
        // No secret supplied but a key exists: sign by default.
        (None, true) => gen_secret(),
        // No secret supplied and no key: store unsigned, succeed.
        (None, false) => return Ok(PreparedSecret::default()),
    };

    let encrypted = webhook_secret_crypto::encrypt_secret(&raw_secret).map_err(|e| {
        // ensure_configured() said the key was present, so a failure here is
        // a genuine crypto/config fault, not the routine "no key" path.
        tracing::error!("webhook secret encryption failed: {}", e);
        AppError::Internal("webhook secret encryption failed".to_string())
    })?;
    let digest = webhook_secret_crypto::digest_for_display(&raw_secret);

    Ok(PreparedSecret {
        raw_secret: Some(raw_secret),
        encrypted: Some(encrypted),
        digest: Some(digest),
    })
}

/// Map an instance-signing-key failure at webhook create time. A crypto
/// failure (no or bad `AK_WEBHOOK_SECRET_KEY`, or a stored key it cannot
/// decrypt) is a permanent deployment condition the caller can act on, so
/// it is a 422 like the HMAC-secret case in `prepare_secret_for_storage`.
fn signing_key_error_to_app(e: SigningKeyError) -> AppError {
    match e {
        SigningKeyError::EncryptionKeyUnavailable(e) => AppError::Validation(format!(
            "asymmetric webhook signing is not available on this deployment ({}); \
             use signing_mode \"hmac\" or ask an administrator to configure \
             AK_WEBHOOK_SECRET_KEY",
            e
        )),
        SigningKeyError::Undecryptable(_) => AppError::Validation(
            "asymmetric webhook signing is unavailable: the stored instance \
             signing key cannot be decrypted with the current \
             AK_WEBHOOK_SECRET_KEY (was it changed after the key was created?). \
             An administrator can retire the old key with \
             `UPDATE webhook_signing_keys SET retired_at = NOW() WHERE retired_at IS NULL;` \
             and a new key is created on next use (receivers re-fetch \
             GET /api/v1/webhooks/jwks). Until then use signing_mode \"hmac\"."
                .to_string(),
        ),
        SigningKeyError::Malformed | SigningKeyError::VanishedAfterInsert => {
            tracing::error!("webhook signing key: {}", e);
            AppError::Internal(e.to_string())
        }
        SigningKeyError::Database(e) => AppError::Database(e.to_string()),
    }
}

/// Public JWKS for verifying `v2=` webhook signatures (#921).
///
/// Unauthenticated by design: it carries only public keys, and receivers
/// (which hold no Artifact Keeper credentials) must be able to fetch it.
/// Each key's `kid` matches the `<kid>` in `v2=<kid>:<sig>`. A `v2=` token
/// signs `"<t>.<webhook_id>.<raw body>"`; receivers must check that the
/// delivery's `X-ArtifactKeeper-Webhook-Id` is their own webhook's id and
/// verify over that id, which stops a delivery captured at one receiver
/// being replayed to another (one instance key signs for every webhook). The instance
/// key is created on first fetch when `AK_WEBHOOK_SECRET_KEY` is set; when
/// it is not, the key set is empty.
#[utoipa::path(
    get,
    path = "/jwks",
    context_path = "/api/v1/webhooks",
    tag = "webhooks",
    responses(
        (status = 200, description = "JSON Web Key Set of the instance webhook signing keys", body = JwksDocument),
        (status = 500, description = "Internal server error")
    )
)]
pub async fn get_webhook_jwks(
    State(state): State<SharedState>,
) -> Result<(
    [(axum::http::HeaderName, &'static str); 1],
    Json<JwksDocument>,
)> {
    let doc = webhook_signing_keys::load_jwks(&state.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;
    Ok((
        [(axum::http::header::CACHE_CONTROL, JWKS_CACHE_CONTROL)],
        Json(doc),
    ))
}

/// Receivers may cache the JWKS briefly; a key change is picked up within
/// five minutes, well inside the rotation overlap window.
const JWKS_CACHE_CONTROL: &str = "public, max-age=300";

/// Get webhook by ID
#[utoipa::path(
    get,
    path = "/{id}",
    context_path = "/api/v1/webhooks",
    tag = "webhooks",
    params(
        ("id" = Uuid, Path, description = "Webhook ID")
    ),
    responses(
        (status = 200, description = "Webhook details", body = WebhookResponse),
        (status = 404, description = "Webhook not found")
    ),
    security(("bearer_auth" = []))
)]
pub async fn get_webhook(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(id): Path<Uuid>,
) -> Result<Json<WebhookResponse>> {
    // Token action-scope gate first (#4265 follow-up), then the
    // ownership/role gate; see `list_webhooks`.
    auth.require_scope("read:repositories")?;
    authorize_webhook_access(&state, &auth, id).await?;

    use sqlx::Row;

    let webhook = sqlx::query(
        r#"
        SELECT id, name, url, events, is_enabled, repository_id, headers,
               payload_template, event_schema_version, signing_mode, secret_digest,
               secret_previous_expires_at, last_triggered_at, created_at
        FROM webhooks
        WHERE id = $1
        "#,
    )
    .bind(id)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?
    .ok_or_else(|| AppError::NotFound("Webhook not found".to_string()))?;

    let tpl: String = webhook.get("payload_template");
    let prev_expires: Option<chrono::DateTime<chrono::Utc>> =
        webhook.get("secret_previous_expires_at");
    Ok(Json(WebhookResponse {
        id: webhook.get("id"),
        name: webhook.get("name"),
        url: webhook_url_for_reader(webhook.get("url"), auth.is_admin),
        events: webhook.get("events"),
        is_enabled: webhook.get("is_enabled"),
        repository_id: webhook.get("repository_id"),
        headers: redact_header_values(webhook.get("headers")),
        payload_template: PayloadTemplate::from_str_lossy(&tpl),
        event_schema_version: webhook.get("event_schema_version"),
        signing_mode: SigningMode::from_stored(webhook.get("signing_mode")),
        secret_digest: webhook.get("secret_digest"),
        secret_rotation_active: prev_expires
            .map(|e| e > chrono::Utc::now())
            .unwrap_or(false),
        last_triggered_at: webhook.get("last_triggered_at"),
        created_at: webhook.get("created_at"),
    }))
}

/// Delete webhook
#[utoipa::path(
    delete,
    path = "/{id}",
    context_path = "/api/v1/webhooks",
    tag = "webhooks",
    params(
        ("id" = Uuid, Path, description = "Webhook ID")
    ),
    responses(
        (status = 200, description = "Webhook deleted successfully"),
        (status = 404, description = "Webhook not found")
    ),
    security(("bearer_auth" = []))
)]
pub async fn delete_webhook(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(id): Path<Uuid>,
) -> Result<()> {
    // GHSA-qcmj: deleting a webhook is a management action, not a read.
    // Require admin (scope-aware via GHSA-vvc3) rather than the softer
    // creator/repo-access gate, matching the contract `create_webhook` uses.
    auth.require_unscoped_admin("webhook administration")?;

    // Snapshot for the audit row before the row is gone (#4710).
    let snapshot: Option<(String, String, Vec<String>, Option<Uuid>)> =
        sqlx::query_as("SELECT name, url, events, repository_id FROM webhooks WHERE id = $1")
            .bind(id)
            .fetch_optional(&state.db)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

    let result = sqlx::query!("DELETE FROM webhooks WHERE id = $1", id)
        .execute(&state.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

    if result.rows_affected() == 0 {
        return Err(AppError::NotFound("Webhook not found".to_string()));
    }

    let snapshot = snapshot.map_or(serde_json::json!({}), |(name, url, events, repo)| {
        webhook_audit_snapshot(name, url, events, repo)
    });
    audit_webhook_change(&state, &auth, AuditAction::WebhookDeleted, id, snapshot).await;

    Ok(())
}

/// The webhook URL as recorded in the audit trail (#4710): scheme, host,
/// port and path only. Userinfo, query string and fragment are dropped,
/// since receivers commonly carry a token there; headers and the signing
/// secret are never recorded at all.
fn webhook_url_for_audit(raw: &str) -> String {
    match url::Url::parse(raw) {
        Ok(mut url) => {
            let _ = url.set_username("");
            let _ = url.set_password(None);
            url.set_query(None);
            url.set_fragment(None);
            url.to_string()
        }
        Err(_) => "[unparseable]".to_string(),
    }
}

/// Record a webhook change (#4710), best-effort. `details` identifies the
/// webhook (id, name, URL without credentials, events, repository) plus
/// `extra`; for a secret rotation it records THAT the secret rotated, never
/// the value.
async fn audit_webhook_change(
    state: &SharedState,
    auth: &AuthExtension,
    action: AuditAction,
    id: Uuid,
    extra: serde_json::Value,
) {
    use sqlx::Row;
    // Best-effort snapshot; the webhook may already be gone (delete reads it
    // first and passes it in `extra`).
    let row = sqlx::query("SELECT name, url, events, repository_id FROM webhooks WHERE id = $1")
        .bind(id)
        .fetch_optional(&state.db)
        .await
        .ok()
        .flatten();
    let mut details = match row {
        Some(row) => webhook_audit_snapshot(
            row.get("name"),
            row.get("url"),
            row.get("events"),
            row.get("repository_id"),
        ),
        None => serde_json::json!({}),
    };
    if let (Some(map), serde_json::Value::Object(extra)) = (details.as_object_mut(), extra) {
        map.extend(extra);
    }
    audit_fire_and_forget(
        state.db.clone(),
        AuditEntry::for_principal(action, ResourceType::Webhook, auth)
            .resource(id)
            .details(details),
    )
    .await;
}

fn webhook_audit_snapshot(
    name: String,
    url: String,
    events: Vec<String>,
    repository_id: Option<Uuid>,
) -> serde_json::Value {
    serde_json::json!({
        "name": name,
        "url": webhook_url_for_audit(&url),
        "events": events,
        "repository_id": repository_id,
    })
}

/// Set webhook enabled state, returning NotFound if the webhook does not exist.
/// Enabling also clears the endpoint's delivery backoff (#5195): an operator
/// who re-enables a webhook has usually fixed its receiver.
async fn set_webhook_enabled(state: &SharedState, id: Uuid, enabled: bool) -> Result<()> {
    let result = sqlx::query(
        "UPDATE webhooks SET is_enabled = $2, \
             delivery_failures = CASE WHEN $2 THEN 0 ELSE delivery_failures END, \
             delivery_backoff_until = CASE WHEN $2 THEN NULL ELSE delivery_backoff_until END \
         WHERE id = $1",
    )
    .bind(id)
    .bind(enabled)
    .execute(&state.db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;

    if result.rows_affected() == 0 {
        return Err(AppError::NotFound("Webhook not found".to_string()));
    }
    if enabled {
        wake_webhook_delivery_worker();
    }

    Ok(())
}

/// Enable webhook
#[utoipa::path(
    post,
    path = "/{id}/enable",
    context_path = "/api/v1/webhooks",
    tag = "webhooks",
    params(
        ("id" = Uuid, Path, description = "Webhook ID")
    ),
    responses(
        (status = 200, description = "Webhook enabled successfully"),
        (status = 404, description = "Webhook not found")
    ),
    security(("bearer_auth" = []))
)]
pub async fn enable_webhook(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(id): Path<Uuid>,
) -> Result<()> {
    // GHSA-qcmj: enabling a webhook is a management action -> admin only.
    auth.require_unscoped_admin("webhook administration")?;
    set_webhook_enabled(&state, id, true).await?;
    audit_webhook_change(
        &state,
        &auth,
        AuditAction::WebhookUpdated,
        id,
        serde_json::json!({ "is_enabled": true }),
    )
    .await;
    Ok(())
}

/// Disable webhook
#[utoipa::path(
    post,
    path = "/{id}/disable",
    context_path = "/api/v1/webhooks",
    tag = "webhooks",
    params(
        ("id" = Uuid, Path, description = "Webhook ID")
    ),
    responses(
        (status = 200, description = "Webhook disabled successfully"),
        (status = 404, description = "Webhook not found")
    ),
    security(("bearer_auth" = []))
)]
pub async fn disable_webhook(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(id): Path<Uuid>,
) -> Result<()> {
    // GHSA-qcmj: disabling a webhook is a management action -> admin only.
    auth.require_unscoped_admin("webhook administration")?;
    set_webhook_enabled(&state, id, false).await?;
    audit_webhook_change(
        &state,
        &auth,
        AuditAction::WebhookUpdated,
        id,
        serde_json::json!({ "is_enabled": false }),
    )
    .await;
    Ok(())
}

#[derive(Debug, Serialize, ToSchema)]
pub struct TestWebhookResponse {
    pub success: bool,
    pub status_code: Option<u16>,
    pub response_body: Option<String>,
    pub error: Option<String>,
}

/// Test webhook by sending a test payload
#[utoipa::path(
    post,
    path = "/{id}/test",
    context_path = "/api/v1/webhooks",
    tag = "webhooks",
    params(
        ("id" = Uuid, Path, description = "Webhook ID")
    ),
    responses(
        (status = 200, description = "Test delivery result", body = TestWebhookResponse),
        (status = 404, description = "Webhook not found")
    ),
    security(("bearer_auth" = []))
)]
pub async fn test_webhook(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(id): Path<Uuid>,
) -> Result<Json<TestWebhookResponse>> {
    // GHSA-qcmj: firing a test delivery is a management/egress-triggering
    // action, not a read -> require admin (scope-aware via GHSA-vvc3).
    auth.require_unscoped_admin("webhook administration")?;

    use sqlx::Row;

    let webhook = sqlx::query(
        "SELECT url, headers, payload_template, event_schema_version \
         FROM webhooks WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?
    .ok_or_else(|| AppError::NotFound("Webhook not found".to_string()))?;

    let url: String = webhook.get("url");
    let headers: Option<serde_json::Value> = webhook.get("headers");
    let tpl_str: String = webhook.get("payload_template");
    let template = PayloadTemplate::from_str_lossy(&tpl_str);
    let event_version: String = webhook
        .try_get::<Option<String>, _>("event_schema_version")
        .ok()
        .flatten()
        .unwrap_or_else(|| "2026-04-01".to_string());

    // Create test payload using the configured template
    let test_details = serde_json::json!({
        "message": "This is a test webhook delivery"
    });
    let timestamp = chrono::Utc::now().to_rfc3339();
    let payload = webhook_payloads::render_payload(template, "test", &test_details, &timestamp);

    // Re-validate URL at delivery time to prevent DNS rebinding attacks
    validate_webhook_url(&url)?;

    // Serialize once so the bytes we sign are exactly the bytes we POST.
    let body_bytes = serde_json::to_vec(&payload).map_err(|e| AppError::Internal(e.to_string()))?;

    let unix_secs = chrono::Utc::now().timestamp();
    let signing = load_delivery_signing(&state.db, id).await;
    let secret_refs = signing.secret_refs();

    // Test deliveries have no `webhook_deliveries` row; mint a fresh
    // delivery id so receivers still get a unique correlation handle.
    let test_delivery_id = Uuid::new_v4();

    // Send webhook (webhook trust class: connect-time SSRF check honors
    // WEBHOOK_ALLOW_PRIVATE_IPS / AK_SSRF_ALLOW_PRIVATE_CIDRS, issue #2380)
    let client = crate::services::http_client::webhook_client();
    let header_inputs = DeliveryHeaderInputs {
        delivery_id: test_delivery_id,
        webhook_id: id,
        event: "test",
        event_version: &event_version,
        retry_attempt: None,
        custom_headers: headers.as_ref(),
        secrets: &secret_refs,
        v2_keys: &signing.v2_keys,
        unix_secs,
        body_bytes: &body_bytes,
    };
    let mut request = client.post(&url);
    for (name, value) in build_delivery_request_headers(&header_inputs) {
        request = request.header(name, value);
    }

    match request.body(body_bytes).send().await {
        Ok(response) => {
            let status = response.status().as_u16();
            let body =
                read_bounded_response_body(response, webhook_response_body_max_bytes()).await;

            Ok(Json(TestWebhookResponse {
                success: (200..300).contains(&status),
                status_code: Some(status),
                response_body: body,
                error: None,
            }))
        }
        Err(e) => Ok(Json(TestWebhookResponse {
            success: false,
            status_code: None,
            response_body: None,
            error: Some(e.to_string()),
        })),
    }
}

#[derive(Debug, Deserialize, IntoParams)]
pub struct ListDeliveriesQuery {
    pub status: Option<String>,
    pub page: Option<u32>,
    pub per_page: Option<u32>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct DeliveryResponse {
    pub id: Uuid,
    pub webhook_id: Uuid,
    pub event: String,
    #[schema(value_type = Object)]
    pub payload: serde_json::Value,
    pub response_status: Option<i32>,
    pub response_body: Option<String>,
    pub success: bool,
    pub attempts: i32,
    pub delivered_at: Option<chrono::DateTime<chrono::Utc>>,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct DeliveryListResponse {
    pub items: Vec<DeliveryResponse>,
    pub total: i64,
}

/// List webhook deliveries
#[utoipa::path(
    get,
    path = "/{id}/deliveries",
    context_path = "/api/v1/webhooks",
    tag = "webhooks",
    params(
        ("id" = Uuid, Path, description = "Webhook ID"),
        ListDeliveriesQuery,
    ),
    responses(
        (status = 200, description = "List of webhook deliveries", body = DeliveryListResponse),
        (status = 500, description = "Internal server error")
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_deliveries(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(webhook_id): Path<Uuid>,
    Query(query): Query<ListDeliveriesQuery>,
) -> Result<Json<DeliveryListResponse>> {
    // Deliveries inherit the authorization of their parent webhook,
    // including the read-scope gate (#4265 follow-up).
    auth.require_scope("read:repositories")?;
    authorize_webhook_access(&state, &auth, webhook_id).await?;

    let page = query.page.unwrap_or(1).max(1);
    let per_page = query.per_page.unwrap_or(20).min(100);
    let offset = ((page - 1) * per_page) as i64;

    let success_filter = query.status.as_ref().map(|s| s == "success");

    let deliveries = sqlx::query!(
        r#"
        SELECT id, webhook_id, event, payload, response_status, response_body, success, attempts, delivered_at, created_at
        FROM webhook_deliveries
        WHERE webhook_id = $1
          AND ($2::boolean IS NULL OR success = $2)
        ORDER BY created_at DESC
        OFFSET $3
        LIMIT $4
        "#,
        webhook_id,
        success_filter,
        offset,
        per_page as i64
    )
    .fetch_all(&state.db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;

    let total = sqlx::query_scalar!(
        r#"
        SELECT COUNT(*) as "count!"
        FROM webhook_deliveries
        WHERE webhook_id = $1
          AND ($2::boolean IS NULL OR success = $2)
        "#,
        webhook_id,
        success_filter
    )
    .fetch_one(&state.db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;

    let items = deliveries
        .into_iter()
        .map(|d| DeliveryResponse {
            id: d.id,
            webhook_id: d.webhook_id,
            event: d.event,
            payload: d.payload,
            response_status: d.response_status,
            response_body: delivery_body_for_reader(
                d.response_body,
                d.response_status,
                auth.is_admin,
            ),
            success: d.success,
            attempts: d.attempts,
            delivered_at: d.delivered_at,
            created_at: d.created_at,
        })
        .collect();

    Ok(Json(DeliveryListResponse { items, total }))
}

/// Redeliver a failed webhook
#[utoipa::path(
    post,
    path = "/{id}/deliveries/{delivery_id}/redeliver",
    context_path = "/api/v1/webhooks",
    tag = "webhooks",
    params(
        ("id" = Uuid, Path, description = "Webhook ID"),
        ("delivery_id" = Uuid, Path, description = "Delivery ID"),
    ),
    responses(
        (status = 200, description = "Redelivery result", body = DeliveryResponse),
        (status = 404, description = "Webhook or delivery not found")
    ),
    security(("bearer_auth" = []))
)]
pub async fn redeliver(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path((webhook_id, delivery_id)): Path<(Uuid, Uuid)>,
) -> Result<Json<DeliveryResponse>> {
    // GHSA-qcmj: re-sending a delivery triggers outbound egress, the same
    // management/egress class as `test` -> require admin (scope-aware via
    // GHSA-vvc3). Read-only delivery LISTing stays on the visibility gate.
    auth.require_unscoped_admin("webhook administration")?;

    // Get original delivery
    let delivery = sqlx::query!(
        r#"
        SELECT id, webhook_id, event, payload
        FROM webhook_deliveries
        WHERE id = $1 AND webhook_id = $2
        "#,
        delivery_id,
        webhook_id
    )
    .fetch_optional(&state.db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?
    .ok_or_else(|| AppError::NotFound("Delivery not found".to_string()))?;

    // Get webhook details. Uses sqlx::query (not the macro) so we don't
    // need to regenerate the offline cache for the new
    // `event_schema_version` column added in migration 084. Signing-secret
    // material is loaded separately via `load_active_secrets`.
    use sqlx::Row;
    let webhook_row =
        sqlx::query("SELECT url, headers, event_schema_version FROM webhooks WHERE id = $1")
            .bind(webhook_id)
            .fetch_optional(&state.db)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?
            .ok_or_else(|| AppError::NotFound("Webhook not found".to_string()))?;

    let webhook_url: String = webhook_row.get("url");
    let webhook_headers: Option<serde_json::Value> = webhook_row.get("headers");
    let event_version: String = webhook_row
        .try_get::<Option<String>, _>("event_schema_version")
        .ok()
        .flatten()
        .unwrap_or_else(|| "2026-04-01".to_string());

    // Re-validate URL at delivery time to prevent DNS rebinding attacks
    validate_webhook_url(&webhook_url)?;

    // Serialize once so the bytes we sign are exactly the bytes we POST.
    let body_bytes =
        serde_json::to_vec(&delivery.payload).map_err(|e| AppError::Internal(e.to_string()))?;

    let unix_secs = chrono::Utc::now().timestamp();
    let signing = load_delivery_signing(&state.db, webhook_id).await;
    let secret_refs = signing.secret_refs();

    // Send webhook (webhook trust class: connect-time SSRF check honors
    // WEBHOOK_ALLOW_PRIVATE_IPS / AK_SSRF_ALLOW_PRIVATE_CIDRS, issue #2380)
    let client = crate::services::http_client::webhook_client();
    let header_inputs = DeliveryHeaderInputs {
        delivery_id,
        webhook_id,
        event: &delivery.event,
        event_version: &event_version,
        retry_attempt: None,
        custom_headers: webhook_headers.as_ref(),
        secrets: &secret_refs,
        v2_keys: &signing.v2_keys,
        unix_secs,
        body_bytes: &body_bytes,
    };
    let mut request = client.post(&webhook_url);
    for (name, value) in build_delivery_request_headers(&header_inputs) {
        request = request.header(name, value);
    }

    let (success, response_status, response_body) = match request.body(body_bytes).send().await {
        Ok(response) => {
            let status = response.status().as_u16() as i32;
            let body =
                read_bounded_response_body(response, webhook_response_body_max_bytes()).await;
            ((200..300).contains(&status), Some(status), body)
        }
        // Without the URL: the stored text is served by the deliveries list.
        Err(e) => (false, None, Some(e.without_url().to_string())),
    };

    // Update delivery record
    let updated = sqlx::query!(
        r#"
        UPDATE webhook_deliveries
        SET
            response_status = $2,
            response_body = $3,
            success = $4,
            attempts = attempts + 1,
            delivered_at = CASE WHEN $4 THEN NOW() ELSE delivered_at END
        WHERE id = $1
        RETURNING id, webhook_id, event, payload, response_status, response_body, success, attempts, delivered_at, created_at
        "#,
        delivery_id,
        response_status,
        response_body,
        success
    )
    .fetch_one(&state.db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;

    Ok(Json(DeliveryResponse {
        id: updated.id,
        webhook_id: updated.webhook_id,
        event: updated.event,
        payload: updated.payload,
        response_status: updated.response_status,
        response_body: updated.response_body,
        success: updated.success,
        attempts: updated.attempts,
        delivered_at: updated.delivered_at,
        created_at: updated.created_at,
    }))
}

/// Length of the rotation overlap window. Both the previous and the
/// current secret are accepted by the retry path during this window.
const SECRET_ROTATION_OVERLAP: chrono::Duration = chrono::Duration::hours(24);

/// Pure helper that mirrors the SQL WHERE clause guarding the rotate
/// endpoint. Returns `true` iff a rotation should be allowed for a row
/// whose `secret_previous_expires_at` column currently holds `previous`.
///
/// This exists so the unit tests can pin the rotation-window semantics
/// without standing up a Postgres test harness. The SQL UPDATE in
/// `rotate_webhook_secret` and this helper must agree.
#[cfg(test)]
fn rotation_guard_allows(
    previous: Option<chrono::DateTime<chrono::Utc>>,
    now: chrono::DateTime<chrono::Utc>,
) -> bool {
    match previous {
        None => true,
        Some(expires_at) => expires_at < now,
    }
}

/// Rotate the signing secret for a webhook.
///
/// Generates a new raw secret, encrypts it, moves the existing
/// `secret_encrypted` into `secret_previous_encrypted`, and stamps an
/// expiry 24 hours in the future. The new raw secret is returned in this
/// response, once, with `Cache-Control: no-store` (#5235); it is the same
/// contract `create_webhook` has, and no later call can return it. The HMAC
/// signing path signs deliveries with both secrets while the previous one is
/// within its expiry window so consumers can rotate without dropped events.
///
/// Authorization (GHSA-qcmj, #5235): the caller must be an effective admin,
/// which an admin-owned token without the `admin` scope is not (GHSA-vvc3), and
/// the webhook must be within the presenting token's repository scope, so a
/// credential gets a secret only for a webhook it can read.
///
/// If a previous-secret window is still active when the rotate request
/// arrives, the request is REJECTED with HTTP 409 Conflict. This prevents
/// two near-simultaneous rotations from clobbering the original
/// `secret_previous_encrypted` material before the operator has finished
/// distributing the previous new key. The 409 body is structured:
/// `{"error": "rotation_already_in_progress", "expires_at": "<RFC3339>"}`.
#[utoipa::path(
    post,
    path = "/{id}/rotate-secret",
    context_path = "/api/v1/webhooks",
    tag = "webhooks",
    params(
        ("id" = Uuid, Path, description = "Webhook ID")
    ),
    responses(
        (status = 200, description = "Secret rotated. Body includes the new raw secret exactly once, with `Cache-Control: no-store`; no later call returns it.", body = RotateWebhookSecretResponse),
        (status = 403, description = "Caller is not an admin, or its token lacks the `admin` scope"),
        (status = 404, description = "Webhook not found, or outside the token's repository scope"),
        (status = 409, description = "A previous rotation overlap window is still active"),
        (status = 500, description = "Encryption key not configured")
    ),
    security(("bearer_auth" = []))
)]
pub async fn rotate_webhook_secret(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(id): Path<Uuid>,
) -> Result<axum::response::Response> {
    use axum::response::IntoResponse;

    // GHSA-qcmj: rotating the signing secret is a management action -> admin
    // only (scope-aware via GHSA-vvc3), matching `create_webhook`. Under the
    // effective-admin fold (GHSA-8jr5-m466-gr96) `is_admin` is false for every
    // repository-restricted credential, so this refuses a restricted admin
    // token even for an in-scope webhook; only an unrestricted admin rotates.
    auth.require_admin()?;
    // #5235: the response holds the new secret, so the token's repository scope
    // binds too. Defence in depth behind the gate above: an out-of-scope
    // webhook takes the read gate's 404 and is not rotated.
    authorize_webhook_access(&state, &auth, id).await?;

    let new_secret = webhook_secret_crypto::generate_secret();
    let new_encrypted = webhook_secret_crypto::encrypt_secret(&new_secret).map_err(|e| {
        tracing::error!("webhook secret encryption failed during rotation: {}", e);
        AppError::Internal("webhook secret encryption is not configured".to_string())
    })?;
    let new_digest = webhook_secret_crypto::digest_for_display(&new_secret);
    let now = chrono::Utc::now();
    let previous_expires_at = now + SECRET_ROTATION_OVERLAP;

    // Conditional UPDATE: only proceed if no rotation overlap is currently
    // active. A row passes the guard when its `secret_previous_expires_at`
    // is NULL (never rotated, or the cleanup job has already cleared it)
    // or already in the past. If the WHERE clause excludes the row we get
    // 0 rows updated and respond 409 with the active expiry timestamp.
    let updated = sqlx::query_scalar::<_, Uuid>(
        r#"
        UPDATE webhooks
        SET
            secret_previous_encrypted   = secret_encrypted,
            secret_previous_expires_at  = CASE
                WHEN secret_encrypted IS NOT NULL THEN $2
                ELSE NULL
            END,
            secret_encrypted            = $3,
            secret_digest               = $4,
            secret_rotation_started_at  = $5,
            updated_at                  = NOW()
        WHERE id = $1
          AND (secret_previous_expires_at IS NULL OR secret_previous_expires_at < NOW())
        RETURNING id
        "#,
    )
    .bind(id)
    .bind(previous_expires_at)
    .bind(&new_encrypted)
    .bind(&new_digest)
    .bind(now)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;

    if updated.is_none() {
        // Either the row is missing or the rotation guard failed. Disambiguate
        // by reading the row's `secret_previous_expires_at` directly; the read
        // is cheap and the 409 body needs the active expiry timestamp anyway.
        let active = sqlx::query_scalar::<_, Option<chrono::DateTime<chrono::Utc>>>(
            "SELECT secret_previous_expires_at FROM webhooks WHERE id = $1",
        )
        .bind(id)
        .fetch_optional(&state.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        return match active {
            None => Err(AppError::NotFound("Webhook not found".to_string())),
            Some(maybe_expires) => match maybe_expires {
                Some(expires_at) if expires_at >= chrono::Utc::now() => {
                    let body = serde_json::json!({
                        "error": "rotation_already_in_progress",
                        "expires_at": expires_at,
                    });
                    Ok((axum::http::StatusCode::CONFLICT, Json(body)).into_response())
                }
                // Should not happen: a NULL or past expiry means the UPDATE
                // would have succeeded. Fall back to a generic 409 rather
                // than racing again automatically.
                _ => {
                    let body = serde_json::json!({
                        "error": "rotation_already_in_progress",
                        "expires_at": serde_json::Value::Null,
                    });
                    Ok((axum::http::StatusCode::CONFLICT, Json(body)).into_response())
                }
            },
        };
    }

    // #4710: record THAT the secret rotated, never the secret or its digest.
    audit_webhook_change(
        &state,
        &auth,
        AuditAction::WebhookSecretRotated,
        id,
        serde_json::json!({
            "secret_rotated": true,
            "previous_secret_expires_at": previous_expires_at,
        }),
    )
    .await;

    // #5235: the only time the new secret leaves the server. Never cached, and
    // never passed to the audit entry above or to a log line.
    Ok((
        [(axum::http::header::CACHE_CONTROL, "no-store")],
        Json(RotateWebhookSecretResponse {
            id,
            secret: new_secret,
            secret_digest: new_digest,
            previous_secret_expires_at: previous_expires_at,
        }),
    )
        .into_response())
}

/// Background-task entry point: clear expired previous-secret material so
/// stale ciphertext does not linger past the rotation overlap window.
///
/// Returns the number of rows updated. Safe to call from a scheduler tick.
pub async fn cleanup_expired_previous_secrets(
    db: &sqlx::PgPool,
) -> std::result::Result<u64, sqlx::Error> {
    let result = sqlx::query(
        r#"
        UPDATE webhooks
        SET secret_previous_encrypted  = NULL,
            secret_previous_expires_at = NULL
        WHERE secret_previous_encrypted IS NOT NULL
          AND secret_previous_expires_at IS NOT NULL
          AND secret_previous_expires_at <= NOW()
        "#,
    )
    .execute(db)
    .await?;
    Ok(result.rows_affected())
}

/// Validate a webhook URL to prevent SSRF attacks.
///
/// Blocks URLs pointing to private/internal networks, loopback addresses,
/// link-local addresses (AWS/cloud metadata), and known internal hostnames.
///
/// Reads `WEBHOOK_ALLOW_PRIVATE_IPS` (not `UPSTREAM_ALLOW_PRIVATE_IPS`)
/// for the RFC1918 / IPv6 unique-local relaxation toggle. Split from the
/// upstream env var in issue #1435 so a test cluster that needs to allow
/// webhook deliveries to a local mock receiver does not also relax the
/// SSRF guard on the remote-proxy upstream path.
fn validate_webhook_url(url_str: &str) -> Result<()> {
    crate::api::validation::validate_outbound_webhook_url(url_str, "Webhook URL")
}

/// Whether a webhook row carries any form of signing secret.
///
/// `secret_encrypted` (AES-GCM, E1) is the authoritative new form. The
/// legacy bcrypt `secret_hash` column is kept around so pre-v1.1.9 rows
/// that have not yet been rotated continue to advertise that they are
/// configured for signing. Returns `true` iff at least one form is set
/// to a non-empty value. Rows where both are NULL or empty are treated
/// as "no signing configured" and the retry path omits the
/// `X-Webhook-Signature` header entirely.
///
/// Retained for one release after E2 wired up real HMAC signing in
/// the delivery worker/`redeliver`/`test_webhook` (which now use
/// `load_active_secrets` directly). External call sites and tests may
/// still reference this helper. Removed in v1.3.0.
#[allow(dead_code)]
fn has_signing_secret(secret_hash: &Option<String>, secret_encrypted: Option<&[u8]>) -> bool {
    let hash_present = secret_hash.as_deref().is_some_and(|s| !s.is_empty());
    let enc_present = secret_encrypted.is_some_and(|b| !b.is_empty());
    hash_present || enc_present
}

/// V2 retry schedule: 12 attempts, jittered exponential, capped near 24h.
/// `attempt` is 1-indexed (the attempt number we are scheduling).
///
/// Schedule (without jitter): 30s, 1m, 2m, 5m, 10m, 30m, 1h, 2h, 4h, 8h,
/// 16h, 24h. Total max retry window: ~37h, but most failures resolve in
/// the first hour. Each computed delay is jittered +/- 20% so a herd of
/// receivers that all fail at the same instant don't synchronize their
/// next retry.
fn webhook_retry_delay_secs(attempt: i32) -> i64 {
    let base = base_delay_secs(attempt);
    apply_jitter(base, deterministic_jitter_seed(attempt))
}

/// Pure base-schedule lookup, exposed for tests so they can pin the
/// schedule without dealing with jitter randomness.
fn base_delay_secs(attempt: i32) -> i64 {
    match attempt {
        1 => 30,
        2 => 60,
        3 => 120,
        4 => 300,
        5 => 600,
        6 => 1_800,
        7 => 3_600,
        8 => 7_200,
        9 => 14_400,
        10 => 28_800,
        11 => 57_600,
        _ => 86_400,
    }
}

/// Apply +/- 20% jitter to a base delay. A `seed` of 0 returns the base
/// unchanged so unit tests can opt out of randomness.
fn apply_jitter(base: i64, seed: u64) -> i64 {
    if seed == 0 {
        return base;
    }
    let span = (base / 5).max(1);
    let mag = (seed as i64).rem_euclid(span);
    let delta = if seed & 1 == 0 { mag } else { -mag };
    (base + delta).max(1)
}

/// Cheap PRNG seed used at runtime; tests can pass 0 to disable jitter.
fn deterministic_jitter_seed(attempt: i32) -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos() as u64)
        .unwrap_or(0);
    nanos
        .wrapping_add(attempt as u64)
        .wrapping_mul(2_654_435_761)
}

/// Outcome of a webhook delivery retry attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
enum RetryOutcome {
    /// Delivery succeeded (2xx status).
    Success,
    /// Max attempts exhausted, delivery is dead-lettered.
    DeadLetter,
    /// Should retry after the given delay in seconds.
    Retry { delay_secs: i64 },
}

/// Determine the outcome of a webhook delivery attempt.
///
/// Given the current attempt count, max attempts, and whether the HTTP call
/// succeeded, returns whether to mark success, dead-letter, or schedule a retry.
fn determine_retry_outcome(
    success: bool,
    current_attempts: i32,
    max_attempts: i32,
) -> RetryOutcome {
    let new_attempts = current_attempts + 1;
    if success {
        RetryOutcome::Success
    } else if new_attempts >= max_attempts {
        RetryOutcome::DeadLetter
    } else {
        RetryOutcome::Retry {
            delay_secs: webhook_retry_delay_secs(new_attempts),
        }
    }
}

/// Check whether an HTTP status code indicates a successful webhook delivery.
fn is_webhook_delivery_success(status_code: u16) -> bool {
    (200..300).contains(&status_code)
}

/// A row from the webhook_deliveries retry queue.
#[derive(Debug)]
struct RetryDeliveryRow {
    pub id: uuid::Uuid,
    pub webhook_id: uuid::Uuid,
    pub event: String,
    pub payload: serde_json::Value,
    pub attempts: i32,
    pub max_attempts: i32,
}

/// Inputs to the v2-wire-contract header builder. Captured as a struct so
/// the three delivery paths (test endpoint, retry path, manual redeliver)
/// can share one well-tested header set.
struct DeliveryHeaderInputs<'a> {
    pub delivery_id: Uuid,
    /// Destination webhook. Bound into every `v2=` signature and sent as
    /// `X-ArtifactKeeper-Webhook-Id` when one is present (#921).
    pub webhook_id: Uuid,
    pub event: &'a str,
    pub event_version: &'a str,
    /// `Some(n)` on the retry path (1-indexed), `None` on the test/redeliver paths.
    pub retry_attempt: Option<i32>,
    /// Caller-supplied custom headers from the webhook row's `headers` JSON.
    pub custom_headers: Option<&'a serde_json::Value>,
    /// Webhook secrets ordered current-first. Empty means "no signing
    /// configured" and the signature header is omitted.
    pub secrets: &'a [&'a str],
    /// Ed25519 keys that add a `v2=<kid>:<sig>` token each (#921). Empty for
    /// `signing_mode = hmac`, which keeps that mode's header byte-identical.
    pub v2_keys: &'a [InstanceSigningKey],
    /// `t=<unix_secs>` value embedded in the signature header. Caller MUST
    /// pass the same value to `webhook_signing::render_header`.
    pub unix_secs: i64,
    /// Bytes that will be POSTed. Must equal the bytes signed by
    /// `webhook_signing::render_header`.
    pub body_bytes: &'a [u8],
}

/// Build the full ordered header set for a v2 webhook delivery. Returns
/// `(header_name, header_value)` pairs so callers can fold them into a
/// `reqwest::RequestBuilder` or assert against them in tests. The order
/// matches the spec: required headers first, custom headers second,
/// signature headers last.
fn build_delivery_request_headers(inputs: &DeliveryHeaderInputs<'_>) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::with_capacity(16);

    out.push(("Content-Type".into(), "application/json".into()));
    // v2 headers
    out.push((
        "X-ArtifactKeeper-Delivery".into(),
        inputs.delivery_id.to_string(),
    ));
    out.push(("X-ArtifactKeeper-Event".into(), inputs.event.into()));
    out.push((
        "X-ArtifactKeeper-Event-Version".into(),
        inputs.event_version.into(),
    ));
    if let Some(attempt) = inputs.retry_attempt {
        out.push(("X-ArtifactKeeper-Retry-Attempt".into(), attempt.to_string()));
    }
    // legacy headers (dropped in v1.3.0)
    out.push(("X-Webhook-Event".into(), inputs.event.into()));
    out.push(("X-Webhook-Delivery".into(), inputs.delivery_id.to_string()));
    if let Some(attempt) = inputs.retry_attempt {
        out.push(("X-Webhook-Retry-Attempt".into(), attempt.to_string()));
    }

    // Custom headers from the webhook row.
    if let Some(h) = inputs.custom_headers {
        if let Some(obj) = h.as_object() {
            for (key, value) in obj {
                if let Some(v) = value.as_str() {
                    out.push((key.clone(), v.to_string()));
                }
            }
        }
    }

    // The v2 signature covers the destination webhook id; tell the receiver
    // which id it was signed for. Only sent with a v2 token, so `hmac`
    // webhooks keep their exact pre-#921 header set.
    if !inputs.v2_keys.is_empty() {
        out.push((
            "X-ArtifactKeeper-Webhook-Id".into(),
            inputs.webhook_id.to_string(),
        ));
    }

    // Signature headers (if configured). The legacy header is HMAC-only,
    // so an asymmetric-only webhook sends just the v2 header.
    if !inputs.secrets.is_empty() || !inputs.v2_keys.is_empty() {
        let sig_header = crate::services::webhook_signing::render_signature_header(
            inputs.unix_secs,
            inputs.webhook_id,
            inputs.body_bytes,
            inputs.secrets,
            inputs.v2_keys,
        );
        out.push(("X-ArtifactKeeper-Signature".into(), sig_header));
    }
    // The legacy header carries no timestamp, so it signs the body alone
    // (#5234); the timestamped form lives only in the `v1=` token above.
    if let Some(current) = inputs.secrets.first() {
        let legacy_sig =
            crate::services::webhook_signing::compute_legacy_signature(current, inputs.body_bytes);
        out.push((
            "X-Webhook-Signature".into(),
            format!("sha256={}", legacy_sig),
        ));
    }

    out
}

/// Pure decision logic for `load_active_secrets`. Takes the already-loaded
/// encrypted bytes and the previous-secret expiry, decrypts each via
/// `webhook_secret_crypto::decrypt_secret`, and returns the surfaced
/// secrets in current-first order. Bytes that are empty or that fail to
/// decrypt are silently skipped (with a tracing::warn from the I/O
/// wrapper); this function does no logging itself so unit tests can pin
/// behavior without intercepting tracing output.
///
/// Returns a tuple `(secrets, decrypt_failures)` so the wrapper can log
/// each failure with a stable message format. The Vec contents matter
/// for the wire contract; the failure count is purely diagnostic.
fn decide_active_secrets(
    current_encrypted: Option<&[u8]>,
    previous_encrypted: Option<&[u8]>,
    previous_expires_at: Option<chrono::DateTime<chrono::Utc>>,
    now: chrono::DateTime<chrono::Utc>,
) -> (Vec<String>, usize) {
    let mut out: Vec<String> = Vec::with_capacity(2);
    let mut failures: usize = 0;

    if let Some(bytes) = current_encrypted {
        if !bytes.is_empty() {
            match webhook_secret_crypto::decrypt_secret(bytes) {
                Ok(s) => out.push(s),
                Err(_) => failures += 1,
            }
        }
    }

    if let (Some(bytes), Some(exp)) = (previous_encrypted, previous_expires_at) {
        if !bytes.is_empty() && exp > now {
            match webhook_secret_crypto::decrypt_secret(bytes) {
                Ok(s) => out.push(s),
                Err(_) => failures += 1,
            }
        }
    }

    (out, failures)
}

/// Load and decrypt the secrets that should currently sign deliveries
/// for the given webhook row, together with the row's `signing_mode`.
/// Thin I/O wrapper around `decide_active_secrets`. See that function for
/// the decision logic.
async fn load_active_secrets(
    db: &sqlx::PgPool,
    webhook_id: Uuid,
) -> std::result::Result<(Vec<String>, SigningMode), String> {
    use sqlx::Row;

    let row = sqlx::query(
        r#"
        SELECT secret_encrypted,
               secret_previous_encrypted,
               secret_previous_expires_at,
               signing_mode
        FROM webhooks
        WHERE id = $1
        "#,
    )
    .bind(webhook_id)
    .fetch_optional(db)
    .await
    .map_err(|e| format!("load_active_secrets query: {}", e))?;

    let row = match row {
        Some(r) => r,
        None => return Ok(Default::default()),
    };

    let mode = SigningMode::from_stored(row.get("signing_mode"));
    let cur: Option<Vec<u8>> = row.get("secret_encrypted");
    let prev: Option<Vec<u8>> = row.get("secret_previous_encrypted");
    let exp: Option<chrono::DateTime<chrono::Utc>> = row.get("secret_previous_expires_at");

    let (out, failures) =
        decide_active_secrets(cur.as_deref(), prev.as_deref(), exp, chrono::Utc::now());

    if failures > 0 {
        tracing::warn!(
            webhook_id = %webhook_id,
            failures = failures,
            "one or more webhook secrets failed to decrypt; deliveries may be unsigned"
        );
    }

    Ok((out, mode))
}

/// Signing material for one delivery, already narrowed to the webhook's
/// `signing_mode` (#921).
#[derive(Debug, Default)]
struct DeliverySigning {
    /// HMAC secrets, current first; empty unless the mode uses `v1=`.
    secrets: Vec<String>,
    /// Ed25519 keys; empty unless the mode uses `v2=`.
    v2_keys: Vec<InstanceSigningKey>,
}

impl DeliverySigning {
    fn secret_refs(&self) -> Vec<&str> {
        self.secrets.iter().map(|s| s.as_str()).collect()
    }
}

/// Pure decision for `load_delivery_signing`: keep the HMAC secrets only
/// for `hmac`/`both`, and the instance key only for `asymmetric`/`both`.
/// For `hmac` this returns the secrets untouched and no keys, which is
/// what keeps that mode's wire format byte-identical.
fn select_signing_material(
    mode: SigningMode,
    secrets: Vec<String>,
    instance_key: Option<InstanceSigningKey>,
) -> DeliverySigning {
    DeliverySigning {
        secrets: if mode.uses_hmac() {
            secrets
        } else {
            Vec::new()
        },
        v2_keys: if mode.uses_asymmetric() {
            instance_key.into_iter().collect()
        } else {
            Vec::new()
        },
    }
}

/// Load everything needed to sign a delivery for `webhook_id`. The
/// instance key is only touched for `asymmetric`/`both` webhooks; if it is
/// unavailable the `v2=` token is omitted (logged), mirroring how an
/// undecryptable HMAC secret leaves a delivery unsigned rather than
/// blocking it.
async fn load_delivery_signing(db: &sqlx::PgPool, webhook_id: Uuid) -> DeliverySigning {
    let (secrets, mode) = load_active_secrets(db, webhook_id)
        .await
        .unwrap_or_default();
    let instance_key = if mode.uses_asymmetric() {
        match webhook_signing_keys::ensure_instance_key(db).await {
            Ok(k) => Some(k),
            Err(e) => {
                tracing::warn!(
                    webhook_id = %webhook_id,
                    "webhook signing key unavailable; v2 signature omitted: {}",
                    e
                );
                None
            }
        }
    } else {
        None
    };
    select_signing_material(mode, secrets, instance_key)
}

/// TTL for one webhook retry-delivery claim, in seconds.
///
/// Sized to comfortably cover one send attempt (30s HTTP timeout) plus result
/// bookkeeping; the processor re-extends the claim immediately before each
/// send, so a large claimed batch does not need a batch-sized TTL. If a
/// replica dies mid-send, the delivery becomes claimable again after this
/// long, which is well under the shortest retry backoff step.
const WEBHOOK_RETRY_CLAIM_TTL_SECS: f64 = 120.0;

/// Most deliveries one webhook's lane takes in a single claim (#5195). The
/// lane sends them in order, one at a time; when it finishes, the worker is
/// woken and claims the webhook's next rows, so a busy healthy endpoint drains
/// continuously while other endpoints keep their own lanes.
const WEBHOOK_LANE_ROWS: i64 = 10;

/// Atomically claim due deliveries for up to `max_webhooks` webhooks, at most
/// `per_webhook` rows each (RowClaimedQueue pattern, see
/// [`crate::services::cluster_work`]).
///
/// Rows are locked with `FOR UPDATE SKIP LOCKED` and stamped with a fresh
/// `claim_token` in the same statement, so concurrent replicas drain disjoint
/// deliveries. A row whose previous claim expired (owner crashed mid-send) is
/// claimable again once `next_retry_at` keeps it due.
///
/// Fair per endpoint (#5661, #5195):
/// - every webhook contributes at most `per_webhook` rows, its oldest due ones,
///   so one endpoint's backlog cannot crowd others out of the claim;
/// - a webhook whose oldest due rows are already claimed (a lane is sending
///   them, on this replica or another) is skipped, so each endpoint has one
///   lane in flight and its deliveries go out in `next_retry_at` order;
/// - a webhook in per-endpoint backoff (`delivery_backoff_until` in the
///   future, set after a failed send) is skipped until the backoff ends;
/// - when more webhooks are due than `max_webhooks`, the ones whose oldest due
///   row has waited longest go first.
///
/// Cost is one ordered range scan per webhook over its pending rows
/// (`idx_webhook_deliveries_pending_by_webhook`, migration 417), bounded by
/// `per_webhook`, rather than a ranking of every due row in the table.
///
/// This test-only form restricts the claim to the given webhooks; the worker
/// calls [`claim_due_webhook_deliveries_of`] directly with its free lane
/// count. Tests must never claim unrestricted: the unit tests share one
/// database, and a claim across every webhook holds other tests' fixture rows
/// (and their webhooks' claim locks) while it runs, so their own claims find
/// the endpoint busy and come back empty (#5825, and the #5195 test flake).
#[cfg(test)]
async fn claim_due_webhook_deliveries_for_webhooks(
    db: &sqlx::PgPool,
    webhook_ids: &[Uuid],
    max_webhooks: i64,
    claimed_by: &str,
    claim_ttl_secs: f64,
) -> std::result::Result<Vec<Claimed<RetryDeliveryRow>>, String> {
    claim_due_webhook_deliveries_of(
        db,
        max_webhooks,
        WEBHOOK_LANE_ROWS,
        claimed_by,
        claim_ttl_secs,
        Some(webhook_ids.to_vec()),
    )
    .await
}

/// Lanes per claim kept for endpoints that are not failing (#5195): a claim
/// gives at most `max_webhooks - WEBHOOK_HEALTHY_LANE_RESERVE` lanes to
/// webhooks with consecutive failures, so dead endpoints leaving backoff
/// together cannot take every lane from healthy ones.
const WEBHOOK_HEALTHY_LANE_RESERVE: i64 = 2;

/// Advisory-lock class for the per-webhook claim lock (the issue number).
const WEBHOOK_CLAIM_LOCK_CLASS: i32 = 5195;

/// Statement 1 of the claim: pick the webhooks to give lanes to and take a
/// transaction-scoped advisory lock on each one, skipping any webhook another
/// claimer holds. `heads` reads each webhook's oldest due rows from an
/// index-only, ordered scan of migration 417's index that stops after
/// `per_webhook` rows (reading any other column makes the planner sort the
/// whole backlog); `eligible` looks them up by primary key to drop webhooks
/// whose lane is visibly in flight. The lock is taken on the picked rows only:
/// `picked` is materialized and limited, so the volatile lock call cannot run
/// on rows that are filtered out.
const WEBHOOK_CLAIM_LANES_SQL: &str = r#"
WITH hooks AS (
    SELECT w.id, w.delivery_failures > 0 AS failing
    FROM webhooks w
    WHERE (w.delivery_backoff_until IS NULL OR w.delivery_backoff_until <= NOW())
      AND ($3::uuid[] IS NULL OR w.id = ANY($3))
),
heads AS (
    SELECT h.id AS webhook_id, h.failing, r.id, r.next_retry_at
    FROM hooks h
    CROSS JOIN LATERAL (
        SELECT d.id, d.next_retry_at
        FROM webhook_deliveries d
        WHERE d.webhook_id = h.id
          AND d.success = false
          AND d.attempts < d.max_attempts
          AND d.next_retry_at IS NOT NULL
          AND d.next_retry_at <= NOW()
        ORDER BY d.next_retry_at ASC, d.id ASC
        LIMIT $2
    ) r
),
eligible AS (
    SELECT heads.webhook_id,
           bool_or(heads.failing) AS failing,
           MIN(heads.next_retry_at) AS oldest
    FROM heads
    JOIN webhook_deliveries d ON d.id = heads.id
    GROUP BY heads.webhook_id
    HAVING NOT bool_or(d.claim_expires_at IS NOT NULL AND d.claim_expires_at > NOW())
),
picked AS MATERIALIZED (
    SELECT webhook_id
    FROM (
        SELECT webhook_id, failing, oldest,
               ROW_NUMBER() OVER (PARTITION BY failing ORDER BY oldest, webhook_id) AS nth
        FROM eligible
    ) e
    WHERE NOT failing OR nth <= $4
    ORDER BY oldest ASC, webhook_id ASC
    LIMIT $1
)
SELECT webhook_id
FROM picked
WHERE pg_try_advisory_xact_lock($5, hashtext(webhook_id::text))
"#;

/// Statement 2 of the claim, run after statement 1 in the same transaction,
/// so under a snapshot taken after the webhook locks were acquired: a claimer
/// that held one of these locks before has committed, and its claims are
/// visible here. `lanes` re-checks backoff and in-flight state for the locked
/// webhooks, which makes the one-lane-per-endpoint rule race-free across
/// replicas. `candidate` locks each picked row by primary key and re-checks
/// the due and unclaimed predicates on the locked version; driving the lock
/// from the id list keeps the planner off 067's next_retry_at index, which
/// would walk every due row in the table.
const WEBHOOK_CLAIM_ROWS_SQL: &str = r#"
WITH heads AS (
    SELECT w.id AS webhook_id, r.id, r.next_retry_at
    FROM webhooks w
    CROSS JOIN LATERAL (
        SELECT d.id, d.next_retry_at
        FROM webhook_deliveries d
        WHERE d.webhook_id = w.id
          AND d.success = false
          AND d.attempts < d.max_attempts
          AND d.next_retry_at IS NOT NULL
          AND d.next_retry_at <= NOW()
        ORDER BY d.next_retry_at ASC, d.id ASC
        LIMIT $1
    ) r
    WHERE w.id = ANY($2::uuid[])
      AND (w.delivery_backoff_until IS NULL OR w.delivery_backoff_until <= NOW())
),
lanes AS (
    SELECT heads.webhook_id
    FROM heads
    JOIN webhook_deliveries d ON d.id = heads.id
    GROUP BY heads.webhook_id
    HAVING NOT bool_or(d.claim_expires_at IS NOT NULL AND d.claim_expires_at > NOW())
),
candidate AS (
    SELECT l.id
    FROM (SELECT heads.id FROM heads JOIN lanes USING (webhook_id)) p
    CROSS JOIN LATERAL (
        SELECT d.id
        FROM webhook_deliveries d
        WHERE d.id = p.id
          AND d.success = false
          AND d.next_retry_at IS NOT NULL
          AND d.next_retry_at <= NOW()
          AND d.attempts < d.max_attempts
          AND (d.claim_expires_at IS NULL OR d.claim_expires_at <= NOW())
        FOR UPDATE SKIP LOCKED
    ) l
),
claimed AS (
    UPDATE webhook_deliveries d
    SET claimed_by = $3,
        claim_token = gen_random_uuid(),
        claim_expires_at = NOW() + make_interval(secs => $4)
    FROM candidate
    WHERE d.id = candidate.id
    RETURNING d.id, d.webhook_id, d.event, d.payload, d.attempts, d.max_attempts,
              d.claim_token, d.claimed_by, d.claim_expires_at, d.next_retry_at
)
SELECT id, webhook_id, event, payload, attempts, max_attempts,
       claim_token, claimed_by, claim_expires_at
FROM claimed
ORDER BY next_retry_at ASC, id ASC
"#;

/// The claim, as two statements in one transaction (see
/// [`WEBHOOK_CLAIM_LANES_SQL`] and [`WEBHOOK_CLAIM_ROWS_SQL`]); the advisory
/// locks are released at commit, by which time the claims are visible to
/// every other claimer. `only_webhooks` is `None` on every production path;
/// the same statements, ranking and locking serve the test-only restricted
/// form.
async fn claim_due_webhook_deliveries_of(
    db: &sqlx::PgPool,
    max_webhooks: i64,
    per_webhook: i64,
    claimed_by: &str,
    claim_ttl_secs: f64,
    only_webhooks: Option<Vec<Uuid>>,
) -> std::result::Result<Vec<Claimed<RetryDeliveryRow>>, String> {
    use sqlx::Row;

    let err = |e: sqlx::Error| format!("Failed to claim retry queue: {}", e);
    let mut tx = db.begin().await.map_err(err)?;
    let locked: Vec<Uuid> = sqlx::query_scalar(WEBHOOK_CLAIM_LANES_SQL)
        .bind(max_webhooks)
        .bind(per_webhook)
        .bind(only_webhooks)
        .bind(failing_lane_cap(max_webhooks))
        .bind(WEBHOOK_CLAIM_LOCK_CLASS)
        .fetch_all(&mut *tx)
        .await
        .map_err(err)?;
    if locked.is_empty() {
        tx.commit().await.map_err(err)?;
        return Ok(Vec::new());
    }
    let raw_rows = sqlx::query(WEBHOOK_CLAIM_ROWS_SQL)
        .bind(per_webhook)
        .bind(&locked)
        .bind(claimed_by)
        .bind(claim_ttl_secs)
        .fetch_all(&mut *tx)
        .await
        .map_err(err)?;
    tx.commit().await.map_err(err)?;

    Ok(raw_rows
        .into_iter()
        .map(|row| {
            Claimed::from_claim_row(
                RetryDeliveryRow {
                    id: row.get("id"),
                    webhook_id: row.get("webhook_id"),
                    event: row.get("event"),
                    payload: row.get("payload"),
                    attempts: row.get("attempts"),
                    max_attempts: row.get("max_attempts"),
                },
                row.get("claim_token"),
                row.get("claimed_by"),
                row.get("claim_expires_at"),
            )
        })
        .collect())
}

/// How many of `max_webhooks` lanes one claim may give to failing webhooks.
fn failing_lane_cap(max_webhooks: i64) -> i64 {
    (max_webhooks - WEBHOOK_HEALTHY_LANE_RESERVE).max(0)
}

/// Re-extend the caller's claim on one delivery immediately before the send.
///
/// Returns `false` when the claim was lost (expired and re-claimed by another
/// replica while earlier batch items were being processed) — the caller must
/// then skip the send entirely, because the new owner will POST it.
async fn extend_webhook_delivery_claim(
    db: &sqlx::PgPool,
    delivery: &Claimed<RetryDeliveryRow>,
    claim_ttl_secs: f64,
) -> bool {
    let result = sqlx::query(
        r#"
        UPDATE webhook_deliveries
        SET claim_expires_at = NOW() + make_interval(secs => $2)
        WHERE id = $1
          AND claim_token = $3
        "#,
    )
    .bind(delivery.id)
    .bind(claim_ttl_secs)
    .bind(delivery.claim_token())
    .execute(db)
    .await;

    match result {
        Ok(r) => r.rows_affected() == 1,
        Err(e) => {
            tracing::warn!(
                delivery_id = %delivery.id,
                error = %e,
                "Failed to extend webhook delivery claim; skipping send"
            );
            false
        }
    }
}

/// Mark a claimed delivery as dead (no further retries) without recording an
/// attempt result: webhook deleted/disabled, URL failed validation, or the
/// payload could not be serialized. Token-guarded like every other finalizer.
async fn dead_letter_claimed_delivery(db: &sqlx::PgPool, delivery: &Claimed<RetryDeliveryRow>) {
    let _ = sqlx::query(
        "UPDATE webhook_deliveries \
         SET next_retry_at = NULL, \
             claimed_by = NULL, claim_token = NULL, claim_expires_at = NULL \
         WHERE id = $1 AND claim_token = $2",
    )
    .bind(delivery.id)
    .bind(delivery.claim_token())
    .execute(db)
    .await;
}

/// Upper bound on webhooks whose claimed deliveries are sent concurrently by
/// one replica (#5661). Each webhook's deliveries are sent one at a time, in
/// claim order, so this also caps in-flight sends at one per endpoint.
const WEBHOOK_DELIVERY_CONCURRENCY: usize = 8;

/// How long the delivery worker sleeps when nothing woke it (#5195), in
/// seconds; `WEBHOOK_DELIVERY_POLL_SECS` overrides it (30 was the fixed tick
/// before). New deliveries wake the worker at once (see
/// [`wake_webhook_delivery_worker`]); the poll only picks up rows that became
/// due by time (retries whose backoff elapsed, endpoints leaving backoff, rows
/// enqueued on another replica). One bounded claim query per poll per replica.
const WEBHOOK_DELIVERY_POLL_SECS_DEFAULT: u64 = 5;

/// How often the worker refreshes the per-webhook backlog gauge.
const WEBHOOK_BACKLOG_GAUGE_EVERY: std::time::Duration = std::time::Duration::from_secs(60);

/// Ceiling on one endpoint's backoff (#5195), in seconds;
/// `WEBHOOK_ENDPOINT_BACKOFF_MAX_SECS` overrides it. The schedule follows the
/// per-delivery retry schedule (30 s, 60 s, 120 s, ...) but stops here, so a
/// receiver that comes back is sent its queued deliveries within five minutes
/// even after a long outage. Every step is at least the poll interval, so a
/// failed endpoint is never re-claimed straight away: `0` leaves exactly that
/// floor, one attempt per poll as before #5195.
const WEBHOOK_ENDPOINT_BACKOFF_MAX_SECS_DEFAULT: i64 = 300;

/// A non-negative whole-seconds setting from the environment, or `default`
/// when it is unset or not a number.
fn env_secs(name: &str, default: i64) -> i64 {
    parse_env_secs(std::env::var(name).ok().as_deref(), default)
}

fn parse_env_secs(raw: Option<&str>, default: i64) -> i64 {
    raw.and_then(|v| v.trim().parse::<i64>().ok())
        .filter(|v| *v >= 0)
        .unwrap_or(default)
}

/// The worker's idle poll interval (at least one second).
fn webhook_delivery_poll() -> std::time::Duration {
    let secs = env_secs(
        "WEBHOOK_DELIVERY_POLL_SECS",
        WEBHOOK_DELIVERY_POLL_SECS_DEFAULT as i64,
    );
    std::time::Duration::from_secs(secs.max(1) as u64)
}

/// The endpoint backoff ceiling in seconds; 0 leaves only the poll-interval
/// floor.
fn webhook_endpoint_backoff_max_secs() -> i64 {
    static MAX: std::sync::OnceLock<i64> = std::sync::OnceLock::new();
    *MAX.get_or_init(|| {
        env_secs(
            "WEBHOOK_ENDPOINT_BACKOFF_MAX_SECS",
            WEBHOOK_ENDPOINT_BACKOFF_MAX_SECS_DEFAULT,
        )
    })
}

/// Wakes the delivery worker on this replica. Coalesces: any number of calls
/// before the worker next waits produce one extra pass.
static WEBHOOK_DELIVERY_WAKE: tokio::sync::Notify = tokio::sync::Notify::const_new();

/// Ask the delivery worker to claim now instead of at its next poll. Called by
/// the producer after it enqueues deliveries, by a lane that finished, and when
/// a webhook is re-enabled.
pub fn wake_webhook_delivery_worker() {
    WEBHOOK_DELIVERY_WAKE.notify_one();
}

/// Build the HTTP client every retry-path delivery uses.
fn webhook_delivery_client() -> std::result::Result<reqwest::Client, String> {
    // Webhook trust class: the connect-time SSRF check honors
    // WEBHOOK_ALLOW_PRIVATE_IPS / AK_SSRF_ALLOW_PRIVATE_CIDRS (issue #2380).
    crate::services::http_client::webhook_client_builder()
        .timeout(std::time::Duration::from_secs(30))
        .build()
        .map_err(|e| format!("Failed to build HTTP client: {}", e))
}

/// The webhook delivery worker (#5195), spawned once per replica by the
/// scheduler. It never waits for a send: each claimed webhook gets its own
/// lane task, so a receiver that hangs for the full send timeout holds up only
/// its own lane. The worker claims again whenever it is woken (a new delivery
/// was enqueued, or a lane finished and freed its slot) and otherwise every
/// [`webhook_delivery_poll`].
pub async fn run_webhook_delivery_worker(db: sqlx::PgPool) {
    let client = match webhook_delivery_client() {
        Ok(client) => client,
        Err(e) => {
            tracing::error!("Webhook delivery worker not started: {}", e);
            return;
        }
    };
    let lanes = std::sync::Arc::new(tokio::sync::Semaphore::new(WEBHOOK_DELIVERY_CONCURRENCY));
    let poll = webhook_delivery_poll();
    tracing::info!(
        poll_secs = poll.as_secs(),
        endpoint_backoff_max_secs = webhook_endpoint_backoff_max_secs(),
        "Webhook delivery worker started"
    );
    let mut backlog_gauge = WebhookBacklogGauge::default();
    let mut next_gauge = tokio::time::Instant::now();
    loop {
        // #5921: a draining process claims no new deliveries; the lanes it
        // already started finish, and another replica takes the rest.
        if crate::services::shutdown_drain::is_draining() {
            tracing::debug!("draining for shutdown; not claiming webhook deliveries");
        } else if let Err(e) = dispatch_due_webhook_lanes(&db, &client, &lanes, None).await {
            tracing::warn!("Webhook delivery claim failed: {}", e);
        }
        if tokio::time::Instant::now() >= next_gauge {
            backlog_gauge.refresh(&db).await;
            next_gauge = tokio::time::Instant::now() + WEBHOOK_BACKLOG_GAUGE_EVERY;
        }
        tokio::select! {
            _ = tokio::time::sleep(poll) => {}
            _ = WEBHOOK_DELIVERY_WAKE.notified() => {}
        }
    }
}

/// Claim due deliveries for as many webhooks as there are free lanes and start
/// one lane task per webhook. Returns how many lanes were started, without
/// waiting for any send.
async fn dispatch_due_webhook_lanes(
    db: &sqlx::PgPool,
    client: &reqwest::Client,
    lanes: &std::sync::Arc<tokio::sync::Semaphore>,
    only_webhooks: Option<Vec<Uuid>>,
) -> std::result::Result<usize, String> {
    let free = lanes.available_permits();
    if free == 0 {
        // A finishing lane wakes the worker.
        return Ok(0);
    }
    let rows = claim_due_webhook_deliveries_of(
        db,
        free as i64,
        WEBHOOK_LANE_ROWS,
        WorkerIdentity::for_process().as_str(),
        WEBHOOK_RETRY_CLAIM_TTL_SECS,
        only_webhooks,
    )
    .await?;
    if rows.is_empty() {
        return Ok(0);
    }
    tracing::debug!("Claimed {} webhook deliveries", rows.len());

    let mut started = 0;
    for lane in group_owned_deliveries_by_webhook(rows) {
        let Ok(permit) = lanes.clone().try_acquire_owned() else {
            // Only this task takes permits, so this is unreachable; release
            // rather than hold claims nobody will send.
            let refs: Vec<&Claimed<RetryDeliveryRow>> = lane.iter().collect();
            release_unattempted_claims(db, &refs).await;
            continue;
        };
        let db = db.clone();
        let client = client.clone();
        tokio::spawn(async move {
            // Wakes the worker when the lane ends, even if it panicked, so the
            // freed slot (and the endpoint's next rows) are claimed at once.
            let mut done = LaneDone {
                _permit: permit,
                wake: true,
            };
            let refs: Vec<&Claimed<RetryDeliveryRow>> = lane.iter().collect();
            if let Err(e) = deliver_webhook_lane(&db, &client, refs).await {
                // A database error: leave the retry to the next poll rather
                // than spinning the worker against a struggling database.
                tracing::warn!("Webhook delivery lane failed: {}", e);
                done.wake = false;
            }
        });
        started += 1;
    }
    Ok(started)
}

/// Held by a running lane: frees its slot on drop and, unless the lane hit a
/// database error, wakes the worker.
struct LaneDone {
    _permit: tokio::sync::OwnedSemaphorePermit,
    wake: bool,
}

impl Drop for LaneDone {
    fn drop(&mut self) {
        if self.wake {
            wake_webhook_delivery_worker();
        }
    }
}

/// What happened to one claimed delivery in a retry pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DeliveryStep {
    /// Not sent: dead-lettered without an attempt, or the claim was lost.
    Skipped,
    /// Sent and accepted by the receiver.
    Delivered,
    /// Sent and failed. `endpoint` says whether the failure is the
    /// endpoint's (see [`is_endpoint_level_failure`]) rather than this
    /// delivery's.
    Failed { endpoint: bool },
}

/// Whether a failed send says the endpoint is unavailable, as opposed to the
/// receiver rejecting this one delivery (#5195). No response (connection
/// error, timeout), 5xx, 3xx and most 4xx (401, 403, 404, 408, 410, 425,
/// 429, ...) are the endpoint's: its URL, credentials or capacity are wrong
/// for every delivery, so the endpoint backs off. 400, 409, 413, 415 and 422
/// reject the payload: the receiver is up, so only that delivery is
/// rescheduled on its own retry schedule and the lane carries on with the
/// endpoint's other deliveries.
fn is_endpoint_level_failure(status: Option<i32>) -> bool {
    !matches!(status, Some(400 | 409 | 413 | 415 | 422))
}

/// Send each claimed delivery and record the outcome, waiting for all of them.
/// The worker does not use it (it starts lanes and returns); tests use it to
/// drive the real send path for exactly the rows they claimed.
///
/// Deliveries are grouped by webhook. Webhooks are served concurrently (up to
/// [`WEBHOOK_DELIVERY_CONCURRENCY`]); each webhook's own deliveries are sent
/// in order, one at a time.
#[cfg(test)]
async fn deliver_claimed_webhook_batch(
    db: &sqlx::PgPool,
    rows: &[Claimed<RetryDeliveryRow>],
) -> std::result::Result<(), String> {
    use futures::StreamExt;

    if rows.is_empty() {
        return Ok(());
    }
    let client = webhook_delivery_client()?;

    let mut pending = group_deliveries_by_webhook(rows).into_iter();
    let mut in_flight = futures::stream::FuturesUnordered::new();
    for lane in pending.by_ref().take(WEBHOOK_DELIVERY_CONCURRENCY) {
        in_flight.push(deliver_webhook_lane(db, &client, lane));
    }
    let mut first_error = None;
    while let Some(result) = in_flight.next().await {
        if let Err(e) = result {
            first_error.get_or_insert(e);
        }
        if let Some(lane) = pending.next() {
            in_flight.push(deliver_webhook_lane(db, &client, lane));
        }
    }

    first_error.map_or(Ok(()), Err)
}

/// Group claimed deliveries by webhook, keeping claim order within each group
/// and ordering groups by their first delivery.
#[cfg(test)]
fn group_deliveries_by_webhook(
    rows: &[Claimed<RetryDeliveryRow>],
) -> Vec<Vec<&Claimed<RetryDeliveryRow>>> {
    group_by_webhook(rows.iter(), |row| row.webhook_id)
}

/// [`group_deliveries_by_webhook`] for owned rows, so each lane can move into
/// its own task.
fn group_owned_deliveries_by_webhook(
    rows: Vec<Claimed<RetryDeliveryRow>>,
) -> Vec<Vec<Claimed<RetryDeliveryRow>>> {
    group_by_webhook(rows.into_iter(), |row| row.webhook_id)
}

fn group_by_webhook<T>(rows: impl Iterator<Item = T>, key: impl Fn(&T) -> Uuid) -> Vec<Vec<T>> {
    let mut lanes: Vec<Vec<T>> = Vec::new();
    let mut index: std::collections::HashMap<Uuid, usize> = std::collections::HashMap::new();
    for row in rows {
        let slot = *index.entry(key(&row)).or_insert_with(|| {
            lanes.push(Vec::new());
            lanes.len() - 1
        });
        lanes[slot].push(row);
    }
    lanes
}

/// Send one webhook's claimed deliveries in order. After an endpoint-level
/// failure the endpoint goes into backoff (#5195): its remaining deliveries
/// are released unattempted (attempts and `next_retry_at` unchanged) and the
/// claim skips the webhook until the backoff ends, so a receiver that is down
/// is sent one delivery per backoff step rather than one per worker pass. A
/// failure that is the delivery's own (a payload rejection) reschedules only
/// that delivery. A lane in which the endpoint answered (delivered, or
/// rejected a payload) clears the backoff, and if such a lane then hits an
/// endpoint-level failure the count restarts at 1, so an endpoint that
/// mostly works never climbs the schedule.
async fn deliver_webhook_lane(
    db: &sqlx::PgPool,
    client: &reqwest::Client,
    lane: Vec<&Claimed<RetryDeliveryRow>>,
) -> std::result::Result<(), String> {
    let Some(webhook_id) = lane.first().map(|d| d.webhook_id) else {
        return Ok(());
    };
    let mut answered = false;
    for (i, delivery) in lane.iter().enumerate() {
        let step = match deliver_one_claimed_webhook(db, client, delivery).await {
            Ok(step) => step,
            Err(e) => {
                release_unattempted_claims(db, &lane[i..]).await;
                return Err(e);
            }
        };
        match step {
            DeliveryStep::Delivered | DeliveryStep::Failed { endpoint: false } => answered = true,
            DeliveryStep::Skipped => {}
            DeliveryStep::Failed { endpoint: true } => {
                let rest = &lane[i + 1..];
                release_unattempted_claims(db, rest).await;
                back_off_webhook_endpoint(db, webhook_id, rest.len(), answered).await;
                return Ok(());
            }
        }
    }
    if answered {
        clear_webhook_endpoint_backoff(db, webhook_id).await;
    }
    Ok(())
}

/// The endpoint backoff after `failures` consecutive failed sends: the
/// per-delivery retry schedule, capped at `max_secs`.
fn webhook_endpoint_backoff_base_secs(failures: i32, max_secs: i64) -> i64 {
    base_delay_secs(failures.max(1)).min(max_secs)
}

/// The jittered backoff for each consecutive-failure count from 1 until the
/// cap, indexed by the SQL in [`back_off_webhook_endpoint`]. Every step is at
/// least `floor_secs` (the poll interval), jitter included, so a failed
/// endpoint is never re-claimed by the wake of its own finished lane; a cap of
/// 0 gives `[floor_secs]`. `seed` decorrelates endpoints (the webhook id).
fn webhook_endpoint_backoff_schedule(max_secs: i64, floor_secs: i64, seed: u64) -> Vec<f64> {
    let floor = floor_secs.max(1);
    let mut steps = Vec::new();
    for failures in 1..=12 {
        let base = webhook_endpoint_backoff_base_secs(failures, max_secs);
        let jittered = apply_jitter(base.max(1), deterministic_jitter_seed(failures) ^ seed);
        steps.push(jittered.max(floor) as f64);
        if base >= max_secs {
            break;
        }
    }
    steps
}

/// Record an endpoint-level failed send and start (or lengthen) its backoff.
/// `restart` (the endpoint answered earlier in the same lane) sets the count
/// to 1 instead of adding to it.
async fn back_off_webhook_endpoint(
    db: &sqlx::PgPool,
    webhook_id: Uuid,
    deferred: usize,
    restart: bool,
) {
    let result: std::result::Result<Option<(i32, f64)>, sqlx::Error> = sqlx::query_as(
        r#"
        UPDATE webhooks
        SET delivery_failures = CASE WHEN $3 THEN 1 ELSE delivery_failures + 1 END,
            delivery_backoff_until = NOW() + make_interval(
                secs => ($2::float8[])[LEAST(
                    CASE WHEN $3 THEN 1 ELSE delivery_failures + 1 END,
                    cardinality($2::float8[])
                )]
            )
        WHERE id = $1
        RETURNING delivery_failures,
                  EXTRACT(EPOCH FROM (delivery_backoff_until - NOW()))::float8
        "#,
    )
    .bind(webhook_id)
    .bind(webhook_endpoint_backoff_schedule(
        webhook_endpoint_backoff_max_secs(),
        webhook_delivery_poll().as_secs() as i64,
        webhook_id.as_u128() as u64,
    ))
    .bind(restart)
    .fetch_optional(db)
    .await;
    match result {
        Ok(Some((failures, backoff_secs))) => {
            tracing::debug!(
                %webhook_id,
                failures,
                backoff_secs,
                deferred,
                "Webhook delivery failed; endpoint backed off"
            );
            crate::services::metrics_service::record_webhook_endpoint_failure(
                webhook_id,
                backoff_secs,
            );
        }
        Ok(None) => {}
        // The failed row is already rescheduled; without the backoff the
        // endpoint is simply tried again on the next pass.
        Err(e) => {
            tracing::warn!(%webhook_id, error = %e, "Failed to record webhook endpoint backoff")
        }
    }
}

/// Clear an endpoint's backoff after a successful send. Writes nothing for an
/// endpoint that was not backed off.
async fn clear_webhook_endpoint_backoff(db: &sqlx::PgPool, webhook_id: Uuid) {
    let result = sqlx::query(
        "UPDATE webhooks SET delivery_failures = 0, delivery_backoff_until = NULL \
         WHERE id = $1 AND (delivery_failures <> 0 OR delivery_backoff_until IS NOT NULL)",
    )
    .bind(webhook_id)
    .execute(db)
    .await;
    match result {
        Ok(r) if r.rows_affected() > 0 => {
            crate::services::metrics_service::record_webhook_endpoint_recovered(webhook_id)
        }
        Ok(_) => {}
        Err(e) => {
            tracing::warn!(%webhook_id, error = %e, "Failed to clear webhook endpoint backoff")
        }
    }
}

/// Per-webhook backlog gauge (`ak_webhook_delivery_backlog`): pending
/// deliveries (not yet delivered, not dead-lettered) per webhook, refreshed by
/// the worker every [`WEBHOOK_BACKLOG_GAUGE_EVERY`] from the partial index of
/// migration 417. A webhook whose backlog drained is reported as 0 once, then
/// dropped from the set.
#[derive(Default)]
struct WebhookBacklogGauge {
    reported: std::collections::HashSet<Uuid>,
}

impl WebhookBacklogGauge {
    async fn refresh(&mut self, db: &sqlx::PgPool) {
        let rows: Vec<(Uuid, i64)> = match sqlx::query_as(
            "SELECT webhook_id, COUNT(*) FROM webhook_deliveries \
             WHERE success = false AND attempts < max_attempts AND next_retry_at IS NOT NULL \
             GROUP BY webhook_id",
        )
        .fetch_all(db)
        .await
        {
            Ok(rows) => rows,
            Err(e) => {
                tracing::debug!(error = %e, "Webhook backlog gauge query failed");
                return;
            }
        };
        self.reported = report_webhook_backlog(&self.reported, &rows);
    }
}

/// Publish the backlog gauge for `rows` and zero webhooks that were reported
/// before but have no backlog now. Returns the webhooks now reported.
fn report_webhook_backlog(
    previous: &std::collections::HashSet<Uuid>,
    rows: &[(Uuid, i64)],
) -> std::collections::HashSet<Uuid> {
    let now: std::collections::HashSet<Uuid> = rows.iter().map(|(id, _)| *id).collect();
    for (id, pending) in rows {
        crate::services::metrics_service::set_webhook_delivery_backlog(*id, *pending as f64);
    }
    for id in previous.difference(&now) {
        crate::services::metrics_service::set_webhook_delivery_backlog(*id, 0.0);
    }
    now
}

/// Drop this owner's claim on deliveries it will not send in this pass,
/// without recording an attempt. Token-guarded per row.
async fn release_unattempted_claims(db: &sqlx::PgPool, deliveries: &[&Claimed<RetryDeliveryRow>]) {
    if deliveries.is_empty() {
        return;
    }
    let ids: Vec<Uuid> = deliveries.iter().map(|d| d.id).collect();
    let tokens: Vec<Uuid> = deliveries.iter().map(|d| d.claim_token()).collect();
    if let Err(e) = sqlx::query(
        "UPDATE webhook_deliveries d \
         SET claimed_by = NULL, claim_token = NULL, claim_expires_at = NULL \
         FROM UNNEST($1::uuid[], $2::uuid[]) AS c(id, token) \
         WHERE d.id = c.id AND d.claim_token = c.token",
    )
    .bind(&ids)
    .bind(&tokens)
    .execute(db)
    .await
    {
        // The claims still expire on their own after the claim TTL.
        tracing::warn!(error = %e, "Failed to release deferred webhook delivery claims");
    }
}

/// Send one claimed delivery and record its outcome.
async fn deliver_one_claimed_webhook(
    db: &sqlx::PgPool,
    client: &reqwest::Client,
    delivery: &Claimed<RetryDeliveryRow>,
) -> std::result::Result<DeliveryStep, String> {
    use sqlx::Row;

    // Look up the webhook URL and headers. Signing-secret material is
    // loaded separately via `load_active_secrets` so the retry path can
    // use the AES-GCM-decrypted secrets directly for HMAC. The legacy
    // bcrypt `secret_hash` cannot sign (irreversible) and is therefore
    // not read here.
    let webhook_row =
        sqlx::query("SELECT url, headers FROM webhooks WHERE id = $1 AND is_enabled = true")
            .bind(delivery.webhook_id)
            .fetch_optional(db)
            .await
            .map_err(|e| format!("Failed to fetch webhook: {}", e))?;

    let webhook_row = match webhook_row {
        Some(w) => w,
        None => {
            // Webhook deleted or disabled: mark delivery as dead letter
            dead_letter_claimed_delivery(db, delivery).await;
            return Ok(DeliveryStep::Skipped);
        }
    };

    let url: String = webhook_row.get("url");
    let headers: Option<serde_json::Value> = webhook_row.get("headers");

    // Validate URL before delivery (SSRF prevention)
    if validate_webhook_url(&url).is_err() {
        dead_letter_claimed_delivery(db, delivery).await;
        tracing::warn!(
            "Webhook URL failed validation during retry, delivery {} dead-lettered",
            delivery.id
        );
        return Ok(DeliveryStep::Skipped);
    }

    // Serialize once so the bytes we sign are exactly the bytes we POST.
    let body_bytes = match serde_json::to_vec(&delivery.payload) {
        Ok(b) => b,
        Err(e) => {
            tracing::warn!(
                delivery_id = %delivery.id,
                error = %e,
                "Failed to serialize webhook payload; dead-lettering"
            );
            dead_letter_claimed_delivery(db, delivery).await;
            return Ok(DeliveryStep::Skipped);
        }
    };

    // Look up the pinned event_schema_version for this webhook so
    // the header is correct even when the delivery row was enqueued
    // before E4 landed. Cheap; one row, one column.
    let event_version: String =
        sqlx::query_scalar("SELECT event_schema_version FROM webhooks WHERE id = $1")
            .bind(delivery.webhook_id)
            .fetch_optional(db)
            .await
            .map_err(|e| format!("load event_schema_version: {}", e))?
            .unwrap_or_else(|| "2026-04-01".to_string());

    let unix_secs = chrono::Utc::now().timestamp();
    let signing = load_delivery_signing(db, delivery.webhook_id).await;
    let secret_refs = signing.secret_refs();

    let header_inputs = DeliveryHeaderInputs {
        delivery_id: delivery.id,
        webhook_id: delivery.webhook_id,
        event: &delivery.event,
        event_version: &event_version,
        retry_attempt: Some(delivery.attempts + 1),
        custom_headers: headers.as_ref(),
        secrets: &secret_refs,
        v2_keys: &signing.v2_keys,
        unix_secs,
        body_bytes: &body_bytes,
    };
    // Re-assert ownership immediately before the side effect: earlier
    // items in this batch may have taken long enough (30s timeout each)
    // that this row's claim lapsed and another replica took it over. The
    // new owner will POST it; sending here too would duplicate it.
    if !extend_webhook_delivery_claim(db, delivery, WEBHOOK_RETRY_CLAIM_TTL_SECS).await {
        tracing::info!(
            delivery_id = %delivery.id,
            "Webhook retry claim lost before send; skipping (new owner will deliver)"
        );
        return Ok(DeliveryStep::Skipped);
    }

    let mut request = client.post(&url);
    for (name, value) in build_delivery_request_headers(&header_inputs) {
        request = request.header(name, value);
    }

    let (success, response_status, response_body) = match request.body(body_bytes).send().await {
        Ok(response) => {
            let status = response.status().as_u16() as i32;
            let body =
                read_bounded_response_body(response, webhook_response_body_max_bytes()).await;
            (
                is_webhook_delivery_success(status as u16),
                Some(status),
                body,
            )
        }
        // Without the URL: the stored text is served by the deliveries list.
        Err(e) => (false, None, Some(e.without_url().to_string())),
    };

    let new_attempts = delivery.attempts + 1;
    let outcome = determine_retry_outcome(success, delivery.attempts, delivery.max_attempts);

    if outcome == RetryOutcome::Success {
        // Delivery succeeded
        let _ = sqlx::query(
            r#"
            UPDATE webhook_deliveries
            SET success = true,
                response_status = $2,
                response_body = $3,
                attempts = $4,
                delivered_at = NOW(),
                next_retry_at = NULL,
                claimed_by = NULL,
                claim_token = NULL,
                claim_expires_at = NULL
            WHERE id = $1
              AND claim_token = $5
            "#,
        )
        .bind(delivery.id)
        .bind(response_status)
        .bind(&response_body)
        .bind(new_attempts)
        .bind(delivery.claim_token())
        .execute(db)
        .await;
    } else if outcome == RetryOutcome::DeadLetter {
        // Max attempts exhausted: dead letter. Token-guarded so a stale
        // owner cannot dead-letter (and auto-disable the webhook for) a
        // delivery that a new owner is still driving.
        let dead_lettered = sqlx::query(
            r#"
            UPDATE webhook_deliveries
            SET response_status = $2,
                response_body = $3,
                attempts = $4,
                next_retry_at = NULL,
                claimed_by = NULL,
                claim_token = NULL,
                claim_expires_at = NULL
            WHERE id = $1
              AND claim_token = $5
            "#,
        )
        .bind(delivery.id)
        .bind(response_status)
        .bind(&response_body)
        .bind(new_attempts)
        .bind(delivery.claim_token())
        .execute(db)
        .await;

        let owns_dead_letter =
            matches!(dead_lettered, Ok(ref result) if result.rows_affected() == 1);
        if owns_dead_letter {
            tracing::info!(
                "Webhook delivery {} exhausted {} attempts, dead-lettered",
                delivery.id,
                new_attempts
            );

            // Auto-disable + notifier. Failures here are logged but do
            // not retry the (already dead-lettered) delivery.
            if let Err(e) = crate::services::webhook_notifier::auto_disable_webhook_for_dead_letter(
                db,
                delivery.webhook_id,
                delivery.id,
            )
            .await
            {
                tracing::warn!(
                    delivery_id = %delivery.id,
                    webhook_id = %delivery.webhook_id,
                    error = %e,
                    "auto-disable on dead-letter failed"
                );
            }

            crate::services::metrics_service::record_webhook_dead_letter(&delivery.event);
        }
    } else if let RetryOutcome::Retry { delay_secs } = outcome {
        // Schedule next retry, releasing the claim so any replica can
        // pick the delivery up once the backoff elapses.
        let _ = sqlx::query(
            r#"
            UPDATE webhook_deliveries
            SET response_status = $2,
                response_body = $3,
                attempts = $4,
                next_retry_at = NOW() + ($5 || ' seconds')::interval,
                claimed_by = NULL,
                claim_token = NULL,
                claim_expires_at = NULL
            WHERE id = $1
              AND claim_token = $6
            "#,
        )
        .bind(delivery.id)
        .bind(response_status)
        .bind(&response_body)
        .bind(new_attempts)
        .bind(delay_secs.to_string())
        .bind(delivery.claim_token())
        .execute(db)
        .await;
    }

    crate::services::metrics_service::record_webhook_delivery(&delivery.event, success);

    Ok(if success {
        DeliveryStep::Delivered
    } else {
        DeliveryStep::Failed {
            endpoint: is_endpoint_level_failure(response_status),
        }
    })
}

#[derive(OpenApi)]
#[openapi(
    paths(
        list_webhooks,
        create_webhook,
        get_webhook,
        delete_webhook,
        enable_webhook,
        disable_webhook,
        test_webhook,
        rotate_webhook_secret,
        list_deliveries,
        redeliver,
        get_webhook_jwks,
    ),
    components(schemas(
        WebhookEvent,
        PayloadTemplate,
        SigningMode,
        JwksDocument,
        crate::services::webhook_signing_keys::Jwk,
        CreateWebhookRequest,
        WebhookResponse,
        WebhookSecretCreatedResponse,
        RotateWebhookSecretResponse,
        WebhookListResponse,
        TestWebhookResponse,
        DeliveryResponse,
        DeliveryListResponse,
    ))
)]
pub struct WebhooksApiDoc;

#[cfg(ak_test_shard = "handlers-2")]
#[cfg(test)]
mod tests {
    use super::*;

    async fn chunked_response(parts: Vec<String>) -> reqwest::Response {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test listener");
        let addr = listener.local_addr().expect("test address");
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("test connection");
            let mut request = vec![0u8; 4096];
            let _ = socket.read(&mut request).await;
            let mut response = b"HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\n\
                                 transfer-encoding: chunked\r\n\r\n"
                .to_vec();
            for part in parts {
                response.extend_from_slice(format!("{:x}\r\n{part}\r\n", part.len()).as_bytes());
            }
            response.extend_from_slice(b"0\r\n\r\n");
            socket
                .write_all(&response)
                .await
                .expect("write chunked response");
        });
        reqwest::Client::new()
            .get(format!("http://{addr}/"))
            .send()
            .await
            .expect("chunked receiver")
    }

    // -----------------------------------------------------------------------
    // webhook_access_allowed — object-level authorization invariant
    // -----------------------------------------------------------------------

    #[test]
    fn test_webhook_access_admin_always_allowed() {
        let me = Uuid::new_v4();
        let other = Uuid::new_v4();
        // Admin reaches a webhook they neither own nor share a repo with.
        assert!(webhook_access_allowed(
            true,
            me,
            Some(other),
            Some(Uuid::new_v4()),
            false
        ));
        // ...including a global (repository-less) webhook.
        assert!(webhook_access_allowed(true, me, Some(other), None, false));
    }

    #[test]
    fn test_webhook_access_creator_allowed() {
        let me = Uuid::new_v4();
        // Creator of a global webhook may act on it.
        assert!(webhook_access_allowed(false, me, Some(me), None, false));
        // Creator of a repo-attached webhook may act on it even without repo access.
        assert!(webhook_access_allowed(
            false,
            me,
            Some(me),
            Some(Uuid::new_v4()),
            false
        ));
    }

    #[test]
    fn test_webhook_access_repo_member_allowed_only_when_accessible() {
        let me = Uuid::new_v4();
        let owner = Uuid::new_v4();
        let repo = Uuid::new_v4();
        // Non-owner with repo access to the webhook's repository is allowed.
        assert!(webhook_access_allowed(
            false,
            me,
            Some(owner),
            Some(repo),
            true
        ));
        // Same caller, no repo access -> denied.
        assert!(!webhook_access_allowed(
            false,
            me,
            Some(owner),
            Some(repo),
            false
        ));
    }

    #[test]
    fn test_webhook_access_global_webhook_denied_to_stranger() {
        let me = Uuid::new_v4();
        let owner = Uuid::new_v4();
        // The BOLA: a non-admin, non-owner cannot reach a global
        // (repository_id = NULL) webhook regardless of any repo access bit.
        assert!(!webhook_access_allowed(false, me, Some(owner), None, true));
        assert!(!webhook_access_allowed(false, me, Some(owner), None, false));
    }

    #[test]
    fn test_webhook_access_legacy_null_owner_denied_to_nonadmin() {
        let me = Uuid::new_v4();
        // Legacy rows (created_by = NULL) with no repository are reachable
        // only by admins, never by an arbitrary authenticated caller.
        assert!(!webhook_access_allowed(false, me, None, None, false));
        // A legacy repo-attached row still honors repo access.
        assert!(webhook_access_allowed(
            false,
            me,
            None,
            Some(Uuid::new_v4()),
            true
        ));
    }

    // -----------------------------------------------------------------------
    // webhook_within_token_scope — API-token repository confinement (#3715)
    // -----------------------------------------------------------------------

    #[test]
    fn token_scope_unrestricted_reaches_every_webhook() {
        // A browser JWT session / unscoped API token / system worker carries
        // `Admin`: this conjunct must not narrow anything for them, or the fix
        // becomes a regression for every ordinary caller.
        let repo = Uuid::new_v4();
        assert!(webhook_within_token_scope(&AccessScope::Admin, Some(repo)));
        assert!(webhook_within_token_scope(&AccessScope::Admin, None));
    }

    #[test]
    fn token_scope_restricted_reaches_only_its_own_repositories() {
        let in_scope = Uuid::new_v4();
        let out_of_scope = Uuid::new_v4();
        let scope = AccessScope::Restricted(vec![in_scope]);
        assert!(webhook_within_token_scope(&scope, Some(in_scope)));
        assert!(!webhook_within_token_scope(&scope, Some(out_of_scope)));
    }

    #[test]
    fn token_scope_restricted_never_reaches_a_global_webhook() {
        // An instance-wide webhook fronts egress for events from EVERY
        // repository, so it is strictly more than a token minted for one of
        // them may see — including its `secret_digest`.
        let repo = Uuid::new_v4();
        let scope = AccessScope::Restricted(vec![repo]);
        assert!(!webhook_within_token_scope(&scope, None));
    }

    #[test]
    fn token_scope_empty_allowlist_denies_by_default() {
        // `Restricted(vec![])` grants NOTHING; it must never fall open the way
        // the legacy `Option<Vec<Uuid>>` shape invited (#1394).
        let scope = AccessScope::Restricted(Vec::new());
        assert!(!webhook_within_token_scope(&scope, Some(Uuid::new_v4())));
        assert!(!webhook_within_token_scope(&scope, None));
    }

    // -----------------------------------------------------------------------
    // #6403: receiver response bodies are capped before they are stored
    // -----------------------------------------------------------------------

    #[test]
    fn test_webhook_response_body_cap_parsing() {
        assert_eq!(
            parse_webhook_response_body_max_bytes(None),
            WEBHOOK_RESPONSE_BODY_MAX_BYTES_DEFAULT
        );
        assert_eq!(parse_webhook_response_body_max_bytes(Some("8192")), 8192);
        assert_eq!(parse_webhook_response_body_max_bytes(Some(" 1024 ")), 1024);
        for raw in [Some("0"), Some("-1"), Some("abc"), Some("")] {
            assert_eq!(
                parse_webhook_response_body_max_bytes(raw),
                WEBHOOK_RESPONSE_BODY_MAX_BYTES_DEFAULT
            );
        }
    }

    #[test]
    fn test_webhook_response_body_cap_env_override() {
        let _g = WebhookEnvGuard::new();
        std::env::set_var("WEBHOOK_RESPONSE_BODY_MAX_BYTES", "8192");
        assert_eq!(webhook_response_body_max_bytes(), 8192);
    }

    #[test]
    fn test_truncated_response_body_marker_names_declared_length() {
        assert_eq!(
            truncated_response_body_marker(100, Some(500)),
            " ... [truncated, 100 of 500 bytes]"
        );
        assert_eq!(
            truncated_response_body_marker(100, None),
            " ... [truncated, 100+ bytes]"
        );
    }

    #[tokio::test]
    async fn test_read_bounded_response_body_truncates_large_body() {
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let full = "x".repeat(WEBHOOK_RESPONSE_BODY_MAX_BYTES_DEFAULT * 2 + 17);
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_string(full.clone()))
            .mount(&server)
            .await;

        let response = reqwest::Client::new()
            .get(server.uri())
            .send()
            .await
            .expect("mock receiver");
        assert_eq!(response.content_length(), Some(full.len() as u64));

        let body = read_bounded_response_body(response, WEBHOOK_RESPONSE_BODY_MAX_BYTES_DEFAULT)
            .await
            .expect("response body");
        assert!(
            body.starts_with(&"x".repeat(WEBHOOK_RESPONSE_BODY_MAX_BYTES_DEFAULT)),
            "the stored excerpt must start with the first capped bytes"
        );
        assert!(body.contains(&format!(
            "[truncated, {} of {} bytes]",
            WEBHOOK_RESPONSE_BODY_MAX_BYTES_DEFAULT,
            full.len()
        )));
        assert!(body.len() < full.len(), "the full body must not be stored");
    }

    #[tokio::test]
    async fn test_read_bounded_response_body_keeps_exact_cap_without_marker() {
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let full = "y".repeat(WEBHOOK_RESPONSE_BODY_MAX_BYTES_DEFAULT);
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_string(full.clone()))
            .mount(&server)
            .await;

        let response = reqwest::Client::new()
            .get(server.uri())
            .send()
            .await
            .expect("mock receiver");
        let body = read_bounded_response_body(response, WEBHOOK_RESPONSE_BODY_MAX_BYTES_DEFAULT)
            .await
            .expect("response body");
        assert_eq!(body, full, "a body at the cap is not truncated");
    }

    #[tokio::test]
    async fn test_read_bounded_response_body_keeps_exact_chunked_cap_without_marker() {
        let limit = 8;
        let full = "z".repeat(limit);
        let response = chunked_response(vec![full.clone()]).await;
        assert_eq!(
            response.content_length(),
            None,
            "no declared length to rely on"
        );

        let body = read_bounded_response_body(response, limit)
            .await
            .expect("response body");
        assert_eq!(body, full, "a chunked body at the cap is not truncated");
    }

    #[tokio::test]
    async fn test_read_bounded_response_body_marks_chunked_overflow_without_content_length() {
        let limit = 8;
        let response = chunked_response(vec!["y".repeat(limit), "z".to_string()]).await;
        assert_eq!(
            response.content_length(),
            None,
            "no declared length to rely on"
        );

        let body = read_bounded_response_body(response, limit)
            .await
            .expect("response body");
        assert!(body.contains("[truncated, 8+ bytes]"));
    }

    #[tokio::test]
    async fn test_read_bounded_response_body_marks_single_chunk_overflow() {
        let limit = 8;
        let response = chunked_response(vec![format!("{}z", "y".repeat(limit))]).await;
        assert_eq!(
            response.content_length(),
            None,
            "no declared length to rely on"
        );

        let body = read_bounded_response_body(response, limit)
            .await
            .expect("response body");
        assert!(body.contains("[truncated, 8+ bytes]"));
    }

    #[tokio::test]
    async fn test_read_bounded_response_body_keeps_small_body_verbatim() {
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let full = "receiver accepted";
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_string(full))
            .mount(&server)
            .await;

        let response = reqwest::Client::new()
            .get(server.uri())
            .send()
            .await
            .expect("mock receiver");
        let body = read_bounded_response_body(response, WEBHOOK_RESPONSE_BODY_MAX_BYTES_DEFAULT)
            .await
            .expect("response body");
        assert_eq!(body, full);
    }

    // -----------------------------------------------------------------------
    // WebhookEvent Display
    // -----------------------------------------------------------------------

    #[test]
    fn test_webhook_event_display_artifact_uploaded() {
        assert_eq!(
            WebhookEvent::ArtifactUploaded.to_string(),
            "artifact_uploaded"
        );
    }

    #[test]
    fn test_webhook_event_display_artifact_deleted() {
        assert_eq!(
            WebhookEvent::ArtifactDeleted.to_string(),
            "artifact_deleted"
        );
    }

    #[test]
    fn test_webhook_event_display_repository_created() {
        assert_eq!(
            WebhookEvent::RepositoryCreated.to_string(),
            "repository_created"
        );
    }

    #[test]
    fn test_webhook_event_display_repository_deleted() {
        assert_eq!(
            WebhookEvent::RepositoryDeleted.to_string(),
            "repository_deleted"
        );
    }

    #[test]
    fn test_webhook_event_display_user_created() {
        assert_eq!(WebhookEvent::UserCreated.to_string(), "user_created");
    }

    #[test]
    fn test_webhook_event_display_user_deleted() {
        assert_eq!(WebhookEvent::UserDeleted.to_string(), "user_deleted");
    }

    #[test]
    fn test_webhook_event_display_build_events() {
        assert_eq!(WebhookEvent::BuildStarted.to_string(), "build_started");
        assert_eq!(WebhookEvent::BuildCompleted.to_string(), "build_completed");
        assert_eq!(WebhookEvent::BuildFailed.to_string(), "build_failed");
    }

    // -----------------------------------------------------------------------
    // WebhookEvent serialization
    // -----------------------------------------------------------------------

    #[test]
    fn test_webhook_event_serialization() {
        let json = serde_json::to_string(&WebhookEvent::ArtifactUploaded).unwrap();
        assert_eq!(json, "\"artifact_uploaded\"");
    }

    #[test]
    fn test_webhook_event_deserialization() {
        let event: WebhookEvent = serde_json::from_str("\"build_failed\"").unwrap();
        assert_eq!(event.to_string(), "build_failed");
    }

    #[test]
    fn test_webhook_event_roundtrip() {
        let original = WebhookEvent::RepositoryCreated;
        let json = serde_json::to_string(&original).unwrap();
        let parsed: WebhookEvent = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.to_string(), original.to_string());
    }

    // -----------------------------------------------------------------------
    // validate_webhook_url
    // -----------------------------------------------------------------------

    #[test]
    fn test_validate_webhook_url_valid_https() {
        assert!(validate_webhook_url("https://hooks.example.com/webhook").is_ok());
    }

    #[test]
    fn test_validate_webhook_url_valid_http() {
        assert!(validate_webhook_url("http://hooks.example.com/webhook").is_ok());
    }

    #[test]
    fn test_validate_webhook_url_invalid_scheme_ftp() {
        assert!(validate_webhook_url("ftp://example.com/path").is_err());
    }

    #[test]
    fn test_validate_webhook_url_invalid_scheme_file() {
        assert!(validate_webhook_url("file:///etc/passwd").is_err());
    }

    #[test]
    fn test_validate_webhook_url_invalid_format() {
        assert!(validate_webhook_url("not-a-url").is_err());
    }

    #[test]
    fn test_validate_webhook_url_blocks_localhost() {
        assert!(validate_webhook_url("http://localhost/hook").is_err());
    }

    #[test]
    fn test_validate_webhook_url_blocks_metadata_google() {
        assert!(validate_webhook_url("http://metadata.google.internal/computeMetadata").is_err());
    }

    #[test]
    fn test_validate_webhook_url_blocks_metadata_azure() {
        assert!(validate_webhook_url("http://metadata.azure.com/instance").is_err());
    }

    #[test]
    fn test_validate_webhook_url_blocks_aws_metadata_ip() {
        assert!(validate_webhook_url("http://169.254.169.254/latest/meta-data").is_err());
    }

    #[test]
    fn test_validate_webhook_url_blocks_internal_hosts() {
        assert!(validate_webhook_url("http://backend/api").is_err());
        assert!(validate_webhook_url("http://postgres/").is_err());
        assert!(validate_webhook_url("http://redis/").is_err());
        assert!(validate_webhook_url("http://opensearch/").is_err());
        assert!(validate_webhook_url("http://trivy/").is_err());
    }

    #[test]
    fn test_validate_webhook_url_blocks_loopback_ip() {
        // Hard-blocked regardless of env vars, no guard needed.
        assert!(validate_webhook_url("http://127.0.0.1/hook").is_err());
    }

    #[test]
    fn test_validate_webhook_url_blocks_private_ip_10() {
        // Takes the env guard so a sibling test that sets
        // WEBHOOK_ALLOW_PRIVATE_IPS for an allowlist scenario does not
        // race this default-deny baseline. Issue #1435.
        let _g = WebhookEnvGuard::new();
        assert!(validate_webhook_url("http://10.0.0.1/hook").is_err());
    }

    #[test]
    fn test_validate_webhook_url_blocks_private_ip_172() {
        let _g = WebhookEnvGuard::new();
        assert!(validate_webhook_url("http://172.16.0.1/hook").is_err());
    }

    #[test]
    fn test_validate_webhook_url_blocks_private_ip_192() {
        let _g = WebhookEnvGuard::new();
        assert!(validate_webhook_url("http://192.168.1.1/hook").is_err());
    }

    #[test]
    fn test_validate_webhook_url_blocks_unspecified() {
        assert!(validate_webhook_url("http://0.0.0.0/hook").is_err());
    }

    #[test]
    fn test_validate_webhook_url_allows_public_ip() {
        assert!(validate_webhook_url("http://8.8.8.8/hook").is_ok());
    }

    // -----------------------------------------------------------------------
    // Issue #1435: webhook validator reads WEBHOOK_ALLOW_PRIVATE_IPS, NOT
    // UPSTREAM_ALLOW_PRIVATE_IPS. These tests pin the env-var split so a
    // future refactor cannot silently re-couple the two surfaces.
    //
    // Tests serialize on a local lock because they mutate process env.
    // -----------------------------------------------------------------------

    /// Local env lock for the env-var-split tests below. Independent of
    /// `validation.rs`'s lock; both can race in `cargo test --workspace`
    /// but each module's mutations are serialized internally and the
    /// validator helper functions read env on each call.
    static WEBHOOK_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Snapshot + restore the webhook env vars the tests below flip so one
    /// cannot leak state into a sibling.
    struct WebhookEnvGuard {
        _lock: std::sync::MutexGuard<'static, ()>,
        prev_webhook: Option<String>,
        prev_upstream: Option<String>,
        prev_cidrs: Option<String>,
        prev_alias: Option<String>,
        prev_body_cap: Option<String>,
    }

    impl WebhookEnvGuard {
        fn new() -> Self {
            let lock = WEBHOOK_ENV_LOCK.lock().unwrap();
            let g = Self {
                _lock: lock,
                prev_webhook: std::env::var("WEBHOOK_ALLOW_PRIVATE_IPS").ok(),
                prev_upstream: std::env::var("UPSTREAM_ALLOW_PRIVATE_IPS").ok(),
                prev_cidrs: std::env::var("AK_SSRF_ALLOW_PRIVATE_CIDRS").ok(),
                prev_alias: std::env::var("UPSTREAM_PRIVATE_IP_ALLOWLIST").ok(),
                prev_body_cap: std::env::var("WEBHOOK_RESPONSE_BODY_MAX_BYTES").ok(),
            };
            std::env::remove_var("WEBHOOK_ALLOW_PRIVATE_IPS");
            std::env::remove_var("UPSTREAM_ALLOW_PRIVATE_IPS");
            std::env::remove_var("AK_SSRF_ALLOW_PRIVATE_CIDRS");
            std::env::remove_var("UPSTREAM_PRIVATE_IP_ALLOWLIST");
            std::env::remove_var("WEBHOOK_RESPONSE_BODY_MAX_BYTES");
            g
        }
    }

    impl Drop for WebhookEnvGuard {
        fn drop(&mut self) {
            for (name, val) in [
                ("WEBHOOK_ALLOW_PRIVATE_IPS", &self.prev_webhook),
                ("UPSTREAM_ALLOW_PRIVATE_IPS", &self.prev_upstream),
                ("AK_SSRF_ALLOW_PRIVATE_CIDRS", &self.prev_cidrs),
                ("UPSTREAM_PRIVATE_IP_ALLOWLIST", &self.prev_alias),
                ("WEBHOOK_RESPONSE_BODY_MAX_BYTES", &self.prev_body_cap),
            ] {
                match val {
                    Some(v) => std::env::set_var(name, v),
                    None => std::env::remove_var(name),
                }
            }
        }
    }

    #[test]
    fn test_validate_webhook_url_rejects_rfc1918_with_only_upstream_env() {
        // Security regression #1435: the validator used by the webhook
        // handler must NOT be relaxed by UPSTREAM_ALLOW_PRIVATE_IPS.
        // Before the split, the test cluster setting this env var to
        // enable webhook tests also defeated SSRF protection on the
        // remote-proxy upstream path AND let webhooks reach private IPs.
        let _g = WebhookEnvGuard::new();
        std::env::set_var("UPSTREAM_ALLOW_PRIVATE_IPS", "true");
        assert!(
            validate_webhook_url("http://10.0.0.1/hook").is_err(),
            "webhook validator must reject RFC1918 when only the upstream env var is set"
        );
    }

    #[test]
    fn test_validate_webhook_url_accepts_rfc1918_with_webhook_env() {
        // After the split, operators relax the webhook surface (and only
        // the webhook surface) by setting WEBHOOK_ALLOW_PRIVATE_IPS.
        let _g = WebhookEnvGuard::new();
        std::env::set_var("WEBHOOK_ALLOW_PRIVATE_IPS", "true");
        assert!(
            validate_webhook_url("http://10.0.0.1/hook").is_ok(),
            "webhook validator must accept RFC1918 when WEBHOOK_ALLOW_PRIVATE_IPS=true"
        );
        assert!(
            validate_webhook_url("http://192.168.1.5/hook").is_ok(),
            "192.168.1.5 must also be accepted"
        );
    }

    #[test]
    fn test_validate_webhook_url_returns_validation_error_for_4xx_mapping() {
        // Webhook handler returns 4xx (not 500) on RFC1918 because the
        // validator returns AppError::Validation, which `error.rs` maps
        // to HTTP 400. Pins the error variant so a future refactor that
        // changes the variant (e.g. to AppError::Internal) gets caught
        // here BEFORE producing a 500 in production. Issue #1435 Part B.
        let _g = WebhookEnvGuard::new();
        let err = validate_webhook_url("http://10.0.0.1/hook")
            .expect_err("RFC1918 webhook URL must be rejected");
        assert!(
            matches!(err, AppError::Validation(_)),
            "expected AppError::Validation (→ HTTP 400), got: {err:?}"
        );
    }

    #[test]
    fn test_validate_webhook_url_loopback_still_blocked_under_webhook_env() {
        // Loopback must NEVER be unblocked, even with the per-surface
        // env var. The webhook validator delegating to the shared SSRF
        // logic ensures loopback is hard-blocked at the IP layer.
        let _g = WebhookEnvGuard::new();
        std::env::set_var("WEBHOOK_ALLOW_PRIVATE_IPS", "true");
        assert!(validate_webhook_url("http://127.0.0.1/hook").is_err());
        assert!(validate_webhook_url("http://[::1]:8080/hook").is_err());
    }

    // -----------------------------------------------------------------------
    // Request/Response serialization
    // -----------------------------------------------------------------------

    #[test]
    fn test_create_webhook_request_deserialization() {
        let json = r#"{
            "name": "deploy",
            "url": "https://hooks.example.com/deploy",
            "events": ["artifact_uploaded"]
        }"#;
        let req: CreateWebhookRequest = serde_json::from_str(json).unwrap();
        assert_eq!(req.name, "deploy");
        assert_eq!(req.url, "https://hooks.example.com/deploy");
        assert_eq!(req.events.len(), 1);
        assert!(req.secret.is_none());
        assert!(req.repository_id.is_none());
        assert_eq!(req.payload_template, PayloadTemplate::Generic);
        // #921: omitted signing_mode keeps today's HMAC-only behavior.
        assert_eq!(req.signing_mode, SigningMode::Hmac);
    }

    #[test]
    fn test_create_webhook_request_signing_mode() {
        for (raw, want) in [
            ("hmac", SigningMode::Hmac),
            ("asymmetric", SigningMode::Asymmetric),
            ("both", SigningMode::Both),
        ] {
            let json = serde_json::json!({
                "name": "m", "url": "https://hooks.example.com/m",
                "events": ["artifact_uploaded"], "signing_mode": raw
            });
            let req: CreateWebhookRequest = serde_json::from_value(json).unwrap();
            assert_eq!(req.signing_mode, want);
        }
        let bad = serde_json::json!({
            "name": "m", "url": "https://hooks.example.com/m",
            "events": ["artifact_uploaded"], "signing_mode": "rsa"
        });
        assert!(serde_json::from_value::<CreateWebhookRequest>(bad).is_err());
    }

    #[test]
    fn test_create_webhook_request_with_all_fields() {
        let json = serde_json::json!({
            "name": "full",
            "url": "https://hooks.example.com/full",
            "events": ["artifact_uploaded", "artifact_deleted"],
            "secret": "my-secret-key",
            "repository_id": Uuid::new_v4(),
            "headers": {"X-Custom": "value"},
            "payload_template": "slack"
        });
        let req: CreateWebhookRequest = serde_json::from_value(json).unwrap();
        assert_eq!(req.events.len(), 2);
        assert!(req.secret.is_some());
        assert!(req.repository_id.is_some());
        assert!(req.headers.is_some());
        assert_eq!(req.payload_template, PayloadTemplate::Slack);
    }

    #[test]
    fn test_webhook_response_serialization() {
        let resp = WebhookResponse {
            id: Uuid::nil(),
            name: "test".to_string(),
            url: "https://example.com/hook".to_string(),
            events: vec!["artifact_uploaded".to_string()],
            is_enabled: true,
            repository_id: None,
            headers: None,
            payload_template: PayloadTemplate::Generic,
            event_schema_version: "2026-04-01".to_string(),
            signing_mode: SigningMode::Hmac,
            secret_digest: Some("whsec_...abcd".to_string()),
            secret_rotation_active: false,
            last_triggered_at: None,
            created_at: chrono::Utc::now(),
        };
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["name"], "test");
        assert_eq!(json["is_enabled"], true);
        assert_eq!(json["events"].as_array().unwrap().len(), 1);
        assert_eq!(json["payload_template"], "generic");
        assert_eq!(json["event_schema_version"], "2026-04-01");
        assert_eq!(json["signing_mode"], "hmac");
    }

    #[test]
    fn test_webhook_response_omits_secret_material_keys() {
        // Write-once contract: GET/LIST responses must NEVER include the
        // raw secret, the encrypted blob, the previous-secret blob, or the
        // legacy bcrypt hash. The serialized form is allowed to carry
        // `secret_digest` (a non-reversible last-4 indicator) and
        // `secret_rotation_active` (a boolean), nothing else secret-related.
        let resp = WebhookResponse {
            id: Uuid::nil(),
            name: "test".to_string(),
            url: "https://example.com/hook".to_string(),
            events: vec!["artifact_uploaded".to_string()],
            is_enabled: true,
            repository_id: None,
            headers: None,
            payload_template: PayloadTemplate::Generic,
            event_schema_version: "2026-04-01".to_string(),
            signing_mode: SigningMode::Hmac,
            secret_digest: Some("whsec_...abcd".to_string()),
            secret_rotation_active: false,
            last_triggered_at: None,
            created_at: chrono::Utc::now(),
        };
        let json = serde_json::to_value(&resp).unwrap();
        let obj = json
            .as_object()
            .expect("WebhookResponse serializes to object");
        let forbidden_keys = [
            "secret",
            "secret_encrypted",
            "secret_previous_encrypted",
            "secret_hash",
            "secret_previous_expires_at",
            "secret_rotation_started_at",
        ];
        for key in forbidden_keys {
            assert!(
                !obj.contains_key(key),
                "WebhookResponse must not serialize key `{}`; got keys: {:?}",
                key,
                obj.keys().collect::<Vec<_>>()
            );
        }
    }

    #[test]
    fn test_test_webhook_response_serialization() {
        let resp = TestWebhookResponse {
            success: true,
            status_code: Some(200),
            response_body: Some("OK".to_string()),
            error: None,
        };
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["success"], true);
        assert_eq!(json["status_code"], 200);
    }

    #[test]
    fn test_test_webhook_response_failure() {
        let resp = TestWebhookResponse {
            success: false,
            status_code: None,
            response_body: None,
            error: Some("Connection refused".to_string()),
        };
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["success"], false);
        assert!(json["error"]
            .as_str()
            .unwrap()
            .contains("Connection refused"));
    }

    #[test]
    fn test_delivery_response_serialization() {
        let resp = DeliveryResponse {
            id: Uuid::nil(),
            webhook_id: Uuid::nil(),
            event: "artifact_uploaded".to_string(),
            payload: serde_json::json!({"key": "value"}),
            response_status: Some(200),
            response_body: Some("OK".to_string()),
            success: true,
            attempts: 1,
            delivered_at: Some(chrono::Utc::now()),
            created_at: chrono::Utc::now(),
        };
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["success"], true);
        assert_eq!(json["attempts"], 1);
    }

    // -----------------------------------------------------------------------
    // validate_webhook_url (delegates to validation::validate_outbound_url)
    // -----------------------------------------------------------------------

    #[test]
    fn test_validate_webhook_url_allows_valid() {
        assert!(validate_webhook_url("https://hooks.example.com/notify").is_ok());
    }

    #[test]
    fn test_validate_webhook_url_rejects_localhost() {
        assert!(validate_webhook_url("http://localhost/hook").is_err());
    }

    #[test]
    fn test_validate_webhook_url_rejects_private_ip() {
        // Env guard so the env-var-split tests below do not race this
        // baseline default-deny check. Issue #1435.
        let _g = WebhookEnvGuard::new();
        assert!(validate_webhook_url("http://10.0.0.1/hook").is_err());
    }

    // -----------------------------------------------------------------------
    // webhook_retry_delay_secs / base_delay_secs / apply_jitter
    // -----------------------------------------------------------------------

    #[test]
    fn base_schedule_caps_at_24h() {
        assert_eq!(base_delay_secs(12), 86_400);
        assert_eq!(base_delay_secs(99), 86_400);
    }

    #[test]
    fn base_schedule_attempt_1_is_30s() {
        assert_eq!(base_delay_secs(1), 30);
    }

    #[test]
    fn base_schedule_is_monotonically_non_decreasing() {
        let mut last = 0;
        for attempt in 1..=12 {
            let d = base_delay_secs(attempt);
            assert!(
                d >= last,
                "schedule regressed at attempt {}: {} < {}",
                attempt,
                d,
                last
            );
            last = d;
        }
    }

    #[test]
    fn jitter_with_zero_seed_is_no_op() {
        assert_eq!(apply_jitter(600, 0), 600);
    }

    #[test]
    fn jitter_stays_within_twenty_percent() {
        let base = 1_000;
        for seed in 1..200u64 {
            let v = apply_jitter(base, seed);
            let delta = (v - base).abs();
            assert!(
                delta <= base / 5,
                "delta {} exceeded 20% of {}",
                delta,
                base
            );
        }
    }

    #[test]
    fn jitter_clamps_to_min_1() {
        // base=4, seed odd -> potential negative drag; result must stay >= 1.
        for seed in 1..50u64 {
            let v = apply_jitter(4, seed);
            assert!(v >= 1, "jittered delay went below 1 for seed {}", seed);
        }
    }

    // -----------------------------------------------------------------------
    // determine_retry_outcome (extracted pure function)
    // -----------------------------------------------------------------------

    #[test]
    fn test_retry_outcome_success() {
        assert_eq!(determine_retry_outcome(true, 0, 5), RetryOutcome::Success);
    }

    #[test]
    fn test_retry_outcome_dead_letter() {
        // attempts=4, max=5: new_attempts = 5 >= 5 → DeadLetter
        assert_eq!(
            determine_retry_outcome(false, 4, 5),
            RetryOutcome::DeadLetter
        );
    }

    #[test]
    fn test_retry_outcome_retry_first_attempt() {
        // attempts=0, max=5: new_attempts = 1 < 5 → Retry with delay for attempt 1.
        // V2 base is 30s with +/- 20% jitter.
        match determine_retry_outcome(false, 0, 5) {
            RetryOutcome::Retry { delay_secs } => {
                assert!(
                    (24..=36).contains(&delay_secs),
                    "delay {} outside attempt-1 jitter window (24..=36)",
                    delay_secs
                );
            }
            other => panic!("expected Retry, got {:?}", other),
        }
    }

    #[test]
    fn test_retry_outcome_retry_second_attempt() {
        // attempts=1, max=5: new_attempts = 2 < 5 → Retry with delay for attempt 2.
        // V2 base is 60s with +/- 20% jitter.
        match determine_retry_outcome(false, 1, 5) {
            RetryOutcome::Retry { delay_secs } => {
                assert!(
                    (48..=72).contains(&delay_secs),
                    "delay {} outside attempt-2 jitter window (48..=72)",
                    delay_secs
                );
            }
            other => panic!("expected Retry, got {:?}", other),
        }
    }

    #[test]
    fn test_retry_outcome_retry_third_attempt() {
        // attempts=2, max=5: new_attempts = 3 < 5 → Retry with delay for attempt 3.
        // V2 base is 120s with +/- 20% jitter.
        match determine_retry_outcome(false, 2, 5) {
            RetryOutcome::Retry { delay_secs } => {
                assert!(
                    (96..=144).contains(&delay_secs),
                    "delay {} outside attempt-3 jitter window (96..=144)",
                    delay_secs
                );
            }
            other => panic!("expected Retry, got {:?}", other),
        }
    }

    #[test]
    fn test_retry_outcome_dead_letter_exact() {
        // attempts=2, max=3: new_attempts = 3 >= 3 → DeadLetter
        assert_eq!(
            determine_retry_outcome(false, 2, 3),
            RetryOutcome::DeadLetter
        );
    }

    #[test]
    fn test_retry_outcome_success_ignores_attempts() {
        // Even with high attempt count, success is success
        assert_eq!(determine_retry_outcome(true, 4, 5), RetryOutcome::Success);
    }

    // -----------------------------------------------------------------------
    // is_webhook_delivery_success (extracted pure function)
    // -----------------------------------------------------------------------

    #[test]
    fn test_is_delivery_success_200() {
        assert!(is_webhook_delivery_success(200));
    }

    #[test]
    fn test_is_delivery_success_201() {
        assert!(is_webhook_delivery_success(201));
    }

    #[test]
    fn test_is_delivery_success_204() {
        assert!(is_webhook_delivery_success(204));
    }

    #[test]
    fn test_is_delivery_success_299() {
        assert!(is_webhook_delivery_success(299));
    }

    #[test]
    fn test_is_delivery_success_300() {
        assert!(!is_webhook_delivery_success(300));
    }

    #[test]
    fn test_is_delivery_success_400() {
        assert!(!is_webhook_delivery_success(400));
    }

    #[test]
    fn test_is_delivery_success_500() {
        assert!(!is_webhook_delivery_success(500));
    }

    #[test]
    fn test_is_delivery_success_199() {
        assert!(!is_webhook_delivery_success(199));
    }

    // -----------------------------------------------------------------------
    // has_signing_secret: unified gate for X-Webhook-Signature header
    // -----------------------------------------------------------------------

    #[test]
    fn test_has_signing_secret_neither_form() {
        // Migration 081 leaves both NULL. The retry path must NOT advertise
        // a signature header for these rows.
        assert!(!has_signing_secret(&None, None));
    }

    #[test]
    fn test_has_signing_secret_legacy_bcrypt_only() {
        // Pre-v1.1.9 rows that have not been rotated yet have only the
        // legacy bcrypt hash; the gate still considers them configured.
        let bcrypt_hash = Some("$2b$12$abcdefghijklmnop".to_string());
        assert!(has_signing_secret(&bcrypt_hash, None));
    }

    #[test]
    fn test_has_signing_secret_encrypted_only() {
        // New rows from `create_webhook` populate `secret_encrypted` only.
        let ct: &[u8] = b"\x00\x01\x02ciphertext";
        assert!(has_signing_secret(&None, Some(ct)));
    }

    #[test]
    fn test_has_signing_secret_both_forms() {
        // Mid-migration rows can briefly carry both. Still configured.
        let bcrypt_hash = Some("$2b$12$abcdefghijklmnop".to_string());
        let ct: &[u8] = b"ciphertext";
        assert!(has_signing_secret(&bcrypt_hash, Some(ct)));
    }

    #[test]
    fn test_has_signing_secret_empty_strings_treated_as_absent() {
        // Defensive: an empty string in secret_hash (e.g. older rows from
        // the prior migration variant) is not a valid hash and must NOT
        // count as signing-configured.
        let empty_hash = Some(String::new());
        let empty_bytes: &[u8] = b"";
        assert!(!has_signing_secret(&empty_hash, Some(empty_bytes)));
        assert!(!has_signing_secret(&empty_hash, None));
        assert!(!has_signing_secret(&None, Some(empty_bytes)));
    }

    // -----------------------------------------------------------------------
    // Rotation overlap window: pure-function semantics
    // -----------------------------------------------------------------------

    #[test]
    fn test_rotation_overlap_constant_is_24_hours() {
        // The integration contract documented in the PR body and the
        // operator docs says 24 hours. Tying it down here means a future
        // edit cannot silently change the window from under callers.
        assert_eq!(SECRET_ROTATION_OVERLAP, chrono::Duration::hours(24));
    }

    #[test]
    fn test_rotation_guard_allows_when_no_previous() {
        // A row that has never been rotated has NULL previous-expiry.
        let now = chrono::Utc::now();
        assert!(rotation_guard_allows(None, now));
    }

    #[test]
    fn test_rotation_guard_allows_when_previous_already_expired() {
        // The cleanup tick may not have fired yet, but logically the
        // overlap window has closed: rotation is fine.
        let now = chrono::Utc::now();
        let an_hour_ago = now - chrono::Duration::hours(1);
        assert!(rotation_guard_allows(Some(an_hour_ago), now));
    }

    #[test]
    fn test_rotation_guard_blocks_when_previous_still_active() {
        // Mid-overlap: a second rotation must NOT be allowed; the API
        // returns 409 Conflict.
        let now = chrono::Utc::now();
        let in_three_hours = now + chrono::Duration::hours(3);
        assert!(!rotation_guard_allows(Some(in_three_hours), now));
    }

    #[test]
    fn test_rotation_guard_boundary_now_is_blocked() {
        // Strict `<` in the SQL means a row whose previous expiry equals
        // now is still considered active. Mirror that here.
        let now = chrono::Utc::now();
        assert!(!rotation_guard_allows(Some(now), now));
    }

    #[test]
    fn test_rotation_overlap_window_math() {
        // The `previous_expires_at = now + SECRET_ROTATION_OVERLAP` formula
        // used in the rotate handler. Lock the math down so a future
        // refactor cannot accidentally use minutes vs hours.
        let now = chrono::DateTime::parse_from_rfc3339("2026-04-27T12:00:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        let previous_expires_at = now + SECRET_ROTATION_OVERLAP;
        assert_eq!(
            previous_expires_at,
            chrono::DateTime::parse_from_rfc3339("2026-04-28T12:00:00Z")
                .unwrap()
                .with_timezone(&chrono::Utc)
        );
        // Second rotate within the window is blocked.
        assert!(!rotation_guard_allows(Some(previous_expires_at), now));
        // After the window closes, rotate is allowed again.
        let after = previous_expires_at + chrono::Duration::seconds(1);
        assert!(rotation_guard_allows(Some(previous_expires_at), after));
    }

    // -----------------------------------------------------------------------
    // Cleanup tick semantics
    // -----------------------------------------------------------------------

    #[test]
    fn test_cleanup_predicate_matches_only_expired_rows() {
        // The SQL in `cleanup_expired_previous_secrets` uses the predicate
        // `secret_previous_expires_at <= NOW()`. Pure-function expression
        // of that predicate so callers can unit-test their inputs without
        // a database. A row is cleared iff it has a previous expiry AND
        // that expiry is in the past or now.
        fn would_clear(
            expires_at: Option<chrono::DateTime<chrono::Utc>>,
            now: chrono::DateTime<chrono::Utc>,
        ) -> bool {
            matches!(expires_at, Some(t) if t <= now)
        }
        let now = chrono::Utc::now();
        // Row with no previous: never cleared.
        assert!(!would_clear(None, now));
        // Row with future expiry: not cleared.
        assert!(!would_clear(Some(now + chrono::Duration::hours(1)), now));
        // Row at exactly now: cleared (<=).
        assert!(would_clear(Some(now), now));
        // Row in the past: cleared.
        assert!(would_clear(Some(now - chrono::Duration::seconds(1)), now));
    }

    // ---------------- DeliveryHeaderInputs / build_delivery_request_headers ----------------

    const SAMPLE_WEBHOOK_ID: Uuid = Uuid::from_u128(0xA);

    fn sample_inputs<'a>(secrets: &'a [&'a str], body: &'a [u8]) -> DeliveryHeaderInputs<'a> {
        DeliveryHeaderInputs {
            delivery_id: Uuid::nil(),
            webhook_id: SAMPLE_WEBHOOK_ID,
            event: "artifact.uploaded",
            event_version: "2026-04-01",
            retry_attempt: None,
            custom_headers: None,
            secrets,
            v2_keys: &[],
            unix_secs: 1_700_000_000,
            body_bytes: body,
        }
    }

    fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
        headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    #[test]
    fn delivery_headers_include_required_v2_set() {
        let inputs = sample_inputs(&[], b"{}");
        let h = build_delivery_request_headers(&inputs);
        assert_eq!(header(&h, "Content-Type"), Some("application/json"));
        assert_eq!(
            header(&h, "X-ArtifactKeeper-Delivery"),
            Some(Uuid::nil().to_string().as_str())
        );
        assert_eq!(
            header(&h, "X-ArtifactKeeper-Event"),
            Some("artifact.uploaded")
        );
        assert_eq!(
            header(&h, "X-ArtifactKeeper-Event-Version"),
            Some("2026-04-01")
        );
    }

    #[test]
    fn delivery_headers_include_legacy_set() {
        let inputs = sample_inputs(&[], b"{}");
        let h = build_delivery_request_headers(&inputs);
        assert_eq!(header(&h, "X-Webhook-Event"), Some("artifact.uploaded"));
        assert!(header(&h, "X-Webhook-Delivery").is_some());
    }

    #[test]
    fn delivery_headers_omit_retry_attempt_when_none() {
        let inputs = sample_inputs(&[], b"{}");
        let h = build_delivery_request_headers(&inputs);
        assert!(header(&h, "X-ArtifactKeeper-Retry-Attempt").is_none());
        assert!(header(&h, "X-Webhook-Retry-Attempt").is_none());
    }

    #[test]
    fn delivery_headers_emit_retry_attempt_when_some() {
        let mut inputs = sample_inputs(&[], b"{}");
        inputs.retry_attempt = Some(7);
        let h = build_delivery_request_headers(&inputs);
        assert_eq!(header(&h, "X-ArtifactKeeper-Retry-Attempt"), Some("7"));
        assert_eq!(header(&h, "X-Webhook-Retry-Attempt"), Some("7"));
    }

    #[test]
    fn delivery_headers_omit_signature_when_no_secrets() {
        let inputs = sample_inputs(&[], b"{}");
        let h = build_delivery_request_headers(&inputs);
        assert!(header(&h, "X-ArtifactKeeper-Signature").is_none());
        assert!(header(&h, "X-Webhook-Signature").is_none());
    }

    #[test]
    fn delivery_headers_emit_signature_when_secret_present() {
        let secrets = ["whsec_a"];
        let secret_refs: Vec<&str> = secrets.to_vec();
        let inputs = sample_inputs(&secret_refs, b"{}");
        let h = build_delivery_request_headers(&inputs);
        let sig = header(&h, "X-ArtifactKeeper-Signature").unwrap();
        assert!(sig.starts_with("t=1700000000,"));
        assert_eq!(sig.matches("v1=").count(), 1);
        let legacy = header(&h, "X-Webhook-Signature").unwrap();
        assert!(legacy.starts_with("sha256="));
    }

    #[test]
    fn delivery_headers_emit_two_v1_tokens_during_rotation() {
        let secrets = ["whsec_new", "whsec_old"];
        let secret_refs: Vec<&str> = secrets.to_vec();
        let inputs = sample_inputs(&secret_refs, b"{}");
        let h = build_delivery_request_headers(&inputs);
        let sig = header(&h, "X-ArtifactKeeper-Signature").unwrap();
        assert_eq!(sig.matches("v1=").count(), 2);
    }

    #[test]
    fn delivery_headers_pass_through_custom_string_headers() {
        let custom = serde_json::json!({"X-Trace-Id": "abc-123", "X-Drop-Me": 42});
        let mut inputs = sample_inputs(&[], b"{}");
        inputs.custom_headers = Some(&custom);
        let h = build_delivery_request_headers(&inputs);
        assert_eq!(header(&h, "X-Trace-Id"), Some("abc-123"));
        // Non-string custom-header values are silently dropped (matches prior behavior).
        assert_eq!(header(&h, "X-Drop-Me"), None);
    }

    #[test]
    fn delivery_headers_signed_body_matches_signature() {
        let secret = "whsec_test";
        let body = b"hello world";
        let unix_secs = 1_700_000_000;
        let secret_refs = [secret];
        let mut inputs = sample_inputs(&secret_refs, body);
        inputs.unix_secs = unix_secs;
        let h = build_delivery_request_headers(&inputs);
        // The legacy header is HMAC over body alone (no timestamp prefix),
        // so a receiver holding only this header can verify it (#5234).
        // Literal computed out-of-band:
        // printf '%s' 'hello world' | openssl dgst -sha256 -hmac whsec_test
        let legacy = header(&h, "X-Webhook-Signature").unwrap();
        assert_eq!(
            legacy,
            "sha256=a3ea78f3992b9c14cb5f03dfc734e3ac8846b716e277bb2b1826079fdceec34a"
        );
        // The v1= token is still over "<t>.<body>", so it differs from the
        // legacy value.
        let v2 = header(&h, "X-ArtifactKeeper-Signature").unwrap();
        let v1 = crate::services::webhook_signing::compute_v1_signature(secret, unix_secs, body);
        assert_eq!(v2, format!("t={unix_secs},v1={v1}"));
        assert!(!v2.contains(&legacy[7..]));
    }

    #[test]
    fn delivery_headers_skip_non_object_custom_headers() {
        // headers = JSON array (not an object): the `as_object()` branch
        // returns None and the loop is skipped without panicking.
        let custom = serde_json::json!(["X-Stray", "ignored"]);
        let mut inputs = sample_inputs(&[], b"{}");
        inputs.custom_headers = Some(&custom);
        let h = build_delivery_request_headers(&inputs);
        assert!(header(&h, "X-Stray").is_none());
        // Required v2 headers are still emitted.
        assert!(header(&h, "X-ArtifactKeeper-Delivery").is_some());
    }

    #[test]
    fn delivery_headers_signature_omitted_when_secrets_slice_empty() {
        // Sanity duplicate of delivery_headers_omit_signature_when_no_secrets
        // that explicitly exercises the "no secrets and custom headers
        // present" combination — covers the join branch where the
        // signature push is gated but custom-header push is not.
        let custom = serde_json::json!({"X-Trace": "abc"});
        let mut inputs = sample_inputs(&[], b"{}");
        inputs.custom_headers = Some(&custom);
        let h = build_delivery_request_headers(&inputs);
        assert_eq!(header(&h, "X-Trace"), Some("abc"));
        assert!(header(&h, "X-ArtifactKeeper-Signature").is_none());
        assert!(header(&h, "X-Webhook-Signature").is_none());
    }

    /// #921 regression pin: the complete header set a `signing_mode = hmac`
    /// webhook sends, byte for byte, as it was before asymmetric signing
    /// existed. The expected values are literals (HMAC-SHA256 computed
    /// out-of-band: `v1=` over `"1700000000.<body>"`, the legacy
    /// `X-Webhook-Signature` over `<body>` alone since #5234), not
    /// re-derived through the code under test, so any drift in names,
    /// order, or token layout fails.
    #[test]
    fn delivery_headers_hmac_mode_are_byte_identical_to_pre_v2_wire() {
        let secret_refs = ["whsec_current", "whsec_previous"];
        let custom = serde_json::json!({"X-Trace": "abc"});
        let mut inputs = sample_inputs(&secret_refs, br#"{"event":"artifact.uploaded"}"#);
        inputs.retry_attempt = Some(3);
        inputs.custom_headers = Some(&custom);
        let h = build_delivery_request_headers(&inputs);
        let cur = "e63b1d3ddaa5c2696fc1f76f142509e122f6baa6c55fd010482b060a858f7017";
        let prev = "725598b0de63a47dc2a201da3fa6ac232f9d56ffa4ee9f9fb86ad5a1df0d6926";
        let legacy = "4586d3971c966d41554b224a7fe762e2638266efe34320caebe19967f969c776";
        let nil = "00000000-0000-0000-0000-000000000000";
        let expected: Vec<(String, String)> = [
            ("Content-Type", "application/json".to_string()),
            ("X-ArtifactKeeper-Delivery", nil.to_string()),
            ("X-ArtifactKeeper-Event", "artifact.uploaded".to_string()),
            ("X-ArtifactKeeper-Event-Version", "2026-04-01".to_string()),
            ("X-ArtifactKeeper-Retry-Attempt", "3".to_string()),
            ("X-Webhook-Event", "artifact.uploaded".to_string()),
            ("X-Webhook-Delivery", nil.to_string()),
            ("X-Webhook-Retry-Attempt", "3".to_string()),
            ("X-Trace", "abc".to_string()),
            (
                "X-ArtifactKeeper-Signature",
                format!("t=1700000000,v1={cur},v1={prev}"),
            ),
            ("X-Webhook-Signature", format!("sha256={legacy}")),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect();
        assert_eq!(h, expected);
    }

    // ---------------- signing_mode / v2= tokens (#921) ----------------

    fn v2_test_key() -> InstanceSigningKey {
        InstanceSigningKey::from_seed(&[5u8; 32])
    }

    fn two_secrets() -> Vec<String> {
        vec!["whsec_current".to_string(), "whsec_previous".to_string()]
    }

    #[test]
    fn select_signing_material_per_mode() {
        let hmac = select_signing_material(SigningMode::Hmac, two_secrets(), Some(v2_test_key()));
        assert_eq!(hmac.secrets, two_secrets());
        assert!(hmac.v2_keys.is_empty());

        let asym =
            select_signing_material(SigningMode::Asymmetric, two_secrets(), Some(v2_test_key()));
        assert!(asym.secrets.is_empty());
        assert_eq!(asym.v2_keys.len(), 1);

        let both = select_signing_material(SigningMode::Both, two_secrets(), Some(v2_test_key()));
        assert_eq!(both.secret_refs(), vec!["whsec_current", "whsec_previous"]);
        assert_eq!(both.v2_keys[0].kid(), v2_test_key().kid());

        // Key unavailable: asymmetric degrades to unsigned, never to HMAC.
        let none = select_signing_material(SigningMode::Asymmetric, two_secrets(), None);
        assert!(none.secrets.is_empty() && none.v2_keys.is_empty());
    }

    #[test]
    fn hmac_mode_material_renders_the_pinned_header_set() {
        // Even with an instance key loaded, an hmac webhook's material
        // renders exactly what the pre-#921 pin above expects.
        let signing =
            select_signing_material(SigningMode::Hmac, two_secrets(), Some(v2_test_key()));
        let refs = signing.secret_refs();
        let body = br#"{"event":"artifact.uploaded"}"#;
        let mut with_mode = sample_inputs(&refs, body);
        with_mode.v2_keys = &signing.v2_keys;
        let without_v2 = sample_inputs(&refs, body);
        assert_eq!(
            build_delivery_request_headers(&with_mode),
            build_delivery_request_headers(&without_v2)
        );
        let sig_header = build_delivery_request_headers(&with_mode)
            .into_iter()
            .find(|(k, _)| k == "X-ArtifactKeeper-Signature")
            .unwrap()
            .1;
        assert!(!sig_header.contains("v2="));
        assert!(header(
            &build_delivery_request_headers(&with_mode),
            "X-ArtifactKeeper-Webhook-Id"
        )
        .is_none());
    }

    #[test]
    fn delivery_headers_both_mode_adds_v2_and_keeps_legacy() {
        let signing =
            select_signing_material(SigningMode::Both, two_secrets(), Some(v2_test_key()));
        let refs = signing.secret_refs();
        let body = b"{}";
        let mut inputs = sample_inputs(&refs, body);
        inputs.v2_keys = &signing.v2_keys;
        let h = build_delivery_request_headers(&inputs);
        let sig = header(&h, "X-ArtifactKeeper-Signature").unwrap();
        let hmac_only = crate::services::webhook_signing::render_header(1_700_000_000, body, &refs);
        assert!(sig.starts_with(&format!("{hmac_only},v2=")));
        assert!(header(&h, "X-Webhook-Signature").is_some());
    }

    #[test]
    fn delivery_headers_asymmetric_mode_has_only_a_verifiable_v2() {
        let signing =
            select_signing_material(SigningMode::Asymmetric, two_secrets(), Some(v2_test_key()));
        let refs = signing.secret_refs();
        let body = br#"{"event":"artifact.deleted"}"#;
        let mut inputs = sample_inputs(&refs, body);
        inputs.v2_keys = &signing.v2_keys;
        let h = build_delivery_request_headers(&inputs);
        assert!(header(&h, "X-Webhook-Signature").is_none());
        let sig = header(&h, "X-ArtifactKeeper-Signature").unwrap();
        assert!(!sig.contains("v1="));
        let (ts, tokens) = crate::services::webhook_signing::parse_v2_tokens(sig).unwrap();
        let jwk = v2_test_key().to_jwk();
        assert_eq!(tokens.len(), 1);
        assert_eq!(tokens[0].0, jwk.kid);
        // The signed destination is announced and is this webhook.
        let announced: Uuid = header(&h, "X-ArtifactKeeper-Webhook-Id")
            .unwrap()
            .parse()
            .unwrap();
        assert_eq!(announced, SAMPLE_WEBHOOK_ID);
        assert!(jwk.verify_v2(ts, announced, body, &tokens[0].1));
        // Replayed to another webhook's receiver, it does not verify.
        assert!(!jwk.verify_v2(ts, Uuid::from_u128(0xB), body, &tokens[0].1));
    }

    #[test]
    fn signing_key_error_maps_to_actionable_status() {
        let missing = signing_key_error_to_app(SigningKeyError::EncryptionKeyUnavailable(
            crate::services::webhook_secret_crypto::WebhookSecretError::KeyMissing,
        ));
        match missing {
            AppError::Validation(msg) => {
                assert!(msg.contains("AK_WEBHOOK_SECRET_KEY"));
                assert!(msg.contains("hmac"));
            }
            other => panic!("expected Validation, got {other:?}"),
        }
        match signing_key_error_to_app(SigningKeyError::Undecryptable(
            crate::services::webhook_secret_crypto::WebhookSecretError::NotUtf8,
        )) {
            AppError::Validation(msg) => {
                assert!(msg.contains("cannot be decrypted"));
                assert!(msg.contains("UPDATE webhook_signing_keys SET retired_at"));
            }
            other => panic!("expected Validation, got {other:?}"),
        }
        assert!(matches!(
            signing_key_error_to_app(SigningKeyError::Malformed),
            AppError::Internal(_)
        ));
        match signing_key_error_to_app(SigningKeyError::VanishedAfterInsert) {
            AppError::Internal(msg) => assert!(msg.contains("vanished")),
            other => panic!("expected Internal, got {other:?}"),
        }
        assert!(matches!(
            signing_key_error_to_app(SigningKeyError::Database(sqlx::Error::RowNotFound)),
            AppError::Database(_)
        ));
    }

    // ---------------- validate_event_version ----------------

    #[test]
    fn validate_event_version_accepts_known() {
        assert!(validate_event_version("2026-04-01").is_ok());
    }

    #[test]
    fn validate_webhook_events_accepts_every_emitted_name() {
        let all = WebhookEvent::accepted_names();
        assert_eq!(all.len(), WebhookEvent::ALL.len());
        assert!(validate_webhook_events(&all).is_ok());
        assert!(validate_webhook_events(&["age_gate_reopened".to_string()]).is_ok());
    }

    /// #4419: the subscribable set is EXACTLY the set the producer can
    /// deliver, in both directions: every accepted name is emitted by some
    /// bus event (no dead subscriptions), and every emitted name is
    /// accepted (no event a new `BUS_TO_WEBHOOK_EVENT` entry makes
    /// impossible to subscribe to).
    #[test]
    fn webhook_event_set_matches_the_producer_table() {
        use crate::services::webhook_producer::{map_event_type, BUS_TO_WEBHOOK_EVENT};
        use std::collections::BTreeSet;
        let accepted: BTreeSet<String> = WebhookEvent::accepted_names().into_iter().collect();
        let emitted: BTreeSet<String> = BUS_TO_WEBHOOK_EVENT
            .iter()
            .map(|(bus, webhook)| {
                assert_eq!(map_event_type(bus), Some(*webhook), "{bus}");
                webhook.to_string()
            })
            .collect();
        assert_eq!(accepted, emitted);
    }

    /// The `CreateWebhookRequest.events` schema doc is static text (utoipa
    /// reads literal doc comments), so pin it to `WebhookEvent::ALL`: it
    /// must name every accepted event.
    #[test]
    fn create_webhook_events_schema_doc_lists_every_accepted_name() {
        let spec = serde_json::to_value(WebhooksApiDoc::openapi()).unwrap();
        let doc = spec["components"]["schemas"]["CreateWebhookRequest"]["properties"]["events"]
            ["description"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        for name in WebhookEvent::accepted_names() {
            assert!(
                doc.contains(&format!("`{name}`")),
                "{name} missing from: {doc}"
            );
        }
    }

    #[test]
    fn validate_webhook_events_rejects_empty_and_unknown_names() {
        match validate_webhook_events(&[]) {
            Err(AppError::Validation(m)) => assert!(m.contains("At least one event")),
            other => panic!("expected Validation, got {other:?}"),
        }
        let events = vec![
            "artifact_uploaded".to_string(),
            "artifact.uploaded".to_string(),
            "ARTIFACT_DELETED".to_string(),
        ];
        match validate_webhook_events(&events) {
            Err(AppError::Validation(m)) => {
                assert!(m.contains("artifact.uploaded, ARTIFACT_DELETED"), "{m}");
                assert!(m.contains("accepted events: artifact_uploaded"), "{m}");
                assert!(m.contains("age_gate_reopened"), "{m}");
            }
            other => panic!("expected Validation, got {other:?}"),
        }
    }

    #[test]
    fn validate_event_version_rejects_unknown() {
        let err = validate_event_version("9999-99-99").unwrap_err();
        match err {
            AppError::Validation(msg) => {
                assert!(msg.contains("9999-99-99"));
                assert!(msg.contains("supported"));
            }
            other => panic!("expected Validation, got {:?}", other),
        }
    }

    #[test]
    fn supported_event_versions_includes_inaugural() {
        assert!(SUPPORTED_EVENT_VERSIONS.contains(&"2026-04-01"));
    }

    // ---------------- decide_active_secrets ----------------

    use std::sync::Mutex as StdMutex;

    /// Serializes env mutation across tests (process-global env vars).
    static SECRET_ENV_LOCK: StdMutex<()> = StdMutex::new(());

    fn set_test_secret_key() {
        // 32 bytes of zeros, base64-encoded — same shape webhook_secret_crypto's tests use.
        use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
        let key = B64.encode([0u8; 32]);
        // SAFETY: SECRET_ENV_LOCK serializes env access for tests in this module.
        unsafe {
            std::env::set_var(crate::services::webhook_secret_crypto::ENV_KEY, key);
        }
    }

    /// Set the all-zero test `AK_WEBHOOK_SECRET_KEY` and report whether the
    /// instance webhook signing key is usable with it. The key is a
    /// persistent singleton row no test cleans up; on a developer database
    /// that has run a real server (random `AK_WEBHOOK_SECRET_KEY`) the active
    /// row cannot be decrypted with the test key, and the asymmetric DB
    /// tests skip with this message instead of failing. CI's fresh database
    /// always takes the usable path.
    ///
    /// `SECRET_ENV_LOCK` is deliberately not taken: it is a std Mutex and
    /// would be held across `.await`; every writer sets the same value and
    /// nextest runs each test in its own process.
    async fn instance_key_usable_with_test_key(pool: &sqlx::PgPool) -> bool {
        set_test_secret_key();
        match crate::services::webhook_signing_keys::ensure_instance_key(pool).await {
            Ok(_) => true,
            Err(SigningKeyError::Undecryptable(e)) => {
                eprintln!(
                    "SKIP: an active webhook_signing_keys row exists that the test \
                     AK_WEBHOOK_SECRET_KEY cannot decrypt ({e}); this database ran a \
                     server with a different key. Retire it with `UPDATE \
                     webhook_signing_keys SET retired_at = NOW() WHERE retired_at IS NULL` \
                     to run this test."
                );
                false
            }
            Err(e) => panic!("instance webhook signing key: {e}"),
        }
    }

    fn encrypt_test_secret(plaintext: &str) -> Vec<u8> {
        crate::services::webhook_secret_crypto::encrypt_secret(plaintext)
            .expect("test crypto roundtrip")
    }

    #[test]
    fn decide_active_secrets_returns_only_current_when_no_previous() {
        let _g = SECRET_ENV_LOCK.lock().unwrap();
        set_test_secret_key();
        let cur = encrypt_test_secret("whsec_alpha");
        let now = chrono::Utc::now();
        let (out, fails) = decide_active_secrets(Some(&cur), None, None, now);
        assert_eq!(out, vec!["whsec_alpha".to_string()]);
        assert_eq!(fails, 0);
    }

    #[test]
    fn decide_active_secrets_returns_both_during_overlap() {
        let _g = SECRET_ENV_LOCK.lock().unwrap();
        set_test_secret_key();
        let cur = encrypt_test_secret("whsec_new");
        let prev = encrypt_test_secret("whsec_old");
        let now = chrono::Utc::now();
        let exp = now + chrono::Duration::hours(12);
        let (out, fails) = decide_active_secrets(Some(&cur), Some(&prev), Some(exp), now);
        assert_eq!(out, vec!["whsec_new".to_string(), "whsec_old".to_string()]);
        assert_eq!(fails, 0);
    }

    #[test]
    fn decide_active_secrets_skips_previous_after_expiry() {
        let _g = SECRET_ENV_LOCK.lock().unwrap();
        set_test_secret_key();
        let cur = encrypt_test_secret("whsec_new");
        let prev = encrypt_test_secret("whsec_old");
        let now = chrono::Utc::now();
        let exp = now - chrono::Duration::hours(1); // already expired
        let (out, fails) = decide_active_secrets(Some(&cur), Some(&prev), Some(exp), now);
        assert_eq!(out, vec!["whsec_new".to_string()]);
        assert_eq!(fails, 0);
    }

    #[test]
    fn decide_active_secrets_returns_empty_when_neither_present() {
        let _g = SECRET_ENV_LOCK.lock().unwrap();
        set_test_secret_key();
        let now = chrono::Utc::now();
        let (out, fails) = decide_active_secrets(None, None, None, now);
        assert!(out.is_empty());
        assert_eq!(fails, 0);
    }

    #[test]
    fn decide_active_secrets_treats_empty_bytes_as_absent() {
        let _g = SECRET_ENV_LOCK.lock().unwrap();
        set_test_secret_key();
        let empty: Vec<u8> = Vec::new();
        let now = chrono::Utc::now();
        let (out, fails) = decide_active_secrets(Some(&empty), Some(&empty), Some(now), now);
        assert!(out.is_empty());
        assert_eq!(fails, 0);
    }

    #[test]
    fn decide_active_secrets_counts_failed_decrypt() {
        let _g = SECRET_ENV_LOCK.lock().unwrap();
        set_test_secret_key();
        // Garbage bytes that won't decrypt under the test key.
        let garbage = vec![0xDE, 0xAD, 0xBE, 0xEF];
        let now = chrono::Utc::now();
        let (out, fails) = decide_active_secrets(Some(&garbage), None, None, now);
        assert!(out.is_empty());
        assert_eq!(fails, 1);
    }

    #[test]
    fn decide_active_secrets_skips_previous_when_expiry_missing() {
        let _g = SECRET_ENV_LOCK.lock().unwrap();
        set_test_secret_key();
        let cur = encrypt_test_secret("whsec_new");
        let prev = encrypt_test_secret("whsec_old");
        let now = chrono::Utc::now();
        // Previous bytes present but expiry None means rotation row is malformed; treat as expired.
        let (out, fails) = decide_active_secrets(Some(&cur), Some(&prev), None, now);
        assert_eq!(out, vec!["whsec_new".to_string()]);
        assert_eq!(fails, 0);
    }

    // ---------------- prepare_secret_for_storage (B4) ----------------
    //
    // Regression coverage for the webhook-create HTTP 500 (release-gate
    // run 26613046674). A normal create (no secret, no AK_WEBHOOK_SECRET_KEY)
    // must succeed and store nothing rather than 500ing on a missing key.

    #[test]
    fn prepare_secret_no_secret_no_key_stores_nothing_and_succeeds() {
        // The release-gate cluster path: no caller secret, no key configured.
        // Must NOT attempt encryption and must NOT error.
        let prepared = prepare_secret_for_storage(None, false, || {
            panic!("must not generate a secret when no key is configured")
        })
        .expect("create without secret must succeed when no key is configured");
        assert!(prepared.raw_secret.is_none());
        assert!(prepared.encrypted.is_none());
        assert!(prepared.digest.is_none());
    }

    #[test]
    fn prepare_secret_empty_string_secret_treated_as_no_secret() {
        // An explicit but empty/whitespace secret is equivalent to "none".
        let prepared =
            prepare_secret_for_storage(Some("   "), false, || panic!("must not generate a secret"))
                .expect("blank secret with no key must succeed unsigned");
        assert!(prepared.raw_secret.is_none());
        assert!(prepared.encrypted.is_none());
    }

    #[test]
    fn prepare_secret_no_secret_with_key_generates_and_encrypts() {
        // When a key IS configured, the pre-fix sign-by-default behavior is
        // preserved: a secret is generated, encrypted, and returned once.
        let _g = SECRET_ENV_LOCK.lock().unwrap();
        set_test_secret_key();
        let prepared = prepare_secret_for_storage(None, true, || "whsec_generated".to_string())
            .expect("generate + encrypt must succeed when key is configured");
        assert_eq!(prepared.raw_secret.as_deref(), Some("whsec_generated"));
        assert!(prepared.encrypted.as_ref().is_some_and(|b| !b.is_empty()));
        assert!(prepared.digest.is_some());
    }

    #[test]
    fn prepare_secret_supplied_secret_with_key_encrypts_caller_value() {
        let _g = SECRET_ENV_LOCK.lock().unwrap();
        set_test_secret_key();
        let prepared = prepare_secret_for_storage(Some("whsec_caller_supplied"), true, || {
            panic!("must not generate when caller supplies a secret")
        })
        .expect("supplied secret + key must succeed");
        assert_eq!(
            prepared.raw_secret.as_deref(),
            Some("whsec_caller_supplied")
        );
        let ct = prepared.encrypted.expect("ciphertext present");
        let pt = crate::services::webhook_secret_crypto::decrypt_secret(&ct)
            .expect("ciphertext must decrypt under the configured key");
        assert_eq!(pt, "whsec_caller_supplied");
    }

    #[test]
    fn prepare_secret_supplied_secret_without_key_is_clear_non_500_error() {
        // The one case that must error: caller wants signing but the
        // deployment cannot encrypt at rest. Must be a clear client-side
        // Validation error, not a bare AppError::Internal (500) nor a
        // retryable AppError::ServiceUnavailable (503) that drives CI retry
        // loops. The message must name the missing env var.
        let err = prepare_secret_for_storage(Some("whsec_caller_supplied"), false, || {
            panic!("must not generate")
        })
        .expect_err("supplied secret with no key must error");
        match err {
            AppError::Validation(msg) => {
                assert!(
                    msg.contains("AK_WEBHOOK_SECRET_KEY"),
                    "error should name the missing key var, got: {msg}"
                );
            }
            other => panic!("expected Validation, got {other:?}"),
        }
    }

    #[test]
    fn prepare_secret_supplied_secret_without_key_maps_to_client_error_not_5xx() {
        use axum::response::IntoResponse;
        let err = prepare_secret_for_storage(Some("whsec_x"), false, || unreachable!())
            .expect_err("must error");
        // Drive the error through the real IntoResponse path the handler uses
        // so we assert the wire status, not an internal detail. The whole
        // point: a permanent client-side condition must be a 4xx, never a 5xx
        // (500 looks like a server fault; 503 looks retryable).
        let response = err.into_response();
        let status = response.status();
        assert!(
            status.is_client_error(),
            "supplied-secret-no-key must map to a 4xx client error, got {status}"
        );
        assert!(
            !status.is_server_error(),
            "supplied-secret-no-key must not be a 5xx, got {status}"
        );
    }

    // -----------------------------------------------------------------------
    // DB-backed object-level authorization (companion coverage for the BOLA
    // fix in PR #1942).
    //
    // These exercise the *async* authorization seam end-to-end against a real
    // Postgres so the new authz lines in each per-webhook handler are counted
    // under `cargo llvm-cov --lib`. The pure decision (`webhook_access_allowed`)
    // is unit-tested above; here we drive get/delete/enable/disable/test/
    // deliveries/redeliver/rotate plus list scoping and create-stamps-owner.
    //
    // Each test runtime-skips (returns early) when `DATABASE_URL` is unset, so
    // they no-op locally without Postgres but RUN in CI (which seeds the DB).
    // -----------------------------------------------------------------------
    mod object_level_authz_tests {
        use super::super::*;
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::api::middleware::auth::AuthExtension;
        use sqlx::PgPool;
        use uuid::Uuid;

        /// Build an `AuthExtension` for a JWT-style (non-token) caller.
        fn auth_for(user_id: Uuid, is_admin: bool) -> AuthExtension {
            AuthExtension {
                user_id,
                username: format!("u-{}", &user_id.to_string()[..8]),
                email: format!("{}@test.local", &user_id.to_string()[..8]),
                is_admin,
                is_api_token: false,
                is_service_account: false,
                scopes: None,
                allowed_repo_ids: crate::models::access_scope::AccessScope::Admin,
                iat_ms: None,
            }
        }

        async fn create_user(pool: &PgPool, is_admin: bool) -> Uuid {
            let id = Uuid::new_v4();
            let username = format!("wh1942-{}", &id.to_string()[..8]);
            sqlx::query(
                "INSERT INTO users (id, username, email, password_hash, auth_provider, is_admin, is_active) \
                 VALUES ($1, $2, $3, 'x', 'local', $4, true)",
            )
            .bind(id)
            .bind(&username)
            .bind(format!("{}@test.local", username))
            .bind(is_admin)
            .execute(pool)
            .await
            .expect("insert user");
            id
        }

        async fn create_repo(pool: &PgPool) -> Uuid {
            let id = Uuid::new_v4();
            let key = format!("wh1942-repo-{}", &id.to_string()[..8]);
            sqlx::query(
                "INSERT INTO repositories (id, key, name, storage_path, repo_type, format, is_public) \
                 VALUES ($1, $2, $2, '/tmp/wh1942', 'local', 'docker'::repository_format, false)",
            )
            .bind(id)
            .bind(&key)
            .execute(pool)
            .await
            .expect("insert repo");
            id
        }

        /// Grant `user` access to `repo` via a per-repo role assignment (the
        /// same boundary `user_can_access_repo` consults).
        async fn grant_repo_access(pool: &PgPool, user: Uuid, repo: Uuid) {
            let role_id: Uuid = sqlx::query_scalar("SELECT id FROM roles WHERE name = 'developer'")
                .fetch_one(pool)
                .await
                .expect("developer role must exist");
            sqlx::query(
                "INSERT INTO role_assignments (user_id, role_id, repository_id) \
                 VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
            )
            .bind(user)
            .bind(role_id)
            .bind(repo)
            .execute(pool)
            .await
            .expect("grant repo access");
        }

        /// Insert a webhook row directly. `created_by`/`repository_id` are the
        /// two ownership anchors the authz decision keys off; both may be NULL.
        async fn insert_webhook(
            pool: &PgPool,
            created_by: Option<Uuid>,
            repository_id: Option<Uuid>,
        ) -> Uuid {
            let id = Uuid::new_v4();
            sqlx::query(
                "INSERT INTO webhooks (id, name, url, events, is_enabled, repository_id, \
                                       payload_template, event_schema_version, created_by) \
                 VALUES ($1, $2, 'http://198.51.100.7/hook', ARRAY['artifact.created'], true, $3, \
                         'default', '2026-04-01', $4)",
            )
            .bind(id)
            .bind(format!("wh-{}", &id.to_string()[..8]))
            .bind(repository_id)
            .bind(created_by)
            .execute(pool)
            .await
            .expect("insert webhook");
            id
        }

        async fn webhook_exists(pool: &PgPool, id: Uuid) -> bool {
            sqlx::query_scalar::<_, bool>("SELECT EXISTS(SELECT 1 FROM webhooks WHERE id = $1)")
                .bind(id)
                .fetch_one(pool)
                .await
                .unwrap()
        }

        async fn is_enabled(pool: &PgPool, id: Uuid) -> bool {
            sqlx::query_scalar::<_, bool>("SELECT is_enabled FROM webhooks WHERE id = $1")
                .bind(id)
                .fetch_one(pool)
                .await
                .unwrap()
        }

        fn is_not_found<T: std::fmt::Debug>(r: &Result<T>) -> bool {
            matches!(r, Err(AppError::NotFound(_)))
        }

        /// A 403 Forbidden — the deny a management verb emits for a non-admin
        /// caller after the GHSA-qcmj hardening.
        fn is_forbidden<T: std::fmt::Debug>(r: &Result<T>) -> bool {
            matches!(r, Err(AppError::Authorization(_)))
        }

        async fn cleanup(pool: &PgPool, repos: &[Uuid], users: &[Uuid]) {
            for u in users {
                sqlx::query("DELETE FROM role_assignments WHERE user_id = $1")
                    .bind(u)
                    .execute(pool)
                    .await
                    .ok();
            }
            sqlx::query(
                "DELETE FROM webhooks WHERE created_by = ANY($1) OR repository_id = ANY($2)",
            )
            .bind(users)
            .bind(repos)
            .execute(pool)
            .await
            .ok();
            for r in repos {
                sqlx::query("DELETE FROM webhooks WHERE repository_id = $1")
                    .bind(r)
                    .execute(pool)
                    .await
                    .ok();
                sqlx::query("DELETE FROM repositories WHERE id = $1")
                    .bind(r)
                    .execute(pool)
                    .await
                    .ok();
            }
            for u in users {
                sqlx::query("DELETE FROM users WHERE id = $1")
                    .bind(u)
                    .execute(pool)
                    .await
                    .ok();
            }
        }

        // ===================================================================
        // get_webhook — read path across all four authz outcomes
        // ===================================================================

        #[tokio::test]
        async fn get_webhook_authz_matrix() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let owner = create_user(&pool, false).await;
            let stranger = create_user(&pool, false).await;
            let admin = create_user(&pool, true).await;
            let repo = create_repo(&pool).await;
            let state = tdh::build_state(pool.clone(), "/tmp");

            // A global (repository-less) webhook owned by `owner`.
            let global_wh = insert_webhook(&pool, Some(owner), None).await;
            // A repo-attached webhook owned by `owner`; `stranger` gets repo access.
            let repo_wh = insert_webhook(&pool, Some(owner), Some(repo)).await;
            grant_repo_access(&pool, stranger, repo).await;
            // A legacy row: no creator, no repo (admin-only).
            let legacy_wh = insert_webhook(&pool, None, None).await;

            // Owner reads their own global webhook.
            assert!(
                get_webhook(
                    axum::extract::State(state.clone()),
                    axum::Extension(auth_for(owner, false)),
                    axum::extract::Path(global_wh),
                )
                .await
                .is_ok(),
                "owner must read own global webhook"
            );

            // Stranger (non-admin, non-owner) is denied on the GLOBAL webhook -> 404.
            // This is the exact cross-user/cross-tenant BOLA the fix closes.
            let r = get_webhook(
                axum::extract::State(state.clone()),
                axum::Extension(auth_for(stranger, false)),
                axum::extract::Path(global_wh),
            )
            .await;
            assert!(
                is_not_found(&r),
                "stranger must get 404 on global webhook, got {r:?}"
            );

            // Admin reads any webhook, including the legacy NULL-owner row...
            assert!(get_webhook(
                axum::extract::State(state.clone()),
                axum::Extension(auth_for(admin, true)),
                axum::extract::Path(global_wh),
            )
            .await
            .is_ok());
            assert!(get_webhook(
                axum::extract::State(state.clone()),
                axum::Extension(auth_for(admin, true)),
                axum::extract::Path(legacy_wh),
            )
            .await
            .is_ok());

            // ...but a non-admin is denied the legacy NULL-owner row.
            assert!(is_not_found(
                &get_webhook(
                    axum::extract::State(state.clone()),
                    axum::Extension(auth_for(stranger, false)),
                    axum::extract::Path(legacy_wh),
                )
                .await
            ));

            // Repo member can read the repo-attached webhook (not its owner)...
            assert!(
                get_webhook(
                    axum::extract::State(state.clone()),
                    axum::Extension(auth_for(stranger, false)),
                    axum::extract::Path(repo_wh),
                )
                .await
                .is_ok(),
                "repo member must read repo-attached webhook"
            );
            // ...but a non-member, non-owner cannot.
            let outsider = create_user(&pool, false).await;
            assert!(is_not_found(
                &get_webhook(
                    axum::extract::State(state.clone()),
                    axum::Extension(auth_for(outsider, false)),
                    axum::extract::Path(repo_wh),
                )
                .await
            ));

            cleanup(&pool, &[repo], &[owner, stranger, admin, outsider]).await;
        }

        // ===================================================================
        // #3901: get_webhook / list_deliveries require a READ-carrying
        // grant, exactly as list_webhooks does. The pre-fix gate was the
        // action-blind `RepoAccess::TenantOnly`, which served the webhook
        // (URL, headers, secret metadata) to a `{write}`-only grantee the
        // listing refused.
        // ===================================================================

        #[tokio::test]
        async fn get_webhook_by_id_requires_read_carrying_grant() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let owner = create_user(&pool, false).await;
            let writer = create_user(&pool, false).await;
            let reader = create_user(&pool, false).await;
            let publisher = create_user(&pool, false).await;
            let repo = create_repo(&pool).await;
            let state = tdh::build_state(pool.clone(), "/tmp");
            let wh = insert_webhook(&pool, Some(owner), Some(repo)).await;

            // Fine-grained grants: {write} and {read} on the repository.
            tdh::grant_permission(&pool, "user", writer, "repository", repo, &["write"]).await;
            tdh::grant_permission(&pool, "user", reader, "repository", repo, &["read"]).await;

            // A custom publish-only role (no `read` capability) for the
            // role-assignment arm: the tenant gate admitted it, READ must not.
            let role_name = format!("wh3901-pub-{}", &Uuid::new_v4().to_string()[..8]);
            let role_id: Uuid = sqlx::query_scalar(
                "INSERT INTO roles (name, description, permissions, is_system) \
                 VALUES ($1, 'publish-only test role', ARRAY['write']::TEXT[], false) RETURNING id",
            )
            .bind(&role_name)
            .fetch_one(&pool)
            .await
            .expect("insert publish-only role");
            sqlx::query(
                "INSERT INTO role_assignments (user_id, role_id, repository_id) \
                 VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
            )
            .bind(publisher)
            .bind(role_id)
            .bind(repo)
            .execute(&pool)
            .await
            .expect("assign publish-only role");

            let deliveries_query = || ListDeliveriesQuery {
                status: None,
                page: None,
                per_page: None,
            };

            // The {write}-only grantee: 404 by id and on deliveries, matching
            // the listing (pre-fix: 200 by id -- the bug).
            for caller in [writer, publisher] {
                assert!(
                    is_not_found(
                        &get_webhook(
                            axum::extract::State(state.clone()),
                            axum::Extension(auth_for(caller, false)),
                            axum::extract::Path(wh),
                        )
                        .await
                    ),
                    "#3901: a non-read grantee must get 404 on get_webhook"
                );
                assert!(
                    is_not_found(
                        &list_deliveries(
                            axum::extract::State(state.clone()),
                            axum::Extension(auth_for(caller, false)),
                            axum::extract::Path(wh),
                            axum::extract::Query(deliveries_query()),
                        )
                        .await
                    ),
                    "#3901: a non-read grantee must get 404 on list_deliveries"
                );
            }

            // Listing parity (#4265 follow-up): the same two callers must not
            // see the webhook in the LIST either -- the role arm used to be
            // action-blind, so the publish-only role saw it listed and then
            // 404'd by id.
            let list_query = || ListWebhooksQuery {
                repository_id: None,
                enabled: None,
                page: None,
                per_page: Some(100),
            };
            for caller in [writer, publisher] {
                let listed = list_webhooks(
                    axum::extract::State(state.clone()),
                    axum::Extension(auth_for(caller, false)),
                    axum::extract::Query(list_query()),
                )
                .await
                .expect("listing succeeds");
                assert!(
                    !listed.0.items.iter().any(|w| w.id == wh),
                    "a non-read grantee must not see the webhook in the listing either"
                );
            }
            let reader_list = list_webhooks(
                axum::extract::State(state.clone()),
                axum::Extension(auth_for(reader, false)),
                axum::extract::Query(list_query()),
            )
            .await
            .expect("listing succeeds");
            assert!(
                reader_list.0.items.iter().any(|w| w.id == wh),
                "the read grantee must see the webhook in the listing"
            );

            // Token action-scope gate (#4265 follow-up): a publish-only token
            // held by the READ grantee is refused -- scope confines the
            // credential even though the user could read with a session.
            let publish_token = AuthExtension {
                is_api_token: true,
                scopes: Some(vec!["write:artifacts".to_string()]),
                ..auth_for(reader, false)
            };
            assert!(
                matches!(
                    get_webhook(
                        axum::extract::State(state.clone()),
                        axum::Extension(publish_token.clone()),
                        axum::extract::Path(wh),
                    )
                    .await,
                    Err(AppError::Authorization(_))
                ),
                "a write:artifacts token must not read a webhook by id"
            );
            assert!(
                matches!(
                    list_deliveries(
                        axum::extract::State(state.clone()),
                        axum::Extension(publish_token.clone()),
                        axum::extract::Path(wh),
                        axum::extract::Query(deliveries_query()),
                    )
                    .await,
                    Err(AppError::Authorization(_))
                ),
                "a write:artifacts token must not read deliveries"
            );
            assert!(
                matches!(
                    list_webhooks(
                        axum::extract::State(state.clone()),
                        axum::Extension(publish_token),
                        axum::extract::Query(list_query()),
                    )
                    .await,
                    Err(AppError::Authorization(_))
                ),
                "a write:artifacts token must not list webhooks"
            );

            // Positive controls: the read grantee and the owner still read --
            // and what they read has the custom header VALUES redacted
            // (#4265 follow-up): the receiver's bearer token is not a thing a
            // webhook read hands out.
            sqlx::query(
                "UPDATE webhooks SET headers = '{\"Authorization\": \"Bearer receiver-secret\"}'::jsonb \
                 WHERE id = $1",
            )
            .bind(wh)
            .execute(&pool)
            .await
            .expect("set custom headers");
            let read = get_webhook(
                axum::extract::State(state.clone()),
                axum::Extension(auth_for(reader, false)),
                axum::extract::Path(wh),
            )
            .await
            .expect("a read grantee must keep reading the webhook by id");
            assert_eq!(
                read.0.headers,
                Some(serde_json::json!({ "Authorization": REDACTED_HEADER_VALUE })),
                "custom header values must be redacted on read; keys stay visible"
            );
            let listed_for_reader = list_webhooks(
                axum::extract::State(state.clone()),
                axum::Extension(auth_for(reader, false)),
                axum::extract::Query(list_query()),
            )
            .await
            .expect("listing succeeds");
            let listed_wh = listed_for_reader
                .0
                .items
                .iter()
                .find(|w| w.id == wh)
                .expect("reader sees the webhook");
            assert_eq!(
                listed_wh.headers,
                Some(serde_json::json!({ "Authorization": REDACTED_HEADER_VALUE })),
                "the listing redacts header values too"
            );
            assert!(
                get_webhook(
                    axum::extract::State(state.clone()),
                    axum::Extension(auth_for(owner, false)),
                    axum::extract::Path(wh),
                )
                .await
                .is_ok(),
                "the owner must keep reading their own webhook"
            );

            sqlx::query("DELETE FROM role_assignments WHERE role_id = $1")
                .bind(role_id)
                .execute(&pool)
                .await
                .ok();
            sqlx::query("DELETE FROM roles WHERE id = $1")
                .bind(role_id)
                .execute(&pool)
                .await
                .ok();
            sqlx::query("DELETE FROM permissions WHERE target_id = $1")
                .bind(repo)
                .execute(&pool)
                .await
                .ok();
            cleanup(&pool, &[repo], &[owner, writer, reader, publisher]).await;
        }

        // ===================================================================
        // delete_webhook — mutating path; denial must not delete the row
        // ===================================================================

        #[tokio::test]
        async fn delete_webhook_authz() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let owner = create_user(&pool, false).await;
            let stranger = create_user(&pool, false).await;
            let admin = create_user(&pool, true).await;
            let state = tdh::build_state(pool.clone(), "/tmp");

            let wh = insert_webhook(&pool, Some(owner), None).await;

            // GHSA-qcmj: delete is a management verb -> admin only. A non-admin
            // stranger is denied with 403 AND the row survives.
            assert!(is_forbidden(
                &delete_webhook(
                    axum::extract::State(state.clone()),
                    axum::Extension(auth_for(stranger, false)),
                    axum::extract::Path(wh),
                )
                .await
            ));
            assert!(
                webhook_exists(&pool, wh).await,
                "denied delete must not remove the row"
            );

            // The non-admin CREATOR is also denied now (the pre-fix soft gate
            // let the creator delete their own webhook; management is admin-only).
            assert!(is_forbidden(
                &delete_webhook(
                    axum::extract::State(state.clone()),
                    axum::Extension(auth_for(owner, false)),
                    axum::extract::Path(wh),
                )
                .await
            ));
            assert!(
                webhook_exists(&pool, wh).await,
                "non-admin creator delete must not remove the row"
            );

            // Admin can delete.
            assert!(delete_webhook(
                axum::extract::State(state.clone()),
                axum::Extension(auth_for(admin, true)),
                axum::extract::Path(wh),
            )
            .await
            .is_ok());
            assert!(!webhook_exists(&pool, wh).await);

            cleanup(&pool, &[], &[owner, stranger, admin]).await;
        }

        // ===================================================================
        // enable_webhook / disable_webhook — toggle paths
        // ===================================================================

        #[tokio::test]
        async fn enable_disable_webhook_authz() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let owner = create_user(&pool, false).await;
            let stranger = create_user(&pool, false).await;
            let admin = create_user(&pool, true).await;
            let state = tdh::build_state(pool.clone(), "/tmp");

            let wh = insert_webhook(&pool, Some(owner), None).await;

            // GHSA-qcmj: enable/disable are management verbs -> admin only.
            // Non-admin stranger denied on disable -> 403, state unchanged.
            assert!(is_forbidden(
                &disable_webhook(
                    axum::extract::State(state.clone()),
                    axum::Extension(auth_for(stranger, false)),
                    axum::extract::Path(wh),
                )
                .await
            ));
            assert!(
                is_enabled(&pool, wh).await,
                "denied disable must not change state"
            );

            // The non-admin CREATOR is also denied now (pre-fix, the creator
            // could toggle their own webhook).
            assert!(is_forbidden(
                &disable_webhook(
                    axum::extract::State(state.clone()),
                    axum::Extension(auth_for(owner, false)),
                    axum::extract::Path(wh),
                )
                .await
            ));
            assert!(
                is_enabled(&pool, wh).await,
                "non-admin creator disable must not change state"
            );

            // Admin can disable then enable.
            assert!(disable_webhook(
                axum::extract::State(state.clone()),
                axum::Extension(auth_for(admin, true)),
                axum::extract::Path(wh),
            )
            .await
            .is_ok());
            assert!(!is_enabled(&pool, wh).await);

            assert!(enable_webhook(
                axum::extract::State(state.clone()),
                axum::Extension(auth_for(admin, true)),
                axum::extract::Path(wh),
            )
            .await
            .is_ok());
            assert!(is_enabled(&pool, wh).await);

            // Non-admin stranger denied on enable too.
            assert!(is_forbidden(
                &enable_webhook(
                    axum::extract::State(state.clone()),
                    axum::Extension(auth_for(stranger, false)),
                    axum::extract::Path(wh),
                )
                .await
            ));

            cleanup(&pool, &[], &[owner, stranger, admin]).await;
        }

        // ===================================================================
        // test_webhook — denial must short-circuit BEFORE any outbound delivery
        // ===================================================================

        #[tokio::test]
        async fn test_webhook_denied_cross_user() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let owner = create_user(&pool, false).await;
            let stranger = create_user(&pool, false).await;
            let state = tdh::build_state(pool.clone(), "/tmp");

            let wh = insert_webhook(&pool, Some(owner), None).await;

            // GHSA-qcmj: `test` fires an outbound delivery -> management verb,
            // admin only. A non-admin stranger is denied -> 403, before any
            // outbound request is made for another principal's endpoint.
            assert!(is_forbidden(
                &test_webhook(
                    axum::extract::State(state.clone()),
                    axum::Extension(auth_for(stranger, false)),
                    axum::extract::Path(wh),
                )
                .await
            ));

            // The non-admin CREATOR is also denied (pre-fix soft gate allowed it).
            assert!(is_forbidden(
                &test_webhook(
                    axum::extract::State(state.clone()),
                    axum::Extension(auth_for(owner, false)),
                    axum::extract::Path(wh),
                )
                .await
            ));

            cleanup(&pool, &[], &[owner, stranger]).await;
        }

        // ===================================================================
        // list_deliveries — read path inheriting parent-webhook authz
        // ===================================================================

        #[tokio::test]
        async fn list_deliveries_authz() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let owner = create_user(&pool, false).await;
            let stranger = create_user(&pool, false).await;
            let state = tdh::build_state(pool.clone(), "/tmp");

            let wh = insert_webhook(&pool, Some(owner), None).await;

            // Owner can list deliveries of their own webhook.
            assert!(list_deliveries(
                axum::extract::State(state.clone()),
                axum::Extension(auth_for(owner, false)),
                axum::extract::Path(wh),
                axum::extract::Query(ListDeliveriesQuery {
                    status: None,
                    page: None,
                    per_page: None,
                }),
            )
            .await
            .is_ok());

            // Stranger denied -> 404 (delivery listing inherits webhook authz).
            assert!(is_not_found(
                &list_deliveries(
                    axum::extract::State(state.clone()),
                    axum::Extension(auth_for(stranger, false)),
                    axum::extract::Path(wh),
                    axum::extract::Query(ListDeliveriesQuery {
                        status: None,
                        page: None,
                        per_page: None,
                    }),
                )
                .await
            ));

            cleanup(&pool, &[], &[owner, stranger]).await;
        }

        // ===================================================================
        // redeliver — denial must short-circuit before re-sending
        // ===================================================================

        #[tokio::test]
        async fn redeliver_denied_cross_user() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let owner = create_user(&pool, false).await;
            let stranger = create_user(&pool, false).await;
            let state = tdh::build_state(pool.clone(), "/tmp");

            let wh = insert_webhook(&pool, Some(owner), None).await;
            let delivery_id = Uuid::new_v4();

            // GHSA-qcmj: redeliver re-sends (egress) -> management verb, admin
            // only. Non-admin stranger denied -> 403, before the delivery row is
            // ever looked up or re-sent.
            assert!(is_forbidden(
                &redeliver(
                    axum::extract::State(state.clone()),
                    axum::Extension(auth_for(stranger, false)),
                    axum::extract::Path((wh, delivery_id)),
                )
                .await
            ));

            // The non-admin CREATOR is also denied.
            assert!(is_forbidden(
                &redeliver(
                    axum::extract::State(state.clone()),
                    axum::Extension(auth_for(owner, false)),
                    axum::extract::Path((wh, delivery_id)),
                )
                .await
            ));

            cleanup(&pool, &[], &[owner, stranger]).await;
        }

        // ===================================================================
        // rotate_webhook_secret — mutating path
        // ===================================================================

        #[tokio::test]
        async fn rotate_secret_authz() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let owner = create_user(&pool, false).await;
            let stranger = create_user(&pool, false).await;
            let admin = create_user(&pool, true).await;
            let state = tdh::build_state(pool.clone(), "/tmp");

            let wh = insert_webhook(&pool, Some(owner), None).await;

            // GHSA-qcmj: rotate-secret is a management verb -> admin only.
            // Non-admin stranger denied -> 403.
            assert!(is_forbidden(
                &rotate_webhook_secret(
                    axum::extract::State(state.clone()),
                    axum::Extension(auth_for(stranger, false)),
                    axum::extract::Path(wh),
                )
                .await
            ));

            // The non-admin CREATOR is also denied now (pre-fix the creator
            // could rotate — and thus mint — a signing secret for their webhook).
            assert!(is_forbidden(
                &rotate_webhook_secret(
                    axum::extract::State(state.clone()),
                    axum::Extension(auth_for(owner, false)),
                    axum::extract::Path(wh),
                )
                .await
            ));

            // Admin passes the authz gate (the rotation may still fail later if
            // the deployment has no `AK_WEBHOOK_SECRET_KEY` configured for
            // encryption — that is orthogonal to authorization, so we only
            // assert it is NOT the authz 403 the gate emits).
            assert!(
                !is_forbidden(
                    &rotate_webhook_secret(
                        axum::extract::State(state.clone()),
                        axum::Extension(auth_for(admin, true)),
                        axum::extract::Path(wh),
                    )
                    .await
                ),
                "admin must pass the rotate authz gate"
            );

            cleanup(&pool, &[], &[owner, stranger, admin]).await;
        }

        // ===================================================================
        // rotate_webhook_secret — one-time secret disclosure (#5235)
        // ===================================================================

        /// A webhook that already has a signing secret, so a rotation opens
        /// the overlap window and a second rotation answers 409.
        async fn insert_signed_webhook(pool: &PgPool, repository_id: Option<Uuid>) -> Uuid {
            super::set_test_secret_key();
            let id = insert_webhook(pool, None, repository_id).await;
            sqlx::query(
                "UPDATE webhooks SET secret_encrypted = $2, secret_digest = 'whsec_...init' \
                 WHERE id = $1",
            )
            .bind(id)
            .bind(super::encrypt_test_secret("whsec_initial"))
            .execute(pool)
            .await
            .expect("set initial secret");
            id
        }

        async fn stored_digest(pool: &PgPool, id: Uuid) -> String {
            sqlx::query_scalar("SELECT secret_digest FROM webhooks WHERE id = $1")
                .bind(id)
                .fetch_one(pool)
                .await
                .expect("read digest")
        }

        /// POST rotate-secret through the real route and the layers that wrap
        /// every response in production that could touch this one: the security
        /// headers and the request trace.
        #[allow(clippy::disallowed_methods)]
        // streaming-invariant: test exempt — a small JSON body is not an
        // artifact path (#1608).
        async fn rotate_via_router(
            state: crate::api::SharedState,
            auth: AuthExtension,
            id: Uuid,
        ) -> (axum::http::StatusCode, axum::http::HeaderMap, String) {
            use tower::ServiceExt;
            let app = router()
                .layer(axum::middleware::from_fn(
                    crate::api::middleware::security_headers::security_headers_middleware,
                ))
                .layer(tower_http::trace::TraceLayer::new_for_http().on_response(
                    crate::api::middleware::request_span::RecordResponseOnSpan::default(),
                ))
                .layer(axum::Extension(auth))
                .with_state(state);
            let response = app
                .oneshot(
                    axum::http::Request::post(format!("/{id}/rotate-secret"))
                        .body(axum::body::Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let (parts, body) = response.into_parts();
            let bytes = axum::body::to_bytes(body, 64 * 1024).await.unwrap();
            (
                parts.status,
                parts.headers,
                String::from_utf8(bytes.to_vec()).unwrap(),
            )
        }

        #[derive(Clone, Default)]
        struct LogCapture(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

        impl std::io::Write for LogCapture {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogCapture {
            type Writer = LogCapture;
            fn make_writer(&'a self) -> Self::Writer {
                self.clone()
            }
        }

        /// #5235: a rotation hands the admin the new secret, once. The value
        /// must be the one deliveries now sign with, must not be cacheable, and
        /// must not reach a later read, the 409 of a repeat rotation, the audit
        /// row or any log line, at the most verbose log level.
        #[tokio::test]
        async fn rotate_secret_returns_the_new_secret_once_and_nowhere_else() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let admin = create_user(&pool, true).await;
            let state = tdh::build_state(pool.clone(), "/tmp");
            let wh = insert_signed_webhook(&pool, None).await;

            let logs = LogCapture::default();
            let subscriber = tracing_subscriber::fmt()
                .with_max_level(tracing::Level::TRACE)
                .with_writer(logs.clone())
                .finish();
            let log_guard = tracing::subscriber::set_default(subscriber);
            let (status, headers, body) =
                rotate_via_router(state.clone(), auth_for(admin, true), wh).await;
            let row = tdh::audit_row_eventually(&pool, wh, "WEBHOOK_SECRET_ROTATED").await;
            drop(log_guard);

            assert_eq!(status, axum::http::StatusCode::OK, "body: {body}");
            assert_eq!(
                headers
                    .get(axum::http::header::CACHE_CONTROL)
                    .map(|v| v.to_str().unwrap()),
                Some("no-store"),
                "a response holding a signing secret must not be cached"
            );

            let json: serde_json::Value = serde_json::from_str(&body).unwrap();
            let secret = json["secret"]
                .as_str()
                .expect("rotate response must carry the new secret")
                .to_string();
            assert!(secret.starts_with(webhook_secret_crypto::SECRET_PREFIX));

            // It is the secret deliveries now sign with, not merely a string
            // that looks like one, and the digest identifies it.
            let stored: Vec<u8> =
                sqlx::query_scalar("SELECT secret_encrypted FROM webhooks WHERE id = $1")
                    .bind(wh)
                    .fetch_one(&pool)
                    .await
                    .unwrap();
            assert_eq!(
                webhook_secret_crypto::decrypt_secret(&stored).unwrap(),
                secret
            );
            assert_eq!(
                json["secret_digest"].as_str(),
                Some(webhook_secret_crypto::digest_for_display(&secret).as_str())
            );

            // No later read returns it.
            let read = get_webhook(
                axum::extract::State(state.clone()),
                axum::Extension(auth_for(admin, true)),
                axum::extract::Path(wh),
            )
            .await
            .expect("get webhook")
            .0;
            let read = serde_json::to_string(&read).unwrap();
            assert!(read.contains("secret_digest"), "read: {read}");
            assert!(!read.contains(&secret), "GET returned the secret");

            let list = list_webhooks(
                axum::extract::State(state.clone()),
                axum::Extension(auth_for(admin, true)),
                axum::extract::Query(ListWebhooksQuery {
                    repository_id: None,
                    enabled: None,
                    page: None,
                    per_page: Some(1000),
                }),
            )
            .await
            .expect("list webhooks")
            .0;
            assert!(!serde_json::to_string(&list).unwrap().contains(&secret));

            // Rotating again inside the window neither replays the secret nor
            // changes the one just handed out.
            let (again, _, again_body) =
                rotate_via_router(state.clone(), auth_for(admin, true), wh).await;
            assert_eq!(again, axum::http::StatusCode::CONFLICT);
            assert!(!again_body.contains(&secret), "409 replayed the secret");
            let stored: Vec<u8> =
                sqlx::query_scalar("SELECT secret_encrypted FROM webhooks WHERE id = $1")
                    .bind(wh)
                    .fetch_one(&pool)
                    .await
                    .unwrap();
            assert_eq!(
                webhook_secret_crypto::decrypt_secret(&stored).unwrap(),
                secret
            );

            // The audit row records the fact, not the value.
            assert_eq!(row.details["secret_rotated"], true);
            let details = row.details.to_string();
            assert!(!details.contains(&secret), "audit recorded: {details}");
            assert!(!details.contains("secret_digest"), "audit: {details}");

            // Prove the capture saw the request, then that it never saw the
            // secret: not in a span, an event, or a logged SQL statement.
            let logged = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
            assert!(
                logged.contains("UPDATE webhooks"),
                "capture saw nothing, so its silence proves nothing"
            );
            assert!(!logged.contains(&secret), "the secret reached a log line");

            sqlx::query("DELETE FROM webhooks WHERE id = $1")
                .bind(wh)
                .execute(&pool)
                .await
                .ok();
            cleanup(&pool, &[], &[admin]).await;
        }

        /// #5235: rotation takes the read gate's token-scope check. A webhook
        /// outside the token's repository scope answers 404 and is not rotated.
        ///
        /// `restricted()` keeps `is_admin` set on a restricted credential, which
        /// the effective-admin fold (GHSA-8jr5-m466-gr96) no longer produces;
        /// it pins the scope check as defence in depth. The folded credential a
        /// real restricted admin token yields is refused even in scope.
        #[tokio::test]
        async fn rotate_secret_is_confined_to_the_token_repository_scope() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let admin = create_user(&pool, true).await;
            let in_scope_repo = create_repo(&pool).await;
            let other_repo = create_repo(&pool).await;
            let state = tdh::build_state(pool.clone(), "/tmp");
            let global_wh = insert_signed_webhook(&pool, None).await;
            let other_wh = insert_signed_webhook(&pool, Some(other_repo)).await;
            let in_scope_wh = insert_signed_webhook(&pool, Some(in_scope_repo)).await;
            let restricted = || AuthExtension {
                is_api_token: true,
                allowed_repo_ids: crate::models::access_scope::AccessScope::Restricted(vec![
                    in_scope_repo,
                ]),
                ..auth_for(admin, true)
            };

            for wh in [global_wh, other_wh] {
                let before = stored_digest(&pool, wh).await;
                let (status, _, body) = rotate_via_router(state.clone(), restricted(), wh).await;
                assert_eq!(status, axum::http::StatusCode::NOT_FOUND, "body: {body}");
                assert!(!body.contains("whsec_"), "body: {body}");
                assert_eq!(
                    stored_digest(&pool, wh).await,
                    before,
                    "an out-of-scope rotation must not change the secret"
                );
            }

            let folded = AuthExtension {
                is_admin: false,
                ..restricted()
            };
            let before = stored_digest(&pool, in_scope_wh).await;
            let (status, _, body) = rotate_via_router(state.clone(), folded, in_scope_wh).await;
            assert_eq!(status, axum::http::StatusCode::FORBIDDEN, "body: {body}");
            assert!(!body.contains("whsec_"), "body: {body}");
            assert_eq!(
                stored_digest(&pool, in_scope_wh).await,
                before,
                "a restricted admin token must not rotate even an in-scope webhook"
            );

            let (status, _, body) =
                rotate_via_router(state.clone(), restricted(), in_scope_wh).await;
            assert_eq!(status, axum::http::StatusCode::OK, "body: {body}");
            let json: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert!(json["secret"].is_string(), "body: {body}");

            for wh in [global_wh, other_wh, in_scope_wh] {
                sqlx::query("DELETE FROM webhooks WHERE id = $1")
                    .bind(wh)
                    .execute(&pool)
                    .await
                    .ok();
            }
            cleanup(&pool, &[in_scope_repo, other_repo], &[admin]).await;
        }

        /// The derived `Debug` would print the raw secret into any log line
        /// that formats this response.
        #[test]
        fn rotate_response_debug_redacts_the_secret() {
            let resp = RotateWebhookSecretResponse {
                id: Uuid::new_v4(),
                secret: "whsec_must_not_be_logged".to_string(),
                secret_digest: "whsec_...gged".to_string(),
                previous_secret_expires_at: chrono::Utc::now(),
            };
            let printed = format!("{resp:?}");
            assert!(!printed.contains("must_not_be_logged"), "{printed}");
            assert!(printed.contains("whsec_...gged"), "{printed}");
            // The field is still on the wire: it is the point of the response.
            let v = serde_json::to_value(&resp).unwrap();
            assert_eq!(v["secret"], "whsec_must_not_be_logged");
        }

        // ===================================================================
        // list_webhooks — scoping: owner sees own, admin sees all, repo member
        // sees repo-attached.
        // ===================================================================

        #[tokio::test]
        async fn list_webhooks_scoping() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let owner = create_user(&pool, false).await;
            let stranger = create_user(&pool, false).await;
            let member = create_user(&pool, false).await;
            let admin = create_user(&pool, true).await;
            let repo = create_repo(&pool).await;
            grant_repo_access(&pool, member, repo).await;
            let state = tdh::build_state(pool.clone(), "/tmp");

            let owner_global = insert_webhook(&pool, Some(owner), None).await;
            let owner_repo = insert_webhook(&pool, Some(owner), Some(repo)).await;

            let empty_query = || ListWebhooksQuery {
                repository_id: None,
                enabled: None,
                page: None,
                per_page: Some(100),
            };

            // Owner sees both of their own webhooks.
            let owner_list = list_webhooks(
                axum::extract::State(state.clone()),
                axum::Extension(auth_for(owner, false)),
                axum::extract::Query(empty_query()),
            )
            .await
            .unwrap();
            let owner_ids: Vec<Uuid> = owner_list.0.items.iter().map(|w| w.id).collect();
            assert!(
                owner_ids.contains(&owner_global),
                "owner must see own global webhook"
            );
            assert!(
                owner_ids.contains(&owner_repo),
                "owner must see own repo webhook"
            );

            // Stranger (no ownership, no repo role) sees neither.
            let stranger_list = list_webhooks(
                axum::extract::State(state.clone()),
                axum::Extension(auth_for(stranger, false)),
                axum::extract::Query(empty_query()),
            )
            .await
            .unwrap();
            let stranger_ids: Vec<Uuid> = stranger_list.0.items.iter().map(|w| w.id).collect();
            assert!(
                !stranger_ids.contains(&owner_global) && !stranger_ids.contains(&owner_repo),
                "stranger must not see other principals' webhooks"
            );

            // Repo member sees the repo-attached one but not the owner's global one.
            let member_list = list_webhooks(
                axum::extract::State(state.clone()),
                axum::Extension(auth_for(member, false)),
                axum::extract::Query(empty_query()),
            )
            .await
            .unwrap();
            let member_ids: Vec<Uuid> = member_list.0.items.iter().map(|w| w.id).collect();
            assert!(
                member_ids.contains(&owner_repo),
                "repo member must see repo-attached webhook"
            );
            assert!(
                !member_ids.contains(&owner_global),
                "repo member must not see foreign global webhook"
            );

            // Admin sees everything (scope predicate disabled).
            let admin_list = list_webhooks(
                axum::extract::State(state.clone()),
                axum::Extension(auth_for(admin, true)),
                axum::extract::Query(empty_query()),
            )
            .await
            .unwrap();
            let admin_ids: Vec<Uuid> = admin_list.0.items.iter().map(|w| w.id).collect();
            assert!(
                admin_ids.contains(&owner_global) && admin_ids.contains(&owner_repo),
                "admin must see all webhooks"
            );

            cleanup(&pool, &[repo], &[owner, stranger, member, admin]).await;
        }

        // ===================================================================
        // #3715 — API-token repository scope must confine the webhook READS.
        //
        // The caller in these cases is a user who legitimately holds BOTH
        // repositories: with an unscoped credential every assertion below
        // flips to "visible". What is being pinned is that the repository
        // scope the token was minted with (#504) narrows that, the way
        // `packages.rs` and `search::intersect_token_scope` already do.
        //
        // FAIL on main: `webhooks.rs` never read `auth.allowed_repo_ids`.
        // ===================================================================

        /// An `AuthExtension` for a repository-SCOPED API token belonging to
        /// `user_id`. `auth_for` above is the unscoped (`AccessScope::Admin`)
        /// counterpart, which every other case in this module uses.
        fn scoped_token_auth_for(user_id: Uuid, repos: &[Uuid]) -> AuthExtension {
            AuthExtension {
                is_api_token: true,
                allowed_repo_ids: crate::models::access_scope::AccessScope::Restricted(
                    repos.to_vec(),
                ),
                ..auth_for(user_id, false)
            }
        }

        /// Seed for the #3715 cases: two private repositories the caller holds
        /// a role on, a webhook on each, and one instance-wide webhook the
        /// caller created.
        struct TokenScopeFixture {
            pool: PgPool,
            state: crate::api::SharedState,
            caller: Uuid,
            owner: Uuid,
            in_scope_repo: Uuid,
            out_of_scope_repo: Uuid,
            in_scope_wh: Uuid,
            out_of_scope_wh: Uuid,
            global_wh: Uuid,
        }

        impl TokenScopeFixture {
            async fn setup(pool: PgPool) -> Self {
                let caller = create_user(&pool, false).await;
                let owner = create_user(&pool, false).await;
                let in_scope_repo = create_repo(&pool).await;
                let out_of_scope_repo = create_repo(&pool).await;
                // The caller can read BOTH repositories. Only the token's
                // scope separates them, which is the point of the case.
                grant_repo_access(&pool, caller, in_scope_repo).await;
                grant_repo_access(&pool, caller, out_of_scope_repo).await;
                let in_scope_wh = insert_webhook(&pool, Some(owner), Some(in_scope_repo)).await;
                let out_of_scope_wh =
                    insert_webhook(&pool, Some(owner), Some(out_of_scope_repo)).await;
                // Created BY the caller, so the ownership arm alone would
                // admit it; only the scope conjunct keeps it out.
                let global_wh = insert_webhook(&pool, Some(caller), None).await;
                let state = tdh::build_state(pool.clone(), "/tmp");
                Self {
                    pool,
                    state,
                    caller,
                    owner,
                    in_scope_repo,
                    out_of_scope_repo,
                    in_scope_wh,
                    out_of_scope_wh,
                    global_wh,
                }
            }

            fn scoped_auth(&self) -> AuthExtension {
                scoped_token_auth_for(self.caller, &[self.in_scope_repo])
            }

            async fn list_ids_with(&self, auth: AuthExtension) -> Vec<Uuid> {
                list_webhooks(
                    axum::extract::State(self.state.clone()),
                    axum::Extension(auth),
                    axum::extract::Query(ListWebhooksQuery {
                        repository_id: None,
                        enabled: None,
                        page: None,
                        per_page: Some(100),
                    }),
                )
                .await
                .expect("list webhooks")
                .0
                .items
                .iter()
                .map(|w| w.id)
                .collect()
            }

            async fn teardown(self) {
                sqlx::query("DELETE FROM webhooks WHERE id = ANY($1)")
                    .bind(vec![self.in_scope_wh, self.out_of_scope_wh, self.global_wh])
                    .execute(&self.pool)
                    .await
                    .ok();
                cleanup(
                    &self.pool,
                    &[self.in_scope_repo, self.out_of_scope_repo],
                    &[self.caller, self.owner],
                )
                .await;
            }
        }

        /// A repo-scoped token lists only the webhooks of repositories inside
        /// its scope — and the same caller with an unscoped credential still
        /// sees all three, so the narrowing is the TOKEN's and not a
        /// regression in the visibility predicate.
        #[tokio::test]
        async fn list_webhooks_confines_repo_scoped_token_db() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let fx = TokenScopeFixture::setup(pool).await;

            let scoped = fx.list_ids_with(fx.scoped_auth()).await;
            assert!(
                scoped.contains(&fx.in_scope_wh),
                "#3715: a webhook on an IN-scope repository must stay listed"
            );
            assert!(
                !scoped.contains(&fx.out_of_scope_wh),
                "#3715: a webhook on an out-of-scope repository must not be \
                 listed to a repo-scoped token"
            );
            assert!(
                !scoped.contains(&fx.global_wh),
                "#3715: an instance-wide webhook is outside every repository \
                 scope, even for the token holder who created it"
            );

            // Control: unscoped credential, same user, same rows.
            let unscoped = fx.list_ids_with(auth_for(fx.caller, false)).await;
            for wh in [fx.in_scope_wh, fx.out_of_scope_wh, fx.global_wh] {
                assert!(
                    unscoped.contains(&wh),
                    "an UNSCOPED credential must be unchanged by #3715"
                );
            }

            fx.teardown().await;
        }

        /// An empty allowlist is deny-by-default: it must list nothing, never
        /// fall open to everything.
        #[tokio::test]
        async fn list_webhooks_empty_token_scope_lists_nothing_db() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let fx = TokenScopeFixture::setup(pool).await;

            let ids = fx
                .list_ids_with(scoped_token_auth_for(fx.caller, &[]))
                .await;
            for wh in [fx.in_scope_wh, fx.out_of_scope_wh, fx.global_wh] {
                assert!(
                    !ids.contains(&wh),
                    "#3715: `Restricted(vec![])` must reach nothing"
                );
            }

            fx.teardown().await;
        }

        /// `GET /api/v1/webhooks/{id}` and `.../deliveries` must 404 — not
        /// 403 — for a webhook outside the token's scope, so the status code
        /// is not an existence oracle for webhooks the token cannot have.
        #[tokio::test]
        async fn get_webhook_and_deliveries_confine_repo_scoped_token_db() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let fx = TokenScopeFixture::setup(pool).await;

            let deliveries_query = || ListDeliveriesQuery {
                status: None,
                page: None,
                per_page: None,
            };

            // In scope: both reads still succeed.
            assert!(get_webhook(
                axum::extract::State(fx.state.clone()),
                axum::Extension(fx.scoped_auth()),
                axum::extract::Path(fx.in_scope_wh),
            )
            .await
            .is_ok());
            assert!(list_deliveries(
                axum::extract::State(fx.state.clone()),
                axum::Extension(fx.scoped_auth()),
                axum::extract::Path(fx.in_scope_wh),
                axum::extract::Query(deliveries_query()),
            )
            .await
            .is_ok());

            // Out of scope, and the instance-wide webhook the caller created:
            // both reads 404, matching the not-visible exit.
            for wh in [fx.out_of_scope_wh, fx.global_wh] {
                assert!(
                    is_not_found(
                        &get_webhook(
                            axum::extract::State(fx.state.clone()),
                            axum::Extension(fx.scoped_auth()),
                            axum::extract::Path(wh),
                        )
                        .await
                    ),
                    "#3715: GET on an out-of-scope webhook must 404"
                );
                assert!(
                    is_not_found(
                        &list_deliveries(
                            axum::extract::State(fx.state.clone()),
                            axum::Extension(fx.scoped_auth()),
                            axum::extract::Path(wh),
                            axum::extract::Query(deliveries_query()),
                        )
                        .await
                    ),
                    "#3715: delivery history of an out-of-scope webhook must 404"
                );
            }

            // Control: the same user with an unscoped credential reads all of
            // them, so the 404s above are the token's scope and nothing else.
            for wh in [fx.in_scope_wh, fx.out_of_scope_wh, fx.global_wh] {
                assert!(
                    get_webhook(
                        axum::extract::State(fx.state.clone()),
                        axum::Extension(auth_for(fx.caller, false)),
                        axum::extract::Path(wh),
                    )
                    .await
                    .is_ok(),
                    "an UNSCOPED credential must be unchanged by #3715"
                );
            }

            fx.teardown().await;
        }

        // ===================================================================
        // list_webhooks — #3702: the repository arm must resolve BOTH authz
        // stores, and must not resolve more than the READ gate does.
        // ===================================================================

        /// Add `user` to `group` (the `permissions` group principal is resolved
        /// through this table, not through `role_assignments`).
        async fn add_group_member(pool: &PgPool, user: Uuid, group: Uuid) {
            sqlx::query("INSERT INTO user_group_members (user_id, group_id) VALUES ($1, $2)")
                .bind(user)
                .bind(group)
                .execute(pool)
                .await
                .expect("add group member");
        }

        async fn create_project(pool: &PgPool) -> Uuid {
            let key = format!("wh3702-proj-{}", &Uuid::new_v4().to_string()[..8]);
            sqlx::query_scalar("INSERT INTO projects (key, name) VALUES ($1, $1) RETURNING id")
                .bind(&key)
                .fetch_one(pool)
                .await
                .expect("create project")
        }

        /// The webhook ids `GET /api/v1/webhooks` returns for a non-admin
        /// `user`, unfiltered.
        async fn list_ids(state: &crate::api::SharedState, user: Uuid) -> Vec<Uuid> {
            list_webhooks(
                axum::extract::State(state.clone()),
                axum::Extension(auth_for(user, false)),
                axum::extract::Query(ListWebhooksQuery {
                    repository_id: None,
                    enabled: None,
                    page: None,
                    per_page: Some(100),
                }),
            )
            .await
            .expect("list webhooks")
            .0
            .items
            .iter()
            .map(|w| w.id)
            .collect()
        }

        /// The repository READ gate's answer for the same principal. The
        /// listing's grant arm must never admit a repository this denies.
        async fn read_gate(pool: &PgPool, repo: Uuid, user: Uuid) -> bool {
            crate::services::repository_service::RepositoryService::new(pool.clone())
                .user_can_access_repo(
                    repo,
                    user,
                    crate::services::repository_service::RepoAccess::READ,
                )
                .await
                .expect("read gate")
        }

        /// `permissions` rows are keyed on a generic `target_id`, so deleting
        /// the repository/project does not remove them; each test that writes
        /// grants clears its own.
        async fn delete_permissions_targeting(pool: &PgPool, targets: &[Uuid]) {
            sqlx::query("DELETE FROM permissions WHERE target_id = ANY($1)")
                .bind(targets)
                .execute(pool)
                .await
                .ok();
        }

        async fn delete_groups(pool: &PgPool, groups: &[Uuid]) {
            sqlx::query("DELETE FROM user_group_members WHERE group_id = ANY($1)")
                .bind(groups)
                .execute(pool)
                .await
                .ok();
            sqlx::query("DELETE FROM groups WHERE id = ANY($1)")
                .bind(groups)
                .execute(pool)
                .await
                .ok();
        }

        /// One private repository, one webhook on it created by somebody else,
        /// and the non-admin caller whose listing the #3702 cases assert on.
        /// The cases differ only in the grant written before listing, so the
        /// seed lives here rather than in each of them.
        struct GrantListFixture {
            pool: PgPool,
            state: crate::api::SharedState,
            repo: Uuid,
            owner: Uuid,
            caller: Uuid,
            repo_wh: Uuid,
        }

        impl GrantListFixture {
            async fn setup(pool: PgPool) -> Self {
                let owner = create_user(&pool, false).await;
                let caller = create_user(&pool, false).await;
                // `create_repo` leaves `is_public` false, so only a grant can
                // bring the repository — and thus its webhook — into view.
                let repo = create_repo(&pool).await;
                let repo_wh = insert_webhook(&pool, Some(owner), Some(repo)).await;
                let state = tdh::build_state(pool.clone(), "/tmp");
                Self {
                    pool,
                    state,
                    repo,
                    owner,
                    caller,
                    repo_wh,
                }
            }

            async fn caller_sees_repo_webhook(&self) -> bool {
                list_ids(&self.state, self.caller)
                    .await
                    .contains(&self.repo_wh)
            }

            async fn read_gate_allows(&self) -> bool {
                read_gate(&self.pool, self.repo, self.caller).await
            }

            async fn teardown(self, groups: &[Uuid]) {
                delete_permissions_targeting(&self.pool, &[self.repo]).await;
                delete_groups(&self.pool, groups).await;
                cleanup(&self.pool, &[self.repo], &[self.owner, self.caller]).await;
            }
        }

        /// #3702: a GROUP-principal `permissions` grant carrying `read` must
        /// make the repository's webhooks listable for a member of the group.
        /// `list_webhooks` scoped on `created_by` + `role_assignments` only, so
        /// the whole `permissions` table was invisible to it and the caller saw
        /// nothing — while `GET /api/v1/webhooks/{id}` on the same row worked.
        ///
        /// FAILS on main.
        #[tokio::test]
        async fn list_webhooks_honours_group_permission_grant_db() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let fx = GrantListFixture::setup(pool).await;
            let (group, _g) = tdh::create_group(&fx.pool).await;
            add_group_member(&fx.pool, fx.caller, group).await;
            tdh::grant_permission(
                &fx.pool,
                "group",
                group,
                "repository",
                fx.repo,
                &["read", "write"],
            )
            .await;

            let listed = fx.caller_sees_repo_webhook().await;
            let can_read = fx.read_gate_allows().await;
            fx.teardown(&[group]).await;

            assert!(
                can_read,
                "control: the group grant DOES satisfy the repository read gate"
            );
            assert!(
                listed,
                "#3702: a group-principal `permissions` grant carrying `read` \
                 must make the repository's webhooks listable"
            );
        }

        /// #3702: the direct-user sibling of the group case, equally invisible
        /// on main because the whole `permissions` table was.
        ///
        /// FAILS on main.
        #[tokio::test]
        async fn list_webhooks_honours_direct_user_permission_grant_db() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let fx = GrantListFixture::setup(pool).await;
            tdh::grant_permission(
                &fx.pool,
                "user",
                fx.caller,
                "repository",
                fx.repo,
                &["read"],
            )
            .await;

            let listed = fx.caller_sees_repo_webhook().await;
            let can_read = fx.read_gate_allows().await;
            fx.teardown(&[]).await;

            assert!(
                can_read,
                "control: the direct-user grant DOES satisfy the repository read gate"
            );
            assert!(
                listed,
                "#3702: a direct-user `permissions` grant carrying `read` must \
                 make the repository's webhooks listable"
            );
        }

        /// #3702 action gate: a `{write}`-only grant must NOT list a
        /// repository's webhooks. `permissions_grant_exists_for` is only the
        /// TENANT half of the read gate (`actions <> '{}'`); the gate also runs
        /// `check_repository_action(.., "read", ..)`, and `write` does not imply
        /// `read`. ORing the bare fragment in would hand a publish-only CI
        /// principal every webhook URL, event filter and secret digest on the
        /// repository — wider than the gate this listing claims to mirror.
        ///
        /// Passes on main (which saw no grant at all); FAILS against a fix that
        /// reuses the bare tenant fragment.
        #[tokio::test]
        async fn list_webhooks_denies_a_write_only_grant_db() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let fx = GrantListFixture::setup(pool).await;
            tdh::grant_permission(
                &fx.pool,
                "user",
                fx.caller,
                "repository",
                fx.repo,
                &["write"],
            )
            .await;

            let listed = fx.caller_sees_repo_webhook().await;
            let can_read = fx.read_gate_allows().await;
            fx.teardown(&[]).await;

            assert!(
                !can_read,
                "control: the read gate denies a `{{write}}`-only grant"
            );
            assert!(
                !listed,
                "#3702: a `{{write}}`-only grant must NOT list a repository's \
                 webhook URLs, event filters and secret metadata"
            );
        }

        /// #3702 negative: widening the listing to the `permissions` table must
        /// not widen it past the read gate. A caller holding no grant of any
        /// kind still sees nothing — here a `read` grant exists on the
        /// repository, but for a group the caller is not a member of, so a
        /// predicate that dropped the `user_group_members` join would leak.
        ///
        /// Passes on main; pins the fix against over-widening.
        #[tokio::test]
        async fn list_webhooks_denies_repo_without_any_grant_db() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let fx = GrantListFixture::setup(pool).await;
            let (foreign_group, _g) = tdh::create_group(&fx.pool).await;
            tdh::grant_permission(
                &fx.pool,
                "group",
                foreign_group,
                "repository",
                fx.repo,
                &["read"],
            )
            .await;

            let listed = fx.caller_sees_repo_webhook().await;
            let can_read = fx.read_gate_allows().await;
            fx.teardown(&[foreign_group]).await;

            assert!(
                !can_read,
                "control: the read gate denies a caller with no grant"
            );
            assert!(
                !listed,
                "#3702: a caller holding no grant on a private repository must \
                 not see its webhooks"
            );
        }

        /// #3702: the `created_by` arm is untouched by the grant arm. A webhook
        /// the caller created stays listed whether they hold no grant at all or
        /// only a `{write}` one — the new arm is additive, and narrowing the
        /// action term must not cost an author their own row.
        #[tokio::test]
        async fn list_webhooks_still_lists_own_webhook_regardless_of_grant_db() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let fx = GrantListFixture::setup(pool).await;
            // Authored by the caller, on the same private repository.
            let own_wh = insert_webhook(&fx.pool, Some(fx.caller), Some(fx.repo)).await;
            let own_global = insert_webhook(&fx.pool, Some(fx.caller), None).await;

            let without_grant = list_ids(&fx.state, fx.caller).await;
            tdh::grant_permission(
                &fx.pool,
                "user",
                fx.caller,
                "repository",
                fx.repo,
                &["write"],
            )
            .await;
            let with_write_grant = list_ids(&fx.state, fx.caller).await;

            let foreign_wh = fx.repo_wh;
            fx.teardown(&[]).await;

            for (label, ids) in [
                ("no grant", &without_grant),
                ("{write}-only grant", &with_write_grant),
            ] {
                assert!(
                    ids.contains(&own_wh),
                    "#3702 ({label}): the caller's own repo-attached webhook must stay listed"
                );
                assert!(
                    ids.contains(&own_global),
                    "#3702 ({label}): the caller's own global webhook must stay listed"
                );
                assert!(
                    !ids.contains(&foreign_wh),
                    "#3702 ({label}): a foreign webhook on the same repository must not appear"
                );
            }
        }

        /// One row of the #3702 grant matrix: the `permissions` rule written on
        /// a private repository of its own, and whether the caller should then
        /// see that repository's webhook listed.
        struct GrantCase {
            label: &'static str,
            principal_type: &'static str,
            principal_id: Uuid,
            actions: &'static [&'static str],
            expected: bool,
        }

        impl GrantCase {
            fn new(
                label: &'static str,
                principal_type: &'static str,
                principal_id: Uuid,
                actions: &'static [&'static str],
                expected: bool,
            ) -> Self {
                Self {
                    label,
                    principal_type,
                    principal_id,
                    actions,
                    expected,
                }
            }
        }

        /// A [`GrantCase`] after seeding: the ids the assertions read back.
        struct SeededCase {
            label: &'static str,
            webhook: Uuid,
            repo: Uuid,
            expected: bool,
        }

        /// #3702 / #3331 invariant, over a matrix of every grant shape the
        /// fragment resolves: every webhook the listing returns must sit on a
        /// repository the READ gate admits. This is the property a fix built on
        /// the bare tenant fragment would not have, and it also pins the
        /// per-shape expectations so an arm that agreed with a co-broken gate
        /// still fails.
        #[tokio::test]
        async fn list_webhooks_grant_arm_is_contained_by_the_read_gate_db() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let caller = create_user(&pool, false).await;
            let owner = create_user(&pool, false).await;
            let (group, _g) = tdh::create_group(&pool).await;
            let (foreign_group, _fg) = tdh::create_group(&pool).await;
            add_group_member(&pool, caller, group).await;
            let state = tdh::build_state(pool.clone(), "/tmp");

            // Every repository is private and carries NO `role_assignments`
            // row, so the grant arm is the only one that can admit any of them.
            let repo_cases = [
                GrantCase::new("user-read", "user", caller, &["read"], true),
                GrantCase::new("user-admin", "user", caller, &["admin"], true),
                GrantCase::new("user-read-write", "user", caller, &["read", "write"], true),
                GrantCase::new("user-write", "user", caller, &["write"], false),
                GrantCase::new("user-delete", "user", caller, &["delete"], false),
                GrantCase::new("user-empty", "user", caller, &[], false),
                GrantCase::new("group-read", "group", group, &["read"], true),
                GrantCase::new("group-write", "group", group, &["write"], false),
                GrantCase::new(
                    "foreign-group-read",
                    "group",
                    foreign_group,
                    &["read"],
                    false,
                ),
            ];

            let mut repos: Vec<Uuid> = Vec::new();
            let mut projects: Vec<Uuid> = Vec::new();
            let mut cases: Vec<SeededCase> = Vec::new();

            for case in repo_cases {
                let repo = create_repo(&pool).await;
                tdh::grant_permission(
                    &pool,
                    case.principal_type,
                    case.principal_id,
                    "repository",
                    repo,
                    case.actions,
                )
                .await;
                let wh = insert_webhook(&pool, Some(owner), Some(repo)).await;
                repos.push(repo);
                cases.push(SeededCase {
                    label: case.label,
                    webhook: wh,
                    repo,
                    expected: case.expected,
                });
            }

            // Project-inherited grants: the repository itself carries no grant,
            // only its owning project does. Each gets its own project so the
            // `read` one cannot cover the `write` one.
            for (label, actions, expected) in [
                ("project-read", ["read"], true),
                ("project-write", ["write"], false),
            ] {
                let project = create_project(&pool).await;
                let repo = create_repo(&pool).await;
                sqlx::query("UPDATE repositories SET project_id = $2 WHERE id = $1")
                    .bind(repo)
                    .bind(project)
                    .execute(&pool)
                    .await
                    .expect("assign project");
                tdh::grant_permission(&pool, "user", caller, "project", project, &actions).await;
                let wh = insert_webhook(&pool, Some(owner), Some(repo)).await;
                repos.push(repo);
                projects.push(project);
                cases.push(SeededCase {
                    label,
                    webhook: wh,
                    repo,
                    expected,
                });
            }

            let bare = create_repo(&pool).await;
            let bare_wh = insert_webhook(&pool, Some(owner), Some(bare)).await;
            repos.push(bare);
            cases.push(SeededCase {
                label: "no-grant",
                webhook: bare_wh,
                repo: bare,
                expected: false,
            });

            let listed = list_ids(&state, caller).await;
            let mut violations: Vec<&str> = Vec::new();
            let mut wrong: Vec<String> = Vec::new();
            for case in &cases {
                let visible = listed.contains(&case.webhook);
                if visible != case.expected {
                    wrong.push(format!(
                        "{}: listed={visible} expected={}",
                        case.label, case.expected
                    ));
                }
                if visible && !read_gate(&pool, case.repo, caller).await {
                    violations.push(case.label);
                }
            }

            let mut targets = repos.clone();
            targets.extend_from_slice(&projects);
            delete_permissions_targeting(&pool, &targets).await;
            delete_groups(&pool, &[group, foreign_group]).await;
            cleanup(&pool, &repos, &[caller, owner]).await;
            sqlx::query("DELETE FROM projects WHERE id = ANY($1)")
                .bind(&projects)
                .execute(&pool)
                .await
                .ok();

            assert!(
                violations.is_empty(),
                "#3702/#3331: the listing returned webhooks on repositories the \
                 READ gate denies ({violations:?}) — it must never be wider than \
                 the gate that fronts a private repository's webhook URLs and \
                 secret metadata"
            );
            assert!(
                wrong.is_empty(),
                "#3702: grant-shape matrix disagreed with expectations: {wrong:?}"
            );
        }

        // ===================================================================
        // create_webhook — stamps created_by with the caller (ownership anchor).
        // ===================================================================

        #[tokio::test]
        async fn create_webhook_records_created_by() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            // #2321 G4: webhook creation is admin-only. Create as an admin
            // identity; `created_by` is still stamped with that caller, and the
            // NON-admin owner read path below must keep working for the same id.
            let creator = create_user(&pool, true).await;
            let state = tdh::build_state(pool.clone(), "/tmp");

            let resp = create_webhook(
                axum::extract::State(state.clone()),
                axum::Extension(auth_for(creator, true)),
                axum::Json(CreateWebhookRequest {
                    name: format!("created-by-{}", &creator.to_string()[..8]),
                    url: "http://198.51.100.9/hook".to_string(),
                    events: vec!["artifact_uploaded".to_string()],
                    repository_id: None,
                    headers: None,
                    secret: None,
                    payload_template: Default::default(),
                    event_schema_version: None,
                    signing_mode: Default::default(),
                }),
            )
            .await
            .expect("create webhook");

            let new_id = resp.0.webhook.id;
            let stored: Option<Uuid> =
                sqlx::query_scalar("SELECT created_by FROM webhooks WHERE id = $1")
                    .bind(new_id)
                    .fetch_one(&pool)
                    .await
                    .unwrap();
            assert_eq!(
                stored,
                Some(creator),
                "create_webhook must stamp created_by with the caller"
            );

            // And the creator can immediately reach it (owner path), confirming
            // the ownership anchor is wired through to the authz decision.
            assert!(get_webhook(
                axum::extract::State(state.clone()),
                axum::Extension(auth_for(creator, false)),
                axum::extract::Path(new_id),
            )
            .await
            .is_ok());

            cleanup(&pool, &[], &[creator]).await;
        }

        /// #4710: create, enable, disable, secret rotation and delete each
        /// write one audit row naming the admin and the webhook. The URL is
        /// recorded without its query string, and no row ever carries the
        /// signing secret.
        #[tokio::test]
        async fn webhook_lifecycle_is_audited() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            super::set_test_secret_key();
            let admin = create_user(&pool, true).await;
            let state = tdh::build_state(pool.clone(), "/tmp");
            let ext = || axum::Extension(auth_for(admin, true));

            let created = create_webhook(
                axum::extract::State(state.clone()),
                ext(),
                axum::Json(CreateWebhookRequest {
                    name: format!("audit4710-{}", &admin.to_string()[..8]),
                    url: "http://198.51.100.9/hook?token=leak4710".to_string(),
                    events: vec!["artifact_uploaded".to_string()],
                    repository_id: None,
                    headers: None,
                    secret: None,
                    payload_template: Default::default(),
                    event_schema_version: None,
                    signing_mode: Default::default(),
                }),
            )
            .await
            .expect("create webhook")
            .0;
            let id = created.webhook.id;
            let raw_secret = created.secret.clone().unwrap_or_default();
            let path = || axum::extract::Path(id);
            let state_ = || axum::extract::State(state.clone());
            assert!(disable_webhook(state_(), ext(), path()).await.is_ok());
            assert!(enable_webhook(state_(), ext(), path()).await.is_ok());
            let rotated = rotate_webhook_secret(state_(), ext(), path())
                .await
                .expect("rotate secret");
            assert_eq!(rotated.status(), axum::http::StatusCode::OK);
            assert!(delete_webhook(state_(), ext(), path()).await.is_ok());

            let mut rows = Vec::new();
            for action in [
                "WEBHOOK_CREATED",
                "WEBHOOK_SECRET_ROTATED",
                "WEBHOOK_DELETED",
            ] {
                rows.push(tdh::audit_row_eventually(&pool, id, action).await);
            }
            tdh::audit_count_eventually(&pool, id, "WEBHOOK_UPDATED", 2).await;
            let updates: Vec<serde_json::Value> = sqlx::query_scalar(
                "SELECT details FROM audit_log WHERE resource_id = $1 \
                 AND action = 'WEBHOOK_UPDATED' ORDER BY created_at",
            )
            .bind(id)
            .fetch_all(&pool)
            .await
            .expect("update rows");
            cleanup(&pool, &[], &[admin]).await;

            for row in &rows {
                assert_eq!(row.user_id, Some(admin));
                assert_eq!(row.resource_type, "webhook");
                assert_eq!(row.details["url"], "http://198.51.100.9/hook");
                assert_eq!(
                    row.details["events"],
                    serde_json::json!(["artifact_uploaded"])
                );
                let text = row.details.to_string();
                assert!(!text.contains("leak4710"), "query string recorded: {text}");
                assert!(
                    raw_secret.is_empty() || !text.contains(&raw_secret),
                    "webhook secret recorded: {text}"
                );
            }
            assert_eq!(rows[1].details["secret_rotated"], true);
            // Detached writes: the two rows may land in either order.
            let mut toggles: Vec<String> = updates
                .iter()
                .map(|d| d["is_enabled"].to_string())
                .collect();
            toggles.sort();
            assert_eq!(toggles, vec!["false", "true"]);
        }

        /// #4419: an event name the producer never emits (here the dotted
        /// EventBus spelling) is rejected with 400 naming the bad entry and
        /// the accepted set, and nothing is stored; the underscore spelling
        /// of the same event is accepted.
        #[tokio::test]
        async fn create_webhook_rejects_unknown_event_names() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let admin = create_user(&pool, true).await;
            let state = tdh::build_state(pool.clone(), "/tmp");
            let name = format!("evt-4419-{}", &admin.to_string()[..8]);
            let request = |events: serde_json::Value| -> CreateWebhookRequest {
                serde_json::from_value(serde_json::json!({
                    "name": name, "url": "http://198.51.100.9/hook", "events": events,
                }))
                .expect("request body")
            };

            let err = create_webhook(
                axum::extract::State(state.clone()),
                axum::Extension(auth_for(admin, true)),
                axum::Json(request(serde_json::json!(["artifact.uploaded"]))),
            )
            .await
            .expect_err("a dotted event name must be rejected");
            let msg = match &err {
                AppError::Validation(m) => m.clone(),
                other => panic!("expected a validation error, got {other:?}"),
            };
            assert_eq!(
                axum::response::IntoResponse::into_response(err).status(),
                axum::http::StatusCode::BAD_REQUEST
            );
            assert!(msg.contains("artifact.uploaded"), "{msg}");
            assert!(msg.contains("artifact_uploaded"), "{msg}");
            let stored: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM webhooks WHERE name = $1")
                .bind(&name)
                .fetch_one(&pool)
                .await
                .unwrap();
            assert_eq!(stored, 0, "a rejected create must not store a webhook");

            let created = create_webhook(
                axum::extract::State(state.clone()),
                axum::Extension(auth_for(admin, true)),
                axum::Json(request(serde_json::json!(["artifact_uploaded"]))),
            )
            .await
            .expect("the emitted event name is accepted");
            assert_eq!(created.0.webhook.events, vec!["artifact_uploaded"]);

            let _ = sqlx::query("DELETE FROM webhooks WHERE name = $1")
                .bind(&name)
                .execute(&pool)
                .await;
            cleanup(&pool, &[], &[admin]).await;
        }

        /// #2321 G4 (denial): a non-admin caller cannot create a webhook. The
        /// gate fires BEFORE URL validation / secret generation / any DB write,
        /// so a valid request body still returns 403.
        #[tokio::test]
        async fn create_webhook_requires_admin() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let creator = create_user(&pool, false).await;
            let state = tdh::build_state(pool.clone(), "/tmp");

            let result = create_webhook(
                axum::extract::State(state.clone()),
                axum::Extension(auth_for(creator, false)),
                axum::Json(CreateWebhookRequest {
                    name: "nonadmin-denied".to_string(),
                    url: "http://198.51.100.9/hook".to_string(),
                    events: vec!["artifact_uploaded".to_string()],
                    repository_id: None,
                    headers: None,
                    secret: None,
                    payload_template: Default::default(),
                    event_schema_version: None,
                    signing_mode: Default::default(),
                }),
            )
            .await;

            // Nothing must have been written.
            let count: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM webhooks WHERE created_by = $1")
                    .bind(creator)
                    .fetch_one(&pool)
                    .await
                    .unwrap();

            cleanup(&pool, &[], &[creator]).await;

            assert!(
                matches!(result, Err(AppError::Authorization(_))),
                "non-admin create_webhook must be 403, got: {result:?}"
            );
            assert_eq!(count, 0, "a denied create must not persist a webhook");
        }

        // ===================================================================
        // signing_mode (#921): delivery signing material loaded from the DB.
        // ===================================================================

        /// A webhook row written without `signing_mode` (every row that
        /// predates migration 264) is `hmac`, and the signing material the
        /// delivery paths load for it renders exactly the pre-#921 header.
        #[tokio::test]
        async fn hmac_default_webhook_delivery_is_byte_identical() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            // SECRET_ENV_LOCK not taken: see `instance_key_usable_with_test_key`.
            super::set_test_secret_key();
            let id = insert_webhook(&pool, None, None).await;
            let ct = super::encrypt_test_secret("whsec_current");
            sqlx::query("UPDATE webhooks SET secret_encrypted = $2 WHERE id = $1")
                .bind(id)
                .bind(&ct)
                .execute(&pool)
                .await
                .unwrap();
            let mode: String =
                sqlx::query_scalar("SELECT signing_mode FROM webhooks WHERE id = $1")
                    .bind(id)
                    .fetch_one(&pool)
                    .await
                    .unwrap();

            let signing = load_delivery_signing(&pool, id).await;
            sqlx::query("DELETE FROM webhooks WHERE id = $1")
                .bind(id)
                .execute(&pool)
                .await
                .ok();

            assert_eq!(mode, "hmac");
            assert!(signing.v2_keys.is_empty());
            let refs = signing.secret_refs();
            assert_eq!(refs, vec!["whsec_current"]);
            let body = br#"{"event":"artifact.uploaded"}"#;
            let inputs = super::sample_inputs(&refs, body);
            let h = build_delivery_request_headers(&inputs);
            let cur = "e63b1d3ddaa5c2696fc1f76f142509e122f6baa6c55fd010482b060a858f7017";
            let legacy = "4586d3971c966d41554b224a7fe762e2638266efe34320caebe19967f969c776";
            assert_eq!(
                super::header(&h, "X-ArtifactKeeper-Signature"),
                Some(format!("t=1700000000,v1={cur}").as_str())
            );
            assert_eq!(
                super::header(&h, "X-Webhook-Signature"),
                Some(format!("sha256={legacy}").as_str())
            );
        }

        /// End to end through the handlers: create an asymmetric webhook,
        /// load its delivery signing material, and verify the `v2=` token
        /// against the key set the public JWKS handler serves.
        #[tokio::test]
        async fn asymmetric_webhook_v2_verifies_against_served_jwks() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            if !super::instance_key_usable_with_test_key(&pool).await {
                return;
            }
            let admin = create_user(&pool, true).await;
            let state = tdh::build_state(pool.clone(), "/tmp");

            let created = create_webhook(
                axum::extract::State(state.clone()),
                axum::Extension(auth_for(admin, true)),
                axum::Json(CreateWebhookRequest {
                    name: format!("asym-{}", &admin.to_string()[..8]),
                    url: "http://198.51.100.9/hook".to_string(),
                    events: vec!["artifact_uploaded".to_string()],
                    repository_id: None,
                    headers: None,
                    secret: None,
                    payload_template: Default::default(),
                    event_schema_version: None,
                    signing_mode: SigningMode::Asymmetric,
                }),
            )
            .await
            .expect("create asymmetric webhook");
            let id = created.0.webhook.id;
            assert_eq!(created.0.webhook.signing_mode, SigningMode::Asymmetric);

            let fetched = get_webhook(
                axum::extract::State(state.clone()),
                axum::Extension(auth_for(admin, true)),
                axum::extract::Path(id),
            )
            .await
            .expect("get webhook");
            assert_eq!(fetched.0.signing_mode, SigningMode::Asymmetric);

            let signing = load_delivery_signing(&pool, id).await;
            let (cache_hdr, jwks) = get_webhook_jwks(axum::extract::State(state.clone()))
                .await
                .expect("jwks");
            let (_, again) = get_webhook_jwks(axum::extract::State(state.clone()))
                .await
                .expect("jwks again");

            sqlx::query("DELETE FROM webhooks WHERE id = $1")
                .bind(id)
                .execute(&pool)
                .await
                .ok();
            cleanup(&pool, &[], &[admin]).await;

            assert_eq!(cache_hdr[0].1, JWKS_CACHE_CONTROL);
            assert_eq!(jwks.0, again.0, "JWKS must be stable across fetches");
            assert!(signing.secrets.is_empty(), "asymmetric sends no v1 tokens");
            assert_eq!(signing.v2_keys.len(), 1);

            let refs = signing.secret_refs();
            let body = br#"{"event":"artifact.created"}"#;
            let mut inputs = super::sample_inputs(&refs, body);
            inputs.webhook_id = id;
            inputs.v2_keys = &signing.v2_keys;
            let h = build_delivery_request_headers(&inputs);
            assert!(super::header(&h, "X-Webhook-Signature").is_none());
            assert_eq!(
                super::header(&h, "X-ArtifactKeeper-Webhook-Id"),
                Some(id.to_string().as_str())
            );
            let sig = super::header(&h, "X-ArtifactKeeper-Signature").unwrap();
            let (ts, tokens) = crate::services::webhook_signing::parse_v2_tokens(sig).unwrap();
            for (kid, token) in tokens {
                let jwk = jwks
                    .0
                    .keys
                    .iter()
                    .find(|j| j.kid == kid)
                    .expect("v2 kid must be published in the JWKS");
                assert!(jwk.verify_v2(ts, id, body, &token));
                assert!(
                    !jwk.verify_v2(ts, Uuid::new_v4(), body, &token),
                    "a v2 signature must not verify for another webhook"
                );
            }
        }
    }

    // =======================================================================
    // Retry-delivery claims (Tier-2: no-op without DATABASE_URL)
    // =======================================================================

    mod retry_claim_tests {
        use super::*;
        use crate::api::handlers::test_db_helpers as tdh;

        async fn insert_claim_test_webhook(pool: &sqlx::PgPool) -> Uuid {
            let id = Uuid::new_v4();
            sqlx::query(
                "INSERT INTO webhooks (id, name, url, events, is_enabled) \
                 VALUES ($1, $2, 'http://198.51.100.7/hook', ARRAY['artifact.created'], true)",
            )
            .bind(id)
            .bind(format!("wh-claim-{}", &id.to_string()[..8]))
            .execute(pool)
            .await
            .expect("insert webhook");
            id
        }

        async fn insert_due_delivery(pool: &sqlx::PgPool, webhook_id: Uuid) -> Uuid {
            sqlx::query_scalar(
                "INSERT INTO webhook_deliveries \
                     (webhook_id, event, payload, success, attempts, max_attempts, next_retry_at) \
                 VALUES ($1, 'artifact.created', '{}'::jsonb, false, 1, 5, \
                         NOW() - INTERVAL '1 minute') \
                 RETURNING id",
            )
            .bind(webhook_id)
            .fetch_one(pool)
            .await
            .expect("insert delivery")
        }

        async fn cleanup_claim_test(pool: &sqlx::PgPool, webhook_id: Uuid) {
            let _ = sqlx::query("DELETE FROM webhook_deliveries WHERE webhook_id = $1")
                .bind(webhook_id)
                .execute(pool)
                .await;
            let _ = sqlx::query("DELETE FROM webhooks WHERE id = $1")
                .bind(webhook_id)
                .execute(pool)
                .await;
        }

        async fn release_test_claim(pool: &sqlx::PgPool, delivery: &Claimed<RetryDeliveryRow>) {
            let _ = sqlx::query(
                "UPDATE webhook_deliveries \
                 SET claimed_by = NULL, claim_token = NULL, claim_expires_at = NULL \
                 WHERE id = $1 AND claim_token = $2",
            )
            .bind(delivery.id)
            .bind(delivery.claim_token())
            .execute(pool)
            .await;
        }

        async fn release_foreign_test_claims(
            pool: &sqlx::PgPool,
            deliveries: &[Claimed<RetryDeliveryRow>],
            fixture_delivery_id: Uuid,
        ) {
            for delivery in deliveries {
                if delivery.id != fixture_delivery_id {
                    release_test_claim(pool, delivery).await;
                }
            }
        }

        async fn claim_fixture_delivery(
            pool: &sqlx::PgPool,
            fixture_delivery_id: Uuid,
            claimed_by: &str,
            claim_ttl_secs: f64,
        ) -> Claimed<RetryDeliveryRow> {
            // Scoped to the fixture's own webhook (#5825): the fair claim
            // takes every webhook's first due row before any second, so with
            // 50 or more other webhooks' rows due on the shared database the
            // instance-wide batch can skip the fixture on every pass.
            let webhook_id: Uuid =
                sqlx::query_scalar("SELECT webhook_id FROM webhook_deliveries WHERE id = $1")
                    .bind(fixture_delivery_id)
                    .fetch_one(pool)
                    .await
                    .expect("fixture delivery webhook");
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(750);

            loop {
                let mut claimed = claim_due_webhook_deliveries_for_webhooks(
                    pool,
                    &[webhook_id],
                    50,
                    claimed_by,
                    claim_ttl_secs,
                )
                .await
                .expect("claim ok");

                let fixture_index = claimed
                    .iter()
                    .position(|delivery| delivery.id == fixture_delivery_id);

                release_foreign_test_claims(pool, &claimed, fixture_delivery_id).await;

                if let Some(index) = fixture_index {
                    return claimed.swap_remove(index);
                }

                if tokio::time::Instant::now() >= deadline {
                    let row: Option<(Option<String>, Option<chrono::DateTime<chrono::Utc>>)> =
                        sqlx::query_as(
                            "SELECT claimed_by, claim_expires_at \
                             FROM webhook_deliveries WHERE id = $1",
                        )
                        .bind(fixture_delivery_id)
                        .fetch_optional(pool)
                        .await
                        .expect("fetch fixture delivery claim state");
                    panic!(
                        "fixture delivery {fixture_delivery_id} was not claimed by {claimed_by}; \
                         current claim state: {row:?}"
                    );
                }

                tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            }
        }

        /// The production delivery path, on the wire: an asymmetric webhook's
        /// queued delivery is sent by the retry worker to a mock receiver,
        /// which gets a `v2=` token bound to its webhook id (announced in
        /// `X-ArtifactKeeper-Webhook-Id`) that verifies against `load_jwks`,
        /// and no HMAC material. Only the fixture row is claimed and sent, so
        /// other tests' due deliveries are left alone.
        #[tokio::test]
        async fn retry_worker_sends_webhook_bound_v2_verifiable_against_jwks() {
            use wiremock::matchers::{method, path};
            use wiremock::{Mock, ResponseTemplate};

            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            if !instance_key_usable_with_test_key(&pool).await {
                return;
            }
            let (server, _ssrf_guard) = tdh::non_loopback_mock_server().await;
            Mock::given(method("POST"))
                .and(path("/hook"))
                .respond_with(ResponseTemplate::new(200))
                .mount(&server)
                .await;

            let webhook_id = Uuid::new_v4();
            sqlx::query(
                "INSERT INTO webhooks (id, name, url, events, is_enabled, signing_mode) \
                 VALUES ($1, $2, $3, ARRAY['artifact.created'], true, 'asymmetric')",
            )
            .bind(webhook_id)
            .bind(format!("wh-v2-{}", &webhook_id.to_string()[..8]))
            .bind(format!("{}/hook", server.uri()))
            .execute(&pool)
            .await
            .expect("insert asymmetric webhook");
            let delivery_id = insert_due_delivery(&pool, webhook_id).await;
            let claimed = claim_fixture_delivery(&pool, delivery_id, "test-v2-worker", 60.0).await;

            deliver_claimed_webhook_batch(&pool, std::slice::from_ref(&claimed))
                .await
                .expect("deliver claimed batch");

            let received = server.received_requests().await.expect("recording on");
            let success: bool =
                sqlx::query_scalar("SELECT success FROM webhook_deliveries WHERE id = $1")
                    .bind(delivery_id)
                    .fetch_one(&pool)
                    .await
                    .expect("delivery row");
            let jwks = crate::services::webhook_signing_keys::load_jwks(&pool)
                .await
                .expect("load jwks");
            cleanup_claim_test(&pool, webhook_id).await;

            assert!(
                success,
                "a 200 from the receiver marks the delivery successful"
            );
            assert_eq!(received.len(), 1);
            let req = &received[0];
            let hdr = |name: &str| {
                req.headers
                    .get(name)
                    .map(|v| v.to_str().expect("ascii header").to_string())
            };
            assert_eq!(
                hdr("x-artifactkeeper-webhook-id"),
                Some(webhook_id.to_string())
            );
            assert!(
                hdr("x-webhook-signature").is_none(),
                "asymmetric sends no HMAC"
            );
            let sig = hdr("x-artifactkeeper-signature").expect("signature header");
            assert!(!sig.contains("v1="), "asymmetric sends no v1 token: {sig}");
            let (ts, tokens) =
                crate::services::webhook_signing::parse_v2_tokens(&sig).expect("v2 token");
            assert_eq!(tokens.len(), 1);
            for (kid, token) in tokens {
                let jwk = jwks
                    .keys
                    .iter()
                    .find(|j| j.kid == kid)
                    .expect("v2 kid must be published in the JWKS");
                assert!(jwk.verify_v2(ts, webhook_id, &req.body, &token));
                assert!(!jwk.verify_v2(ts, Uuid::new_v4(), &req.body, &token));
            }
        }

        /// One due delivery is handed to exactly one claimer while the claim
        /// lives — the property that stops one failed delivery being POSTed
        /// once per replica per tick.
        #[tokio::test]
        async fn claim_due_webhook_deliveries_is_exactly_once() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let webhook_id = insert_claim_test_webhook(&pool).await;
            let delivery_id = insert_due_delivery(&pool, webhook_id).await;

            let first = claim_fixture_delivery(&pool, delivery_id, "replica-a", 60.0).await;
            assert_eq!(first.id, delivery_id);
            assert_eq!(first.claimed_by(), "replica-a");

            // Restricted to the fixture's webhook: an unrestricted claim would
            // hold every other test's due rows on the shared database.
            let second = claim_due_webhook_deliveries_for_webhooks(
                &pool,
                &[webhook_id],
                50,
                "replica-b",
                60.0,
            )
            .await
            .expect("claim ok");
            release_foreign_test_claims(&pool, &second, delivery_id).await;
            assert!(
                second.iter().all(|d| d.id != delivery_id),
                "a claimed delivery must not be handed to a second replica"
            );

            cleanup_claim_test(&pool, webhook_id).await;
        }

        /// A crashed owner's claim expires and the delivery becomes claimable
        /// again; the stale owner is then fenced out of both the pre-send
        /// extension and the dead-letter finalizer.
        #[tokio::test]
        async fn expired_webhook_claim_recovers_and_fences_stale_owner() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let webhook_id = insert_claim_test_webhook(&pool).await;
            let delivery_id = insert_due_delivery(&pool, webhook_id).await;

            // "Dead" owner claims with an already-expired TTL.
            let stale_delivery =
                claim_fixture_delivery(&pool, delivery_id, "replica-dead", -1.0).await;

            // A new owner can claim the same delivery once the TTL lapsed.
            let fresh_delivery =
                claim_fixture_delivery(&pool, delivery_id, "replica-new", 60.0).await;
            assert_eq!(fresh_delivery.id, delivery_id);
            assert_eq!(fresh_delivery.claimed_by(), "replica-new");

            // The stale owner cannot re-extend its lapsed claim before a send.
            assert!(
                !extend_webhook_delivery_claim(&pool, &stale_delivery, 60.0).await,
                "stale owner must not be able to extend a superseded claim"
            );

            // Nor can it dead-letter the row out from under the new owner.
            dead_letter_claimed_delivery(&pool, &stale_delivery).await;
            let next_retry_at: Option<chrono::DateTime<chrono::Utc>> =
                sqlx::query_scalar("SELECT next_retry_at FROM webhook_deliveries WHERE id = $1")
                    .bind(delivery_id)
                    .fetch_one(&pool)
                    .await
                    .expect("fetch delivery");
            assert!(
                next_retry_at.is_some(),
                "stale owner must not dead-letter a re-claimed delivery"
            );

            cleanup_claim_test(&pool, webhook_id).await;
        }

        // -------------------------------------------------------------------
        // Per-endpoint fairness (#5661, #5195)
        // -------------------------------------------------------------------

        async fn insert_url_webhook(pool: &sqlx::PgPool, url: &str) -> Uuid {
            let id = Uuid::new_v4();
            sqlx::query(
                "INSERT INTO webhooks (id, name, url, events, is_enabled) \
                 VALUES ($1, $2, $3, ARRAY['artifact.created'], true)",
            )
            .bind(id)
            .bind(format!("wh-fair-{}", &id.to_string()[..8]))
            .bind(url)
            .execute(pool)
            .await
            .expect("insert webhook");
            id
        }

        /// Insert `count` due deliveries for one webhook, `age_secs` overdue,
        /// each one second apart so their order is well defined.
        async fn insert_due_deliveries(
            pool: &sqlx::PgPool,
            webhook_id: Uuid,
            count: i32,
            age_secs: i32,
        ) -> Vec<Uuid> {
            sqlx::query_scalar(
                "INSERT INTO webhook_deliveries \
                     (webhook_id, event, payload, success, attempts, max_attempts, next_retry_at) \
                 SELECT $1, 'artifact.created', '{}'::jsonb, false, 1, 5, \
                        NOW() - make_interval(secs => ($3 - g)::double precision) \
                 FROM generate_series(1, $2) AS g \
                 ORDER BY g \
                 RETURNING id",
            )
            .bind(webhook_id)
            .bind(count)
            .bind(age_secs)
            .fetch_all(pool)
            .await
            .expect("insert due deliveries")
        }

        /// Claim until every fixture row is held by `claimed_by`, releasing
        /// rows that belong to other tests. Returned in claim order.
        async fn claim_fixture_deliveries(
            pool: &sqlx::PgPool,
            fixture_ids: &[Uuid],
            claimed_by: &str,
        ) -> Vec<Claimed<RetryDeliveryRow>> {
            // Restricted to the fixtures' webhooks (#5825), as in
            // `claim_fixture_delivery`.
            let webhook_ids: Vec<Uuid> = sqlx::query_scalar(
                "SELECT DISTINCT webhook_id FROM webhook_deliveries WHERE id = ANY($1)",
            )
            .bind(fixture_ids)
            .fetch_all(pool)
            .await
            .expect("fixture delivery webhooks");
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
            let mut held: Vec<Claimed<RetryDeliveryRow>> = Vec::new();
            while held.len() < fixture_ids.len() {
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "only {} of {} fixture deliveries were claimed",
                    held.len(),
                    fixture_ids.len()
                );
                let claimed = claim_due_webhook_deliveries_for_webhooks(
                    pool,
                    &webhook_ids,
                    50,
                    claimed_by,
                    120.0,
                )
                .await
                .expect("claim ok");
                for delivery in claimed {
                    if fixture_ids.contains(&delivery.id) {
                        held.push(delivery);
                    } else {
                        release_test_claim(pool, &delivery).await;
                    }
                }
                tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            }
            held
        }

        /// One webhook with a deep backlog of older due retries must not push
        /// another webhook's due delivery out of the batch: the claim is
        /// round-robin across webhooks, not the N oldest rows overall.
        #[tokio::test]
        async fn claim_is_round_robin_across_webhooks_not_oldest_first() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let dead = insert_url_webhook(&pool, "http://198.51.100.7/dead").await;
            let healthy = insert_url_webhook(&pool, "http://198.51.100.7/live").await;
            // 200 rows, all hours older than the healthy row: on an
            // oldest-first claim of 50 they fill every slot, even if another
            // test is holding up to 50 of them at the same moment.
            insert_due_deliveries(&pool, dead, 200, 7200).await;
            let healthy_row = insert_due_delivery(&pool, healthy).await;

            let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(750);
            let mut dead_claimed = 0usize;
            let mut healthy_claimed = false;
            while !healthy_claimed && tokio::time::Instant::now() < deadline {
                // Restricted to this test's two webhooks (#5825): the
                // round-robin ranking among them is what is under test, and
                // other tests' due rows on the shared database must not fill
                // the batch.
                let claimed = claim_due_webhook_deliveries_for_webhooks(
                    &pool,
                    &[dead, healthy],
                    50,
                    "fairness-test",
                    60.0,
                )
                .await
                .expect("claim ok");
                for delivery in &claimed {
                    if delivery.id == healthy_row {
                        healthy_claimed = true;
                    } else if delivery.webhook_id == dead {
                        dead_claimed += 1;
                    }
                    release_test_claim(&pool, delivery).await;
                }
                tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            }

            cleanup_claim_test(&pool, dead).await;
            cleanup_claim_test(&pool, healthy).await;

            assert!(
                healthy_claimed,
                "the healthy webhook's due delivery must be claimed despite the other \
                 webhook's backlog of older retries"
            );
            assert!(
                dead_claimed > 0,
                "the backlogged webhook still gets the remaining batch slots"
            );
        }

        /// A receiver that never answers must not hold up another webhook's
        /// deliveries claimed in the same batch. The dead endpoint's rows are
        /// first in the batch; the healthy endpoint's rows must still be
        /// delivered well inside one 30 s send timeout.
        #[tokio::test]
        async fn dead_receiver_does_not_hold_up_healthy_webhook_deliveries() {
            use wiremock::matchers::{method, path};
            use wiremock::{Mock, ResponseTemplate};

            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let (server, _ssrf_guard) = tdh::non_loopback_mock_server().await;
            Mock::given(method("POST"))
                .and(path("/dead"))
                .respond_with(
                    ResponseTemplate::new(200).set_delay(std::time::Duration::from_secs(120)),
                )
                .mount(&server)
                .await;
            Mock::given(method("POST"))
                .and(path("/live"))
                .respond_with(ResponseTemplate::new(200))
                .mount(&server)
                .await;

            let dead = insert_url_webhook(&pool, &format!("{}/dead", server.uri())).await;
            let healthy = insert_url_webhook(&pool, &format!("{}/live", server.uri())).await;
            let dead_rows = insert_due_deliveries(&pool, dead, 3, 7200).await;
            let healthy_rows = insert_due_deliveries(&pool, healthy, 3, 60).await;

            let mut fixture: Vec<Uuid> = dead_rows.clone();
            fixture.extend(&healthy_rows);
            let mut claimed = claim_fixture_deliveries(&pool, &fixture, "dead-receiver-test").await;
            // Dead endpoint's rows first, as an oldest-first batch orders them.
            claimed.sort_by_key(|d| !dead_rows.contains(&d.id));

            let batch_pool = pool.clone();
            let batch =
                tokio::spawn(
                    async move { deliver_claimed_webhook_batch(&batch_pool, &claimed).await },
                );

            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
            let mut delivered = 0i64;
            while tokio::time::Instant::now() < deadline {
                delivered = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM webhook_deliveries \
                     WHERE webhook_id = $1 AND success = true",
                )
                .bind(healthy)
                .fetch_one(&pool)
                .await
                .expect("count delivered");
                if delivered == healthy_rows.len() as i64 {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
            batch.abort();

            cleanup_claim_test(&pool, dead).await;
            cleanup_claim_test(&pool, healthy).await;

            assert_eq!(
                delivered,
                healthy_rows.len() as i64,
                "the healthy webhook's deliveries must complete while the dead receiver hangs"
            );
        }

        /// After one failed send to an endpoint, its other deliveries in the
        /// same pass are released unattempted (attempts and next_retry_at
        /// unchanged) rather than each being sent to a receiver that just
        /// failed. The failed row itself follows normal backoff.
        #[tokio::test]
        async fn failed_send_defers_rest_of_that_webhooks_batch() {
            use wiremock::matchers::{method, path};
            use wiremock::{Mock, ResponseTemplate};

            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let (server, _ssrf_guard) = tdh::non_loopback_mock_server().await;
            Mock::given(method("POST"))
                .and(path("/fail"))
                .respond_with(ResponseTemplate::new(503))
                .mount(&server)
                .await;

            let webhook = insert_url_webhook(&pool, &format!("{}/fail", server.uri())).await;
            let rows = insert_due_deliveries(&pool, webhook, 3, 600).await;
            let claimed = claim_fixture_deliveries(&pool, &rows, "defer-test").await;

            deliver_claimed_webhook_batch(&pool, &claimed)
                .await
                .expect("deliver claimed batch");

            let received = server.received_requests().await.expect("recording on");
            let states: Vec<(Uuid, i32, bool, bool)> = sqlx::query_as(
                "SELECT id, attempts, claim_token IS NULL, next_retry_at > NOW() \
                 FROM webhook_deliveries WHERE webhook_id = $1 ORDER BY next_retry_at",
            )
            .bind(webhook)
            .fetch_all(&pool)
            .await
            .expect("delivery states");
            let backoff = endpoint_backoff_state(&pool, webhook).await;
            let reclaimed = claim_due_webhook_deliveries_for_webhooks(
                &pool,
                &[webhook],
                50,
                "defer-test",
                60.0,
            )
            .await
            .expect("claim ok")
            .len();
            cleanup_claim_test(&pool, webhook).await;

            assert_eq!(received.len(), 1, "one send to a failing endpoint per pass");
            let attempted: Vec<_> = states.iter().filter(|s| s.1 == 2).collect();
            assert_eq!(
                attempted.len(),
                1,
                "exactly one row was attempted: {states:?}"
            );
            assert_eq!(
                attempted[0].0, rows[0],
                "the oldest due row is attempted first"
            );
            assert!(
                attempted[0].3,
                "the failed row is rescheduled into the future"
            );
            for s in states.iter().filter(|s| s.0 != rows[0]) {
                assert_eq!(s.1, 1, "deferred rows keep their attempt count: {s:?}");
                assert!(s.2, "deferred rows are released for the next pass: {s:?}");
                assert!(!s.3, "deferred rows stay due: {s:?}");
            }
            assert_eq!(backoff.0, 1, "one failed send to the endpoint is counted");
            assert!(
                backoff.1.is_some_and(|secs| secs > 0.0),
                "the endpoint backs off after a failed send: {backoff:?}"
            );
            assert_eq!(
                reclaimed, 0,
                "an endpoint in backoff is not claimed, so its deferred rows wait"
            );
        }

        // -------------------------------------------------------------------
        // Per-endpoint lanes, backoff and the non-blocking worker (#5195)
        // -------------------------------------------------------------------

        async fn endpoint_backoff_state(
            pool: &sqlx::PgPool,
            webhook_id: Uuid,
        ) -> (i32, Option<f64>) {
            sqlx::query_as(
                "SELECT delivery_failures, \
                        EXTRACT(EPOCH FROM (delivery_backoff_until - NOW()))::float8 \
                 FROM webhooks WHERE id = $1",
            )
            .bind(webhook_id)
            .fetch_one(pool)
            .await
            .expect("webhook backoff state")
        }

        async fn count_delivered(pool: &sqlx::PgPool, webhook_id: Uuid) -> i64 {
            sqlx::query_scalar(
                "SELECT COUNT(*) FROM webhook_deliveries WHERE webhook_id = $1 AND success = true",
            )
            .bind(webhook_id)
            .fetch_one(pool)
            .await
            .expect("count delivered")
        }

        /// Poll until `webhook_id` has `want` delivered rows or `within` ends;
        /// returns the count seen last.
        async fn wait_delivered(
            pool: &sqlx::PgPool,
            webhook_id: Uuid,
            want: i64,
            within: std::time::Duration,
        ) -> i64 {
            let deadline = tokio::time::Instant::now() + within;
            loop {
                let n = count_delivered(pool, webhook_id).await;
                if n >= want || tokio::time::Instant::now() >= deadline {
                    return n;
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        }

        /// One lane per endpoint across replicas: while one owner holds a
        /// webhook's oldest due rows, another claimer gets none of that
        /// webhook's rows, not even newer ones, so the endpoint's deliveries
        /// are not sent out of order by two replicas at once.
        #[tokio::test]
        async fn claim_skips_a_webhook_whose_lane_is_in_flight() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let webhook = insert_url_webhook(&pool, "http://198.51.100.7/busy").await;
            let rows = insert_due_deliveries(&pool, webhook, 3, 600).await;
            let held = claim_fixture_deliveries(&pool, &rows, "replica-a").await;
            insert_due_delivery(&pool, webhook).await;

            let other =
                claim_due_webhook_deliveries_for_webhooks(&pool, &[webhook], 50, "replica-b", 60.0)
                    .await
                    .expect("claim ok");
            let other_count = other.len();
            for d in &other {
                release_test_claim(&pool, d).await;
            }
            for d in &held {
                release_test_claim(&pool, d).await;
            }
            let after =
                claim_due_webhook_deliveries_for_webhooks(&pool, &[webhook], 50, "replica-b", 60.0)
                    .await
                    .expect("claim ok");
            let after_count = after.len();
            cleanup_claim_test(&pool, webhook).await;

            assert_eq!(
                other_count, 0,
                "a webhook with a lane in flight is not claimed again"
            );
            assert_eq!(
                after_count, 4,
                "once released, all four due rows are claimable"
            );
        }

        /// A webhook contributes at most `WEBHOOK_LANE_ROWS` rows to one claim,
        /// its oldest due ones, in order.
        #[tokio::test]
        async fn claim_takes_a_bounded_lane_of_the_oldest_rows_per_webhook() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let webhook = insert_url_webhook(&pool, "http://198.51.100.7/deep").await;
            let rows = insert_due_deliveries(&pool, webhook, 25, 600).await;

            let claimed =
                claim_due_webhook_deliveries_for_webhooks(&pool, &[webhook], 50, "lane-cap", 60.0)
                    .await
                    .expect("claim ok");
            let ids: Vec<Uuid> = claimed.iter().map(|d| d.id).collect();
            cleanup_claim_test(&pool, webhook).await;

            assert_eq!(ids, rows[..WEBHOOK_LANE_ROWS as usize].to_vec());
        }

        /// A webhook in endpoint backoff is not claimed; once the backoff has
        /// elapsed it is.
        #[tokio::test]
        async fn claim_skips_a_webhook_in_endpoint_backoff() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let webhook = insert_url_webhook(&pool, "http://198.51.100.7/backoff").await;
            insert_due_deliveries(&pool, webhook, 2, 600).await;
            let set_backoff = |secs: i32| {
                sqlx::query(
                    "UPDATE webhooks SET delivery_failures = 2, \
                     delivery_backoff_until = NOW() + make_interval(secs => $2) WHERE id = $1",
                )
                .bind(webhook)
                .bind(secs as f64)
                .execute(&pool)
            };

            set_backoff(600).await.expect("set backoff");
            let during =
                claim_due_webhook_deliveries_for_webhooks(&pool, &[webhook], 50, "bo", 60.0)
                    .await
                    .expect("claim ok")
                    .len();
            set_backoff(-1).await.expect("end backoff");
            let after =
                claim_due_webhook_deliveries_for_webhooks(&pool, &[webhook], 50, "bo", 60.0)
                    .await
                    .expect("claim ok")
                    .len();
            cleanup_claim_test(&pool, webhook).await;

            assert_eq!(
                during, 0,
                "no rows are claimed while the endpoint backs off"
            );
            assert_eq!(after, 2, "rows are claimed again once the backoff elapsed");
        }

        /// Consecutive failures lengthen the endpoint backoff along the retry
        /// schedule; a successful send clears it.
        #[tokio::test]
        async fn endpoint_backoff_grows_with_failures_and_success_clears_it() {
            use wiremock::matchers::{method, path};
            use wiremock::{Mock, ResponseTemplate};

            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let webhook = insert_url_webhook(&pool, "http://198.51.100.7/x").await;
            back_off_webhook_endpoint(&pool, webhook, 0, false).await;
            let first = endpoint_backoff_state(&pool, webhook).await;
            back_off_webhook_endpoint(&pool, webhook, 0, false).await;
            let second = endpoint_backoff_state(&pool, webhook).await;

            let (server, _ssrf_guard) = tdh::non_loopback_mock_server().await;
            Mock::given(method("POST"))
                .and(path("/ok"))
                .respond_with(ResponseTemplate::new(200))
                .mount(&server)
                .await;
            sqlx::query(
                "UPDATE webhooks SET url = $2, delivery_backoff_until = NOW() - INTERVAL '1 second' \
                 WHERE id = $1",
            )
            .bind(webhook)
            .bind(format!("{}/ok", server.uri()))
            .execute(&pool)
            .await
            .expect("point at the live receiver");
            let rows = insert_due_deliveries(&pool, webhook, 1, 60).await;
            let claimed = claim_fixture_deliveries(&pool, &rows, "recover-test").await;
            deliver_claimed_webhook_batch(&pool, &claimed)
                .await
                .expect("deliver");
            let cleared = endpoint_backoff_state(&pool, webhook).await;
            cleanup_claim_test(&pool, webhook).await;

            assert_eq!(first.0, 1);
            let b1 = first.1.expect("first backoff set");
            assert!((20.0..=40.0).contains(&b1), "first backoff ~30 s: {b1}");
            assert_eq!(second.0, 2);
            let b2 = second.1.expect("second backoff set");
            assert!((45.0..=75.0).contains(&b2), "second backoff ~60 s: {b2}");
            assert_eq!(cleared, (0, None), "a delivered send clears the backoff");
        }

        /// The worker never waits for a send (#5195): with a receiver that
        /// hangs, dispatch returns at once, the healthy webhook is delivered,
        /// and a delivery enqueued for it later goes out on the next dispatch
        /// while the hanging lane is still open.
        #[tokio::test]
        async fn dispatch_does_not_wait_for_a_hanging_receiver() {
            use wiremock::matchers::{method, path};
            use wiremock::{Mock, ResponseTemplate};

            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let (server, _ssrf_guard) = tdh::non_loopback_mock_server().await;
            Mock::given(method("POST"))
                .and(path("/hang"))
                .respond_with(
                    ResponseTemplate::new(200).set_delay(std::time::Duration::from_secs(120)),
                )
                .mount(&server)
                .await;
            Mock::given(method("POST"))
                .and(path("/live"))
                .respond_with(ResponseTemplate::new(200))
                .mount(&server)
                .await;
            let dead = insert_url_webhook(&pool, &format!("{}/hang", server.uri())).await;
            let live = insert_url_webhook(&pool, &format!("{}/live", server.uri())).await;
            insert_due_deliveries(&pool, dead, 3, 7200).await;
            insert_due_deliveries(&pool, live, 1, 60).await;

            let client = webhook_delivery_client().expect("client");
            let lanes =
                std::sync::Arc::new(tokio::sync::Semaphore::new(WEBHOOK_DELIVERY_CONCURRENCY));
            let only = Some(vec![dead, live]);
            let started_at = tokio::time::Instant::now();
            let started = dispatch_due_webhook_lanes(&pool, &client, &lanes, only.clone())
                .await
                .expect("dispatch");
            let dispatch_took = started_at.elapsed();
            let first = wait_delivered(&pool, live, 1, std::time::Duration::from_secs(5)).await;

            insert_due_delivery(&pool, live).await;
            let again = dispatch_due_webhook_lanes(&pool, &client, &lanes, only)
                .await
                .expect("dispatch");
            let second = wait_delivered(&pool, live, 2, std::time::Duration::from_secs(5)).await;
            let open_lanes = WEBHOOK_DELIVERY_CONCURRENCY - lanes.available_permits();
            cleanup_claim_test(&pool, dead).await;
            cleanup_claim_test(&pool, live).await;

            assert_eq!(started, 2, "one lane per webhook");
            assert!(
                dispatch_took < std::time::Duration::from_secs(5),
                "dispatch must not wait for sends: {dispatch_took:?}"
            );
            assert_eq!(first, 1, "the healthy webhook is delivered at once");
            assert_eq!(again, 1, "only the healthy webhook gets a new lane");
            assert_eq!(second, 2, "a later delivery is not held behind the hang");
            assert_eq!(open_lanes, 1, "the hanging lane is still open");
        }

        #[test]
        fn endpoint_backoff_follows_the_retry_schedule_up_to_five_minutes() {
            let max = WEBHOOK_ENDPOINT_BACKOFF_MAX_SECS_DEFAULT;
            assert_eq!(webhook_endpoint_backoff_base_secs(0, max), 30);
            assert_eq!(webhook_endpoint_backoff_base_secs(1, max), 30);
            assert_eq!(webhook_endpoint_backoff_base_secs(2, max), 60);
            assert_eq!(webhook_endpoint_backoff_base_secs(3, max), 120);
            assert_eq!(webhook_endpoint_backoff_base_secs(4, max), 300);
            assert_eq!(webhook_endpoint_backoff_base_secs(12, max), 300);
            assert_eq!(webhook_endpoint_backoff_schedule(0, 5, 7), vec![5.0]);
            assert_eq!(webhook_endpoint_backoff_schedule(0, 30, 7), vec![30.0]);
            assert!(
                webhook_endpoint_backoff_schedule(max, 400, 7)
                    .iter()
                    .all(|s| *s == 400.0),
                "no step is shorter than the poll interval"
            );
            let long = webhook_endpoint_backoff_schedule(1_000_000, 5, 7);
            assert_eq!(
                long.len(),
                12,
                "the schedule ends at the retry table's last step"
            );
            let steps = webhook_endpoint_backoff_schedule(max, 5, 7);
            assert_eq!(steps.len(), 4);
            for (step, base) in steps.iter().zip([30.0, 60.0, 120.0, 300.0]) {
                assert!(
                    (base * 0.8..=base * 1.2).contains(step),
                    "{step} not within 20% of {base}"
                );
            }
        }

        #[test]
        fn env_seconds_fall_back_on_unset_negative_or_junk_values() {
            assert_eq!(parse_env_secs(None, 5), 5);
            assert_eq!(parse_env_secs(Some(" 30 "), 5), 30);
            assert_eq!(parse_env_secs(Some("0"), 300), 0);
            assert_eq!(parse_env_secs(Some("-1"), 300), 300);
            assert_eq!(parse_env_secs(Some("soon"), 300), 300);
        }

        #[test]
        fn group_by_webhook_keeps_claim_order_within_and_across_lanes() {
            let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
            let rows = vec![(a, 1), (b, 2), (a, 3), (b, 4), (a, 5)];
            let lanes = group_by_webhook(rows.into_iter(), |r| r.0);
            assert_eq!(
                lanes,
                vec![vec![(a, 1), (a, 3), (a, 5)], vec![(b, 2), (b, 4)]]
            );
        }

        #[test]
        fn backlog_gauge_zeroes_webhooks_that_drained() {
            let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
            let previous: std::collections::HashSet<Uuid> = [a, b].into_iter().collect();
            let now = report_webhook_backlog(&previous, &[(a, 3)]);
            assert_eq!(now, [a].into_iter().collect());
            assert!(report_webhook_backlog(&now, &[]).is_empty());
        }

        #[tokio::test]
        async fn wake_before_the_worker_waits_is_not_lost() {
            wake_webhook_delivery_worker();
            assert!(tokio::time::timeout(
                std::time::Duration::from_secs(1),
                WEBHOOK_DELIVERY_WAKE.notified()
            )
            .await
            .is_ok());
        }

        // -------------------------------------------------------------------
        // Review fixes (#5195): failure classes, restart, per-endpoint lock
        // -------------------------------------------------------------------

        #[test]
        fn payload_rejections_are_the_deliverys_failure_not_the_endpoints() {
            for status in [400, 409, 413, 415, 422] {
                assert!(!is_endpoint_level_failure(Some(status)), "{status}");
            }
            for status in [None, Some(301), Some(401), Some(403), Some(404), Some(408)] {
                assert!(is_endpoint_level_failure(status), "{status:?}");
            }
            for status in [Some(410), Some(429), Some(500), Some(502), Some(503)] {
                assert!(is_endpoint_level_failure(status), "{status:?}");
            }
        }

        #[test]
        fn a_claim_keeps_lanes_for_healthy_endpoints() {
            assert_eq!(failing_lane_cap(8), 6);
            assert_eq!(failing_lane_cap(3), 1);
            assert_eq!(failing_lane_cap(2), 0);
            assert_eq!(failing_lane_cap(1), 0);
        }

        /// An endpoint that rejects one payload (422) is not backed off: the
        /// rejected delivery is rescheduled and the lane goes on to the
        /// endpoint's other deliveries.
        #[tokio::test]
        async fn payload_rejection_reschedules_only_that_delivery() {
            use wiremock::matchers::{method, path};
            use wiremock::{Mock, ResponseTemplate};

            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let (server, _ssrf_guard) = tdh::non_loopback_mock_server().await;
            Mock::given(method("POST"))
                .and(path("/reject"))
                .respond_with(ResponseTemplate::new(422))
                .mount(&server)
                .await;
            let webhook = insert_url_webhook(&pool, &format!("{}/reject", server.uri())).await;
            let rows = insert_due_deliveries(&pool, webhook, 3, 600).await;
            let claimed = claim_fixture_deliveries(&pool, &rows, "reject-test").await;
            deliver_claimed_webhook_batch(&pool, &claimed)
                .await
                .expect("deliver");

            let received = server.received_requests().await.expect("recording on");
            let state = endpoint_backoff_state(&pool, webhook).await;
            let rescheduled: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM webhook_deliveries \
                 WHERE webhook_id = $1 AND attempts = 2 AND next_retry_at > NOW()",
            )
            .bind(webhook)
            .fetch_one(&pool)
            .await
            .expect("count rescheduled");
            cleanup_claim_test(&pool, webhook).await;

            assert_eq!(received.len(), 3, "every delivery in the lane is sent");
            assert_eq!(
                rescheduled, 3,
                "each rejected delivery follows its own retry"
            );
            assert_eq!(state, (0, None), "the endpoint is not backed off");
        }

        /// A lane that delivered and then hit an endpoint-level failure
        /// restarts the endpoint's count at 1 instead of climbing from an
        /// earlier streak, so a mostly-working endpoint stays at the first
        /// backoff step.
        #[tokio::test]
        async fn a_failure_after_a_delivery_in_the_lane_restarts_the_count() {
            use wiremock::matchers::{method, path};
            use wiremock::{Mock, ResponseTemplate};

            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let (server, _ssrf_guard) = tdh::non_loopback_mock_server().await;
            Mock::given(method("POST"))
                .and(path("/flaky"))
                .respond_with(ResponseTemplate::new(200))
                .up_to_n_times(1)
                .with_priority(1)
                .mount(&server)
                .await;
            Mock::given(method("POST"))
                .and(path("/flaky"))
                .respond_with(ResponseTemplate::new(503))
                .with_priority(2)
                .mount(&server)
                .await;
            let webhook = insert_url_webhook(&pool, &format!("{}/flaky", server.uri())).await;
            sqlx::query("UPDATE webhooks SET delivery_failures = 3 WHERE id = $1")
                .bind(webhook)
                .execute(&pool)
                .await
                .expect("seed a failure streak");
            let rows = insert_due_deliveries(&pool, webhook, 3, 600).await;
            let claimed = claim_fixture_deliveries(&pool, &rows, "restart-test").await;
            deliver_claimed_webhook_batch(&pool, &claimed)
                .await
                .expect("deliver");
            let (failures, backoff) = endpoint_backoff_state(&pool, webhook).await;
            cleanup_claim_test(&pool, webhook).await;

            assert_eq!(failures, 1, "the streak restarts after a delivery");
            let secs = backoff.expect("backed off");
            assert!((20.0..=40.0).contains(&secs), "first step, ~30 s: {secs}");
        }

        /// While another claimer holds a webhook's claim lock (its claim
        /// transaction is open), this claim takes none of that webhook's rows.
        #[tokio::test]
        async fn claim_skips_a_webhook_another_claimer_is_locking() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let webhook = insert_url_webhook(&pool, "http://198.51.100.7/locked").await;
            insert_due_deliveries(&pool, webhook, 3, 600).await;
            let mut other = pool.begin().await.expect("begin");
            sqlx::query("SELECT pg_advisory_xact_lock($1, hashtext($2::text))")
                .bind(WEBHOOK_CLAIM_LOCK_CLASS)
                .bind(webhook.to_string())
                .execute(&mut *other)
                .await
                .expect("take the claim lock");
            let during =
                claim_due_webhook_deliveries_for_webhooks(&pool, &[webhook], 50, "lock-b", 60.0)
                    .await
                    .expect("claim ok")
                    .len();
            other.rollback().await.expect("release");
            let after =
                claim_due_webhook_deliveries_for_webhooks(&pool, &[webhook], 50, "lock-b", 60.0)
                    .await
                    .expect("claim ok")
                    .len();
            cleanup_claim_test(&pool, webhook).await;

            assert_eq!(during, 0, "a webhook locked by another claimer is skipped");
            assert_eq!(after, 3, "once the lock is released its rows are claimable");
        }

        /// Many claimers racing for one webhook: exactly one of them gets a
        /// lane, every time, while new deliveries keep arriving.
        #[tokio::test]
        async fn racing_claimers_give_one_endpoint_one_lane() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let webhook = insert_url_webhook(&pool, "http://198.51.100.7/race").await;
            insert_due_deliveries(&pool, webhook, 5, 600).await;
            for round in 0..15 {
                let mut tasks = Vec::new();
                for c in 0..8 {
                    let pool = pool.clone();
                    tasks.push(tokio::spawn(async move {
                        let by = format!("racer-{c}");
                        claim_due_webhook_deliveries_for_webhooks(&pool, &[webhook], 50, &by, 60.0)
                            .await
                            .expect("claim ok")
                    }));
                }
                // A delivery enqueued mid-race must not open a second lane.
                insert_due_delivery(&pool, webhook).await;
                let mut winners = std::collections::HashSet::new();
                let mut all = Vec::new();
                for t in tasks {
                    for d in t.await.expect("join") {
                        winners.insert(d.claimed_by().to_string());
                        all.push(d);
                    }
                }
                // A claimer that starts after the winner committed sees its
                // claims and gets nothing; one that raced it is locked out.
                let late =
                    claim_due_webhook_deliveries_for_webhooks(&pool, &[webhook], 50, "late", 60.0)
                        .await
                        .expect("claim ok");
                let late_count = late.len();
                for d in all.iter().chain(late.iter()) {
                    release_test_claim(&pool, d).await;
                }
                assert!(
                    winners.len() <= 1,
                    "round {round}: {winners:?} all got lanes"
                );
                assert_eq!(
                    late_count, 0,
                    "round {round}: a lane was open, nothing more"
                );
            }
            cleanup_claim_test(&pool, webhook).await;
        }
    }
}

#[cfg(ak_test_shard = "handlers-2")]
#[cfg(test)]
mod scoped_admin_gate_tests {
    use super::*;
    use crate::api::handlers::test_db_helpers as tdh;

    /// An admin principal whose credential is restricted to another
    /// repository (as if `with_scope_gated_admin` had kept `is_admin`): the
    /// handler gate must refuse it on its own (#3901, GHSA-8jr5-m466-gr96).
    fn scoped_admin() -> crate::api::middleware::auth::AuthExtension {
        let mut a =
            crate::api::handlers::test_db_helpers::admin_auth(uuid::Uuid::new_v4(), "scoped-admin");
        a.is_api_token = true;
        a.scopes = Some(vec!["admin".to_string()]);
        a.allowed_repo_ids =
            crate::models::access_scope::AccessScope::Restricted(vec![uuid::Uuid::new_v4()]);
        a
    }

    fn forbidden<T: std::fmt::Debug>(r: &crate::error::Result<T>) -> bool {
        matches!(r, Err(crate::error::AppError::Authorization(_)))
    }

    #[tokio::test]
    async fn scoped_admin_cannot_create_a_webhook() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_b, _kb, _db) = tdh::create_repo(&pool, "local", "generic").await;
        let (owner, _) = tdh::create_user(&pool).await;
        let state = tdh::build_state(pool.clone(), "/tmp");
        let body: CreateWebhookRequest = serde_json::from_value(serde_json::json!({
            "name": "scoped-admin-hook",
            "url": "https://hooks.example.com/scoped-admin",
            "events": ["artifact_uploaded"],
            "repository_id": repo_b,
        }))
        .expect("webhook body");
        let r = create_webhook(State(state), Extension(scoped_admin()), Json(body))
            .await
            .map(|_| ());
        let _ = sqlx::query("DELETE FROM webhooks WHERE repository_id = $1")
            .bind(repo_b)
            .execute(&pool)
            .await;
        tdh::cleanup(&pool, repo_b, owner).await;
        assert!(forbidden(&r), "webhook create: {r:?}");
    }
}

#[cfg(ak_test_shard = "router")]
#[cfg(test)]
mod url_masking_tests {
    use super::{delivery_body_for_reader, webhook_url_for_reader};
    use crate::api::handlers::test_db_helpers as tdh;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};

    const SECRETS: [&str; 3] = ["userinfoSecret", "pathSecret", "querySecret"];
    const FULL_URL: &str = "https://hookuser:userinfoSecret@198.51.100.9:8443/services/T0/B0/pathSecret?token=querySecret";
    const MASKED_URL: &str = "https://198.51.100.9:8443/***";

    #[test]
    fn non_admin_reads_only_the_origin_of_a_webhook_url() {
        for (raw, masked) in [
            (FULL_URL, MASKED_URL),
            (
                "https://hooks.example.com/services/T0/B0/pathSecret",
                "https://hooks.example.com/***",
            ),
            (
                "http://hooks.example.com?token=querySecret",
                "http://hooks.example.com/***",
            ),
            (
                "http://userinfoSecret@hooks.example.com/",
                "http://hooks.example.com/***",
            ),
            (
                "http://hooks.example.com/#pathSecret",
                "http://hooks.example.com/***",
            ),
            (
                "http://[2001:db8::9]:9000/x",
                "http://[2001:db8::9]:9000/***",
            ),
            ("https://hooks.example.com", "https://hooks.example.com/"),
            ("pathSecret, not a URL", "***"),
        ] {
            assert_eq!(webhook_url_for_reader(raw.to_string(), false), masked);
            assert_eq!(webhook_url_for_reader(raw.to_string(), true), raw);
        }
    }

    #[test]
    fn non_admin_reads_a_transport_error_without_the_webhook_url() {
        let stored = Some(format!("error sending request for url ({FULL_URL})"));
        assert_eq!(
            delivery_body_for_reader(stored.clone(), None, false).as_deref(),
            Some("error sending request")
        );
        assert_eq!(delivery_body_for_reader(stored.clone(), None, true), stored);
        // A receiver's own answer is returned as it is.
        let answer = Some("no handler for url (/x)".to_string());
        assert_eq!(
            delivery_body_for_reader(answer.clone(), Some(404), false),
            answer
        );
        assert_eq!(delivery_body_for_reader(None, None, false), None);
    }

    async fn get_json(
        fx: &tdh::Fixture,
        uri: &str,
        bearer: &str,
    ) -> (StatusCode, serde_json::Value) {
        let request = Request::builder()
            .uri(uri)
            .header("authorization", bearer)
            .body(Body::empty())
            .expect("request");
        let router = crate::api::routes::create_router(fx.state.clone());
        let (status, body) = tdh::send(router, request).await;
        (status, serde_json::from_slice(&body).unwrap_or_default())
    }

    /// A repository reader sees where a webhook points, not the credentials in
    /// its URL, by id and in the listing. An administrator still reads it all.
    #[tokio::test]
    async fn repository_reader_does_not_read_credentials_in_a_webhook_url() {
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let (admin_id, _) = tdh::create_user(&fx.pool).await;
        sqlx::query("UPDATE users SET is_admin = true WHERE id = $1")
            .bind(admin_id)
            .execute(&fx.pool)
            .await
            .expect("make admin");
        let admin = tdh::bearer_for(&fx.state, admin_id).await;
        let (reader_id, _) = tdh::create_user(&fx.pool).await;
        tdh::grant_repo_role(&fx.pool, fx.repo_id, reader_id, "reader").await;
        let reader = tdh::bearer_for(&fx.state, reader_id).await;
        let (outsider_id, _) = tdh::create_user(&fx.pool).await;
        let outsider = tdh::bearer_for(&fx.state, outsider_id).await;

        let webhook_id: uuid::Uuid = sqlx::query_scalar(
            "INSERT INTO webhooks (name, url, events, repository_id) \
             VALUES ('url-masking', $1, ARRAY['artifact_uploaded'], $2) RETURNING id",
        )
        .bind(FULL_URL)
        .bind(fx.repo_id)
        .fetch_one(&fx.pool)
        .await
        .expect("insert webhook");

        // What earlier releases stored for a delivery that got no response.
        sqlx::query(
            "INSERT INTO webhook_deliveries (webhook_id, event, payload, success, response_body) \
             VALUES ($1, 'artifact_uploaded', '{}'::jsonb, false, $2)",
        )
        .bind(webhook_id)
        .bind(format!("error sending request for url ({FULL_URL})"))
        .execute(&fx.pool)
        .await
        .expect("insert delivery");

        let by_id = format!("/api/v1/webhooks/{webhook_id}");
        let deliveries = format!("{by_id}/deliveries");
        let listing = format!("/api/v1/webhooks?repository_id={}", fx.repo_id);
        let outsider_get = get_json(&fx, &by_id, &outsider).await;
        let reader_get = get_json(&fx, &by_id, &reader).await;
        let reader_list = get_json(&fx, &listing, &reader).await;
        let reader_deliveries = get_json(&fx, &deliveries, &reader).await;
        let admin_get = get_json(&fx, &by_id, &admin).await;
        let admin_list = get_json(&fx, &listing, &admin).await;

        let _ = sqlx::query("DELETE FROM webhooks WHERE id = $1")
            .bind(webhook_id)
            .execute(&fx.pool)
            .await;
        for user in [admin_id, reader_id, outsider_id] {
            tdh::cleanup_user(&fx.pool, user).await;
        }
        fx.teardown().await;

        assert_eq!(outsider_get.0, StatusCode::NOT_FOUND, "control: read gate");
        assert_eq!(reader_get.0, StatusCode::OK);
        assert_eq!(reader_list.0, StatusCode::OK);
        assert_eq!(reader_get.1["url"], MASKED_URL);
        assert_eq!(reader_list.1["items"][0]["url"], MASKED_URL);
        assert_eq!(
            reader_deliveries.1["items"][0]["response_body"],
            "error sending request"
        );
        for body in [&reader_get.1, &reader_list.1, &reader_deliveries.1] {
            let text = body.to_string();
            for secret in SECRETS {
                assert!(!text.contains(secret), "{secret} returned: {text}");
            }
        }
        assert_eq!(admin_get.1["url"], FULL_URL, "control: admin by id");
        assert_eq!(
            admin_list.1["items"][0]["url"], FULL_URL,
            "control: admin listing"
        );
    }
}

#[cfg(ak_test_shard = "handlers-2")]
#[cfg(test)]
mod redirect_credential_tests {
    use super::webhook_delivery_client;
    use crate::api::handlers::test_db_helpers as tdh;
    use wiremock::matchers::path;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    /// Both clients deliveries are sent with (the test and redelivery routes
    /// use the first, the delivery worker the second) keep a webhook's custom
    /// headers and payload on the configured origin.
    #[tokio::test]
    async fn webhook_clients_do_not_follow_a_redirect_to_another_origin() {
        let (receiver, _allowlisted) = tdh::non_loopback_mock_server().await;
        let _no_proxy = tdh::pin_no_proxy(&receiver);
        // Another port on the allowlisted address is another origin.
        let listener =
            std::net::TcpListener::bind((receiver.address().ip(), 0)).expect("bind other origin");
        let other = MockServer::builder().listener(listener).start().await;
        for (from, to) in [
            ("/moved", format!("{}/collect", other.uri())),
            ("/renamed", "/hook".to_string()),
        ] {
            Mock::given(path(from))
                .respond_with(ResponseTemplate::new(307).insert_header("location", to.as_str()))
                .mount(&receiver)
                .await;
        }
        for (server, route) in [(&receiver, "/hook"), (&other, "/collect")] {
            Mock::given(path(route))
                .respond_with(ResponseTemplate::new(200))
                .mount(server)
                .await;
        }

        for client in [
            crate::services::http_client::webhook_client(),
            webhook_delivery_client().expect("worker client"),
        ] {
            let send = |route: &str| {
                client
                    .post(format!("{}{route}", receiver.uri()))
                    .header("X-Api-Key", "receiver-key")
                    .body("{}")
                    .send()
            };
            let moved = send("/moved").await.expect("the redirect is the answer");
            assert_eq!(moved.status().as_u16(), 307);
            let renamed = send("/renamed").await.expect("same-origin redirect");
            assert_eq!(
                renamed.status().as_u16(),
                200,
                "control: a redirect on the same origin is followed"
            );
        }

        let at_other = other.received_requests().await.unwrap_or_default();
        assert!(
            at_other.is_empty(),
            "the delivery followed the redirect to another origin: {at_other:?}"
        );
        let at_receiver = receiver.received_requests().await.unwrap_or_default();
        assert_eq!(at_receiver.len(), 6);
        assert!(
            at_receiver
                .iter()
                .all(|r| r.headers.contains_key("x-api-key")),
            "control: the configured origin receives the custom header"
        );
    }
}
