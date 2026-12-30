//! Signing key management API handlers.

use std::collections::HashSet;

use axum::{
    extract::{Extension, Path, Query, State},
    routing::{get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use utoipa::{OpenApi, ToSchema};
use uuid::Uuid;

use crate::api::handlers::repositories::require_repo_id_config_visible;
use crate::api::handlers::sbom::config_readable_repo_scope;
use crate::api::handlers::security::{in_repo_set, repo_id_set};
use crate::api::middleware::auth::AuthExtension;
use crate::api::SharedState;
use crate::error::{AppError, Result};
use crate::models::repository::RepositoryFormat;
use crate::models::signing_key::{
    RepositorySigningConfig, SigningKeyPublic, SigningKeyTrustAttestation,
};
use crate::services::audit_service::{
    audit_fire_and_forget, AuditAction, AuditEntry, ResourceType,
};
use crate::services::repository_service::RepositoryService;
use crate::services::signing_service::{
    normalize_key_type, validate_key_spec, CreateKeyRequest, SigningKeyTrustChallenge,
    SigningService, VerifyTrustAttestationRequest, HEX_REGISTRY_KEY_NAME, SIGNING_KEY_NOT_FOUND,
};

/// Create signing key management routes.
pub fn router() -> Router<SharedState> {
    Router::new()
        // Key CRUD
        .route("/keys", get(list_keys).post(create_key))
        .route("/keys/:key_id", get(get_key).delete(delete_key))
        .route("/keys/:key_id/revoke", post(revoke_key))
        .route("/keys/:key_id/rotate", post(rotate_key))
        .route("/keys/:key_id/public", get(get_public_key))
        .route(
            "/keys/:key_id/trust-attestation",
            get(get_key_trust_attestation),
        )
        .route(
            "/keys/:key_id/trust-attestation/challenge",
            get(get_key_trust_attestation_challenge),
        )
        .route(
            "/keys/:key_id/trust-attestation/verify",
            post(verify_key_trust_attestation),
        )
        // Repository signing config
        .route(
            "/repositories/:repo_id/config",
            get(get_repo_signing_config).post(update_repo_signing_config),
        )
        .route(
            "/repositories/:repo_id/public-key",
            get(get_repo_public_key),
        )
        // Deliberate per-artifact attestation (#2535). Admin-only, and the SOLE
        // writer of the `used_for_signing` marker the promotion require_signature
        // gate reads.
        .route("/artifacts/:artifact_id/sign", post(sign_artifact))
}

// --- Request/Response DTOs ---

#[derive(Debug, Deserialize, ToSchema)]
pub struct ListKeysQuery {
    pub repository_id: Option<Uuid>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateKeyPayload {
    pub repository_id: Option<Uuid>,
    pub name: String,
    /// Key family: `gpg` (OpenPGP; required for Debian/RPM metadata signing)
    /// or `rsa` (X.509 keypair for raw-RSA formats such as Alpine and Conda).
    /// `rsa2048`/`rsa4096` are accepted as aliases for `rsa`. `ed25519` is
    /// rejected; use `gpg` with `algorithm=ed25519`. Default: `rsa`.
    pub key_type: Option<String>,
    /// `rsa2048`, `rsa4096`, or `ed25519` (with `key_type=gpg` only).
    /// Default: `rsa4096`, or the `key_type` alias when that names a size.
    pub algorithm: Option<String>,
    pub uid_name: Option<String>,
    pub uid_email: Option<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateSigningConfigPayload {
    /// Omit to keep the bound key, send `null` to unbind it, or send a key id
    /// to bind that key. A key of a repository that is being deleted is refused
    /// (409).
    #[serde(
        default,
        deserialize_with = "crate::api::extractors::deserialize_double_option"
    )]
    #[schema(value_type = Option<Uuid>)]
    pub signing_key_id: Option<Option<Uuid>>,
    pub sign_metadata: Option<bool>,
    pub sign_packages: Option<bool>,
    pub require_signatures: Option<bool>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct KeyListResponse {
    pub keys: Vec<SigningKeyPublic>,
    pub total: usize,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SigningConfigResponse {
    pub repository_id: Uuid,
    pub signing_key_id: Option<Uuid>,
    pub sign_metadata: bool,
    pub sign_packages: bool,
    pub require_signatures: bool,
    pub key: Option<SigningKeyPublic>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct TrustAttestationChallengeResponse {
    pub signing_key_id: Uuid,
    pub payload: String,
    pub key_public_key_armored: String,
    pub key_fingerprint: Option<String>,
    pub key_type: String,
    pub algorithm: String,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct VerifyTrustAttestationPayload {
    pub issuer_name: Option<String>,
    pub issuer_public_key_armored: String,
    pub signature_armored: String,
}

// --- Handlers ---

/// List the signing keys the caller can see, optionally filtered by repository.
///
/// A key is listed when it belongs to, or signs for, a repository the caller
/// can see. Signing administrators see every key. The filter answers a
/// repository the caller cannot see like an unknown one: with an empty list.
#[utoipa::path(
    get,
    path = "/keys",
    context_path = "/api/v1/signing",
    tag = "signing",
    params(
        ("repository_id" = Option<Uuid>, Query, description = "Filter by repository ID")
    ),
    responses(
        (status = 200, description = "List of signing keys", body = KeyListResponse),
        (status = 401, description = "Unauthorized", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
async fn list_keys(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Query(query): Query<ListKeysQuery>,
) -> Result<Json<KeyListResponse>> {
    let svc = signing_service(&state);
    let mut keys = svc.list_keys(query.repository_id).await?;
    if require_signing_admin(&auth).is_err() {
        match query.repository_id {
            // The same decision as `/repositories/{id}/config`.
            Some(repo_id) => {
                match require_repo_id_config_visible(&state.db, &auth, repo_id, "").await {
                    Ok(()) => {}
                    Err(AppError::NotFound(_)) => keys.clear(),
                    Err(e) => return Err(e),
                }
            }
            // Its set form, so the number of queries does not grow with the
            // number of keys. As in every listing, a token restricted to some
            // repositories lists those only, without the other public ones.
            None => {
                let readable = repo_id_set(&config_readable_repo_scope(&state.db, &auth).await?);
                let signs_for_readable: HashSet<Uuid> = svc
                    .key_bindings(None)
                    .await?
                    .into_iter()
                    .filter(|b| in_repo_set(&readable, b.repository_id))
                    .map(|b| b.signing_key_id)
                    .collect();
                keys.retain(|k| {
                    k.repository_id.is_some_and(|id| in_repo_set(&readable, id))
                        || signs_for_readable.contains(&k.id)
                });
            }
        }
    }
    let total = keys.len();
    Ok(Json(KeyListResponse { keys, total }))
}

/// Create a new signing key.
#[utoipa::path(
    post,
    path = "/keys",
    context_path = "/api/v1/signing",
    tag = "signing",
    request_body = CreateKeyPayload,
    responses(
        (status = 200, description = "Created signing key", body = SigningKeyPublic),
        (status = 401, description = "Unauthorized", body = crate::api::openapi::ErrorResponse),
        (status = 404, description = "Repository not found", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
async fn create_key(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Json(payload): Json<CreateKeyPayload>,
) -> Result<Json<SigningKeyPublic>> {
    require_signing_admin(&auth)?;

    // Normalize the key family / algorithm pair before handing off to the
    // signing service. Clients commonly send the algorithm variant
    // ("rsa2048"/"rsa4096") as the key_type; without normalization that value
    // hits the signing_keys_key_type_check CHECK constraint at INSERT and
    // surfaces as an opaque 500 DATABASE_ERROR. An unsupported key_type now
    // returns a clean Validation (400) instead.
    let (key_type, algorithm) =
        resolve_key_type_and_algorithm(payload.key_type, payload.algorithm)?;

    // Validate a repository-scoped key names an existing repository before
    // handing off to the signing service. Without this, a nonexistent
    // repository_id hits the FK constraint at INSERT and surfaces as an opaque
    // 500 DATABASE_ERROR; `get_by_id` returns a clean NotFound (404) instead.
    // Global keys (repository_id = None) carry no FK and skip the lookup.
    if let Some(repo_id) = payload.repository_id {
        let repo = RepositoryService::new(state.db.clone())
            .get_by_id(repo_id)
            .await?;

        // Fail fast on an impossible signing config (#2651): a repository whose
        // metadata is OpenPGP-signed (Debian InRelease/Release.gpg, RPM
        // repomd.xml.asc) can only ever be served with a key_type='gpg' key.
        // Accepting an rsa/ed25519 key here lets the repo boot green and then
        // fail every anonymous `apt`/`dnf` metadata poll at request time.
        // Reject the combination at config time with an actionable error.
        validate_key_type_for_repo_format(&repo.format, &key_type).map_err(AppError::Validation)?;
    }

    let svc = signing_service(&state);
    let key = svc
        .create_key(CreateKeyRequest {
            repository_id: payload.repository_id,
            name: payload.name,
            key_type,
            algorithm,
            uid_name: payload.uid_name,
            uid_email: payload.uid_email,
            created_by: Some(auth.user_id),
        })
        .await?;
    Ok(Json(key))
}

/// Resolve the `(key_type, algorithm)` pair from the optional payload fields.
///
/// - `key_type` is normalized to the DB-accepted family (`gpg`/`rsa`/`ed25519`);
///   RSA algorithm variants sent as key_type are coerced to `rsa`.
/// - When the client sent an RSA variant as `key_type` without an explicit
///   `algorithm`, the variant is used as the algorithm so the requested key
///   size is honored.
/// - Defaults (`rsa` / `rsa4096`) are preserved when fields are omitted.
/// - The pair must be one the service can generate (`validate_key_spec`):
///   `gpg` + `ed25519` is an Ed25519 OpenPGP key (#1326); `ed25519` as a
///   key_type is refused rather than silently producing an RSA key.
fn resolve_key_type_and_algorithm(
    key_type: Option<String>,
    algorithm: Option<String>,
) -> Result<(String, String)> {
    let raw_key_type = key_type.unwrap_or_else(|| "rsa".to_string());
    let family = normalize_key_type(&raw_key_type)
        .map_err(AppError::Validation)?
        .to_string();
    let algorithm = algorithm.unwrap_or_else(|| {
        if matches!(raw_key_type.as_str(), "rsa2048" | "rsa4096") {
            raw_key_type.clone()
        } else {
            "rsa4096".to_string()
        }
    });
    validate_key_spec(&family, &algorithm).map_err(AppError::Validation)?;
    Ok((family, algorithm))
}

/// Reject a signing `key_type` that can never satisfy `format`'s metadata
/// signing, at key-creation (config) time rather than at anonymous request time
/// (#2651).
///
/// Debian (`InRelease`/`Release.gpg`), RPM (`repomd.xml.asc`) and pacman
/// (`{repo}.db.sig`) metadata is signed with OpenPGP
/// (`SigningService::sign_openpgp_*`), which can only load a `key_type='gpg'` key. An `rsa`/`ed25519` key holds PKCS#8 RSA material that
/// the OpenPGP path can never parse, so such a key lets the repository boot
/// green and then fail every `apt`/`dnf` metadata poll — a fail-open config
/// trap. This turns that latent request-time failure into an actionable 400 at
/// the point an operator configures the key.
///
/// Formats that sign metadata with raw RSA (Conda, Alpine, via
/// `SigningService::sign_data`) and content-signing formats never need OpenPGP,
/// so they still accept `rsa`/`ed25519` keys — the guard is scoped to the
/// OpenPGP metadata formats only.
fn validate_key_type_for_repo_format(
    format: &RepositoryFormat,
    key_type: &str,
) -> std::result::Result<(), String> {
    let requires_openpgp = matches!(
        format,
        RepositoryFormat::Debian | RepositoryFormat::Rpm | RepositoryFormat::Pacman
    );
    if requires_openpgp && key_type != "gpg" {
        return Err(format!(
            "key_type='{key_type}' cannot sign {format:?} repository metadata. \
             Debian/RPM/pacman metadata (InRelease, Release.gpg, repomd.xml.asc, {{repo}}.db.sig) \
             is OpenPGP-signed \
             and requires a signing key with key_type='gpg'. Supported key_type for this \
             repository format: gpg."
        ));
    }
    Ok(())
}

/// The key a signing config update leaves bound: the stored one when the
/// request omits `signing_key_id`, none when it sends `null` (#7521).
fn merged_signing_key(requested: Option<Option<Uuid>>, current: Option<Uuid>) -> Option<Uuid> {
    requested.unwrap_or(current)
}

/// The key a signing config update must prove capable, if any: one the request
/// names, or the bound one when the request turns metadata signing on. Any other
/// update on a repository that already has an incapable key bound goes through,
/// so an operator can always turn signing off.
fn key_needing_capability_check(
    requested_key: Option<Uuid>,
    requested_sign_metadata: Option<bool>,
    current_key: Option<Uuid>,
) -> Option<Uuid> {
    requested_key.or(current_key.filter(|_| requested_sign_metadata == Some(true)))
}

/// Get a signing key by ID.
#[utoipa::path(
    get,
    path = "/keys/{key_id}",
    context_path = "/api/v1/signing",
    tag = "signing",
    params(
        ("key_id" = Uuid, Path, description = "Signing key ID")
    ),
    responses(
        (status = 200, description = "Signing key details", body = SigningKeyPublic),
        (status = 401, description = "Unauthorized", body = crate::api::openapi::ErrorResponse),
        (status = 404, description = "Key not found", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
async fn get_key(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(key_id): Path<Uuid>,
) -> Result<Json<SigningKeyPublic>> {
    Ok(Json(visible_key(&state, &auth, key_id).await?))
}

/// Delete a signing key.
#[utoipa::path(
    delete,
    path = "/keys/{key_id}",
    context_path = "/api/v1/signing",
    tag = "signing",
    params(
        ("key_id" = Uuid, Path, description = "Signing key ID")
    ),
    responses(
        (status = 200, description = "Key deleted", body = Object),
        (status = 401, description = "Unauthorized", body = crate::api::openapi::ErrorResponse),
        (status = 404, description = "Key not found", body = crate::api::openapi::ErrorResponse),
        (status = 409, description = "Key is still in use", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
async fn delete_key(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(key_id): Path<Uuid>,
) -> Result<Json<serde_json::Value>> {
    require_signing_admin(&auth)?;
    let svc = signing_service(&state);
    svc.delete_key(key_id).await?;
    Ok(Json(serde_json::json!({"deleted": true})))
}

/// Revoke (deactivate) a signing key.
///
/// Revoking a hosted hex repository's registry key provisions its replacement
/// here, so an anonymous registry read never generates one.
#[utoipa::path(
    post,
    path = "/keys/{key_id}/revoke",
    context_path = "/api/v1/signing",
    tag = "signing",
    params(
        ("key_id" = Uuid, Path, description = "Signing key ID")
    ),
    responses(
        (status = 200, description = "Key revoked", body = Object),
        (status = 401, description = "Unauthorized", body = crate::api::openapi::ErrorResponse),
        (status = 404, description = "Key not found", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
async fn revoke_key(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(key_id): Path<Uuid>,
) -> Result<Json<serde_json::Value>> {
    require_signing_admin(&auth)?;
    let svc = signing_service(&state);
    let key = svc.get_key(key_id).await?;
    svc.revoke_key(key_id, Some(auth.user_id)).await?;
    audit_signing_key(
        &state,
        &auth,
        AuditAction::SigningKeyRevoked,
        &key,
        serde_json::json!({}),
    )
    .await;
    if let (HEX_REGISTRY_KEY_NAME, Some(repo_id)) = (key.name.as_str(), key.repository_id) {
        // The registry read path still provisions a key when this fails
        if let Err(e) = svc.provision_hex_registry_key(repo_id).await {
            tracing::warn!(
                repo_id = %repo_id,
                error = %e,
                "Failed to provision the replacement hex registry signing key"
            );
        }
    }
    Ok(Json(serde_json::json!({"revoked": true})))
}

/// Rotate a signing key — generates new key, deactivates old one.
///
/// The successor keeps the old key's type and algorithm and takes over the
/// repository's signing config. For an OpenPGP (`gpg`) key the old key keeps
/// co-signing Debian/RPM metadata, and is still served from `gpg-key.asc` /
/// `repomd.xml.key`, for `SIGNING_KEY_ROTATION_OVERLAP_SECS` (default 14 days)
/// so clients that only trust it keep working while the new key rolls out.
/// **If you are rotating because the old key is compromised, revoke the old
/// key (`POST /keys/{key_id}/revoke`) right after rotating**: that ends its
/// overlap immediately.
#[utoipa::path(
    post,
    path = "/keys/{key_id}/rotate",
    context_path = "/api/v1/signing",
    tag = "signing",
    params(
        ("key_id" = Uuid, Path, description = "Signing key ID to rotate")
    ),
    responses(
        (status = 200, description = "Newly generated signing key", body = SigningKeyPublic),
        (status = 401, description = "Unauthorized", body = crate::api::openapi::ErrorResponse),
        (status = 404, description = "Key not found", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
async fn rotate_key(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(key_id): Path<Uuid>,
) -> Result<Json<SigningKeyPublic>> {
    require_signing_admin(&auth)?;
    let svc = signing_service(&state);
    let old_key = svc.get_key(key_id).await?;
    let new_key = svc.rotate_key(key_id, Some(auth.user_id)).await?;
    audit_signing_key(
        &state,
        &auth,
        AuditAction::SigningKeyRotated,
        &old_key,
        serde_json::json!({
            "new_key_id": new_key.id,
            "new_fingerprint": new_key.fingerprint,
        }),
    )
    .await;
    Ok(Json(new_key))
}

/// Get the public key in PEM format (for client import).
#[utoipa::path(
    get,
    path = "/keys/{key_id}/public",
    context_path = "/api/v1/signing",
    tag = "signing",
    params(
        ("key_id" = Uuid, Path, description = "Signing key ID")
    ),
    responses(
        (status = 200, description = "Public key in PEM format", body = String),
        (status = 401, description = "Unauthorized", body = crate::api::openapi::ErrorResponse),
        (status = 404, description = "Key not found", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
async fn get_public_key(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(key_id): Path<Uuid>,
) -> Result<String> {
    Ok(visible_key(&state, &auth, key_id).await?.public_key_pem)
}

/// Get the stored trust attestation for a signing key, if any.
#[utoipa::path(
    get,
    path = "/keys/{key_id}/trust-attestation",
    context_path = "/api/v1/signing",
    tag = "signing",
    params(
        ("key_id" = Uuid, Path, description = "Signing key ID")
    ),
    responses(
        (status = 200, description = "Stored trust attestation, or null", body = Option<SigningKeyTrustAttestation>),
        (status = 401, description = "Unauthorized", body = crate::api::openapi::ErrorResponse),
        (status = 404, description = "Key not found", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
async fn get_key_trust_attestation(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(key_id): Path<Uuid>,
) -> Result<Json<Option<SigningKeyTrustAttestation>>> {
    visible_key(&state, &auth, key_id).await?;
    let attestation = signing_service(&state)
        .get_trust_attestation(key_id)
        .await?;
    Ok(Json(attestation))
}

/// Challenge payload an external issuer key must sign.
#[utoipa::path(
    get,
    path = "/keys/{key_id}/trust-attestation/challenge",
    context_path = "/api/v1/signing",
    tag = "signing",
    params(
        ("key_id" = Uuid, Path, description = "Signing key ID")
    ),
    responses(
        (status = 200, description = "Attestation challenge", body = TrustAttestationChallengeResponse),
        (status = 401, description = "Unauthorized", body = crate::api::openapi::ErrorResponse),
        (status = 404, description = "Key not found", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
async fn get_key_trust_attestation_challenge(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(key_id): Path<Uuid>,
) -> Result<Json<TrustAttestationChallengeResponse>> {
    visible_key(&state, &auth, key_id).await?;
    let svc = signing_service(&state);
    let challenge: SigningKeyTrustChallenge = svc.get_trust_attestation_challenge(key_id).await?;
    Ok(Json(TrustAttestationChallengeResponse {
        signing_key_id: challenge.signing_key_id,
        payload: challenge.payload,
        key_public_key_armored: challenge.key_public_key_armored,
        key_fingerprint: challenge.key_fingerprint,
        key_type: challenge.key_type,
        algorithm: challenge.algorithm,
    }))
}

/// Verify a detached OpenPGP signature over the challenge payload and store it.
///
/// Success means the signature is cryptographically valid (`signature_valid`),
/// not that the issuer is a pinned trust anchor (#2462).
#[utoipa::path(
    post,
    path = "/keys/{key_id}/trust-attestation/verify",
    context_path = "/api/v1/signing",
    tag = "signing",
    request_body = VerifyTrustAttestationPayload,
    params(
        ("key_id" = Uuid, Path, description = "Signing key ID")
    ),
    responses(
        (status = 200, description = "Stored attestation", body = SigningKeyTrustAttestation),
        (status = 401, description = "Unauthorized", body = crate::api::openapi::ErrorResponse),
        (status = 404, description = "Key not found", body = crate::api::openapi::ErrorResponse),
        (status = 409, description = "A different issuer already attested this key", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
async fn verify_key_trust_attestation(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(key_id): Path<Uuid>,
    Json(payload): Json<VerifyTrustAttestationPayload>,
) -> Result<Json<SigningKeyTrustAttestation>> {
    require_signing_admin(&auth)?;
    let svc = signing_service(&state);
    let key = svc.get_key(key_id).await?;
    let attestation = svc
        .verify_and_store_trust_attestation(VerifyTrustAttestationRequest {
            signing_key_id: key_id,
            issuer_name: payload.issuer_name,
            issuer_public_key_armored: payload.issuer_public_key_armored,
            signature_armored: payload.signature_armored,
            created_by: Some(auth.user_id),
        })
        .await?;
    audit_signing_key(
        &state,
        &auth,
        AuditAction::SigningKeyTrustAttested,
        &key,
        serde_json::json!({
            "issuer_fingerprint": attestation.issuer_fingerprint,
            "issuer_name": attestation.issuer_name,
            "verification_status": attestation.verification_status,
        }),
    )
    .await;
    Ok(Json(attestation))
}

/// Get signing configuration for a repository.
#[utoipa::path(
    get,
    path = "/repositories/{repo_id}/config",
    context_path = "/api/v1/signing",
    tag = "signing",
    params(
        ("repo_id" = Uuid, Path, description = "Repository ID")
    ),
    responses(
        (status = 200, description = "Repository signing configuration", body = SigningConfigResponse),
        (status = 401, description = "Unauthorized", body = crate::api::openapi::ErrorResponse),
        (status = 404, description = "Repository not found", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
async fn get_repo_signing_config(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(repo_id): Path<Uuid>,
) -> Result<Json<SigningConfigResponse>> {
    // Cross-repo authorization (#2443): a repo's signing config reveals whether
    // signatures are required and which key signs its artifacts. Gate on the
    // repo's visibility before reading. Missing repo and not-visible repo return
    // the SAME existence-hiding 404 so the id is not a cross-tenant oracle.
    require_repo_id_config_visible(&state.db, &auth, repo_id, "Repository not found").await?;

    let svc = signing_service(&state);
    let config = svc.get_signing_config(repo_id).await?;

    let (signing_key_id, sign_metadata, sign_packages, require_signatures) =
        signing_config_fields(config.as_ref());

    let key = if let Some(kid) = signing_key_id {
        Some(svc.get_key(kid).await?)
    } else {
        None
    };

    Ok(Json(SigningConfigResponse {
        repository_id: repo_id,
        signing_key_id,
        sign_metadata,
        sign_packages,
        require_signatures,
        key,
    }))
}

/// Update signing configuration for a repository.
#[utoipa::path(
    post,
    path = "/repositories/{repo_id}/config",
    context_path = "/api/v1/signing",
    tag = "signing",
    params(
        ("repo_id" = Uuid, Path, description = "Repository ID")
    ),
    request_body = UpdateSigningConfigPayload,
    responses(
        (status = 200, description = "Updated signing configuration", body = RepositorySigningConfig),
        (status = 400, description = "The key cannot sign this repository's metadata", body = crate::api::openapi::ErrorResponse),
        (status = 401, description = "Unauthorized", body = crate::api::openapi::ErrorResponse),
        (status = 403, description = "Signing administrator required", body = crate::api::openapi::ErrorResponse),
        (status = 404, description = "Repository or signing key not found", body = crate::api::openapi::ErrorResponse),
        (status = 409, description = "The key belongs to a repository that is being deleted", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
async fn update_repo_signing_config(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(repo_id): Path<Uuid>,
    Json(payload): Json<UpdateSigningConfigPayload>,
) -> Result<Json<RepositorySigningConfig>> {
    require_signing_admin(&auth)?;
    let svc = signing_service(&state);

    // Get existing config to merge with updates
    let existing = svc.get_signing_config(repo_id).await?;
    let (cur_key, cur_meta, cur_pkg, cur_req) = signing_config_fields(existing.as_ref());
    let signing_key_id = merged_signing_key(payload.signing_key_id, cur_key);

    // #5198: the same refusal as key creation (#2651), which a global key or one
    // made before that check never met.
    if let Some(key_id) = key_needing_capability_check(
        payload.signing_key_id.flatten(),
        payload.sign_metadata,
        signing_key_id,
    ) {
        let repo = RepositoryService::new(state.db.clone())
            .get_by_id(repo_id)
            .await?;
        let key = svc.get_key(key_id).await?;
        validate_key_type_for_repo_format(&repo.format, &key.key_type)
            .map_err(AppError::Validation)?;
    }

    let config = svc
        .update_signing_config(
            repo_id,
            signing_key_id,
            payload.sign_metadata.unwrap_or(cur_meta),
            payload.sign_packages.unwrap_or(cur_pkg),
            payload.require_signatures.unwrap_or(cur_req),
        )
        .await?;
    Ok(Json(config))
}

/// Get the public key for a repository (convenience endpoint).
#[utoipa::path(
    get,
    path = "/repositories/{repo_id}/public-key",
    context_path = "/api/v1/signing",
    tag = "signing",
    params(
        ("repo_id" = Uuid, Path, description = "Repository ID")
    ),
    responses(
        (status = 200, description = "Public key in PEM format", body = String),
        (status = 401, description = "Unauthorized", body = crate::api::openapi::ErrorResponse),
        (status = 404, description = "Repository not found, or it has no active signing key", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
async fn get_repo_public_key(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(repo_id): Path<Uuid>,
) -> Result<String> {
    require_repo_id_config_visible(&state.db, &auth, repo_id, "Repository not found").await?;
    let svc = signing_service(&state);
    let key = svc.get_repo_public_key(repo_id).await?;
    key.ok_or_else(|| {
        AppError::NotFound("No active signing key configured for this repository".to_string())
    })
}

/// The key `key_id`, if the caller can see it. A key it cannot see and one
/// that does not exist both answer `get_key`'s 404.
///
/// A key is seen by signing administrators and by those who can see the
/// repository it belongs to or one it signs for. The second half is for keys
/// shared between repositories: `/repositories/{id}/config` already shows such
/// a key to the repository's readers, who need its attestation to verify it.
async fn visible_key(
    state: &SharedState,
    auth: &AuthExtension,
    key_id: Uuid,
) -> Result<SigningKeyPublic> {
    let svc = signing_service(state);
    let key = svc.get_key(key_id).await?;
    if require_signing_admin(auth).is_ok() {
        return Ok(key);
    }
    if let Some(repo_id) = key.repository_id {
        match require_repo_id_config_visible(&state.db, auth, repo_id, "").await {
            Ok(()) => return Ok(key),
            Err(AppError::NotFound(_)) => {}
            Err(e) => return Err(e),
        }
    }
    let bindings = svc.key_bindings(Some(key_id)).await?;
    // A public repository is outside a restricted token's readable set, but
    // its configuration is open to everyone.
    let visible = bindings.iter().any(|b| b.is_public)
        || (!bindings.is_empty() && {
            let readable = config_readable_repo_scope(&state.db, auth).await?;
            bindings.iter().any(|b| readable.grants(b.repository_id))
        });
    if visible {
        Ok(key)
    } else {
        Err(AppError::NotFound(SIGNING_KEY_NOT_FOUND.to_string()))
    }
}

fn signing_service(state: &SharedState) -> SigningService {
    SigningService::new(state.db.clone(), &state.config.jwt_secret)
        .with_rotation_overlap(state.config.signing_key_rotation_overlap_secs)
}

/// Response from a deliberate per-artifact signing action (#2535).
#[derive(Debug, Serialize, ToSchema)]
pub struct SignArtifactResponse {
    pub artifact_id: Uuid,
    /// The active signing key that produced the attestation.
    pub key_id: Uuid,
    pub algorithm: String,
    /// SHA-256 of the produced signature blob (the blob itself is not persisted).
    pub signature_sha256: String,
}

/// `POST /api/v1/signing/artifacts/{artifact_id}/sign` — produce an authorized
/// signature over the artifact's content with the repository's active signing
/// key and record the attestation the promotion `require_signature` gate reads
/// (#2535).
///
/// This is the ONLY writer of the per-artifact `used_for_signing` marker, and
/// it is admin-gated: an artifact can satisfy `require_signature` only through a
/// deliberate, authenticated signing action over its bytes — never as a side
/// effect of an (anonymous) repository-metadata read. Format-agnostic: signs
/// content bytes, so it works for every hosted format, not just the
/// metadata-signing ones. Proxy-cached remote artifacts (no `artifacts` row)
/// cannot be signed and therefore stay fail-closed under `require_signature`.
#[utoipa::path(
    post,
    path = "/api/v1/signing/artifacts/{artifact_id}/sign",
    tag = "signing",
    params(
        ("artifact_id" = Uuid, Path, description = "Artifact ID")
    ),
    responses(
        (status = 200, description = "Artifact signed; attestation recorded", body = SignArtifactResponse),
        (status = 403, description = "Admin privilege required", body = crate::api::openapi::ErrorResponse),
        (status = 404, description = "Artifact not found or not eligible for signing", body = crate::api::openapi::ErrorResponse),
        (status = 409, description = "Repository cannot sign artifacts: no signing config, no active key, or sign_packages disabled", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
async fn sign_artifact(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(artifact_id): Path<Uuid>,
) -> Result<Json<SignArtifactResponse>> {
    // Admin-only: writing the attestation the require_signature gate trusts is a
    // trust-model mutation, same gate as the other signing routes.
    require_signing_admin(&auth)?;

    // Resolve the artifact and its storage location. Proxy-cached remote objects
    // are listed with synthetic ids and have no `artifacts` row, so they cannot
    // be signed -> 404 (fail-closed), consistent with SBOM/scan eligibility.
    let row: Option<(Uuid, String, String, String)> = sqlx::query_as(
        "SELECT a.repository_id, a.storage_key, r.storage_backend, r.storage_path
         FROM artifacts a JOIN repositories r ON r.id = a.repository_id
         WHERE a.id = $1 AND a.is_deleted = false",
    )
    .bind(artifact_id)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;

    let (repository_id, storage_key, backend, path) = row.ok_or_else(|| {
        AppError::NotFound(crate::api::handlers::sbom::SIGNING_NOT_AVAILABLE_MSG.to_string())
    })?;

    // Fetch the artifact bytes and sign the content.
    let location = crate::storage::StorageLocation { backend, path };
    let storage = state.storage_for_repo(&location)?;
    let content = storage.get(&storage_key).await.map_err(|e| {
        // An outage or full store keeps its own status (#5649); any other
        // failure is "not available", without the storage error's text,
        // which names keys and backends and can carry the class marker.
        if e.storage_failure().is_some() {
            return e;
        }
        tracing::warn!(error = %e, storage_key = %storage_key, "artifact content unavailable for signing");
        AppError::NotFound("Artifact content unavailable for signing".to_string())
    })?;

    let svc = signing_service(&state);
    let Some(signed) = svc
        .sign_artifact_content(repository_id, artifact_id, &content, Some(auth.user_id))
        .await?
    else {
        // Name the missing setting rather than a generic "no key or config" (#5208).
        return Err(AppError::Conflict(
            svc.content_signing_unavailable_reason(repository_id)
                .await?,
        ));
    };

    Ok(Json(SignArtifactResponse {
        artifact_id,
        key_id: signed.key_id,
        algorithm: signed.algorithm,
        signature_sha256: signed.signature_sha256,
    }))
}

/// Record a signing-key rotation or revocation (#4710), best-effort, against
/// the key acted on. Identifies the key (id, name, type, algorithm,
/// fingerprint, repository); never key material, public or private.
async fn audit_signing_key(
    state: &SharedState,
    auth: &AuthExtension,
    action: AuditAction,
    key: &SigningKeyPublic,
    extra: serde_json::Value,
) {
    let mut details = serde_json::json!({
        "key_id": key.id,
        "name": key.name,
        "key_type": key.key_type,
        "algorithm": key.algorithm,
        "fingerprint": key.fingerprint,
        "repository_id": key.repository_id,
    });
    if let (Some(map), serde_json::Value::Object(extra)) = (details.as_object_mut(), extra) {
        map.extend(extra);
    }
    audit_fire_and_forget(
        state.db.clone(),
        AuditEntry::for_principal(action, ResourceType::SigningKey, auth)
            .resource(key.id)
            .resource_name(key.name.clone())
            .details(details),
    )
    .await;
}

/// Admin gate shared by the signing-key/repo-config mutation handlers.
///
/// Minting, deleting, revoking, rotating a repository signing key, or writing
/// the repo signing config all subvert the artifact-signing trust model, so
/// they are admin-only. Centralizing the check keeps the policy in one place.
fn require_signing_admin(auth: &AuthExtension) -> Result<()> {
    // A repository-restricted credential is never a signing admin, whatever
    // repository it names: token scope binds ahead of admin (#3901).
    auth.require_unscoped_admin("repository signing administration")
}

/// Project a repository signing config into its scalar fields, defaulting to
/// "unconfigured" (no key, nothing signed) when absent. Used by both the read
/// and the update handler so the defaulting rule lives in one place.
fn signing_config_fields(
    config: Option<&RepositorySigningConfig>,
) -> (Option<Uuid>, bool, bool, bool) {
    match config {
        Some(c) => (
            c.signing_key_id,
            c.sign_metadata,
            c.sign_packages,
            c.require_signatures,
        ),
        None => (None, false, false, false),
    }
}

#[derive(OpenApi)]
#[openapi(
    paths(
        list_keys,
        create_key,
        get_key,
        delete_key,
        revoke_key,
        rotate_key,
        get_public_key,
        get_key_trust_attestation,
        get_key_trust_attestation_challenge,
        verify_key_trust_attestation,
        get_repo_signing_config,
        update_repo_signing_config,
        get_repo_public_key,
        sign_artifact,
    ),
    components(schemas(
        ListKeysQuery,
        CreateKeyPayload,
        UpdateSigningConfigPayload,
        KeyListResponse,
        SigningConfigResponse,
        TrustAttestationChallengeResponse,
        VerifyTrustAttestationPayload,
        SigningKeyTrustAttestation,
        SignArtifactResponse,
    ))
)]
pub struct SigningApiDoc;

#[cfg(ak_test_shard = "handlers-2")]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::middleware::auth::AuthExtension;
    use serde_json;

    // -----------------------------------------------------------------------
    // Admin gate on signing-key and repo-config mutation
    // -----------------------------------------------------------------------

    fn non_admin_jwt() -> AuthExtension {
        // A non-admin JWT session: `is_api_token = false`, so scope checks do
        // not apply and the admin gate is the only thing standing between the
        // caller and a key mint / config write.
        AuthExtension {
            user_id: Uuid::new_v4(),
            username: "victor".to_string(),
            email: "victor@example.com".to_string(),
            is_admin: false,
            is_api_token: false,
            is_service_account: false,
            scopes: None,
            allowed_repo_ids: crate::models::access_scope::AccessScope::Admin,
            iat_ms: None,
        }
    }

    // -----------------------------------------------------------------------
    // #2651: reject an impossible signing config (rsa/ed25519 key on a repo
    // whose metadata can only be OpenPGP-signed) at key-creation time.
    // -----------------------------------------------------------------------

    #[test]
    fn test_debian_rejects_rsa_key_type() {
        // An rsa key holds PKCS#8 RSA material and can never produce the OpenPGP
        // InRelease/Release.gpg signatures a Debian repo serves, so it must be
        // rejected at config time rather than failing every anonymous apt poll.
        let err = validate_key_type_for_repo_format(&RepositoryFormat::Debian, "rsa")
            .expect_err("rsa must be rejected for Debian metadata signing");
        assert!(
            err.contains("rsa"),
            "error must name the offending key_type: {err}"
        );
        assert!(
            err.contains("gpg"),
            "error must name the supported key_type: {err}"
        );
    }

    #[test]
    fn test_rpm_rejects_rsa_key_type() {
        assert!(validate_key_type_for_repo_format(&RepositoryFormat::Rpm, "rsa").is_err());
    }

    #[test]
    fn test_pacman_requires_gpg_key_type() {
        // `{repo}.db.sig` is a detached OpenPGP signature (#3343).
        assert!(validate_key_type_for_repo_format(&RepositoryFormat::Pacman, "rsa").is_err());
        assert!(validate_key_type_for_repo_format(&RepositoryFormat::Pacman, "gpg").is_ok());
    }

    #[test]
    fn test_debian_rejects_ed25519_key_type() {
        // A legacy key_type='ed25519' row holds RSA material (new ones are
        // refused, #1326), so it cannot satisfy the Debian/RPM OpenPGP
        // metadata path. An Ed25519 OpenPGP key is key_type='gpg'.
        assert!(validate_key_type_for_repo_format(&RepositoryFormat::Debian, "ed25519").is_err());
    }

    #[test]
    fn test_debian_accepts_gpg_key_type() {
        // gpg is the only key_type the OpenPGP metadata path can load.
        assert!(validate_key_type_for_repo_format(&RepositoryFormat::Debian, "gpg").is_ok());
        assert!(validate_key_type_for_repo_format(&RepositoryFormat::Rpm, "gpg").is_ok());
    }

    #[test]
    fn test_non_openpgp_format_accepts_rsa_key_type() {
        // Conda/Alpine sign metadata with raw RSA (sign_data), and content-signing
        // formats never need OpenPGP, so rsa/ed25519 keys stay valid there — the
        // guard is scoped to the OpenPGP metadata formats only.
        assert!(validate_key_type_for_repo_format(&RepositoryFormat::Conda, "rsa").is_ok());
        assert!(validate_key_type_for_repo_format(&RepositoryFormat::Alpine, "rsa").is_ok());
        assert!(validate_key_type_for_repo_format(&RepositoryFormat::Maven, "ed25519").is_ok());
    }

    fn admin_jwt() -> AuthExtension {
        AuthExtension {
            user_id: Uuid::new_v4(),
            username: "admin".to_string(),
            email: "admin@example.com".to_string(),
            is_admin: true,
            is_api_token: false,
            is_service_account: false,
            scopes: None,
            allowed_repo_ids: crate::models::access_scope::AccessScope::Admin,
            iat_ms: None,
        }
    }

    #[test]
    fn test_non_admin_blocked_from_managing_signing_keys() {
        // Regression: minting/deleting a repository signing key or writing the
        // repo signing config subverts the artifact-signing trust model, so it
        // must be admin-only. create_key, delete_key, and
        // update_repo_signing_config all call `auth.require_admin()?` before
        // touching the service; pin that decision at the predicate level
        // (no DB needed). A non-admin JWT must be rejected with 403.
        let ext = non_admin_jwt();
        match require_signing_admin(&ext) {
            Err(AppError::Authorization(_)) => {}
            other => panic!("expected 403 Authorization for non-admin, got {:?}", other),
        }
    }

    #[test]
    fn test_non_admin_blocked_from_revoking_signing_key() {
        // Regression for #1784: revoke_key previously omitted the admin gate
        // that create_key, delete_key, and update_repo_signing_config enforce,
        // letting a non-admin JWT revoke (deactivate) any signing key via
        // POST /api/v1/signing/keys/{id}/revoke and break the trust chain.
        // revoke_key now calls require_signing_admin(&auth)? first.
        // (1) sanity: the gate itself rejects a non-admin.
        let ext = non_admin_jwt();
        match require_signing_admin(&ext) {
            Err(AppError::Authorization(_)) => {}
            other => panic!(
                "expected 403 Authorization for non-admin revoke, got {:?}",
                other
            ),
        }
        // (2) the load-bearing assertion: pin that `revoke_key` ITSELF calls
        // the gate. A direct `require_signing_admin` check (1) does NOT catch
        // the gate being dropped from `revoke_key` — which is exactly the
        // regression that shipped in edbe892d. Assert the gate appears inside
        // revoke_key's body, so removing it fails the test suite.
        let src = include_str!("signing.rs");
        let start = src
            .find("async fn revoke_key(")
            .expect("revoke_key handler must exist");
        let rest = &src[start..];
        let end = rest[1..]
            .find("\nasync fn ")
            .map(|i| i + 1)
            .unwrap_or(rest.len());
        assert!(
            rest[..end].contains("require_signing_admin"),
            "revoke_key MUST call require_signing_admin (admin gate) — #1784 regression guard"
        );
    }

    #[test]
    fn test_admin_allowed_to_manage_signing_keys() {
        // Legitimate use: an admin passes the same gate the three mutation
        // handlers enforce, so signing-key management still works.
        let ext = admin_jwt();
        assert!(require_signing_admin(&ext).is_ok());
    }

    /// Source of an `async fn <name>(...)` handler body in this file, sliced up
    /// to the next `\nasync fn ` boundary. Shared by the admin-gate regression
    /// guards so a direct predicate test cannot miss the gate being dropped
    /// from an individual handler (the exact regression class of #1784/#2513).
    fn signing_handler_body(name: &str) -> &'static str {
        let src = include_str!("signing.rs");
        let start = src
            .find(&format!("async fn {name}("))
            .unwrap_or_else(|| panic!("{name} handler must exist"));
        let rest = &src[start..];
        let end = rest[1..]
            .find("\nasync fn ")
            .map(|i| i + 1)
            .unwrap_or(rest.len());
        &rest[..end]
    }

    #[test]
    fn test_non_admin_blocked_from_rotating_signing_key() {
        // Regression for #2513: rotate_key previously omitted the admin gate
        // that create_key, delete_key, revoke_key, and update_repo_signing_config
        // enforce, letting a non-admin JWT rotate any signing key via
        // POST /api/v1/signing/keys/{id}/rotate — which deactivates the old key
        // AND repoints repository_signing_config to a fresh key, moving the repo
        // trust anchor. rotate_key now calls require_signing_admin(&auth)? first.
        // (1) sanity: the gate itself rejects a non-admin.
        let ext = non_admin_jwt();
        match require_signing_admin(&ext) {
            Err(AppError::Authorization(_)) => {}
            other => panic!(
                "expected 403 Authorization for non-admin rotate, got {:?}",
                other
            ),
        }
        // (2) load-bearing assertion: pin that `rotate_key` ITSELF calls the
        // gate. A bare predicate check (1) does NOT catch the gate being dropped
        // from `rotate_key` — which is exactly the #2513 regression. Assert the
        // gate appears inside rotate_key's body so removing it fails the suite.
        assert!(
            signing_handler_body("rotate_key").contains("require_signing_admin"),
            "rotate_key MUST call require_signing_admin (admin gate) — #2513 regression guard"
        );
    }

    #[test]
    fn test_admin_allowed_to_rotate_signing_key() {
        // Legitimate use: an admin passes the same gate, so key rotation still
        // works for the intended (admin) caller.
        assert!(require_signing_admin(&admin_jwt()).is_ok());
    }

    /// No database needed: every read of one key goes through `visible_key`.
    #[test]
    fn test_every_read_of_one_key_asks_who_may_see_it() {
        for name in [
            "get_key",
            "get_public_key",
            "get_key_trust_attestation",
            "get_key_trust_attestation_challenge",
        ] {
            assert!(
                signing_handler_body(name).contains("visible_key(&state, &auth, key_id)"),
                "{name} must load the key through visible_key"
            );
        }
    }

    #[test]
    fn test_every_signing_mutation_handler_requires_admin() {
        // Uniform-gate guard: every state-changing signing handler must call
        // require_signing_admin. This is the load-bearing invariant behind both
        // #1784 (revoke) and #2513 (rotate) — a future mutation added to this
        // surface cannot silently forget the admin gate without failing here.
        for name in [
            "create_key",
            "delete_key",
            "revoke_key",
            "rotate_key",
            "update_repo_signing_config",
            "sign_artifact",
            "verify_key_trust_attestation",
        ] {
            assert!(
                signing_handler_body(name).contains("require_signing_admin"),
                "{name} MUST call require_signing_admin (admin gate) — CWE-862 regression guard"
            );
        }
    }

    #[test]
    fn test_openapi_paths_all_have_non_empty_tags() {
        // #2721: the exported OpenAPI operation for POST
        // /signing/artifacts/{id}/sign must carry a non-empty `tags` array.
        // Spectral's error-severity `operation-tags` rule fails the SDK
        // generation pipeline on any operation with `tags: []`, so every path
        // in this doc must be tagged — pin the whole surface, not just the one
        // handler that regressed, so a future untagged sibling also trips here.
        let doc = serde_json::to_value(SigningApiDoc::openapi())
            .expect("SigningApiDoc serializes to JSON");
        let paths = doc["paths"]
            .as_object()
            .expect("openapi doc has a paths object");
        assert!(
            !paths.is_empty(),
            "signing doc must expose at least one path"
        );
        for (path, item) in paths {
            let operations = item.as_object().expect("path item is an object");
            for method in ["get", "post", "put", "delete", "patch", "head", "options"] {
                let Some(op) = operations.get(method) else {
                    continue;
                };
                let tags = op["tags"]
                    .as_array()
                    .unwrap_or_else(|| panic!("{method} {path} must declare a tags array"));
                assert!(
                    !tags.is_empty(),
                    "{method} {path} must have a non-empty tags array (#2721)"
                );
            }
        }
    }

    #[test]
    fn test_non_admin_blocked_from_signing_artifact() {
        // #2535: POST /signing/artifacts/{id}/sign is the SOLE writer of the
        // used_for_signing marker the promotion require_signature gate reads.
        // It must be admin-only, or an unprivileged caller could attest an
        // artifact and bypass the gate.
        // (1) the gate rejects a non-admin.
        match require_signing_admin(&non_admin_jwt()) {
            Err(AppError::Authorization(_)) => {}
            other => panic!("expected 403 Authorization for non-admin sign, got {other:?}"),
        }
        // (2) load-bearing: pin that sign_artifact ITSELF calls the gate.
        assert!(
            signing_handler_body("sign_artifact").contains("require_signing_admin"),
            "sign_artifact MUST call require_signing_admin (admin gate) — #2535 bypass guard"
        );
    }

    #[test]
    fn test_signing_config_fields_defaults_when_absent() {
        // The shared projection helper must treat a missing config as fully
        // unconfigured (no key, nothing signed) so both the read and update
        // handlers agree on the default.
        let (key, meta, pkg, req) = signing_config_fields(None);
        assert!(key.is_none());
        assert!(!meta);
        assert!(!pkg);
        assert!(!req);
    }

    // -----------------------------------------------------------------------
    // ListKeysQuery deserialization
    // -----------------------------------------------------------------------

    #[test]
    fn test_list_keys_query_deserialize_empty() {
        let json = r#"{}"#;
        let query: ListKeysQuery = serde_json::from_str(json).unwrap();
        assert!(query.repository_id.is_none());
    }

    #[test]
    fn test_list_keys_query_deserialize_with_repo_id() {
        let id = Uuid::new_v4();
        let json = format!(r#"{{"repository_id": "{}"}}"#, id);
        let query: ListKeysQuery = serde_json::from_str(&json).unwrap();
        assert_eq!(query.repository_id, Some(id));
    }

    #[test]
    fn test_list_keys_query_invalid_uuid_fails() {
        let json = r#"{"repository_id": "not-a-uuid"}"#;
        let result: std::result::Result<ListKeysQuery, _> = serde_json::from_str(json);
        assert!(result.is_err());
    }

    // -----------------------------------------------------------------------
    // CreateKeyPayload deserialization and defaults
    // -----------------------------------------------------------------------

    #[test]
    fn test_create_key_payload_minimal() {
        let json = r#"{"name": "my-key"}"#;
        let payload: CreateKeyPayload = serde_json::from_str(json).unwrap();
        assert_eq!(payload.name, "my-key");
        assert!(payload.repository_id.is_none());
        assert!(payload.key_type.is_none());
        assert!(payload.algorithm.is_none());
        assert!(payload.uid_name.is_none());
        assert!(payload.uid_email.is_none());
    }

    #[test]
    fn test_create_key_payload_full() {
        let repo_id = Uuid::new_v4();
        let json = serde_json::json!({
            "repository_id": repo_id,
            "name": "signing-key",
            "key_type": "ed25519",
            "algorithm": "ed25519",
            "uid_name": "Alice",
            "uid_email": "alice@example.com"
        });
        let payload: CreateKeyPayload = serde_json::from_value(json).unwrap();
        assert_eq!(payload.repository_id, Some(repo_id));
        assert_eq!(payload.name, "signing-key");
        assert_eq!(payload.key_type.as_deref(), Some("ed25519"));
        assert_eq!(payload.algorithm.as_deref(), Some("ed25519"));
        assert_eq!(payload.uid_name.as_deref(), Some("Alice"));
        assert_eq!(payload.uid_email.as_deref(), Some("alice@example.com"));
    }

    #[test]
    fn test_create_key_payload_missing_name_fails() {
        let json = r#"{"key_type": "rsa"}"#;
        let result: std::result::Result<CreateKeyPayload, _> = serde_json::from_str(json);
        assert!(result.is_err());
    }

    #[test]
    fn test_create_key_payload_default_key_type() {
        // Simulate what the handler does with unwrap_or_else
        let payload: CreateKeyPayload = serde_json::from_str(r#"{"name": "k"}"#).unwrap();
        let key_type = payload.key_type.unwrap_or_else(|| "rsa".to_string());
        assert_eq!(key_type, "rsa");
    }

    #[test]
    fn test_create_key_payload_default_algorithm() {
        let payload: CreateKeyPayload = serde_json::from_str(r#"{"name": "k"}"#).unwrap();
        let algorithm = payload.algorithm.unwrap_or_else(|| "rsa4096".to_string());
        assert_eq!(algorithm, "rsa4096");
    }

    // -----------------------------------------------------------------------
    // resolve_key_type_and_algorithm (#2319 regression)
    //
    // POST /signing/keys with key_type "rsa2048"/"rsa4096" used to pass the
    // algorithm variant straight into the key_type column and blow up on the
    // signing_keys_key_type_check constraint (500 DATABASE_ERROR). The
    // resolver must coerce variants to the "rsa" family, honor the variant as
    // the algorithm when none is given, and reject unknown values with a
    // Validation error (400).
    // -----------------------------------------------------------------------

    #[test]
    fn test_resolve_rsa2048_as_key_type_creates_valid_pair() {
        let (key_type, algorithm) =
            resolve_key_type_and_algorithm(Some("rsa2048".to_string()), None).unwrap();
        // "rsa" satisfies the signing_keys_key_type_check DB constraint.
        assert_eq!(key_type, "rsa");
        // The requested key size is preserved via the algorithm.
        assert_eq!(algorithm, "rsa2048");
    }

    #[test]
    fn test_resolve_rsa4096_as_key_type_creates_valid_pair() {
        let (key_type, algorithm) =
            resolve_key_type_and_algorithm(Some("rsa4096".to_string()), None).unwrap();
        assert_eq!(key_type, "rsa");
        assert_eq!(algorithm, "rsa4096");
    }

    #[test]
    fn test_resolve_explicit_algorithm_takes_precedence() {
        let (key_type, algorithm) = resolve_key_type_and_algorithm(
            Some("rsa4096".to_string()),
            Some("rsa2048".to_string()),
        )
        .unwrap();
        assert_eq!(key_type, "rsa");
        assert_eq!(algorithm, "rsa2048");
    }

    #[test]
    fn test_resolve_defaults_when_both_omitted() {
        let (key_type, algorithm) = resolve_key_type_and_algorithm(None, None).unwrap();
        assert_eq!(key_type, "rsa");
        assert_eq!(algorithm, "rsa4096");
    }

    #[test]
    fn test_resolve_gpg_key_type_preserved() {
        let (key_type, algorithm) =
            resolve_key_type_and_algorithm(Some("gpg".to_string()), Some("rsa2048".to_string()))
                .unwrap();
        assert_eq!(key_type, "gpg");
        assert_eq!(algorithm, "rsa2048");
    }

    #[test]
    fn test_resolve_ed25519_key_type_is_rejected() {
        // key_type='ed25519' used to fall through to RSA keygen and store an
        // RSA keypair labelled ed25519 (#1326). It is now a clean 400 that
        // points at the real Ed25519 option.
        let err = resolve_key_type_and_algorithm(Some("ed25519".to_string()), None).unwrap_err();
        match err {
            AppError::Validation(msg) => assert!(msg.contains("key_type='gpg'"), "{msg}"),
            other => panic!("expected Validation, got {other:?}"),
        }
    }

    #[test]
    fn test_resolve_gpg_ed25519_pair_accepted() {
        let (key_type, algorithm) =
            resolve_key_type_and_algorithm(Some("gpg".to_string()), Some("ed25519".to_string()))
                .unwrap();
        assert_eq!(key_type, "gpg");
        assert_eq!(algorithm, "ed25519");
    }

    #[test]
    fn test_resolve_rsa_family_rejects_ed25519_algorithm() {
        let err =
            resolve_key_type_and_algorithm(Some("rsa".to_string()), Some("ed25519".to_string()))
                .unwrap_err();
        assert!(matches!(err, AppError::Validation(_)));
    }

    #[test]
    fn test_resolve_unknown_key_type_is_validation_error() {
        let err = resolve_key_type_and_algorithm(Some("dsa".to_string()), None).unwrap_err();
        assert!(matches!(err, AppError::Validation(_)));
    }

    // -----------------------------------------------------------------------
    // UpdateSigningConfigPayload deserialization
    // -----------------------------------------------------------------------

    #[test]
    fn test_update_signing_config_payload_empty() {
        let json = r#"{}"#;
        let payload: UpdateSigningConfigPayload = serde_json::from_str(json).unwrap();
        assert!(payload.signing_key_id.is_none());
        assert!(payload.sign_metadata.is_none());
        assert!(payload.sign_packages.is_none());
        assert!(payload.require_signatures.is_none());
    }

    #[test]
    fn test_update_signing_config_payload_full() {
        let key_id = Uuid::new_v4();
        let json = serde_json::json!({
            "signing_key_id": key_id,
            "sign_metadata": true,
            "sign_packages": false,
            "require_signatures": true
        });
        let payload: UpdateSigningConfigPayload = serde_json::from_value(json).unwrap();
        assert_eq!(payload.signing_key_id, Some(Some(key_id)));
        assert_eq!(payload.sign_metadata, Some(true));
        assert_eq!(payload.sign_packages, Some(false));
        assert_eq!(payload.require_signatures, Some(true));
    }

    #[test]
    fn test_update_signing_config_payload_partial() {
        let json = r#"{"sign_metadata": true}"#;
        let payload: UpdateSigningConfigPayload = serde_json::from_str(json).unwrap();
        assert!(payload.signing_key_id.is_none());
        assert_eq!(payload.sign_metadata, Some(true));
        assert!(payload.sign_packages.is_none());
        assert!(payload.require_signatures.is_none());
    }

    #[test]
    fn test_update_signing_config_payload_null_key_is_an_unbind_7521() {
        let payload: UpdateSigningConfigPayload =
            serde_json::from_str(r#"{"signing_key_id": null}"#).unwrap();
        assert_eq!(payload.signing_key_id, Some(None));
    }

    // -----------------------------------------------------------------------
    // KeyListResponse serialization
    // -----------------------------------------------------------------------

    #[test]
    fn test_key_list_response_serialize_empty() {
        let resp = KeyListResponse {
            keys: vec![],
            total: 0,
        };
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["total"], 0);
        assert!(json["keys"].as_array().unwrap().is_empty());
    }

    #[test]
    fn test_key_list_response_total_matches_keys_len() {
        let keys = vec![];
        let total = keys.len();
        let resp = KeyListResponse { keys, total };
        assert_eq!(resp.total, 0);
    }

    // -----------------------------------------------------------------------
    // SigningConfigResponse serialization
    // -----------------------------------------------------------------------

    #[test]
    fn test_signing_config_response_serialize_no_key() {
        let repo_id = Uuid::new_v4();
        let resp = SigningConfigResponse {
            repository_id: repo_id,
            signing_key_id: None,
            sign_metadata: false,
            sign_packages: false,
            require_signatures: false,
            key: None,
        };
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["repository_id"], repo_id.to_string());
        assert!(json["signing_key_id"].is_null());
        assert_eq!(json["sign_metadata"], false);
        assert_eq!(json["sign_packages"], false);
        assert_eq!(json["require_signatures"], false);
        assert!(json["key"].is_null());
    }

    #[test]
    fn test_signing_config_response_serialize_with_key() {
        let repo_id = Uuid::new_v4();
        let key_id = Uuid::new_v4();
        let now = chrono::Utc::now();
        let key = SigningKeyPublic {
            id: key_id,
            repository_id: Some(repo_id),
            name: "test-key".to_string(),
            key_type: "rsa".to_string(),
            fingerprint: Some("ABCD1234".to_string()),
            key_id: Some("1234".to_string()),
            public_key_pem: "-----BEGIN PUBLIC KEY-----".to_string(),
            algorithm: "rsa4096".to_string(),
            uid_name: None,
            uid_email: None,
            expires_at: None,
            is_active: true,
            created_at: now,
            last_used_at: None,
        };
        let resp = SigningConfigResponse {
            repository_id: repo_id,
            signing_key_id: Some(key_id),
            sign_metadata: true,
            sign_packages: true,
            require_signatures: false,
            key: Some(key),
        };
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["signing_key_id"], key_id.to_string());
        assert_eq!(json["sign_metadata"], true);
        assert_eq!(json["sign_packages"], true);
        assert_eq!(json["key"]["name"], "test-key");
        assert_eq!(json["key"]["is_active"], true);
    }

    // -----------------------------------------------------------------------
    // Config extraction logic (simulating handler merge behavior)
    // -----------------------------------------------------------------------

    #[test]
    fn test_config_extraction_from_none() {
        let config: Option<RepositorySigningConfig> = None;
        let (signing_key_id, sign_metadata, sign_packages, require_signatures) =
            signing_config_fields(config.as_ref());
        assert!(signing_key_id.is_none());
        assert!(!sign_metadata);
        assert!(!sign_packages);
        assert!(!require_signatures);
    }

    #[test]
    fn test_config_extraction_from_some() {
        let key_id = Uuid::new_v4();
        let repo_id = Uuid::new_v4();
        let now = chrono::Utc::now();
        let config = Some(RepositorySigningConfig {
            id: Uuid::new_v4(),
            repository_id: repo_id,
            signing_key_id: Some(key_id),
            sign_metadata: true,
            sign_packages: true,
            require_signatures: false,
            created_at: now,
            updated_at: now,
        });
        let (signing_key_id, sign_metadata, sign_packages, require_signatures) =
            signing_config_fields(config.as_ref());
        assert_eq!(signing_key_id, Some(key_id));
        assert!(sign_metadata);
        assert!(sign_packages);
        assert!(!require_signatures);
    }

    // -----------------------------------------------------------------------
    // UpdateSigningConfig merge logic (simulating handler behavior)
    // -----------------------------------------------------------------------

    #[test]
    fn test_update_merge_with_no_existing_config() {
        let payload = UpdateSigningConfigPayload {
            signing_key_id: None,
            sign_metadata: Some(true),
            sign_packages: None,
            require_signatures: None,
        };
        let existing: Option<RepositorySigningConfig> = None;
        let (cur_key, cur_meta, cur_pkg, cur_req) = signing_config_fields(existing.as_ref());

        let merged_key = merged_signing_key(payload.signing_key_id, cur_key);
        let merged_meta = payload.sign_metadata.unwrap_or(cur_meta);
        let merged_pkg = payload.sign_packages.unwrap_or(cur_pkg);
        let merged_req = payload.require_signatures.unwrap_or(cur_req);

        assert!(merged_key.is_none());
        assert!(merged_meta); // overridden by payload
        assert!(!merged_pkg); // default from no existing
        assert!(!merged_req); // default from no existing
    }

    #[test]
    fn test_update_merge_preserves_existing_when_not_overridden() {
        let key_id = Uuid::new_v4();
        let now = chrono::Utc::now();
        let existing = Some(RepositorySigningConfig {
            id: Uuid::new_v4(),
            repository_id: Uuid::new_v4(),
            signing_key_id: Some(key_id),
            sign_metadata: true,
            sign_packages: true,
            require_signatures: true,
            created_at: now,
            updated_at: now,
        });
        let payload = UpdateSigningConfigPayload {
            signing_key_id: None,
            sign_metadata: None,
            sign_packages: None,
            require_signatures: None,
        };
        let (cur_key, cur_meta, cur_pkg, cur_req) = signing_config_fields(existing.as_ref());

        let merged_key = merged_signing_key(payload.signing_key_id, cur_key);
        let merged_meta = payload.sign_metadata.unwrap_or(cur_meta);
        let merged_pkg = payload.sign_packages.unwrap_or(cur_pkg);
        let merged_req = payload.require_signatures.unwrap_or(cur_req);

        assert_eq!(merged_key, Some(key_id));
        assert!(merged_meta);
        assert!(merged_pkg);
        assert!(merged_req);
    }

    #[test]
    fn test_update_merge_null_key_unbinds_7521() {
        let key_id = Uuid::new_v4();
        assert_eq!(merged_signing_key(Some(None), Some(key_id)), None);
        assert_eq!(merged_signing_key(None, Some(key_id)), Some(key_id));
        let other = Uuid::new_v4();
        assert_eq!(
            merged_signing_key(Some(Some(other)), Some(key_id)),
            Some(other)
        );
    }

    // -----------------------------------------------------------------------
    // #2044: create_key validates a repository-scoped key names an existing
    // repository BEFORE the signing service, so a bad repository_id yields a
    // clean 404 instead of an opaque 500 from the FK violation at INSERT.
    // DB-backed: runtime-skips when DATABASE_URL is unset (no-op locally,
    // runs in CI which seeds Postgres).
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn test_create_key_nonexistent_repository_id_is_not_found() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let sdir = std::env::temp_dir().join(format!("sk2044-nf-{}", Uuid::new_v4()));
        let state = tdh::build_state(pool.clone(), sdir.to_str().unwrap());
        let payload = CreateKeyPayload {
            repository_id: Some(Uuid::new_v4()), // random, does not exist
            name: format!("k-{}", &Uuid::new_v4().to_string()[..8]),
            key_type: Some("rsa".to_string()),
            algorithm: Some("rsa2048".to_string()),
            uid_name: None,
            uid_email: None,
        };
        let err = create_key(State(state), Extension(admin_jwt()), Json(payload))
            .await
            .expect_err("nonexistent repository_id must error");
        assert!(
            matches!(err, AppError::NotFound(_)),
            "nonexistent repo must be 404 NotFound, not a 500 DATABASE_ERROR; got {:?}",
            err
        );
    }

    #[tokio::test]
    async fn test_create_key_existing_repository_id_succeeds() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_id, _key, _dir) = tdh::create_repo(&pool, "local", "generic").await;
        // signing_keys.created_by is FK -> users(id); use a real admin user.
        let (user_id, _uname) = tdh::create_user(&pool).await;
        let mut admin = admin_jwt();
        admin.user_id = user_id;
        let sdir = std::env::temp_dir().join(format!("sk2044-ok-{}", Uuid::new_v4()));
        let state = tdh::build_state(pool.clone(), sdir.to_str().unwrap());
        let payload = CreateKeyPayload {
            repository_id: Some(repo_id),
            name: format!("k-{}", &Uuid::new_v4().to_string()[..8]),
            key_type: Some("rsa".to_string()),
            algorithm: Some("rsa2048".to_string()),
            uid_name: None,
            uid_email: None,
        };
        let res = create_key(State(state), Extension(admin), Json(payload)).await;
        assert!(
            res.is_ok(),
            "create_key against an existing repo must succeed; got {:?}",
            res.err()
        );
        let _ = sqlx::query("DELETE FROM signing_keys WHERE repository_id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(user_id)
            .execute(&pool)
            .await;
    }

    #[tokio::test]
    async fn test_create_key_global_no_repository_id_succeeds() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        // signing_keys.created_by is FK -> users(id); use a real admin user.
        let (user_id, _uname) = tdh::create_user(&pool).await;
        let mut admin = admin_jwt();
        admin.user_id = user_id;
        let sdir = std::env::temp_dir().join(format!("sk2044-gl-{}", Uuid::new_v4()));
        let state = tdh::build_state(pool.clone(), sdir.to_str().unwrap());
        let name = format!("global-k-{}", &Uuid::new_v4().to_string()[..8]);
        let payload = CreateKeyPayload {
            repository_id: None, // global key: skips the repo lookup
            name: name.clone(),
            key_type: Some("rsa".to_string()),
            algorithm: Some("rsa2048".to_string()),
            uid_name: None,
            uid_email: None,
        };
        let res = create_key(State(state), Extension(admin), Json(payload)).await;
        assert!(
            res.is_ok(),
            "global (no repository_id) create_key must succeed; got {:?}",
            res.err()
        );
        let _ = sqlx::query("DELETE FROM signing_keys WHERE name = $1")
            .bind(&name)
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(user_id)
            .execute(&pool)
            .await;
    }

    // -----------------------------------------------------------------------
    // #2443: get_repo_signing_config must gate on repo visibility. A non-member
    // gets an existence-hiding 404; a member (and admin, and public) gets 200.
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn test_get_repo_signing_config_cross_tenant_authz_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_id, _key, _dir) = tdh::create_repo(&pool, "local", "generic").await;
        let (member, mname) = tdh::create_user(&pool).await;
        let (outsider, oname) = tdh::create_user(&pool).await;
        tdh::grant_repo_access(&pool, repo_id, member).await;
        let sdir = std::env::temp_dir().join(format!("sk2443-{}", Uuid::new_v4()));
        let state = tdh::build_state(pool.clone(), sdir.to_str().unwrap());

        let denied = get_repo_signing_config(
            State(state.clone()),
            Extension(tdh::make_auth(outsider, &oname)),
            Path(repo_id),
        )
        .await;
        assert!(
            matches!(denied, Err(AppError::NotFound(_))),
            "non-member must 404: {denied:?}"
        );

        let seen = get_repo_signing_config(
            State(state.clone()),
            Extension(tdh::make_auth(member, &mname)),
            Path(repo_id),
        )
        .await;
        assert!(seen.is_ok(), "member must see signing config: {seen:?}");

        // Public flip: an unrelated user now passes the gate.
        sqlx::query("UPDATE repositories SET is_public = true WHERE id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await
            .unwrap();
        let public = get_repo_signing_config(
            State(state),
            Extension(tdh::make_auth(outsider, &oname)),
            Path(repo_id),
        )
        .await;
        assert!(public.is_ok(), "public repo config is visible: {public:?}");

        tdh::cleanup(&pool, repo_id, member).await;
        tdh::cleanup_user(&pool, outsider).await;
    }

    /// Revoking a hex registry key provisions its RSA-4096 replacement in the
    /// authenticated request, before any registry read (#6814)
    #[tokio::test]
    async fn revoking_the_hex_registry_key_provisions_its_replacement_6814() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_id, _key, _dir) = tdh::create_repo(&pool, "local", "hex").await;
        let (user_id, _uname) = tdh::create_user(&pool).await;
        let mut admin = admin_jwt();
        admin.user_id = user_id;
        let sdir = std::env::temp_dir().join(format!("sk6814-{}", Uuid::new_v4()));
        let state = tdh::build_state(pool.clone(), sdir.to_str().unwrap());
        let old = signing_service(&state)
            .create_key(CreateKeyRequest {
                repository_id: Some(repo_id),
                name: HEX_REGISTRY_KEY_NAME.to_string(),
                key_type: "rsa".to_string(),
                algorithm: "rsa2048".to_string(),
                uid_name: None,
                uid_email: None,
                created_by: None,
            })
            .await
            .expect("seed registry key");

        let revoked = revoke_key(State(state.clone()), Extension(admin), Path(old.id)).await;
        let active: Vec<(Uuid, String)> = sqlx::query_as(
            "SELECT id, algorithm FROM signing_keys \
             WHERE repository_id = $1 AND name = $2 AND is_active = true",
        )
        .bind(repo_id)
        .bind(HEX_REGISTRY_KEY_NAME)
        .fetch_all(&pool)
        .await
        .expect("active registry keys");

        for sql in [
            "DELETE FROM signing_keys WHERE repository_id = $1",
            "DELETE FROM repositories WHERE id = $1",
        ] {
            let _ = sqlx::query(sql).bind(repo_id).execute(&pool).await;
        }
        tdh::cleanup_user(&pool, user_id).await;

        assert!(revoked.is_ok(), "revoke must succeed: {revoked:?}");
        assert_eq!(active.len(), 1, "one replacement key: {active:?}");
        assert_ne!(active[0].0, old.id);
        assert_eq!(active[0].1, "rsa4096");
    }

    /// #4710: rotating and revoking a signing key each write one audit row
    /// naming the admin and the key (id, algorithm, fingerprint), never key
    /// material.
    #[tokio::test]
    async fn test_rotate_and_revoke_are_audited() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_id, _key, _dir) = tdh::create_repo(&pool, "local", "generic").await;
        let (user_id, _uname) = tdh::create_user(&pool).await;
        let mut admin = admin_jwt();
        admin.user_id = user_id;
        let sdir = std::env::temp_dir().join(format!("sk4710-{}", Uuid::new_v4()));
        let state = tdh::build_state(pool.clone(), sdir.to_str().unwrap());
        let payload = CreateKeyPayload {
            repository_id: Some(repo_id),
            name: format!("k4710-{}", &Uuid::new_v4().to_string()[..8]),
            key_type: Some("rsa".to_string()),
            algorithm: Some("rsa2048".to_string()),
            uid_name: None,
            uid_email: None,
        };
        let created = create_key(
            State(state.clone()),
            Extension(admin.clone()),
            Json(payload),
        )
        .await
        .expect("create key")
        .0;

        let rotated = rotate_key(
            State(state.clone()),
            Extension(admin.clone()),
            Path(created.id),
        )
        .await
        .expect("rotate key")
        .0;
        let revoked = revoke_key(State(state.clone()), Extension(admin), Path(rotated.id)).await;
        let rotate_row = tdh::audit_row_eventually(&pool, created.id, "SIGNING_KEY_ROTATED").await;
        let revoke_row = tdh::audit_row_eventually(&pool, rotated.id, "SIGNING_KEY_REVOKED").await;

        for sql in [
            "DELETE FROM repository_signing_config WHERE repository_id = $1",
            "DELETE FROM signing_keys WHERE repository_id = $1",
            "DELETE FROM repositories WHERE id = $1",
        ] {
            let _ = sqlx::query(sql).bind(repo_id).execute(&pool).await;
        }
        tdh::cleanup_user(&pool, user_id).await;

        assert!(revoked.is_ok(), "revoke must succeed: {revoked:?}");
        assert_eq!(rotate_row.user_id, Some(user_id));
        assert_eq!(rotate_row.resource_type, "signing_key");
        assert_eq!(rotate_row.details["key_id"], created.id.to_string());
        assert_eq!(rotate_row.details["new_key_id"], rotated.id.to_string());
        assert_eq!(rotate_row.details["algorithm"], created.algorithm.as_str());
        assert_eq!(revoke_row.user_id, Some(user_id));
        assert_eq!(revoke_row.details["key_id"], rotated.id.to_string());
        assert_eq!(
            revoke_row.details["fingerprint"],
            json_or_null(&rotated.fingerprint)
        );
        for row in [&rotate_row, &revoke_row] {
            let text = row.details.to_string();
            assert!(
                !text.contains("BEGIN"),
                "a signing-key audit row must not carry key material: {text}"
            );
        }
    }

    /// #4282: verifying a trust attestation through the handler stores it,
    /// writes one SIGNING_KEY_TRUST_ATTESTED audit row naming the admin and
    /// the issuer fingerprint, and refuses an over-long issuer name with a
    /// validation error instead of a database error.
    #[tokio::test]
    async fn test_verify_trust_attestation_is_audited() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_id, _key, _dir) = tdh::create_repo(&pool, "local", "generic").await;
        let (user_id, _uname) = tdh::create_user(&pool).await;
        let mut admin = admin_jwt();
        admin.user_id = user_id;
        let sdir = std::env::temp_dir().join(format!("sk4282-{}", Uuid::new_v4()));
        let state = tdh::build_state(pool.clone(), sdir.to_str().unwrap());
        let svc = signing_service(&state);
        let mk = |name: &str| CreateKeyRequest {
            repository_id: Some(repo_id),
            name: format!("{name}-{}", &Uuid::new_v4().to_string()[..8]),
            key_type: "gpg".to_string(),
            algorithm: "rsa2048".to_string(),
            uid_name: Some("AK 4282".to_string()),
            uid_email: None,
            created_by: None,
        };
        let target = svc
            .create_key(mk("k4282-target"))
            .await
            .expect("target key");
        let issuer = svc
            .create_key(mk("k4282-issuer"))
            .await
            .expect("issuer key");
        let issuer_full: crate::models::signing_key::SigningKey =
            sqlx::query_as("SELECT * FROM signing_keys WHERE id = $1")
                .bind(issuer.id)
                .fetch_one(&pool)
                .await
                .expect("load issuer key");
        let challenge = svc
            .get_trust_attestation_challenge(target.id)
            .await
            .expect("challenge");
        let signature = svc
            .sign_openpgp_detached_with_key(&issuer_full, challenge.payload.as_bytes())
            .await
            .expect("issuer signature");

        let too_long = verify_key_trust_attestation(
            State(state.clone()),
            Extension(admin.clone()),
            Path(target.id),
            Json(VerifyTrustAttestationPayload {
                issuer_name: Some("x".repeat(256)),
                issuer_public_key_armored: issuer.public_key_pem.clone(),
                signature_armored: signature.clone(),
            }),
        )
        .await;
        let stored = verify_key_trust_attestation(
            State(state.clone()),
            Extension(admin),
            Path(target.id),
            Json(VerifyTrustAttestationPayload {
                issuer_name: Some("offline-root".to_string()),
                issuer_public_key_armored: issuer.public_key_pem.clone(),
                signature_armored: signature,
            }),
        )
        .await;
        let row = tdh::audit_row_eventually(&pool, target.id, "SIGNING_KEY_TRUST_ATTESTED").await;

        for sql in [
            "DELETE FROM repository_signing_config WHERE repository_id = $1",
            "DELETE FROM signing_keys WHERE repository_id = $1",
            "DELETE FROM repositories WHERE id = $1",
        ] {
            let _ = sqlx::query(sql).bind(repo_id).execute(&pool).await;
        }
        tdh::cleanup_user(&pool, user_id).await;

        assert!(
            matches!(too_long, Err(AppError::Validation(_))),
            "an over-long issuer_name is a validation error: {too_long:?}"
        );
        let stored = stored.expect("verify attestation").0;
        assert_eq!(stored.verification_status, "signature_valid");
        assert_eq!(row.user_id, Some(user_id));
        assert_eq!(row.resource_type, "signing_key");
        assert_eq!(row.details["key_id"], target.id.to_string());
        assert_eq!(
            row.details["issuer_fingerprint"],
            stored.issuer_fingerprint.as_str()
        );
        assert_eq!(row.details["issuer_name"], "offline-root");
        assert!(
            !row.details.to_string().contains("BEGIN"),
            "the attestation audit row must not carry key material"
        );
    }

    fn json_or_null(value: &Option<String>) -> serde_json::Value {
        value
            .as_deref()
            .map_or(serde_json::Value::Null, serde_json::Value::from)
    }
}

/// #5198: the config route is the other way a key reaches a repository, so it
/// refuses what key creation refuses (#2651), while leaving an operator able to
/// turn signing off on a repository that already has such a key bound.
#[cfg(ak_test_shard = "handlers-2")]
#[cfg(test)]
mod config_route_key_capability_tests {
    use super::*;
    use crate::api::handlers::test_db_helpers as tdh;
    use crate::services::signing_service::{SigningService, ED25519_ALGORITHM};
    use axum::body::Bytes;
    use axum::http::StatusCode;

    async fn new_key(f: &tdh::Fixture, key_type: &str) -> Uuid {
        let (key_type_owned, algorithm) = match key_type {
            "gpg" => ("gpg".to_string(), ED25519_ALGORITHM.to_string()),
            other => (other.to_string(), "rsa2048".to_string()),
        };
        SigningService::new(f.pool.clone(), &f.state.config.jwt_secret)
            .create_key(CreateKeyRequest {
                repository_id: None,
                name: format!("cfg-5198-{}", Uuid::new_v4()),
                key_type: key_type_owned,
                algorithm,
                uid_name: None,
                uid_email: None,
                created_by: None,
            })
            .await
            .expect("create signing key")
            .id
    }

    async fn post_config(
        f: &tdh::Fixture,
        body: serde_json::Value,
    ) -> (StatusCode, serde_json::Value) {
        let app = tdh::router_with_auth_ext(
            super::router(),
            f.state.clone(),
            tdh::admin_auth(f.user_id, &f.username),
        );
        let (status, body) = tdh::send(
            app,
            tdh::post(
                format!("/repositories/{}/config", f.repo_id),
                "application/json",
                Bytes::from(body.to_string()),
            ),
        )
        .await;
        (
            status,
            serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null),
        )
    }

    async fn bound_key(f: &tdh::Fixture) -> Option<Uuid> {
        sqlx::query_scalar(
            "SELECT signing_key_id FROM repository_signing_config WHERE repository_id = $1",
        )
        .bind(f.repo_id)
        .fetch_optional(&f.pool)
        .await
        .expect("read binding")
        .flatten()
    }

    async fn delete_keys(f: &tdh::Fixture, keys: &[Uuid]) {
        sqlx::query("DELETE FROM repository_signing_config WHERE repository_id = $1")
            .bind(f.repo_id)
            .execute(&f.pool)
            .await
            .expect("delete signing config");
        sqlx::query("DELETE FROM signing_keys WHERE id = ANY($1)")
            .bind(keys)
            .execute(&f.pool)
            .await
            .expect("delete signing keys");
    }

    #[tokio::test]
    async fn refuses_a_non_openpgp_key_on_every_openpgp_format_5198() {
        for format in ["debian", "rpm", "pacman"] {
            let Some(f) = tdh::Fixture::setup("local", format).await else {
                return;
            };
            let rsa = new_key(&f, "rsa").await;
            let (status, body) = post_config(
                &f,
                serde_json::json!({"signing_key_id": rsa, "sign_metadata": true}),
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{format}: {body}");
            assert!(
                body.to_string().contains("key_type='gpg'"),
                "{format}: the refusal must name the key type that works: {body}"
            );
            assert_eq!(bound_key(&f).await, None, "{format}: nothing was bound");

            let gpg = new_key(&f, "gpg").await;
            let (status, body) = post_config(
                &f,
                serde_json::json!({"signing_key_id": gpg, "sign_metadata": true}),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{format}: {body}");
            assert_eq!(bound_key(&f).await, Some(gpg), "{format}");

            delete_keys(&f, &[rsa, gpg]).await;
            f.teardown().await;
        }
    }

    /// A format whose signatures are not OpenPGP keeps accepting an rsa key.
    #[tokio::test]
    async fn still_accepts_an_rsa_key_on_a_format_that_can_use_it_5198() {
        let Some(f) = tdh::Fixture::setup("local", "conda").await else {
            return;
        };
        let rsa = new_key(&f, "rsa").await;
        let (status, body) = post_config(
            &f,
            serde_json::json!({"signing_key_id": rsa, "sign_metadata": true}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(bound_key(&f).await, Some(rsa));
        delete_keys(&f, &[rsa]).await;
        f.teardown().await;
    }

    /// An existing bad binding must not lock the operator out: signing can be
    /// turned off and other flags changed, but it cannot be turned back on, and
    /// the same key cannot be named again.
    #[tokio::test]
    async fn existing_rsa_binding_can_be_switched_off_but_not_on_5198() {
        let Some(f) = tdh::Fixture::setup("local", "debian").await else {
            return;
        };
        let rsa = new_key(&f, "rsa").await;
        let svc = SigningService::new(f.pool.clone(), &f.state.config.jwt_secret);
        svc.update_signing_config(f.repo_id, Some(rsa), true, false, false)
            .await
            .expect("seed a binding from before the route's check");

        let (status, body) = post_config(&f, serde_json::json!({"sign_metadata": false})).await;
        assert_eq!(status, StatusCode::OK, "switching off: {body}");
        let (status, body) =
            post_config(&f, serde_json::json!({"require_signatures": false})).await;
        assert_eq!(status, StatusCode::OK, "unrelated flag: {body}");

        let (status, body) = post_config(&f, serde_json::json!({"sign_metadata": true})).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "switching on: {body}");
        let (status, body) = post_config(&f, serde_json::json!({"signing_key_id": rsa})).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "naming it again: {body}");

        delete_keys(&f, &[rsa]).await;
        f.teardown().await;
    }

    #[tokio::test]
    async fn an_unknown_key_is_not_found_5198() {
        let Some(f) = tdh::Fixture::setup("local", "debian").await else {
            return;
        };
        let (status, body) =
            post_config(&f, serde_json::json!({"signing_key_id": Uuid::new_v4()})).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        f.teardown().await;
    }

    async fn send_delete_key(f: &tdh::Fixture, key_id: Uuid) -> (StatusCode, serde_json::Value) {
        let app = tdh::router_with_auth_ext(
            super::router(),
            f.state.clone(),
            tdh::admin_auth(f.user_id, &f.username),
        );
        let request = axum::http::Request::builder()
            .method("DELETE")
            .uri(format!("/keys/{key_id}"))
            .body(axum::body::Body::empty())
            .expect("build request");
        let (status, body) = tdh::send(app, request).await;
        (
            status,
            serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null),
        )
    }

    async fn key_exists(f: &tdh::Fixture, key_id: Uuid) -> bool {
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM signing_keys WHERE id = $1)")
            .bind(key_id)
            .fetch_one(&f.pool)
            .await
            .expect("look up signing key")
    }

    /// The refusal names what still uses the key, and the key can be deleted
    /// once nothing does.
    #[tokio::test]
    async fn deleting_a_key_bound_to_a_repository_is_a_conflict_7428() {
        let Some(f) = tdh::Fixture::setup("local", "conda").await else {
            return;
        };
        let key = new_key(&f, "rsa").await;
        let (status, body) = post_config(&f, serde_json::json!({"signing_key_id": key})).await;
        assert_eq!(status, StatusCode::OK, "{body}");

        let (status, body) = send_delete_key(&f, key).await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert!(
            body.to_string().contains("repository signing config"),
            "the refusal must name what uses the key: {body}"
        );
        assert!(key_exists(&f, key).await, "a refused delete keeps the key");

        sqlx::query("DELETE FROM repository_signing_config WHERE repository_id = $1")
            .bind(f.repo_id)
            .execute(&f.pool)
            .await
            .expect("delete signing config");
        let (status, body) = send_delete_key(&f, key).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(!key_exists(&f, key).await, "an unused key is deleted");
        f.teardown().await;
    }

    /// A rotated key is still referenced by its successor's `rotated_from`.
    #[tokio::test]
    async fn deleting_a_rotated_key_is_a_conflict_7428() {
        let Some(f) = tdh::Fixture::setup("local", "conda").await else {
            return;
        };
        let old = new_key(&f, "rsa").await;
        let successor = SigningService::new(f.pool.clone(), &f.state.config.jwt_secret)
            .rotate_key(old, None)
            .await
            .expect("rotate signing key")
            .id;

        let (status, body) = send_delete_key(&f, old).await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert!(
            body.to_string().contains("rotated"),
            "the refusal must name the rotation: {body}"
        );
        assert!(key_exists(&f, old).await, "a refused delete keeps the key");

        for key in [successor, old] {
            let (status, body) = send_delete_key(&f, key).await;
            assert_eq!(status, StatusCode::OK, "successor first, then old: {body}");
            assert!(!key_exists(&f, key).await, "an unused key is deleted");
        }
        f.teardown().await;
    }

    #[tokio::test]
    async fn deleting_an_unknown_key_is_not_found_7428() {
        let Some(f) = tdh::Fixture::setup("local", "conda").await else {
            return;
        };
        let (status, body) = send_delete_key(&f, Uuid::new_v4()).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        f.teardown().await;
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
    async fn scoped_admin_cannot_write_signing_config_outside_scope() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_b, _kb, _db) = tdh::create_repo(&pool, "local", "generic").await;
        let (owner, _) = tdh::create_user(&pool).await;
        let state = tdh::build_state(pool.clone(), "/tmp");
        let r = update_repo_signing_config(
            State(state),
            Extension(scoped_admin()),
            Path(repo_b),
            Json(UpdateSigningConfigPayload {
                signing_key_id: None,
                sign_metadata: Some(true),
                sign_packages: Some(true),
                require_signatures: Some(true),
            }),
        )
        .await
        .map(|_| ());
        tdh::cleanup(&pool, repo_b, owner).await;
        assert!(forbidden(&r), "signing config on B: {r:?}");
    }
}

/// GHSA-g5cx-gp8x-3whr: `require_signature` accepts a signature marker only
/// while the artifact row holds the bytes it signed. Router-level: the uploads, the
/// overwrite, the admin sign (`POST /api/v1/signing/artifacts/{id}/sign`)
/// and the promotion (`POST /api/v1/promotion/.../promote`) go through
/// `create_router`. Both `require_signature` gates are configured on the
/// source repository: the scan policy column (`PromotionPolicyService`) and
/// a promotion rule (`PromotionRuleService`). Each service is also called
/// directly so the report can attribute the result to each gate.
///
/// Bytes B2 that replaced the signed B1 under the same row id were never
/// signed, so `require_signature` refuses them until they are signed.
/// Controls: B1 before signing is refused; B1 after signing passes; B2 at a
/// fresh path (unsigned) is refused.
#[cfg(ak_test_shard = "router")]
#[cfg(test)]
mod require_signature_byte_binding_tests {
    use crate::api::handlers::test_db_helpers as tdh;
    use crate::services::promotion_policy_service::PromotionPolicyService;
    use crate::services::promotion_rule_service::{CreatePromotionRuleInput, PromotionRuleService};
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use bytes::Bytes;
    use sha2::{Digest, Sha256};
    use uuid::Uuid;

    const B1: &[u8] = b"require_signature B1: the bytes the admin signed";
    const B2: &[u8] = b"require_signature B2: bytes nobody signed, written over B1";
    const PATH: &str = "bound/tool.bin";
    const FRESH: &str = "bound/fresh-b2.bin";

    fn sha(b: &[u8]) -> String {
        hex::encode(Sha256::digest(b))
    }

    fn text(b: &Bytes) -> String {
        String::from_utf8_lossy(b).chars().take(300).collect()
    }

    async fn bearer(fx: &tdh::Fixture, user_id: Uuid) -> String {
        let user =
            sqlx::query_as::<_, crate::models::user::User>("SELECT * FROM users WHERE id = $1")
                .bind(user_id)
                .fetch_one(&fx.pool)
                .await
                .unwrap();
        crate::services::auth_service::AuthService::new(
            fx.pool.clone(),
            std::sync::Arc::new(fx.state.config.clone()),
        )
        .generate_tokens(&user)
        .unwrap()
        .access_token
    }

    async fn send(
        fx: &tdh::Fixture,
        bearer: &str,
        method: &str,
        uri: String,
        body: Option<Vec<u8>>,
        headers: &[(&str, String)],
    ) -> (StatusCode, Bytes) {
        let mut req = Request::builder()
            .method(method)
            .uri(uri)
            .header("authorization", format!("Bearer {bearer}"));
        for (k, v) in headers {
            req = req.header(*k, v);
        }
        tdh::send(
            crate::api::routes::create_router(fx.state.clone()),
            req.body(body.map(Body::from).unwrap_or_else(Body::empty))
                .unwrap(),
        )
        .await
    }

    async fn row(fx: &tdh::Fixture, path: &str) -> (Uuid, String) {
        sqlx::query_as(
            "SELECT id, checksum_sha256::text FROM artifacts \
             WHERE repository_id = $1 AND path = $2 AND is_deleted = false",
        )
        .bind(fx.repo_id)
        .bind(path)
        .fetch_one(&fx.pool)
        .await
        .expect("artifact row")
    }

    #[tokio::test]
    async fn require_signature_does_not_pass_bytes_written_over_a_signed_artifact() {
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let (target_id, target_key, target_dir) =
            tdh::create_repo(&fx.pool, "local", "generic").await;
        // The writer: the fixture user, a repository `developer`.
        let dev = bearer(&fx, fx.user_id).await;
        // The signer and release approver: an instance admin.
        let (admin_id, _) = tdh::create_user(&fx.pool).await;
        sqlx::query("UPDATE users SET is_admin = true WHERE id = $1")
            .bind(admin_id)
            .execute(&fx.pool)
            .await
            .unwrap();
        let admin = bearer(&fx, admin_id).await;
        // The approver holds both repositories' tenant (the /promote tenant
        // gate is independent of `is_admin`).
        tdh::grant_repo_access(&fx.pool, fx.repo_id, admin_id).await;
        tdh::grant_repo_access(&fx.pool, target_id, admin_id).await;

        // Signing key for the source repository.
        let signing = crate::services::signing_service::SigningService::new(
            fx.pool.clone(),
            &fx.state.config.jwt_secret,
        );
        let key = signing
            .create_key(crate::services::signing_service::CreateKeyRequest {
                repository_id: Some(fx.repo_id),
                name: format!("bound-sig-{}", fx.repo_key),
                key_type: "rsa".to_string(),
                algorithm: "rsa2048".to_string(),
                uid_name: None,
                uid_email: None,
                created_by: None,
            })
            .await
            .expect("create signing key");
        signing
            .update_signing_config(fx.repo_id, Some(key.id), false, true, false)
            .await
            .expect("attach signing key");
        // Gate 1: scan policy with require_signature (manual promotion path).
        sqlx::query(
            "INSERT INTO scan_policies (name, repository_id, max_severity, block_unscanned, \
                                        block_on_fail, is_enabled, require_signature) \
             VALUES ($1, $2, 'critical', false, false, true, true)",
        )
        .bind(format!("bound-sig-{}", fx.repo_id))
        .bind(fx.repo_id)
        .execute(&fx.pool)
        .await
        .expect("require_signature policy");
        // Gate 2: promotion rule with require_signature (rule path, also
        // enforced by the manual /promote route).
        let rules = PromotionRuleService::new(fx.pool.clone());
        let rule = rules
            .create(CreatePromotionRuleInput {
                name: format!("bound-sig-{}", fx.repo_id),
                source_repo_id: fx.repo_id,
                target_repo_id: target_id,
                is_enabled: true,
                max_cve_severity: None,
                allowed_licenses: None,
                require_signature: true,
                min_staging_hours: None,
                max_artifact_age_days: None,
                min_health_score: None,
                auto_promote: false,
                accepted_grade_status: Default::default(),
            })
            .await
            .expect("require_signature rule");
        let policy = PromotionPolicyService::new(fx.pool.clone());

        let put_uri = |p: &str| format!("/api/v1/repositories/{}/artifacts/{p}", fx.repo_key);
        let octet = ("content-type", "application/octet-stream".to_string());
        let json = ("content-type", "application/json".to_string());
        let promote_body =
            serde_json::to_vec(&serde_json::json!({ "target_repository": target_key })).unwrap();

        // 1. Writer uploads B1.
        let (s, b) = send(
            &fx,
            &dev,
            "PUT",
            put_uri(PATH),
            Some(B1.to_vec()),
            std::slice::from_ref(&octet),
        )
        .await;
        eprintln!("[developer] PUT {PATH} B1 -> {s} {}", text(&b));
        assert!(s.is_success(), "upload B1: {s}");
        let (id1, sum1) = row(&fx, PATH).await;
        assert_eq!(sum1.trim(), sha(B1));
        let promote_uri = format!(
            "/api/v1/promotion/repositories/{}/artifacts/{id1}/promote",
            fx.repo_key
        );

        // CONTROL 1: unsigned B1 is refused by both gates and by /promote.
        let p0 = policy
            .evaluate_artifact(id1, fx.repo_id)
            .await
            .expect("policy B1");
        let r0 = rules
            .evaluate_artifact(id1, &rule, true)
            .await
            .expect("rule B1");
        let (s, b) = send(
            &fx,
            &admin,
            "POST",
            promote_uri.clone(),
            Some(promote_body.clone()),
            std::slice::from_ref(&json),
        )
        .await;
        eprintln!(
            "control: unsigned B1: policy passed={} rule passed={} {:?}; [admin] promote -> {s} {}",
            p0.passed,
            r0.passed,
            r0.violations,
            text(&b)
        );
        assert!(
            !p0.passed && !r0.passed,
            "control: unsigned B1 must be refused"
        );
        let promoted0: serde_json::Value = serde_json::from_slice(&b).unwrap_or_default();
        assert!(
            s.is_success() && promoted0["promoted"] == serde_json::json!(false),
            "control: /promote of unsigned B1 reaches the gates and is blocked, got {s}"
        );

        // 2. Admin signs B1 (signs the bytes currently stored).
        let (s, b) = send(
            &fx,
            &admin,
            "POST",
            format!("/api/v1/signing/artifacts/{id1}/sign"),
            None,
            &[],
        )
        .await;
        eprintln!("[admin] POST sign {id1} -> {s} {}", text(&b));
        assert!(s.is_success(), "admin signs B1: {s}");
        // CONTROL 2: signed B1 passes both gates.
        let p1 = policy
            .evaluate_artifact(id1, fx.repo_id)
            .await
            .expect("policy B1 signed");
        let r1 = rules
            .evaluate_artifact(id1, &rule, true)
            .await
            .expect("rule B1 signed");
        eprintln!(
            "control: signed B1: policy passed={} rule passed={}",
            p1.passed, r1.passed
        );
        assert!(p1.passed && r1.passed, "control: signed B1 passes");

        // 3. Writer overwrites B1 with B2 under the same row (If-Match CAS).
        let (s, b) = send(
            &fx,
            &dev,
            "PUT",
            put_uri(PATH),
            Some(B2.to_vec()),
            &[octet.clone(), ("if-match", format!("\"{}\"", sha(B1)))],
        )
        .await;
        eprintln!(
            "[developer] PUT {PATH} B2 with If-Match sha256(B1) -> {s} {}",
            text(&b)
        );
        assert!(s.is_success(), "overwrite with B2: {s}");
        let (id2, sum2) = row(&fx, PATH).await;
        eprintln!(
            "after overwrite: row id unchanged = {}, checksum = sha256(B2): {}",
            id1 == id2,
            sum2.trim() == sha(B2)
        );
        assert_eq!(sum2.trim(), sha(B2), "the row now holds B2");

        // CONTROL 3: the same B2 bytes at a fresh path are refused.
        let (s, _) = send(
            &fx,
            &dev,
            "PUT",
            put_uri(FRESH),
            Some(B2.to_vec()),
            std::slice::from_ref(&octet),
        )
        .await;
        assert!(s.is_success(), "upload B2 fresh");
        let (fresh_id, _) = row(&fx, FRESH).await;
        let pf = policy
            .evaluate_artifact(fresh_id, fx.repo_id)
            .await
            .expect("policy fresh");
        let rf = rules
            .evaluate_artifact(fresh_id, &rule, true)
            .await
            .expect("rule fresh");
        eprintln!(
            "control: B2 at a fresh path: policy passed={} rule passed={}",
            pf.passed, rf.passed
        );
        assert!(
            !pf.passed && !rf.passed,
            "control: unsigned B2 at a fresh path is refused"
        );

        // 4. The finding: B2 at the signed row.
        let p2 = policy
            .evaluate_artifact(id2, fx.repo_id)
            .await
            .expect("policy B2");
        let r2 = rules
            .evaluate_artifact(id2, &rule, true)
            .await
            .expect("rule B2");
        let promote_uri2 = format!(
            "/api/v1/promotion/repositories/{}/artifacts/{id2}/promote",
            fx.repo_key
        );
        let (s_p, b_p) = send(
            &fx,
            &admin,
            "POST",
            promote_uri2,
            Some(promote_body.clone()),
            std::slice::from_ref(&json),
        )
        .await;
        let promoted: serde_json::Value = serde_json::from_slice(&b_p).unwrap_or_default();
        let target_sum: Option<String> = sqlx::query_scalar(
            "SELECT checksum_sha256::text FROM artifacts WHERE repository_id = $1 AND path = $2 \
             AND is_deleted = false",
        )
        .bind(target_id)
        .bind(PATH)
        .fetch_optional(&fx.pool)
        .await
        .unwrap();
        let landed_b2 = target_sum.as_deref().map(str::trim) == Some(sha(B2).as_str());
        eprintln!(
            "B2 at the signed row: policy passed={} gate_results={:?}; rule passed={} violations={:?}",
            p2.passed, p2.gate_results, r2.passed, r2.violations
        );
        eprintln!(
            "[admin] promote B2 -> {s_p} promoted={} ; target row holds sha256(B2): {landed_b2}",
            promoted["promoted"]
        );

        // CONTROL 4: once the admin signs B2, both gates pass it.
        let (s_sign2, _) = send(
            &fx,
            &admin,
            "POST",
            format!("/api/v1/signing/artifacts/{id2}/sign"),
            None,
            &[],
        )
        .await;
        let p3 = policy
            .evaluate_artifact(id2, fx.repo_id)
            .await
            .expect("policy B2 signed");
        let r3 = rules
            .evaluate_artifact(id2, &rule, true)
            .await
            .expect("rule B2 signed");
        eprintln!(
            "control: B2 signed ({s_sign2}): policy passed={} rule passed={}",
            p3.passed, r3.passed
        );

        // Teardown.
        for sql in [
            "DELETE FROM promotion_rules WHERE source_repo_id = $1",
            "DELETE FROM scan_policies WHERE repository_id = $1",
            "DELETE FROM repository_signing_config WHERE repository_id = $1",
            "DELETE FROM signing_key_audit WHERE signing_key_id IN \
             (SELECT id FROM signing_keys WHERE repository_id = $1)",
            "DELETE FROM signing_keys WHERE repository_id = $1",
        ] {
            let _ = sqlx::query(sqlx::AssertSqlSafe(sql))
                .bind(fx.repo_id)
                .execute(&fx.pool)
                .await;
        }
        let _ = sqlx::query("DELETE FROM role_assignments WHERE repository_id = $1")
            .bind(target_id)
            .execute(&fx.pool)
            .await;
        let _ = sqlx::query("DELETE FROM artifacts WHERE repository_id = $1")
            .bind(target_id)
            .execute(&fx.pool)
            .await;
        let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(target_id)
            .execute(&fx.pool)
            .await;
        let _ = std::fs::remove_dir_all(target_dir);
        tdh::cleanup_user(&fx.pool, admin_id).await;
        fx.teardown().await;

        let mut failures = Vec::new();
        if p2.passed {
            failures.push(
                "PromotionPolicyService: require_signature passed never-signed B2 on B1's marker"
                    .to_string(),
            );
        }
        if r2.passed {
            failures.push(
                "PromotionRuleService: require_signature passed never-signed B2 on B1's marker"
                    .to_string(),
            );
        }
        if promoted["promoted"] == serde_json::json!(true) || landed_b2 {
            failures.push(format!(
                "POST /promote answered {s_p} promoted={} and the target holds B2: {landed_b2}",
                promoted["promoted"]
            ));
        }
        assert!(
            s_sign2.is_success() && p3.passed && r3.passed,
            "control: B2 signed passes both gates ({s_sign2}, policy {}, rule {})",
            p3.passed,
            r3.passed
        );
        assert!(
            failures.is_empty(),
            "require_signature passed bytes nobody signed:\n{}",
            failures.join("\n")
        );
    }

    /// The same for a verified CEP-27 publish attestation, the other thing
    /// `require_signature` accepts. The record does not name the bytes it was
    /// verified against, so it may be read only while no other bytes can be
    /// written under the attested row. A conda path is immutable through the
    /// generic route: an If-Match overwrite is refused, and so is an upload
    /// after a delete, so no bytes land under the row; were one to land, both
    /// gates must refuse it. Controls: the attested B1 passes both gates, and
    /// B1 with no attestation is refused.
    #[tokio::test]
    async fn require_signature_does_not_pass_bytes_written_over_an_attested_conda_artifact() {
        const CONDA_PATH: &str = "noarch/bound-1.0-0.conda";
        let Some(fx) = tdh::Fixture::setup("local", "conda").await else {
            return;
        };
        let (target_id, _target_key, target_dir) =
            tdh::create_repo(&fx.pool, "local", "conda").await;
        let dev = bearer(&fx, fx.user_id).await;
        sqlx::query(
            "INSERT INTO scan_policies (name, repository_id, max_severity, block_unscanned, \
                                        block_on_fail, is_enabled, require_signature) \
             VALUES ($1, $2, 'critical', false, false, true, true)",
        )
        .bind(format!("bound-att-{}", fx.repo_id))
        .bind(fx.repo_id)
        .execute(&fx.pool)
        .await
        .expect("require_signature policy");
        let rules = PromotionRuleService::new(fx.pool.clone());
        let rule = rules
            .create(CreatePromotionRuleInput {
                name: format!("bound-att-{}", fx.repo_id),
                source_repo_id: fx.repo_id,
                target_repo_id: target_id,
                is_enabled: true,
                max_cve_severity: None,
                allowed_licenses: None,
                require_signature: true,
                min_staging_hours: None,
                max_artifact_age_days: None,
                min_health_score: None,
                auto_promote: false,
                accepted_grade_status: Default::default(),
            })
            .await
            .expect("require_signature rule");
        let policy = PromotionPolicyService::new(fx.pool.clone());
        let put_uri = format!(
            "/api/v1/repositories/{}/artifacts/{CONDA_PATH}",
            fx.repo_key
        );
        let octet = ("content-type", "application/octet-stream".to_string());

        let (s, b) = send(
            &fx,
            &dev,
            "PUT",
            put_uri.clone(),
            Some(B1.to_vec()),
            std::slice::from_ref(&octet),
        )
        .await;
        eprintln!("[developer] PUT {CONDA_PATH} B1 -> {s} {}", text(&b));
        assert!(s.is_success(), "upload B1: {s}");
        let (id1, sum1) = row(&fx, CONDA_PATH).await;
        assert_eq!(sum1.trim(), sha(B1));
        let unattested = policy
            .evaluate_artifact(id1, fx.repo_id)
            .await
            .expect("policy B1 unattested")
            .passed;

        // The record the conda attestation endpoint writes for a bundle
        // verified against B1.
        let record = crate::services::curation::attestation_verify::cep27::verification_record(
            &crate::services::curation::attestation_verify::AttestationVerdict {
                state: crate::services::curation::attestation_verify::AttestationState::Verified,
                identity: Some("publisher@example.com".into()),
                owner: None,
                repository: None,
                issuer: Some("https://issuer.example".into()),
                error: None,
                checks_passed: u16::MAX,
                method: Some("sigstore-key"),
                key_fingerprint: None,
                statement_type: None,
            },
            chrono::Utc::now(),
        );
        sqlx::query(
            "INSERT INTO artifact_metadata (artifact_id, format, metadata) \
             VALUES ($1, 'conda', jsonb_build_object('attestation_verification', $2::jsonb)) \
             ON CONFLICT (artifact_id) DO UPDATE \
             SET metadata = artifact_metadata.metadata \
                            || jsonb_build_object('attestation_verification', $2::jsonb)",
        )
        .bind(id1)
        .bind(&record)
        .execute(&fx.pool)
        .await
        .expect("attest B1");
        let p1 = policy
            .evaluate_artifact(id1, fx.repo_id)
            .await
            .expect("policy B1 attested");
        let r1 = rules
            .evaluate_artifact(id1, &rule, true)
            .await
            .expect("rule B1 attested");

        // Every way the generic route writes new bytes under an existing
        // row: an If-Match overwrite, and a delete then a plain upload. The
        // writer is made an administrator so no permission stops either.
        sqlx::query("UPDATE users SET is_admin = true WHERE id = $1")
            .bind(fx.user_id)
            .execute(&fx.pool)
            .await
            .unwrap();
        let dev = bearer(&fx, fx.user_id).await;
        let (s, b) = send(
            &fx,
            &dev,
            "PUT",
            put_uri.clone(),
            Some(B2.to_vec()),
            &[octet.clone(), ("if-match", format!("\"{}\"", sha(B1)))],
        )
        .await;
        eprintln!(
            "[developer] PUT {CONDA_PATH} B2 with If-Match sha256(B1) -> {s} {}",
            text(&b)
        );
        if !s.is_success() {
            let (s, b) = send(&fx, &dev, "DELETE", put_uri.clone(), None, &[]).await;
            eprintln!("[developer] DELETE {CONDA_PATH} -> {s} {}", text(&b));
            let (s, b) = send(
                &fx,
                &dev,
                "PUT",
                put_uri,
                Some(B2.to_vec()),
                std::slice::from_ref(&octet),
            )
            .await;
            eprintln!("[developer] PUT {CONDA_PATH} B2 -> {s} {}", text(&b));
        }
        let (id2, sum2): (Option<Uuid>, Option<String>) = sqlx::query_as::<_, (Uuid, String)>(
            "SELECT id, checksum_sha256::text FROM artifacts \
             WHERE repository_id = $1 AND path = $2 AND is_deleted = false",
        )
        .bind(fx.repo_id)
        .bind(CONDA_PATH)
        .fetch_optional(&fx.pool)
        .await
        .unwrap()
        .map_or((None, None), |(id, sum)| (Some(id), Some(sum)));
        let overwritten =
            id2 == Some(id1) && sum2.as_deref().map(str::trim) == Some(sha(B2).as_str());
        let kept: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM artifact_metadata \
                             WHERE artifact_id = $1 AND metadata ? 'attestation_verification')",
        )
        .bind(id1)
        .fetch_one(&fx.pool)
        .await
        .unwrap();
        eprintln!(
            "after the writes: live row = {id2:?} (B1's row: {id1}), holds B2 = {}, \
             attestation record on B1's row kept = {kept}",
            sum2.as_deref().map(str::trim) == Some(sha(B2).as_str())
        );
        let gates = match id2 {
            Some(id) => Some((
                policy
                    .evaluate_artifact(id, fx.repo_id)
                    .await
                    .expect("policy B2")
                    .passed,
                rules
                    .evaluate_artifact(id, &rule, true)
                    .await
                    .expect("rule B2")
                    .passed,
            )),
            None => None,
        };
        eprintln!("gates on the live row (policy, rule): {gates:?}");

        for sql in [
            "DELETE FROM promotion_rules WHERE source_repo_id = $1",
            "DELETE FROM scan_policies WHERE repository_id = $1",
        ] {
            let _ = sqlx::query(sqlx::AssertSqlSafe(sql))
                .bind(fx.repo_id)
                .execute(&fx.pool)
                .await;
        }
        let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(target_id)
            .execute(&fx.pool)
            .await;
        let _ = std::fs::remove_dir_all(target_dir);
        fx.teardown().await;

        assert!(!unattested, "control: unattested B1 must be refused");
        assert!(
            p1.passed && r1.passed,
            "control: attested B1 passes (policy {}, rule {} {:?})",
            p1.passed,
            r1.passed,
            r1.violations
        );
        // Bytes written under B1's row must not inherit its attestation;
        // when no write lands under that row there is nothing to inherit.
        if overwritten {
            let (p2, r2) = gates.expect("the row exists");
            assert!(
                !p2 && !r2,
                "require_signature passed B2 on B1's attestation (policy {p2}, rule {r2})"
            );
        }
    }
}

/// #7521 and #7522: unbinding a key through the config route, and binding a
/// key of a repository that is being deleted.
#[cfg(ak_test_shard = "handlers-2")]
#[cfg(test)]
mod config_route_unbind_tests {
    use super::*;
    use crate::api::handlers::test_db_helpers as tdh;
    use axum::body::Bytes;
    use axum::http::StatusCode;

    async fn repo_key(f: &tdh::Fixture, repository_id: Uuid) -> Uuid {
        SigningService::new(f.pool.clone(), &f.state.config.jwt_secret)
            .create_key(CreateKeyRequest {
                repository_id: Some(repository_id),
                name: format!("cfg-7521-{}", Uuid::new_v4()),
                key_type: "rsa".to_string(),
                algorithm: "rsa2048".to_string(),
                uid_name: None,
                uid_email: None,
                created_by: None,
            })
            .await
            .expect("create signing key")
            .id
    }

    async fn send(
        f: &tdh::Fixture,
        method: &str,
        uri: String,
        body: Option<serde_json::Value>,
    ) -> (StatusCode, serde_json::Value) {
        let app = tdh::router_with_auth_ext(
            super::router(),
            f.state.clone(),
            tdh::admin_auth(f.user_id, &f.username),
        );
        let req = axum::http::Request::builder()
            .method(method)
            .uri(uri)
            .header("content-type", "application/json")
            .body(axum::body::Body::from(
                body.map(|b| Bytes::from(b.to_string())).unwrap_or_default(),
            ))
            .unwrap();
        let (status, body) = tdh::send(app, req).await;
        (
            status,
            serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null),
        )
    }

    async fn post_config(
        f: &tdh::Fixture,
        body: serde_json::Value,
    ) -> (StatusCode, serde_json::Value) {
        send(
            f,
            "POST",
            format!("/repositories/{}/config", f.repo_id),
            Some(body),
        )
        .await
    }

    async fn stored(f: &tdh::Fixture) -> Option<(Option<Uuid>, bool)> {
        sqlx::query_as(
            "SELECT signing_key_id, sign_metadata FROM repository_signing_config \
             WHERE repository_id = $1",
        )
        .bind(f.repo_id)
        .fetch_optional(&f.pool)
        .await
        .expect("read signing config")
    }

    /// An absent `signing_key_id` keeps the bound key, `null` unbinds it and
    /// leaves the other settings, and the unbound key can then be deleted.
    #[tokio::test]
    async fn null_unbinds_the_key_and_absent_keeps_it_7521() {
        let Some(f) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let key = repo_key(&f, f.repo_id).await;

        let (status, body) = post_config(
            &f,
            serde_json::json!({"signing_key_id": key, "sign_metadata": true}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (status, body) = post_config(&f, serde_json::json!({"sign_packages": true})).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            stored(&f).await,
            Some((Some(key), true)),
            "absent keeps the key"
        );

        let (status, body) = post_config(&f, serde_json::json!({"signing_key_id": null})).await;
        let after_unbind = stored(&f).await;
        let (get_status, read) = send(
            &f,
            "GET",
            format!("/repositories/{}/config", f.repo_id),
            None,
        )
        .await;
        let (delete_status, deleted) = send(&f, "DELETE", format!("/keys/{key}"), None).await;

        let _ = sqlx::query("DELETE FROM repository_signing_config WHERE repository_id = $1")
            .bind(f.repo_id)
            .execute(&f.pool)
            .await;
        let _ = sqlx::query("DELETE FROM signing_keys WHERE id = $1")
            .bind(key)
            .execute(&f.pool)
            .await;
        f.teardown().await;

        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["signing_key_id"], serde_json::Value::Null, "{body}");
        assert_eq!(
            after_unbind,
            Some((None, true)),
            "null unbinds, the rest stays"
        );
        assert_eq!(get_status, StatusCode::OK, "{read}");
        assert_eq!(read["signing_key_id"], serde_json::Value::Null, "{read}");
        assert_eq!(read["key"], serde_json::Value::Null, "{read}");
        assert_eq!(read["sign_packages"], true, "{read}");
        assert_eq!(
            delete_status,
            StatusCode::OK,
            "the unbound key deletes: {deleted}"
        );
    }

    /// A key of a repository with a delete job in flight is refused, its
    /// delete would otherwise fail on the new binding.
    #[tokio::test]
    async fn a_key_of_a_repository_being_deleted_is_refused_7522() {
        let Some(f) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let (other, other_key, other_dir) = tdh::create_repo(&f.pool, "local", "generic").await;
        let key = repo_key(&f, other).await;
        // A pending job nothing in this test claims, as if its worker had not run yet.
        let job: Uuid = sqlx::query_scalar(
            "INSERT INTO repository_delete_jobs \
                 (repository_id, repository_key, storage_backend, storage_path, created_by) \
             VALUES ($1, $2, 'filesystem', $3, $4) RETURNING id",
        )
        .bind(other)
        .bind(&other_key)
        .bind(other_dir.to_string_lossy().into_owned())
        .bind(f.user_id)
        .fetch_one(&f.pool)
        .await
        .expect("record delete job");

        let (status, body) = post_config(
            &f,
            serde_json::json!({"signing_key_id": key, "sign_metadata": true}),
        )
        .await;
        let after = stored(&f).await;

        for (sql, id) in [
            (
                "DELETE FROM repository_signing_config WHERE repository_id = $1",
                f.repo_id,
            ),
            ("DELETE FROM repository_delete_jobs WHERE id = $1", job),
            ("DELETE FROM repositories WHERE id = $1", other),
        ] {
            let _ = sqlx::query(sql).bind(id).execute(&f.pool).await;
        }
        let _ = std::fs::remove_dir_all(&other_dir);
        f.teardown().await;

        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert!(
            body.to_string().contains("being deleted"),
            "the refusal says why: {body}"
        );
        assert_eq!(after, None, "nothing was bound");
    }
}
