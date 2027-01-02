//! SSO provider configuration management service.
//!
//! Provides CRUD operations for OIDC, LDAP, and SAML provider configurations
//! stored in the database, including encrypted credential storage and
//! SSO session management for CSRF protection during auth flows.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgPool};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::api::validation::validate_outbound_sso_url;
use crate::error::{AppError, Result};
use crate::models::access_scope::AccessScope;
use crate::services::auth_service::is_token_invalidated_replica_safe;
use crate::services::encryption::{decrypt_credentials, encrypt_credentials};
use crate::services::oidc_env_bootstrap::ENV_OWNED_KEYS_MARKER;

/// A consumed download ticket: who minted it, what for, the path it is bound
/// to, and the repository restriction of the minting credential.
#[derive(Debug, Clone)]
pub struct DownloadTicket {
    pub user_id: Uuid,
    pub purpose: String,
    pub resource_path: Option<String>,
    /// `None` for a ticket minted before its scope was recorded
    /// (GHSA-2mfv-xg68-gq4p); redemption refuses those.
    pub repo_scope: Option<AccessScope>,
}

/// The credential a download ticket is minted with (GHSA-232w-gqv5-g79g). The
/// ticket ends with it: redemption refuses a ticket whose API token was
/// revoked, deleted or expired, whose session signed out, or that is older
/// than the owner's last credential change.
///
/// Built by `api::middleware::auth::ticket_minter` for the request in flight.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TicketMinter {
    /// The API token that minted the ticket.
    pub api_token_id: Option<Uuid>,
    /// The families that end the access token that minted the ticket
    /// (`Claims::session_families`). One of them can be the id of an API token
    /// that the access token was exchanged from.
    pub session_family_ids: Vec<Uuid>,
    /// The issued-at of that access token, in milliseconds. `None` for a
    /// password, whose ticket is as old as its row.
    pub credential_iat_ms: Option<i64>,
}

/// An unexpired `download_tickets` row. Every reader of a ticket turns it into
/// a [`DownloadTicket`] through [`TicketRow::admit`] and nowhere else, so none
/// can skip the check of the minting credential (GHSA-232w-gqv5-g79g).
#[derive(FromRow)]
struct TicketRow {
    user_id: Uuid,
    purpose: String,
    resource_path: Option<String>,
    created_at: DateTime<Utc>,
    scope_recorded: bool,
    allowed_repo_ids: Option<Vec<Uuid>>,
    api_token_id: Option<Uuid>,
    session_family_ids: Option<Vec<Uuid>>,
    credential_iat_ms: Option<i64>,
}

impl TicketRow {
    /// The ticket of `row`, unless there is none or the credential that minted
    /// it has ended (see [`TicketMinter`]); both get the same answer. The state
    /// of the API token and of the session is read from their rows, so a
    /// revocation on another replica counts at once.
    async fn admit(row: Option<Self>, pool: &PgPool) -> Result<DownloadTicket> {
        let invalid = || AppError::Authentication("Invalid or expired download ticket".into());
        let row = row.ok_or_else(invalid)?;

        let minter_live: bool = sqlx::query_scalar(
            r#"SELECT ($1::uuid IS NULL OR EXISTS (
                   SELECT 1 FROM api_tokens
                   WHERE id = $1
                     AND revoked_at IS NULL
                     AND (expires_at IS NULL OR expires_at > NOW())
               )) AND NOT EXISTS (
                   SELECT 1 FROM session_family_revocations WHERE family_id = ANY($2)
               ) AND NOT EXISTS (
                   SELECT 1 FROM api_tokens
                   WHERE id = ANY($2)
                     AND (revoked_at IS NOT NULL OR expires_at <= NOW())
               )"#,
        )
        .bind(row.api_token_id)
        .bind(row.session_family_ids.as_deref())
        .fetch_one(pool)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;
        if !minter_live {
            return Err(invalid());
        }

        // A password change, reset or TOTP change ends the sessions of the
        // user, and with them their tickets. API tokens survive those events.
        if row.api_token_id.is_none() {
            let issued_at_ms = row
                .credential_iat_ms
                .unwrap_or_else(|| row.created_at.timestamp_millis());
            if is_token_invalidated_replica_safe(pool, row.user_id, issued_at_ms).await? {
                return Err(invalid());
            }
        }

        Ok(DownloadTicket {
            user_id: row.user_id,
            purpose: row.purpose,
            resource_path: row.resource_path,
            repo_scope: row
                .scope_recorded
                .then(|| AccessScope::from(row.allowed_repo_ids)),
        })
    }
}

/// Validate an OIDC `issuer_url` against the SSO outbound-URL SSRF guard
/// before it is persisted. Uses the dedicated `SsoDiscovery` context
/// (issue #1891) so a configured, trusted IdP at a private/internal
/// address can be saved when the operator allows it via
/// `AK_SSRF_ALLOW_PRIVATE_CIDRS` (preferred) or `SSO_ALLOW_PRIVATE_IPS`,
/// without relaxing the upstream-proxy / webhook SSRF guards. This must
/// stay consistent with the request-time `validate_oidc_fetch_url` check
/// in the SSO handler, otherwise a config could save but never log in
/// (or vice versa).
fn validate_oidc_issuer(url: &str) -> Result<()> {
    validate_outbound_sso_url(url, "OIDC issuer URL")
}

/// Shape of a `post_logout_redirect_uri` (#6505): an absolute http(s) URL
/// with a host, no credentials and no fragment (OpenID Connect RP-Initiated
/// Logout 1.0 forbids one). Which origins it may point at is checked at
/// logout time (`sso::allowed_post_logout_redirect`).
pub fn validate_post_logout_redirect_uri(uri: &str) -> Result<()> {
    let invalid = |why: &str| {
        Err(AppError::Validation(format!(
            "attribute_mapping.post_logout_redirect_uri {why}"
        )))
    };
    let Ok(url) = url::Url::parse(uri) else {
        return invalid("must be an absolute http(s) URL");
    };
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
        return invalid("must be an absolute http(s) URL");
    }
    if !url.username().is_empty() || url.password().is_some() {
        return invalid("must not carry credentials");
    }
    if url.fragment().is_some() {
        return invalid("must not have a fragment");
    }
    Ok(())
}

/// The RP-initiated logout keys of an OIDC `attribute_mapping` (#6505):
/// `rp_initiated_logout` is a boolean and `post_logout_redirect_uri`, when
/// set, is a well-formed URL. `null` clears either.
pub fn validate_oidc_logout_settings(attribute_mapping: &serde_json::Value) -> Result<()> {
    match attribute_mapping.get("rp_initiated_logout") {
        None | Some(serde_json::Value::Null | serde_json::Value::Bool(_)) => {}
        Some(_) => {
            return Err(AppError::Validation(
                "attribute_mapping.rp_initiated_logout must be true or false".into(),
            ))
        }
    }
    match attribute_mapping.get("post_logout_redirect_uri") {
        None | Some(serde_json::Value::Null) => Ok(()),
        Some(serde_json::Value::String(uri)) => validate_post_logout_redirect_uri(uri.trim()),
        Some(_) => Err(AppError::Validation(
            "attribute_mapping.post_logout_redirect_uri must be a string".into(),
        )),
    }
}

/// Maximum length of a SAML `slug`, matching `VARCHAR(64)` in migration 218.
const SAML_SLUG_MAX_LEN: usize = 64;

/// PostgreSQL SQLSTATE for unique constraint violations.
const PG_UNIQUE_VIOLATION: &str = "23505";

/// Auto-generated constraint names for the two UNIQUE columns on
/// `saml_configs`: `name` (migration 012) and `slug` (migration 218). Only
/// these two map to a 409; any other 23505 that a future migration
/// introduces falls through to the generic error rather than being reported
/// as a duplicate name or slug.
const SAML_NAME_UNIQUE_CONSTRAINT: &str = "saml_configs_name_key";
const SAML_SLUG_UNIQUE_CONSTRAINT: &str = "saml_configs_slug_key";

/// Validate a SAML `slug` (#2583) before it reaches the database.
///
/// This mirrors `saml_configs_slug_check` from migration 218 so a bad slug is
/// a 400 that names the rule, not a 500 from the driver — the single most
/// likely error once a slug is an identifier operators type by hand.
///
/// The character class is deliberately narrow: a slug becomes a path segment
/// in `/api/v1/auth/sso/saml/{slug}/acs`, and that URL is bound into the
/// AuthnRequest's `AssertionConsumerServiceURL` and compared byte-for-byte
/// against the assertion's `Destination`/`Recipient`. Lowercase-only with no
/// characters that need percent-encoding means a configuration has exactly
/// one ACS URL spelling, so the uniqueness the database enforces and the
/// equality the ACS lookup performs cannot disagree.
///
/// A slug that parses as a UUID is refused as well. The route resolver tries
/// `Uuid::parse_str` first so that every URL working today keeps resolving
/// unchanged, which would leave such a slug permanently shadowed and its
/// login URL silently 404ing.
fn validate_saml_slug(slug: &str) -> Result<()> {
    if slug.is_empty() {
        return Err(AppError::Validation(
            "SAML slug must not be empty; omit it entirely to keep the configuration addressable by id only".to_string(),
        ));
    }
    if slug.len() > SAML_SLUG_MAX_LEN {
        return Err(AppError::Validation(format!(
            "SAML slug must be at most {SAML_SLUG_MAX_LEN} characters"
        )));
    }
    let mut chars = slug.chars();
    let first_ok = chars
        .next()
        .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit());
    let rest_ok =
        chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_');
    if !first_ok || !rest_ok {
        return Err(AppError::Validation(format!(
            "SAML slug '{slug}' is invalid: it must start with a lowercase letter or digit and \
             contain only lowercase letters, digits, '-' and '_'"
        )));
    }
    if Uuid::parse_str(slug).is_ok() {
        return Err(AppError::Validation(format!(
            "SAML slug '{slug}' is invalid: it must not be a UUID, which the SAML login and ACS \
             routes resolve as a configuration id"
        )));
    }
    Ok(())
}

/// Map a `saml_configs` INSERT/UPDATE failure to an [`AppError`].
///
/// A collision on `name` or `slug` is the operator's mistake, not a server
/// fault, so it becomes a 409 naming the value that collided. Before #2583
/// every error here — a duplicate name included — was reported as a 500
/// (`AppError::Internal`), which is the wrong status and gives the operator
/// nothing to act on. Every other database error keeps that generic mapping,
/// so no unrelated failure is mislabelled as a duplicate.
fn map_saml_write_error(err: sqlx::Error, name: &str, slug: Option<&str>, op: &str) -> AppError {
    if let sqlx::Error::Database(db_err) = &err {
        if db_err.code().as_deref() == Some(PG_UNIQUE_VIOLATION) {
            match db_err.constraint() {
                Some(SAML_NAME_UNIQUE_CONSTRAINT) => {
                    return AppError::Conflict(format!(
                        "a SAML configuration named '{name}' already exists"
                    ));
                }
                Some(SAML_SLUG_UNIQUE_CONSTRAINT) => {
                    return AppError::Conflict(format!(
                        "SAML slug '{}' is already used by another SAML configuration",
                        slug.unwrap_or_default()
                    ));
                }
                _ => {}
            }
        }
    }
    AppError::Internal(format!("Failed to {op} SAML config: {err}"))
}

// ---------------------------------------------------------------------------
// Row structs (mapped directly from database columns)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, FromRow)]
pub struct OidcConfigRow {
    pub id: Uuid,
    pub name: String,
    pub issuer_url: String,
    pub client_id: String,
    pub client_secret_encrypted: String,
    pub scopes: Vec<String>,
    pub attribute_mapping: serde_json::Value,
    pub is_enabled: bool,
    pub auto_create_users: bool,
    /// When true, PKCE with S256 challenge is added to the authorization
    /// request and the verifier is sent on token exchange (RFC 7636).
    pub pkce_enabled: bool,
    /// When true, the OIDC `groups` claim values are reflected as
    /// Artifact Keeper group memberships (auto-creating groups on first
    /// sight). Otherwise legacy role mapping is used.
    ///
    /// SECURITY: groups are found-or-created by NAME, so enabling this
    /// trusts the IdP's group taxonomy — an IdP-supplied group name that
    /// collides with a privileged local group joins the user into that
    /// local group. Ensure privileged local group names can't be shadowed
    /// by IdP-emittable names (see SECURITY.md "SSO group mapping trusts
    /// the IdP group taxonomy"). Does not grant `is_admin` (that is only
    /// via `admin_group`).
    pub map_groups_to_groups: bool,
    /// Opt-in compatibility flag (migration 144): when true, ID tokens
    /// signed with RSA keys shorter than 2048 bits are accepted via a
    /// manual `rsa` + `sha2` PKCS#1 v1.5 path, restricted to RS256/384/512.
    /// Defaults to false; intended only for legacy IdPs (e.g. Lark
    /// AnyCross) whose JWKS still publishes a 1024-bit RSA key.
    pub allow_legacy_rsa_keys: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Clone, FromRow)]
pub struct LdapConfigRow {
    pub id: Uuid,
    pub name: String,
    pub server_url: String,
    pub bind_dn: Option<String>,
    pub bind_password_encrypted: Option<String>,
    pub user_base_dn: String,
    pub user_filter: String,
    pub group_base_dn: Option<String>,
    pub group_filter: Option<String>,
    pub email_attribute: String,
    pub display_name_attribute: String,
    pub username_attribute: String,
    pub groups_attribute: String,
    pub admin_group_dn: Option<String>,
    pub use_starttls: bool,
    /// Skip TLS certificate verification for this provider's LDAPS/STARTTLS
    /// handshake (migration 174, #2782). Defaults false (secure-by-default).
    pub insecure_skip_verify: bool,
    /// Inline PEM CA certificate/chain trusted for this provider's LDAPS/
    /// STARTTLS handshake (migration 174, #2782). NULL/empty = system trust
    /// store (plus any `LDAP_CA_CERT_PATH` fallback).
    pub ca_certificate: Option<String>,
    pub is_enabled: bool,
    pub priority: i32,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

redacted_debug!(LdapConfigRow {
    show id,
    show name,
    show server_url,
    show bind_dn,
    redact_option bind_password_encrypted,
    show user_base_dn,
    show is_enabled,
});

#[derive(Clone, FromRow)]
pub struct SamlConfigRow {
    pub id: Uuid,
    pub name: String,
    /// Optional operator-chosen, URL-safe alias for this configuration
    /// (migration 218, #2583). When set, the public SAML login and ACS
    /// routes accept it in place of `id`, so an operator who rebuilds a
    /// deployment from scratch keeps the ACS URL registered at the IdP.
    /// `NULL` for every configuration that predates the column and for any
    /// configuration whose operator has not opted in; those stay
    /// UUID-addressed exactly as before.
    pub slug: Option<String>,
    pub entity_id: String,
    pub sso_url: String,
    pub slo_url: Option<String>,
    pub certificate: String,
    pub name_id_format: String,
    pub attribute_mapping: serde_json::Value,
    pub sp_entity_id: String,
    pub sign_requests: bool,
    pub require_signed_assertions: bool,
    pub admin_group: Option<String>,
    pub is_enabled: bool,
    /// When true, the SAML AuthnRequest emits an absolute ACS URL
    /// (`{base_url}/api/v1/auth/sso/saml/{id}/acs`) instead of the
    /// historical relative path. Defaults to false so existing
    /// configurations keep their pre-138 wire format.
    pub use_absolute_acs_url: bool,
    /// When true, SAML assertion group values are reflected as Artifact
    /// Keeper group memberships (auto-created, tagged
    /// `external_source = 'saml'`, reconciled per login). Mirrors the OIDC
    /// flag from #1094; defaults to false so existing providers keep the
    /// admin-role-only group behavior (migration 157, #2333).
    ///
    /// SECURITY: groups are found-or-created by NAME, so enabling this
    /// trusts the IdP's group taxonomy — a signed group claim whose name
    /// collides with a privileged local group joins the user into that
    /// local group, and (because prune is scoped to
    /// `external_source = 'saml'`) that membership persists until an
    /// operator removes it. Ensure privileged local group names can't be
    /// shadowed by IdP-emittable names (see SECURITY.md "SSO group mapping
    /// trusts the IdP group taxonomy"). Does not grant `is_admin` (that is
    /// only via `admin_group`).
    pub map_groups_to_groups: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

redacted_debug!(SamlConfigRow {
    show id,
    show name,
    show slug,
    show entity_id,
    show sso_url,
    redact certificate,
    show sp_entity_id,
    show use_absolute_acs_url,
    show map_groups_to_groups,
    show is_enabled,
});

#[derive(Debug, Clone, FromRow)]
pub struct SsoSession {
    pub id: Uuid,
    pub provider_type: String,
    pub provider_id: Uuid,
    pub state: String,
    pub nonce: Option<String>,
    /// PKCE code_verifier (RFC 7636). Generated at login time, sent to the
    /// token endpoint during the callback to prove possession.
    pub pkce_code_verifier: Option<String>,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

// ---------------------------------------------------------------------------
// API response structs
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct OidcConfigResponse {
    pub id: Uuid,
    pub name: String,
    pub issuer_url: String,
    pub client_id: String,
    pub has_secret: bool,
    pub scopes: Vec<String>,
    #[schema(value_type = Object)]
    pub attribute_mapping: serde_json::Value,
    pub is_enabled: bool,
    pub auto_create_users: bool,
    pub pkce_enabled: bool,
    pub map_groups_to_groups: bool,
    /// Opt-in compatibility flag (migration 144): when true the OIDC
    /// provider accepts ID tokens signed with RSA keys shorter than
    /// 2048 bits via a restricted RS256/384/512 PKCS#1 v1.5 path.
    /// Below the OWASP ASVS 4.0 baseline; only enable for legacy IdPs.
    pub allow_legacy_rsa_keys: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct LdapConfigResponse {
    pub id: Uuid,
    pub name: String,
    pub server_url: String,
    pub bind_dn: Option<String>,
    pub has_bind_password: bool,
    pub user_base_dn: String,
    pub user_filter: String,
    pub group_base_dn: Option<String>,
    pub group_filter: Option<String>,
    pub email_attribute: String,
    pub display_name_attribute: String,
    pub username_attribute: String,
    pub groups_attribute: String,
    pub admin_group_dn: Option<String>,
    pub use_starttls: bool,
    /// Opt-in flag (migration 174, #2782): when true, TLS certificate
    /// verification is skipped for this provider's LDAPS/STARTTLS handshake.
    /// Defaults false (secure-by-default). Matches Harbor's "insecure skip
    /// verify"; only enable for trusted networks / private CAs you cannot
    /// import.
    pub insecure_skip_verify: bool,
    /// Whether a custom inline CA certificate is configured for this provider
    /// (migration 174, #2782). The PEM itself is not returned.
    pub has_ca_certificate: bool,
    pub is_enabled: bool,
    pub priority: i32,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct SamlConfigResponse {
    pub id: Uuid,
    pub name: String,
    /// URL-safe alias the public SAML routes accept in place of `id`
    /// (migration 218, #2583). `None` when the configuration has not been
    /// given one; it is then addressable by `id` only.
    pub slug: Option<String>,
    pub entity_id: String,
    pub sso_url: String,
    pub slo_url: Option<String>,
    pub has_certificate: bool,
    pub name_id_format: String,
    #[schema(value_type = Object)]
    pub attribute_mapping: serde_json::Value,
    pub sp_entity_id: String,
    pub sign_requests: bool,
    pub require_signed_assertions: bool,
    pub admin_group: Option<String>,
    pub is_enabled: bool,
    /// Opt-in flag (see migration 139): when true, the SAML AuthnRequest
    /// emits an absolute ACS URL. Defaults to false so existing providers
    /// keep their pre-138 wire format.
    pub use_absolute_acs_url: bool,
    /// Opt-in flag (see migration 157, #2333): when true, SAML assertion
    /// group values are reflected as Artifact Keeper group memberships,
    /// mirroring the OIDC flag from #1094. Defaults to false.
    pub map_groups_to_groups: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

// ---------------------------------------------------------------------------
// Request structs
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct CreateOidcConfigRequest {
    pub name: String,
    pub issuer_url: String,
    pub client_id: String,
    pub client_secret: String,
    pub scopes: Option<Vec<String>>,
    #[schema(value_type = Option<Object>)]
    pub attribute_mapping: Option<serde_json::Value>,
    pub is_enabled: Option<bool>,
    pub auto_create_users: Option<bool>,
    /// Enable PKCE (S256) on the authorization request. Defaults to `true`.
    pub pkce_enabled: Option<bool>,
    /// When `true`, OIDC group claim values are reflected as Artifact Keeper
    /// group memberships (auto-creating groups on first sight). Defaults to
    /// `false` to preserve legacy role-mapping behavior.
    pub map_groups_to_groups: Option<bool>,
    /// IdP group whose members are granted the admin role on login.
    /// Persisted as `attribute_mapping.admin_group`, the key the OIDC
    /// callback reads for admin elevation (#3420).
    pub admin_group: Option<String>,
    /// Opt-in compatibility flag (migration 144): when `true` the provider
    /// accepts ID tokens signed with RSA keys shorter than 2048 bits via a
    /// restricted RS256/384/512 PKCS#1 v1.5 fallback path. Defaults to
    /// `false`. Below the OWASP ASVS 4.0 baseline; only enable for legacy
    /// IdPs such as Lark AnyCross.
    pub allow_legacy_rsa_keys: Option<bool>,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct UpdateOidcConfigRequest {
    pub name: Option<String>,
    pub issuer_url: Option<String>,
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
    pub scopes: Option<Vec<String>>,
    /// Partial update for `attribute_mapping`. Keys present in this object
    /// overwrite the matching keys in the stored mapping. Keys not present
    /// are preserved. To remove a key, set it to `null`. To replace the
    /// whole mapping atomically, set `attribute_mapping_replace = true`.
    /// (See issue #1191.)
    #[schema(value_type = Option<Object>)]
    pub attribute_mapping: Option<serde_json::Value>,
    /// When `true`, treat `attribute_mapping` as a wholesale replacement
    /// (legacy behavior). Defaults to `false` — partial merge.
    pub attribute_mapping_replace: Option<bool>,
    pub is_enabled: Option<bool>,
    pub auto_create_users: Option<bool>,
    pub pkce_enabled: Option<bool>,
    pub map_groups_to_groups: Option<bool>,
    /// IdP group whose members are granted the admin role on login. `Some`
    /// sets `attribute_mapping.admin_group` after the mapping merge/replace
    /// above is applied, and an empty string removes the mapping's value.
    /// `None` leaves the mapping-derived value alone, so `None` together with
    /// `attribute_mapping_replace` clears it, which is
    /// how the env bootstrap revokes group-based admin when
    /// `OIDC_ADMIN_GROUP` is unset (#3420).
    pub admin_group: Option<String>,
    pub allow_legacy_rsa_keys: Option<bool>,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct CreateLdapConfigRequest {
    pub name: String,
    pub server_url: String,
    pub bind_dn: Option<String>,
    pub bind_password: Option<String>,
    pub user_base_dn: String,
    pub user_filter: Option<String>,
    pub group_base_dn: Option<String>,
    pub group_filter: Option<String>,
    pub email_attribute: Option<String>,
    pub display_name_attribute: Option<String>,
    pub username_attribute: Option<String>,
    pub groups_attribute: Option<String>,
    pub admin_group_dn: Option<String>,
    pub use_starttls: Option<bool>,
    /// Opt-in (migration 174, #2782): skip TLS certificate verification for
    /// this provider's LDAPS/STARTTLS handshake. Defaults false
    /// (secure-by-default). Only enable for trusted networks / private CAs
    /// you cannot import.
    pub insecure_skip_verify: Option<bool>,
    /// Inline PEM CA certificate/chain to trust for this provider's LDAPS/
    /// STARTTLS handshake (migration 174, #2782). Send an empty string to
    /// clear a previously stored certificate.
    pub ca_certificate: Option<String>,
    pub is_enabled: Option<bool>,
    pub priority: Option<i32>,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct UpdateLdapConfigRequest {
    pub name: Option<String>,
    pub server_url: Option<String>,
    /// Omit to leave unchanged; send an empty string to clear. Clearing it
    /// also removes the stored bind password, unless a new one is sent.
    pub bind_dn: Option<String>,
    pub bind_password: Option<String>,
    pub user_base_dn: Option<String>,
    pub user_filter: Option<String>,
    /// Omit to leave unchanged; send an empty string to clear.
    pub group_base_dn: Option<String>,
    /// Omit to leave unchanged; send an empty string to clear.
    pub group_filter: Option<String>,
    pub email_attribute: Option<String>,
    pub display_name_attribute: Option<String>,
    pub username_attribute: Option<String>,
    pub groups_attribute: Option<String>,
    /// Omit to leave unchanged; send an empty string to clear. Without an
    /// admin group a login changes nobody's administrator flag, so users who
    /// were granted it keep it until it is removed from them.
    pub admin_group_dn: Option<String>,
    pub use_starttls: Option<bool>,
    /// See `CreateLdapConfigRequest::insecure_skip_verify` (migration 174,
    /// #2782). Omit to leave the stored value unchanged.
    pub insecure_skip_verify: Option<bool>,
    /// Inline PEM CA certificate/chain (migration 174, #2782). Omit to leave
    /// unchanged; send an empty string to clear.
    pub ca_certificate: Option<String>,
    pub is_enabled: Option<bool>,
    pub priority: Option<i32>,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct CreateSamlConfigRequest {
    pub name: String,
    /// Optional URL-safe alias for the public SAML routes (#2583). Must
    /// match `^[a-z0-9][a-z0-9_-]*$`, be at most 64 characters, not look
    /// like a UUID, and be unique across SAML configurations. Omit it to
    /// keep the configuration addressable by its `id` only.
    pub slug: Option<String>,
    pub entity_id: String,
    pub sso_url: String,
    pub slo_url: Option<String>,
    pub certificate: String,
    pub name_id_format: Option<String>,
    #[schema(value_type = Option<Object>)]
    pub attribute_mapping: Option<serde_json::Value>,
    pub sp_entity_id: Option<String>,
    pub sign_requests: Option<bool>,
    pub require_signed_assertions: Option<bool>,
    pub admin_group: Option<String>,
    pub is_enabled: Option<bool>,
    /// Opt-in flag (see migration 139): when true, the SAML AuthnRequest
    /// emits an absolute ACS URL for stricter IdPs that reject the
    /// historical relative path. Defaults to false.
    pub use_absolute_acs_url: Option<bool>,
    /// Opt-in flag (see migration 157, #2333): when true, SAML assertion
    /// group values are reflected as Artifact Keeper group memberships.
    /// Defaults to false.
    pub map_groups_to_groups: Option<bool>,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct UpdateSamlConfigRequest {
    pub name: Option<String>,
    /// Set or change the URL-safe alias (#2583). Omitting it preserves the
    /// current value. Unlike `slo_url` and `admin_group`, a slug cannot be
    /// cleared through this endpoint, only replaced (an empty string is a
    /// 400), because an IdP may be configured with its ACS URL.
    pub slug: Option<String>,
    pub entity_id: Option<String>,
    pub sso_url: Option<String>,
    /// Omit to leave unchanged; send an empty string to clear.
    pub slo_url: Option<String>,
    pub certificate: Option<String>,
    pub name_id_format: Option<String>,
    #[schema(value_type = Option<Object>)]
    pub attribute_mapping: Option<serde_json::Value>,
    pub sp_entity_id: Option<String>,
    pub sign_requests: Option<bool>,
    pub require_signed_assertions: Option<bool>,
    /// Omit to leave unchanged; send an empty string to clear. Without an
    /// admin group a login changes nobody's administrator flag, so users who
    /// were granted it keep it until it is removed from them.
    pub admin_group: Option<String>,
    pub is_enabled: Option<bool>,
    pub use_absolute_acs_url: Option<bool>,
    pub map_groups_to_groups: Option<bool>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct SsoProviderInfo {
    pub id: Uuid,
    pub name: String,
    pub provider_type: String,
    pub login_url: String,
}

impl SsoProviderInfo {
    pub fn new(id: Uuid, name: String, provider_type: &str) -> Self {
        Self {
            login_url: format!("/api/v1/auth/sso/{provider_type}/{id}/login"),
            id,
            name,
            provider_type: provider_type.to_string(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct ToggleRequest {
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct LdapTestResult {
    pub success: bool,
    pub message: String,
    pub response_time_ms: u64,
}

// ---------------------------------------------------------------------------
// Encryption key — in production, load from config / env
// ---------------------------------------------------------------------------

pub fn encryption_key() -> String {
    // #4142: either form may come from a mounted secret file. A
    // configured-but-unusable file panics with the helper's message, the
    // same way a missing key always has.
    match crate::config::secret_or_env("SSO_ENCRYPTION_KEY").unwrap_or_else(|e| panic!("{e}")) {
        Some(key) => key,
        // An SSO_ENCRYPTION_KEY set but blank is used as-is (legacy
        // behaviour preserved); only an unset one falls back to JWT_SECRET.
        None => crate::config::secret_or_env("JWT_SECRET")
            .unwrap_or_else(|e| panic!("{e}"))
            .expect(
                "Neither SSO_ENCRYPTION_KEY nor JWT_SECRET is set. \
                 At least one must be configured for SSO credential encryption.",
            ),
    }
}

// ---------------------------------------------------------------------------
// PKCE helpers (RFC 7636)
// ---------------------------------------------------------------------------

/// Generate a cryptographically random PKCE code_verifier per RFC 7636 §4.1.
///
/// The verifier is a high-entropy string of 43-128 unreserved characters.
/// We produce 64 base64url-no-pad characters (48 random bytes encoded), which
/// yields 384 bits of entropy and stays well within the spec bounds.
///
/// RFC 7636 §7.1 requires the verifier be generated with a cryptographically
/// secure RNG. We pull bytes from the OS CSPRNG (`rand::rngs::SysRng`, backed
/// by `getrandom`) directly rather than via the thread-local PRNG so the
/// provenance of the entropy is unambiguous in source review and audits.
pub fn generate_pkce_verifier() -> String {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    use rand::rngs::SysRng;
    use rand::TryRng;

    let mut bytes = [0u8; 48];
    SysRng
        .try_fill_bytes(&mut bytes)
        .expect("OS CSPRNG must be available to mint PKCE verifiers");
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Derive the S256 PKCE code_challenge from a verifier per RFC 7636 §4.2.
///
/// `challenge = base64url(SHA256(verifier))` with no padding.
pub fn pkce_challenge_s256(verifier: &str) -> String {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    use sha2::{Digest, Sha256};

    let digest = Sha256::digest(verifier.as_bytes());
    URL_SAFE_NO_PAD.encode(digest)
}

/// The stored value of a nullable text setting: blank text means "not set" and
/// is stored as `NULL`. An update passes `requested.or(stored)`, so an omitted
/// field keeps its value and an empty string clears it.
pub(crate) fn optional_text(value: Option<String>) -> Option<String> {
    value.filter(|v| !v.trim().is_empty())
}

// ---------------------------------------------------------------------------
// JSON merge helper (for issue #1191 attribute_mapping PATCH semantics)
// ---------------------------------------------------------------------------

/// Deep-merge a JSON patch into a base object, returning the merged value.
///
/// Semantics:
/// - If both `base` and `patch` are objects, recursively merge keys.
/// - If a patch value is `null`, the corresponding key is **removed** from
///   the base (RFC 7396-ish merge-patch semantics).
/// - Otherwise, the patch value overwrites the base value at that key.
/// - Arrays and primitives in `patch` replace the corresponding `base` value.
///
/// This is intentionally narrow: it is only used to merge OIDC
/// `attribute_mapping` blobs, which are flat (or near-flat) JSON objects.
pub fn merge_attribute_mapping(
    base: &serde_json::Value,
    patch: &serde_json::Value,
) -> serde_json::Value {
    match (base, patch) {
        (serde_json::Value::Object(base_map), serde_json::Value::Object(patch_map)) => {
            let mut out = base_map.clone();
            for (k, v) in patch_map {
                if v.is_null() {
                    out.remove(k);
                } else if out.contains_key(k) {
                    let merged = merge_attribute_mapping(&out[k], v);
                    out.insert(k.clone(), merged);
                } else {
                    out.insert(k.clone(), v.clone());
                }
            }
            serde_json::Value::Object(out)
        }
        // Patch isn't an object, or base isn't an object: patch wins.
        (_, patch) => patch.clone(),
    }
}

/// Drop the env bootstrap's ownership marker from an OIDC `attribute_mapping`.
///
/// The marker is server-side bookkeeping for the `OIDC_*` reconcile (#3507),
/// not a claim mapping, so the admin API neither returns it nor accepts it
/// (#7506)
pub fn without_env_owned_marker(mut mapping: serde_json::Value) -> serde_json::Value {
    if let Some(map) = mapping.as_object_mut() {
        map.remove(ENV_OWNED_KEYS_MARKER);
    }
    mapping
}

// ---------------------------------------------------------------------------
// Service implementation
// ---------------------------------------------------------------------------

pub struct AuthConfigService;

impl AuthConfigService {
    // -----------------------------------------------------------------------
    // OIDC
    // -----------------------------------------------------------------------

    pub async fn list_oidc(pool: &PgPool) -> Result<Vec<OidcConfigResponse>> {
        let rows = sqlx::query_as::<_, OidcConfigRow>(
            r#"
            SELECT id, name, issuer_url, client_id, client_secret_encrypted,
                   scopes, attribute_mapping, is_enabled, auto_create_users,
                   pkce_enabled, map_groups_to_groups, allow_legacy_rsa_keys,
                   created_at, updated_at
            FROM oidc_configs
            ORDER BY name
            "#,
        )
        .fetch_all(pool)
        .await
        .map_err(|e| AppError::Internal(format!("Failed to list OIDC configs: {e}")))?;

        Ok(rows.into_iter().map(Self::oidc_row_to_response).collect())
    }

    pub async fn get_oidc(pool: &PgPool, id: Uuid) -> Result<OidcConfigResponse> {
        let row = sqlx::query_as::<_, OidcConfigRow>(
            r#"
            SELECT id, name, issuer_url, client_id, client_secret_encrypted,
                   scopes, attribute_mapping, is_enabled, auto_create_users,
                   pkce_enabled, map_groups_to_groups, allow_legacy_rsa_keys,
                   created_at, updated_at
            FROM oidc_configs
            WHERE id = $1
            "#,
        )
        .bind(id)
        .fetch_optional(pool)
        .await
        .map_err(|e| AppError::Internal(format!("Failed to get OIDC config: {e}")))?
        .ok_or_else(|| AppError::NotFound(format!("OIDC config {id} not found")))?;

        Ok(Self::oidc_row_to_response(row))
    }

    /// The stored `attribute_mapping` of one OIDC provider, env ownership
    /// marker included, for the `OIDC_*` reconcile. Every API response drops
    /// the marker (#7506)
    pub async fn get_oidc_stored_attribute_mapping(
        pool: &PgPool,
        id: Uuid,
    ) -> Result<serde_json::Value> {
        sqlx::query_scalar::<_, serde_json::Value>(
            "SELECT attribute_mapping FROM oidc_configs WHERE id = $1",
        )
        .bind(id)
        .fetch_optional(pool)
        .await
        .map_err(|e| AppError::Internal(format!("Failed to get OIDC config: {e}")))?
        .ok_or_else(|| AppError::NotFound(format!("OIDC config {id} not found")))
    }

    /// Internal helper that returns the decrypted client secret.
    pub async fn get_oidc_decrypted(pool: &PgPool, id: Uuid) -> Result<(OidcConfigRow, String)> {
        let row = sqlx::query_as::<_, OidcConfigRow>(
            r#"
            SELECT id, name, issuer_url, client_id, client_secret_encrypted,
                   scopes, attribute_mapping, is_enabled, auto_create_users,
                   pkce_enabled, map_groups_to_groups, allow_legacy_rsa_keys,
                   created_at, updated_at
            FROM oidc_configs
            WHERE id = $1
            "#,
        )
        .bind(id)
        .fetch_optional(pool)
        .await
        .map_err(|e| AppError::Internal(format!("Failed to get OIDC config: {e}")))?
        .ok_or_else(|| AppError::NotFound(format!("OIDC config {id} not found")))?;

        let encrypted_bytes = hex::decode(&row.client_secret_encrypted)
            .map_err(|e| AppError::Internal(format!("Failed to decode secret hex: {e}")))?;
        let secret = decrypt_credentials(&encrypted_bytes, &encryption_key())
            .map_err(|e| AppError::Internal(format!("Failed to decrypt secret: {e}")))?;

        Ok((row, secret))
    }

    pub async fn create_oidc(
        pool: &PgPool,
        req: CreateOidcConfigRequest,
    ) -> Result<OidcConfigResponse> {
        validate_oidc_issuer(&req.issuer_url)?;
        if let Some(mapping) = &req.attribute_mapping {
            validate_oidc_logout_settings(mapping)?;
        }
        let id = Uuid::new_v4();
        let encrypted = encrypt_credentials(&req.client_secret, &encryption_key());
        let encrypted_hex = hex::encode(&encrypted);
        let scopes = req.scopes.unwrap_or_else(|| {
            vec![
                "openid".to_string(),
                "profile".to_string(),
                "email".to_string(),
            ]
        });
        let mut attribute_mapping = req.attribute_mapping.unwrap_or(serde_json::json!({}));
        if let Some(group) = optional_text(req.admin_group) {
            if let Some(map) = attribute_mapping.as_object_mut() {
                map.insert("admin_group".to_string(), serde_json::Value::String(group));
            }
        }
        let is_enabled = req.is_enabled.unwrap_or(true);
        let auto_create_users = req.auto_create_users.unwrap_or(true);
        let pkce_enabled = req.pkce_enabled.unwrap_or(true);
        let map_groups_to_groups = req.map_groups_to_groups.unwrap_or(false);
        let allow_legacy_rsa_keys = req.allow_legacy_rsa_keys.unwrap_or(false);

        let row = sqlx::query_as::<_, OidcConfigRow>(
            r#"
            INSERT INTO oidc_configs (id, name, issuer_url, client_id, client_secret_encrypted,
                                      scopes, attribute_mapping, is_enabled, auto_create_users,
                                      pkce_enabled, map_groups_to_groups, allow_legacy_rsa_keys)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
            RETURNING id, name, issuer_url, client_id, client_secret_encrypted,
                      scopes, attribute_mapping, is_enabled, auto_create_users,
                      pkce_enabled, map_groups_to_groups, allow_legacy_rsa_keys,
                      created_at, updated_at
            "#,
        )
        .bind(id)
        .bind(&req.name)
        .bind(&req.issuer_url)
        .bind(&req.client_id)
        .bind(&encrypted_hex)
        .bind(&scopes)
        .bind(&attribute_mapping)
        .bind(is_enabled)
        .bind(auto_create_users)
        .bind(pkce_enabled)
        .bind(map_groups_to_groups)
        .bind(allow_legacy_rsa_keys)
        .fetch_one(pool)
        .await
        .map_err(|e| AppError::Internal(format!("Failed to create OIDC config: {e}")))?;

        Ok(Self::oidc_row_to_response(row))
    }

    pub async fn update_oidc(
        pool: &PgPool,
        id: Uuid,
        req: UpdateOidcConfigRequest,
    ) -> Result<OidcConfigResponse> {
        let existing = sqlx::query_as::<_, OidcConfigRow>(
            r#"
            SELECT id, name, issuer_url, client_id, client_secret_encrypted,
                   scopes, attribute_mapping, is_enabled, auto_create_users,
                   pkce_enabled, map_groups_to_groups, allow_legacy_rsa_keys,
                   created_at, updated_at
            FROM oidc_configs
            WHERE id = $1
            "#,
        )
        .bind(id)
        .fetch_optional(pool)
        .await
        .map_err(|e| AppError::Internal(format!("Failed to get OIDC config: {e}")))?
        .ok_or_else(|| AppError::NotFound(format!("OIDC config {id} not found")))?;

        let name = req.name.unwrap_or(existing.name);
        let issuer_url = req.issuer_url.unwrap_or(existing.issuer_url);
        validate_oidc_issuer(&issuer_url)?;
        let client_id = req.client_id.unwrap_or(existing.client_id);
        let scopes = req.scopes.unwrap_or(existing.scopes);
        let stored_marker = existing
            .attribute_mapping
            .get(ENV_OWNED_KEYS_MARKER)
            .cloned();
        // Issue #1191: deep-merge attribute_mapping by default. Callers that
        // want the legacy wholesale-replace behavior must opt in.
        let mut attribute_mapping = match req.attribute_mapping {
            Some(patch) if req.attribute_mapping_replace.unwrap_or(false) => patch,
            Some(patch) => merge_attribute_mapping(&existing.attribute_mapping, &patch),
            None => existing.attribute_mapping,
        };
        // An admin API client never sees the env ownership marker (#7506), so
        // its wholesale replace keeps the stored one. Only the env bootstrap,
        // which sends a new marker, changes it
        if let (Some(map), Some(marker)) = (attribute_mapping.as_object_mut(), stored_marker) {
            map.entry(ENV_OWNED_KEYS_MARKER).or_insert(marker);
        }
        if req.admin_group.is_some() {
            if let Some(map) = attribute_mapping.as_object_mut() {
                match optional_text(req.admin_group) {
                    Some(group) => {
                        map.insert("admin_group".to_string(), serde_json::Value::String(group));
                    }
                    None => {
                        map.remove("admin_group");
                    }
                }
            }
        }
        validate_oidc_logout_settings(&attribute_mapping)?;
        let is_enabled = req.is_enabled.unwrap_or(existing.is_enabled);
        let auto_create_users = req.auto_create_users.unwrap_or(existing.auto_create_users);
        let pkce_enabled = req.pkce_enabled.unwrap_or(existing.pkce_enabled);
        let map_groups_to_groups = req
            .map_groups_to_groups
            .unwrap_or(existing.map_groups_to_groups);
        let allow_legacy_rsa_keys = req
            .allow_legacy_rsa_keys
            .unwrap_or(existing.allow_legacy_rsa_keys);

        // Preserve existing encrypted secret if not provided
        let secret_hex = if let Some(new_secret) = &req.client_secret {
            let encrypted = encrypt_credentials(new_secret, &encryption_key());
            hex::encode(&encrypted)
        } else {
            existing.client_secret_encrypted
        };

        // `env_seeded = FALSE` (#2819): an update through this path means a
        // caller other than the env bootstrap has taken ownership of the row,
        // so a later boot without OIDC_* env vars must not auto-disable it.
        // The env bootstrap itself re-asserts the marker via
        // `mark_oidc_env_seeded` right after calling this.
        let row = sqlx::query_as::<_, OidcConfigRow>(
            r#"
            UPDATE oidc_configs
            SET name = $1, issuer_url = $2, client_id = $3, client_secret_encrypted = $4,
                scopes = $5, attribute_mapping = $6, is_enabled = $7, auto_create_users = $8,
                pkce_enabled = $9, map_groups_to_groups = $10, allow_legacy_rsa_keys = $11,
                env_seeded = FALSE, updated_at = NOW()
            WHERE id = $12
            RETURNING id, name, issuer_url, client_id, client_secret_encrypted,
                      scopes, attribute_mapping, is_enabled, auto_create_users,
                      pkce_enabled, map_groups_to_groups, allow_legacy_rsa_keys,
                      created_at, updated_at
            "#,
        )
        .bind(&name)
        .bind(&issuer_url)
        .bind(&client_id)
        .bind(&secret_hex)
        .bind(&scopes)
        .bind(&attribute_mapping)
        .bind(is_enabled)
        .bind(auto_create_users)
        .bind(pkce_enabled)
        .bind(map_groups_to_groups)
        .bind(allow_legacy_rsa_keys)
        .bind(id)
        .fetch_one(pool)
        .await
        .map_err(|e| AppError::Internal(format!("Failed to update OIDC config: {e}")))?;

        Ok(Self::oidc_row_to_response(row))
    }

    pub async fn delete_oidc(pool: &PgPool, id: Uuid) -> Result<()> {
        let result = sqlx::query("DELETE FROM oidc_configs WHERE id = $1")
            .bind(id)
            .execute(pool)
            .await
            .map_err(|e| AppError::Internal(format!("Failed to delete OIDC config: {e}")))?;

        if result.rows_affected() == 0 {
            return Err(AppError::NotFound(format!("OIDC config {id} not found")));
        }
        Ok(())
    }

    pub async fn toggle_oidc(
        pool: &PgPool,
        id: Uuid,
        toggle: ToggleRequest,
    ) -> Result<OidcConfigResponse> {
        // `env_seeded = FALSE` (#2819): an explicit admin toggle takes
        // ownership of the row, so a boot without OIDC_* env vars will not
        // re-disable a provider an administrator deliberately re-enabled.
        let row = sqlx::query_as::<_, OidcConfigRow>(
            r#"
            UPDATE oidc_configs SET is_enabled = $1, env_seeded = FALSE, updated_at = NOW()
            WHERE id = $2
            RETURNING id, name, issuer_url, client_id, client_secret_encrypted,
                      scopes, attribute_mapping, is_enabled, auto_create_users,
                      pkce_enabled, map_groups_to_groups, allow_legacy_rsa_keys,
                      created_at, updated_at
            "#,
        )
        .bind(toggle.enabled)
        .bind(id)
        .fetch_optional(pool)
        .await
        .map_err(|e| AppError::Internal(format!("Failed to toggle OIDC config: {e}")))?
        .ok_or_else(|| AppError::NotFound(format!("OIDC config {id} not found")))?;

        Ok(Self::oidc_row_to_response(row))
    }

    /// Mark an OIDC provider row as owned by the OIDC_* env bootstrap
    /// (#2819). Called by `bootstrap_oidc_from_env` right after it creates or
    /// reconciles the env-named provider, so a later boot *without* the env
    /// vars knows the row may be auto-disabled via
    /// [`Self::disable_env_seeded_oidc`]. Admin-API updates and toggles clear
    /// the marker (they take ownership).
    pub async fn mark_oidc_env_seeded(pool: &PgPool, id: Uuid) -> Result<()> {
        sqlx::query("UPDATE oidc_configs SET env_seeded = TRUE WHERE id = $1")
            .bind(id)
            .execute(pool)
            .await
            .map_err(|e| {
                AppError::Internal(format!("Failed to mark OIDC config env-seeded: {e}"))
            })?;
        Ok(())
    }

    /// Disable every still-enabled OIDC provider that was seeded from OIDC_*
    /// env vars (#2819). Called on boot when the env vars are absent, so an
    /// env-configured provider does not outlive its configuration: the login
    /// page stops advertising a flow that can no longer complete, and
    /// `local_login_enabled` recovers once no enabled provider remains.
    ///
    /// Rows are disabled — never deleted — so linked identities and audit
    /// history survive, and re-adding the env vars re-enables the provider on
    /// the next boot via the normal reconcile path. Admin-created providers
    /// (`env_seeded = FALSE`, the column default) are never touched.
    ///
    /// Returns the names of the providers that were disabled.
    pub async fn disable_env_seeded_oidc(pool: &PgPool) -> Result<Vec<String>> {
        let rows: Vec<(String,)> = sqlx::query_as(
            r#"
            UPDATE oidc_configs
            SET is_enabled = FALSE, updated_at = NOW()
            WHERE env_seeded = TRUE AND is_enabled = TRUE
            RETURNING name
            "#,
        )
        .fetch_all(pool)
        .await
        .map_err(|e| {
            AppError::Internal(format!("Failed to disable env-seeded OIDC configs: {e}"))
        })?;
        Ok(rows.into_iter().map(|(name,)| name).collect())
    }

    /// Disable every still-enabled LDAP provider the `LDAP_*` env bootstrap
    /// manages (#4857), the LDAP analog of [`Self::disable_env_seeded_oidc`].
    /// Called on boot when `LDAP_URL`/`LDAP_BASE_DN` are absent, so an
    /// env-configured provider does not outlive its configuration: the login
    /// page stops offering only the LDAP form and `local_login_enabled`
    /// recovers once no enabled provider remains.
    ///
    /// "Env-managed" is a non-empty `env_owned_fields` record (migration 255),
    /// which only the env bootstrap writes. Admin-created rows and rows that
    /// predate the record (NULL), and rows an administrator re-enabled through
    /// the admin API (which clears the record), are never touched. Rows are
    /// disabled, never deleted; re-enabling through the admin API brings the
    /// provider back (re-adding the env vars alone does not, because the
    /// reconcile never touches `is_enabled` after the create, #3904).
    ///
    /// Returns the names of the providers that were disabled.
    pub async fn disable_env_managed_ldap(pool: &PgPool) -> Result<Vec<String>> {
        let rows: Vec<(String,)> = sqlx::query_as(
            r#"
            UPDATE ldap_configs
            SET is_enabled = FALSE, updated_at = NOW()
            WHERE is_enabled = TRUE AND cardinality(env_owned_fields) > 0
            RETURNING name
            "#,
        )
        .fetch_all(pool)
        .await
        .map_err(|e| {
            AppError::Internal(format!("Failed to disable env-managed LDAP configs: {e}"))
        })?;
        Ok(rows.into_iter().map(|(name,)| name).collect())
    }

    fn oidc_row_to_response(row: OidcConfigRow) -> OidcConfigResponse {
        OidcConfigResponse {
            id: row.id,
            name: row.name,
            issuer_url: row.issuer_url,
            client_id: row.client_id,
            has_secret: !row.client_secret_encrypted.is_empty(),
            scopes: row.scopes,
            attribute_mapping: without_env_owned_marker(row.attribute_mapping),
            is_enabled: row.is_enabled,
            auto_create_users: row.auto_create_users,
            pkce_enabled: row.pkce_enabled,
            map_groups_to_groups: row.map_groups_to_groups,
            allow_legacy_rsa_keys: row.allow_legacy_rsa_keys,
            created_at: row.created_at,
            updated_at: row.updated_at,
        }
    }

    // -----------------------------------------------------------------------
    // LDAP
    // -----------------------------------------------------------------------

    pub async fn list_ldap(pool: &PgPool) -> Result<Vec<LdapConfigResponse>> {
        let rows = sqlx::query_as::<_, LdapConfigRow>(
            r#"
            SELECT id, name, server_url, bind_dn, bind_password_encrypted,
                   user_base_dn, user_filter, group_base_dn, group_filter,
                   email_attribute, display_name_attribute, username_attribute,
                   groups_attribute, admin_group_dn, use_starttls,
                   insecure_skip_verify, ca_certificate,
                   is_enabled, priority, created_at, updated_at
            FROM ldap_configs
            ORDER BY priority, name
            "#,
        )
        .fetch_all(pool)
        .await
        .map_err(|e| AppError::Internal(format!("Failed to list LDAP configs: {e}")))?;

        Ok(rows.into_iter().map(Self::ldap_row_to_response).collect())
    }

    pub async fn get_ldap(pool: &PgPool, id: Uuid) -> Result<LdapConfigResponse> {
        let row = sqlx::query_as::<_, LdapConfigRow>(
            r#"
            SELECT id, name, server_url, bind_dn, bind_password_encrypted,
                   user_base_dn, user_filter, group_base_dn, group_filter,
                   email_attribute, display_name_attribute, username_attribute,
                   groups_attribute, admin_group_dn, use_starttls,
                   insecure_skip_verify, ca_certificate,
                   is_enabled, priority, created_at, updated_at
            FROM ldap_configs
            WHERE id = $1
            "#,
        )
        .bind(id)
        .fetch_optional(pool)
        .await
        .map_err(|e| AppError::Internal(format!("Failed to get LDAP config: {e}")))?
        .ok_or_else(|| AppError::NotFound(format!("LDAP config {id} not found")))?;

        Ok(Self::ldap_row_to_response(row))
    }

    pub async fn get_ldap_decrypted(
        pool: &PgPool,
        id: Uuid,
    ) -> Result<(LdapConfigRow, Option<String>)> {
        let row = sqlx::query_as::<_, LdapConfigRow>(
            r#"
            SELECT id, name, server_url, bind_dn, bind_password_encrypted,
                   user_base_dn, user_filter, group_base_dn, group_filter,
                   email_attribute, display_name_attribute, username_attribute,
                   groups_attribute, admin_group_dn, use_starttls,
                   insecure_skip_verify, ca_certificate,
                   is_enabled, priority, created_at, updated_at
            FROM ldap_configs
            WHERE id = $1
            "#,
        )
        .bind(id)
        .fetch_optional(pool)
        .await
        .map_err(|e| AppError::Internal(format!("Failed to get LDAP config: {e}")))?
        .ok_or_else(|| AppError::NotFound(format!("LDAP config {id} not found")))?;

        let password = row
            .bind_password_encrypted
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(|hex_str| {
                let encrypted_bytes = hex::decode(hex_str).map_err(|e| {
                    AppError::Internal(format!("Failed to decode bind password hex: {e}"))
                })?;
                decrypt_credentials(&encrypted_bytes, &encryption_key()).map_err(|e| {
                    AppError::Internal(format!("Failed to decrypt bind password: {e}"))
                })
            })
            .transpose()?;

        Ok((row, password))
    }

    pub async fn create_ldap(
        pool: &PgPool,
        req: CreateLdapConfigRequest,
    ) -> Result<LdapConfigResponse> {
        let id = Uuid::new_v4();

        let bind_password_hex: Option<String> = req.bind_password.as_ref().map(|pw| {
            let encrypted = encrypt_credentials(pw, &encryption_key());
            hex::encode(&encrypted)
        });

        // Shared with the env reconcile, which resets an env-owned field the
        // environment stopped setting to these same defaults (#3904).
        use crate::services::ldap_env_bootstrap as defaults;
        let user_filter = req
            .user_filter
            .unwrap_or_else(|| defaults::DEFAULT_USER_FILTER.to_string());
        let email_attribute = req
            .email_attribute
            .unwrap_or_else(|| defaults::DEFAULT_EMAIL_ATTRIBUTE.to_string());
        let display_name_attribute = req
            .display_name_attribute
            .unwrap_or_else(|| defaults::DEFAULT_DISPLAY_NAME_ATTRIBUTE.to_string());
        let username_attribute = req
            .username_attribute
            .unwrap_or_else(|| defaults::DEFAULT_USERNAME_ATTRIBUTE.to_string());
        let groups_attribute = req
            .groups_attribute
            .unwrap_or_else(|| defaults::DEFAULT_GROUPS_ATTRIBUTE.to_string());
        let use_starttls = req.use_starttls.unwrap_or(false);
        let is_enabled = req.is_enabled.unwrap_or(true);
        let priority = req.priority.unwrap_or(0);
        let insecure_skip_verify = req.insecure_skip_verify.unwrap_or(false);
        let bind_dn = optional_text(req.bind_dn);
        let group_base_dn = optional_text(req.group_base_dn);
        let group_filter = optional_text(req.group_filter);
        let admin_group_dn = optional_text(req.admin_group_dn);
        let ca_certificate = optional_text(req.ca_certificate);

        let row = sqlx::query_as::<_, LdapConfigRow>(
            r#"
            INSERT INTO ldap_configs (id, name, server_url, bind_dn, bind_password_encrypted,
                                      user_base_dn, user_filter, group_base_dn, group_filter,
                                      email_attribute, display_name_attribute, username_attribute,
                                      groups_attribute, admin_group_dn, use_starttls,
                                      is_enabled, priority, insecure_skip_verify, ca_certificate)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19)
            RETURNING id, name, server_url, bind_dn, bind_password_encrypted,
                      user_base_dn, user_filter, group_base_dn, group_filter,
                      email_attribute, display_name_attribute, username_attribute,
                      groups_attribute, admin_group_dn, use_starttls,
                      insecure_skip_verify, ca_certificate,
                      is_enabled, priority, created_at, updated_at
            "#,
        )
        .bind(id)
        .bind(&req.name)
        .bind(&req.server_url)
        .bind(&bind_dn)
        .bind(&bind_password_hex)
        .bind(&req.user_base_dn)
        .bind(&user_filter)
        .bind(&group_base_dn)
        .bind(&group_filter)
        .bind(&email_attribute)
        .bind(&display_name_attribute)
        .bind(&username_attribute)
        .bind(&groups_attribute)
        .bind(&admin_group_dn)
        .bind(use_starttls)
        .bind(is_enabled)
        .bind(priority)
        .bind(insecure_skip_verify)
        .bind(&ca_certificate)
        .fetch_one(pool)
        .await
        .map_err(|e| AppError::Internal(format!("Failed to create LDAP config: {e}")))?;

        Ok(Self::ldap_row_to_response(row))
    }

    pub async fn update_ldap(
        pool: &PgPool,
        id: Uuid,
        req: UpdateLdapConfigRequest,
    ) -> Result<LdapConfigResponse> {
        let existing = sqlx::query_as::<_, LdapConfigRow>(
            r#"
            SELECT id, name, server_url, bind_dn, bind_password_encrypted,
                   user_base_dn, user_filter, group_base_dn, group_filter,
                   email_attribute, display_name_attribute, username_attribute,
                   groups_attribute, admin_group_dn, use_starttls,
                   insecure_skip_verify, ca_certificate,
                   is_enabled, priority, created_at, updated_at
            FROM ldap_configs
            WHERE id = $1
            "#,
        )
        .bind(id)
        .fetch_optional(pool)
        .await
        .map_err(|e| AppError::Internal(format!("Failed to get LDAP config: {e}")))?
        .ok_or_else(|| AppError::NotFound(format!("LDAP config {id} not found")))?;

        // #3904: a field the admin API changes stops being env-owned, so a
        // later boot without the variable keeps the admin's value.
        let admin_changed =
            crate::services::ldap_env_bootstrap::admin_changed_fields(&existing, &req);

        let name = req.name.unwrap_or(existing.name);
        let server_url = req.server_url.unwrap_or(existing.server_url);
        let names_bind_dn = req.bind_dn.is_some();
        let bind_dn = optional_text(req.bind_dn.or(existing.bind_dn));
        let user_base_dn = req.user_base_dn.unwrap_or(existing.user_base_dn);
        let user_filter = req.user_filter.unwrap_or(existing.user_filter);
        let group_base_dn = optional_text(req.group_base_dn.or(existing.group_base_dn));
        let group_filter = optional_text(req.group_filter.or(existing.group_filter));
        let email_attribute = req.email_attribute.unwrap_or(existing.email_attribute);
        let display_name_attribute = req
            .display_name_attribute
            .unwrap_or(existing.display_name_attribute);
        let username_attribute = req
            .username_attribute
            .unwrap_or(existing.username_attribute);
        let groups_attribute = req.groups_attribute.unwrap_or(existing.groups_attribute);
        let admin_group_dn = optional_text(req.admin_group_dn.or(existing.admin_group_dn));
        let use_starttls = req.use_starttls.unwrap_or(existing.use_starttls);
        let is_enabled = req.is_enabled.unwrap_or(existing.is_enabled);
        let priority = req.priority.unwrap_or(existing.priority);
        let insecure_skip_verify = req
            .insecure_skip_verify
            .unwrap_or(existing.insecure_skip_verify);
        let ca_certificate = optional_text(req.ca_certificate.or(existing.ca_certificate));

        // Preserve existing encrypted password if not provided. A cleared bind
        // DN takes its password with it, so a DN set later is never paired
        // with the password of another account.
        let bind_password_hex: Option<String> = if let Some(new_pw) = &req.bind_password {
            let encrypted = encrypt_credentials(new_pw, &encryption_key());
            Some(hex::encode(&encrypted))
        } else if names_bind_dn && bind_dn.is_none() {
            None
        } else {
            existing.bind_password_encrypted
        };

        let row = sqlx::query_as::<_, LdapConfigRow>(
            r#"
            UPDATE ldap_configs
            SET name = $1, server_url = $2, bind_dn = $3, bind_password_encrypted = $4,
                user_base_dn = $5, user_filter = $6, group_base_dn = $7, group_filter = $8,
                email_attribute = $9, display_name_attribute = $10, username_attribute = $11,
                groups_attribute = $12, admin_group_dn = $13, use_starttls = $14,
                is_enabled = $15, priority = $16, insecure_skip_verify = $17,
                ca_certificate = $18, updated_at = NOW()
            WHERE id = $19
            RETURNING id, name, server_url, bind_dn, bind_password_encrypted,
                      user_base_dn, user_filter, group_base_dn, group_filter,
                      email_attribute, display_name_attribute, username_attribute,
                      groups_attribute, admin_group_dn, use_starttls,
                      insecure_skip_verify, ca_certificate,
                      is_enabled, priority, created_at, updated_at
            "#,
        )
        .bind(&name)
        .bind(&server_url)
        .bind(&bind_dn)
        .bind(&bind_password_hex)
        .bind(&user_base_dn)
        .bind(&user_filter)
        .bind(&group_base_dn)
        .bind(&group_filter)
        .bind(&email_attribute)
        .bind(&display_name_attribute)
        .bind(&username_attribute)
        .bind(&groups_attribute)
        .bind(&admin_group_dn)
        .bind(use_starttls)
        .bind(is_enabled)
        .bind(priority)
        .bind(insecure_skip_verify)
        .bind(&ca_certificate)
        .bind(id)
        .fetch_one(pool)
        .await
        .map_err(|e| AppError::Internal(format!("Failed to update LDAP config: {e}")))?;

        crate::services::ldap_env_bootstrap::release_env_ownership(pool, id, &admin_changed)
            .await?;
        // An admin who enables the provider takes ownership of it (#4857), so
        // a boot without LDAP_* does not disable it again.
        if req.is_enabled == Some(true) {
            Self::release_ldap_env_management(pool, id).await?;
        }

        Ok(Self::ldap_row_to_response(row))
    }

    pub async fn delete_ldap(pool: &PgPool, id: Uuid) -> Result<()> {
        let result = sqlx::query("DELETE FROM ldap_configs WHERE id = $1")
            .bind(id)
            .execute(pool)
            .await
            .map_err(|e| AppError::Internal(format!("Failed to delete LDAP config: {e}")))?;

        if result.rows_affected() == 0 {
            return Err(AppError::NotFound(format!("LDAP config {id} not found")));
        }
        Ok(())
    }

    pub async fn toggle_ldap(
        pool: &PgPool,
        id: Uuid,
        toggle: ToggleRequest,
    ) -> Result<LdapConfigResponse> {
        let row = sqlx::query_as::<_, LdapConfigRow>(
            r#"
            UPDATE ldap_configs SET is_enabled = $1, updated_at = NOW()
            WHERE id = $2
            RETURNING id, name, server_url, bind_dn, bind_password_encrypted,
                      user_base_dn, user_filter, group_base_dn, group_filter,
                      email_attribute, display_name_attribute, username_attribute,
                      groups_attribute, admin_group_dn, use_starttls,
                      insecure_skip_verify, ca_certificate,
                      is_enabled, priority, created_at, updated_at
            "#,
        )
        .bind(toggle.enabled)
        .bind(id)
        .fetch_optional(pool)
        .await
        .map_err(|e| AppError::Internal(format!("Failed to toggle LDAP config: {e}")))?
        .ok_or_else(|| AppError::NotFound(format!("LDAP config {id} not found")))?;

        // An admin who re-enables the provider takes ownership of it (#4857),
        // so a boot without LDAP_* does not disable it again. A later boot
        // WITH LDAP_* records env ownership afresh.
        if toggle.enabled {
            Self::release_ldap_env_management(pool, id).await?;
        }

        Ok(Self::ldap_row_to_response(row))
    }

    /// Clear an LDAP provider's env-ownership record (#4857), so
    /// [`Self::disable_env_managed_ldap`] leaves it alone.
    async fn release_ldap_env_management(pool: &PgPool, id: Uuid) -> Result<()> {
        sqlx::query("UPDATE ldap_configs SET env_owned_fields = NULL WHERE id = $1")
            .bind(id)
            .execute(pool)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;
        Ok(())
    }

    /// Build an [`LdapService`] from a stored config row and its decrypted bind
    /// password. The login path (`sso::ldap_login`) and `test_ldap_connection` must construct
    /// the service identically, so both call this.
    pub fn ldap_service_from_row(
        pool: sqlx::PgPool,
        row: &LdapConfigRow,
        bind_password: Option<&str>,
    ) -> crate::services::ldap_service::LdapService {
        crate::services::ldap_service::LdapService::from_db_config(
            pool,
            &row.name,
            &row.server_url,
            row.bind_dn.as_deref(),
            bind_password,
            &row.user_base_dn,
            &row.user_filter,
            row.group_base_dn.as_deref(),
            row.group_filter.as_deref(),
            &row.username_attribute,
            &row.email_attribute,
            &row.display_name_attribute,
            &row.groups_attribute,
            row.admin_group_dn.as_deref(),
            row.use_starttls,
            row.insecure_skip_verify,
            row.ca_certificate.as_deref(),
        )
    }

    /// Test an LDAP provider configuration end-to-end (#2486).
    ///
    /// Runs in two stages:
    /// 1. SSRF-vet and TCP-probe the configured host/port (unchanged
    ///    behaviour: generic failure messages, no port-scan oracle).
    /// 2. If a bind DN and password are stored for this provider, perform a
    ///    REAL LDAP simple bind with the stored (decrypted) credentials,
    ///    honouring the configured STARTTLS/TLS settings — the same code
    ///    path the login flow uses. A rejected bind now reports failure;
    ///    raw TCP reachability alone is no longer reported as success.
    ///
    /// When no service account is configured, only reachability can be
    /// verified (user auth on such providers is direct-bind, which cannot be
    /// tested without a user credential), and the message says so
    /// explicitly.
    ///
    /// Note: the bind stage re-dials by hostname via the LDAP client, so a
    /// DNS rebind between the vetted probe and the bind is a residual — the
    /// same exposure as the login path, which dials the stored URL on every
    /// login attempt.
    pub async fn test_ldap_connection(pool: &PgPool, id: Uuid) -> Result<LdapTestResult> {
        let start = std::time::Instant::now();
        let (row, bind_password) = Self::get_ldap_decrypted(pool, id).await?;

        // Parse host and port from server_url (e.g. ldap://host:389 or ldaps://host:636)
        let (host, port) = Self::parse_ldap_url(&row.server_url)?;

        let probe = Self::probe_ldap_endpoint(&host, port).await?;
        if !probe.success {
            return Ok(probe);
        }

        let has_bind_creds = row.bind_dn.as_deref().is_some_and(|dn| !dn.is_empty())
            && bind_password.as_deref().is_some_and(|pw| !pw.is_empty());
        if !has_bind_creds {
            return Ok(LdapTestResult {
                success: true,
                message: format!(
                    "Connected to {host}:{port}; no bind DN/password configured, \
                     so credentials were not verified"
                ),
                response_time_ms: probe.response_time_ms,
            });
        }

        let svc = Self::ldap_service_from_row(pool.clone(), &row, bind_password.as_deref());

        let bind_result = svc.verify_bind().await;
        Ok(Self::bind_result_to_test_result(
            bind_result,
            start.elapsed().as_millis() as u64,
        ))
    }

    /// Map the outcome of the verification bind to the API test result.
    ///
    /// Pure helper so the pass/fail decision is unit-testable. Messages stay
    /// generic: no raw LDAP/OS error text (logged server-side instead) and
    /// never the bind credentials.
    fn bind_result_to_test_result(bind_result: Result<()>, elapsed_ms: u64) -> LdapTestResult {
        match bind_result {
            Ok(()) => LdapTestResult {
                success: true,
                message: "Connection and LDAP bind successful".to_string(),
                response_time_ms: elapsed_ms,
            },
            Err(AppError::Authentication(_)) => LdapTestResult {
                success: false,
                message: "LDAP bind rejected: check the bind DN and bind password".to_string(),
                response_time_ms: elapsed_ms,
            },
            Err(e) => {
                tracing::warn!(target: "security", error = %e, "LDAP test: bind stage failed");
                LdapTestResult {
                    success: false,
                    message: "LDAP connection failed during bind".to_string(),
                    response_time_ms: elapsed_ms,
                }
            }
        }
    }

    /// Resolve, SSRF-vet, and probe a TCP connection to `host:port`.
    ///
    /// The connectivity test is the only outbound surface that opens a raw
    /// socket to an operator-supplied target, so it re-checks the resolved
    /// IP against the SSRF allowlist before connecting (covering configs
    /// stored before write-time validation and the DNS-resolution oracle),
    /// connects to the vetted `SocketAddr` directly, and returns only a
    /// generic outcome — never the raw OS error or a refused-vs-filtered
    /// timing distinction — so it cannot be used as an internal port-scan
    /// oracle. Details are logged server-side via `tracing`.
    async fn probe_ldap_endpoint(host: &str, port: u16) -> Result<LdapTestResult> {
        let start = std::time::Instant::now();
        let timeout = std::time::Duration::from_secs(5);

        // Resolve the host. Honor the operator escape hatches via the
        // Upstream context (UPSTREAM_ALLOW_PRIVATE_IPS / AK_SSRF_ALLOW_PRIVATE_CIDRS).
        let resolved: Vec<std::net::SocketAddr> = match tokio::net::lookup_host((host, port)).await
        {
            Ok(addrs) => addrs.collect(),
            Err(e) => {
                tracing::warn!(target: "security", error = %e, "LDAP test: host resolution failed");
                return Ok(LdapTestResult {
                    success: false,
                    message: "Connection failed".to_string(),
                    response_time_ms: start.elapsed().as_millis() as u64,
                });
            }
        };

        // Reject if every resolved address is an internal/private target;
        // otherwise pin the first vetted address (do not re-resolve, to
        // avoid a TOCTOU / DNS-rebind window).
        let first = resolved.first().map(|sa| sa.ip());
        let vetted = resolved
            .into_iter()
            .find(|sa| !crate::api::validation::is_blocked_resolved_ip(sa.ip()));
        let Some(vetted) = vetted else {
            crate::services::metrics_service::record_ssrf_block("ldap");
            // Name the setting that admits a private LDAP server (#4638).
            return Err(match first {
                Some(ip) => {
                    crate::api::validation::blocked_resolved_ip_error("LDAP server URL", ip)
                }
                None => AppError::Validation(
                    "LDAP server URL is not allowed (private/internal network)".to_string(),
                ),
            });
        };

        let result = tokio::time::timeout(timeout, tokio::net::TcpStream::connect(&vetted)).await;
        let elapsed = start.elapsed().as_millis() as u64;

        let (success, message) = match result {
            Ok(Ok(_)) => (true, format!("Successfully connected to {host}:{port}")),
            Ok(Err(e)) => {
                tracing::warn!(target: "security", error = %e, "LDAP test: connection failed");
                (false, "Connection failed".to_string())
            }
            Err(_) => (false, "Connection timed out".to_string()),
        };

        Ok(LdapTestResult {
            success,
            message,
            response_time_ms: elapsed,
        })
    }

    fn parse_ldap_url(url: &str) -> Result<(String, u16)> {
        // Handle ldap:// and ldaps:// schemes
        let (remainder, default_port) = if let Some(rest) = url.strip_prefix("ldaps://") {
            (rest, 636u16)
        } else if let Some(rest) = url.strip_prefix("ldap://") {
            (rest, 389u16)
        } else {
            // Assume plain host:port
            (url, 389u16)
        };

        // Strip trailing path if any
        let authority = remainder.split('/').next().unwrap_or(remainder);

        if let Some((host, port_str)) = authority.rsplit_once(':') {
            let port: u16 = port_str
                .parse()
                .map_err(|_| AppError::Validation(format!("Invalid port in LDAP URL: {url}")))?;
            Ok((host.to_string(), port))
        } else {
            Ok((authority.to_string(), default_port))
        }
    }

    fn ldap_row_to_response(row: LdapConfigRow) -> LdapConfigResponse {
        LdapConfigResponse {
            id: row.id,
            name: row.name,
            server_url: row.server_url,
            bind_dn: row.bind_dn,
            has_bind_password: row.bind_password_encrypted.is_some_and(|p| !p.is_empty()),
            user_base_dn: row.user_base_dn,
            user_filter: row.user_filter,
            group_base_dn: row.group_base_dn,
            group_filter: row.group_filter,
            email_attribute: row.email_attribute,
            display_name_attribute: row.display_name_attribute,
            username_attribute: row.username_attribute,
            groups_attribute: row.groups_attribute,
            admin_group_dn: row.admin_group_dn,
            use_starttls: row.use_starttls,
            insecure_skip_verify: row.insecure_skip_verify,
            has_ca_certificate: row.ca_certificate.is_some_and(|c| !c.is_empty()),
            is_enabled: row.is_enabled,
            priority: row.priority,
            created_at: row.created_at,
            updated_at: row.updated_at,
        }
    }

    // -----------------------------------------------------------------------
    // SAML
    // -----------------------------------------------------------------------

    pub async fn list_saml(pool: &PgPool) -> Result<Vec<SamlConfigResponse>> {
        let rows = sqlx::query_as::<_, SamlConfigRow>(
            r#"
            SELECT id, name, slug, entity_id, sso_url, slo_url, certificate,
                   name_id_format, attribute_mapping, sp_entity_id,
                   sign_requests, require_signed_assertions, admin_group,
                   is_enabled, use_absolute_acs_url, map_groups_to_groups, created_at, updated_at
            FROM saml_configs
            ORDER BY name
            "#,
        )
        .fetch_all(pool)
        .await
        .map_err(|e| AppError::Internal(format!("Failed to list SAML configs: {e}")))?;

        Ok(rows.into_iter().map(Self::saml_row_to_response).collect())
    }

    pub async fn get_saml(pool: &PgPool, id: Uuid) -> Result<SamlConfigResponse> {
        let row = sqlx::query_as::<_, SamlConfigRow>(
            r#"
            SELECT id, name, slug, entity_id, sso_url, slo_url, certificate,
                   name_id_format, attribute_mapping, sp_entity_id,
                   sign_requests, require_signed_assertions, admin_group,
                   is_enabled, use_absolute_acs_url, map_groups_to_groups, created_at, updated_at
            FROM saml_configs
            WHERE id = $1
            "#,
        )
        .bind(id)
        .fetch_optional(pool)
        .await
        .map_err(|e| AppError::Internal(format!("Failed to get SAML config: {e}")))?
        .ok_or_else(|| AppError::NotFound(format!("SAML config {id} not found")))?;

        Ok(Self::saml_row_to_response(row))
    }

    pub async fn get_saml_decrypted(pool: &PgPool, id: Uuid) -> Result<SamlConfigRow> {
        sqlx::query_as::<_, SamlConfigRow>(
            r#"
            SELECT id, name, slug, entity_id, sso_url, slo_url, certificate,
                   name_id_format, attribute_mapping, sp_entity_id,
                   sign_requests, require_signed_assertions, admin_group,
                   is_enabled, use_absolute_acs_url, map_groups_to_groups, created_at, updated_at
            FROM saml_configs
            WHERE id = $1
            "#,
        )
        .bind(id)
        .fetch_optional(pool)
        .await
        .map_err(|e| AppError::Internal(format!("Failed to get SAML config: {e}")))?
        .ok_or_else(|| AppError::NotFound(format!("SAML config {id} not found")))
    }

    /// Look a SAML configuration up by its `slug` (#2583).
    ///
    /// The comparison is exact. `slug` is constrained to a single lowercase
    /// spelling by `saml_configs_slug_check` (migration 218) and by
    /// [`validate_saml_slug`], so an exact match is also the only match: the
    /// uniqueness the database enforces and the equality this query performs
    /// are the same comparison. A case-insensitive lookup here would be a
    /// widening — two rows the UNIQUE index considers distinct could both
    /// answer to one ACS URL — so a differently-cased segment is a 404, not a
    /// fuzzy match.
    pub async fn get_saml_decrypted_by_slug(pool: &PgPool, slug: &str) -> Result<SamlConfigRow> {
        sqlx::query_as::<_, SamlConfigRow>(
            r#"
            SELECT id, name, slug, entity_id, sso_url, slo_url, certificate,
                   name_id_format, attribute_mapping, sp_entity_id,
                   sign_requests, require_signed_assertions, admin_group,
                   is_enabled, use_absolute_acs_url, map_groups_to_groups, created_at, updated_at
            FROM saml_configs
            WHERE slug = $1
            "#,
        )
        .bind(slug)
        .fetch_optional(pool)
        .await
        .map_err(|e| AppError::Internal(format!("Failed to get SAML config: {e}")))?
        .ok_or_else(|| AppError::NotFound(format!("SAML config {slug} not found")))
    }

    pub async fn create_saml(
        pool: &PgPool,
        req: CreateSamlConfigRequest,
    ) -> Result<SamlConfigResponse> {
        let id = Uuid::new_v4();
        let name_id_format = req.name_id_format.unwrap_or_else(|| {
            "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress".to_string()
        });
        let attribute_mapping = req.attribute_mapping.unwrap_or(serde_json::json!({}));
        let sp_entity_id = req
            .sp_entity_id
            .unwrap_or_else(|| "artifact-keeper".to_string());
        let sign_requests = req.sign_requests.unwrap_or(false);
        let require_signed_assertions = req.require_signed_assertions.unwrap_or(true);
        let is_enabled = req.is_enabled.unwrap_or(true);
        let use_absolute_acs_url = req.use_absolute_acs_url.unwrap_or(false);
        let map_groups_to_groups = req.map_groups_to_groups.unwrap_or(false);
        let slo_url = optional_text(req.slo_url);
        let admin_group = optional_text(req.admin_group);
        if let Some(slug) = req.slug.as_deref() {
            validate_saml_slug(slug)?;
        }

        let row = sqlx::query_as::<_, SamlConfigRow>(
            r#"
            INSERT INTO saml_configs (id, name, slug, entity_id, sso_url, slo_url, certificate,
                                      name_id_format, attribute_mapping, sp_entity_id,
                                      sign_requests, require_signed_assertions, admin_group,
                                      is_enabled, use_absolute_acs_url, map_groups_to_groups)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)
            RETURNING id, name, slug, entity_id, sso_url, slo_url, certificate,
                      name_id_format, attribute_mapping, sp_entity_id,
                      sign_requests, require_signed_assertions, admin_group,
                      is_enabled, use_absolute_acs_url, map_groups_to_groups, created_at, updated_at
            "#,
        )
        .bind(id)
        .bind(&req.name)
        .bind(&req.slug)
        .bind(&req.entity_id)
        .bind(&req.sso_url)
        .bind(&slo_url)
        .bind(&req.certificate)
        .bind(&name_id_format)
        .bind(&attribute_mapping)
        .bind(&sp_entity_id)
        .bind(sign_requests)
        .bind(require_signed_assertions)
        .bind(&admin_group)
        .bind(is_enabled)
        .bind(use_absolute_acs_url)
        .bind(map_groups_to_groups)
        .fetch_one(pool)
        .await
        .map_err(|e| map_saml_write_error(e, &req.name, req.slug.as_deref(), "create"))?;

        Ok(Self::saml_row_to_response(row))
    }

    pub async fn update_saml(
        pool: &PgPool,
        id: Uuid,
        req: UpdateSamlConfigRequest,
    ) -> Result<SamlConfigResponse> {
        let existing = sqlx::query_as::<_, SamlConfigRow>(
            r#"
            SELECT id, name, slug, entity_id, sso_url, slo_url, certificate,
                   name_id_format, attribute_mapping, sp_entity_id,
                   sign_requests, require_signed_assertions, admin_group,
                   is_enabled, use_absolute_acs_url, map_groups_to_groups, created_at, updated_at
            FROM saml_configs
            WHERE id = $1
            "#,
        )
        .bind(id)
        .fetch_optional(pool)
        .await
        .map_err(|e| AppError::Internal(format!("Failed to get SAML config: {e}")))?
        .ok_or_else(|| AppError::NotFound(format!("SAML config {id} not found")))?;

        let name = req.name.unwrap_or(existing.name);
        let slug = req.slug.or(existing.slug);
        let entity_id = req.entity_id.unwrap_or(existing.entity_id);
        let sso_url = req.sso_url.unwrap_or(existing.sso_url);
        let slo_url = optional_text(req.slo_url.or(existing.slo_url));
        let certificate = req.certificate.unwrap_or(existing.certificate);
        let name_id_format = req.name_id_format.unwrap_or(existing.name_id_format);
        let attribute_mapping = req.attribute_mapping.unwrap_or(existing.attribute_mapping);
        let sp_entity_id = req.sp_entity_id.unwrap_or(existing.sp_entity_id);
        let sign_requests = req.sign_requests.unwrap_or(existing.sign_requests);
        let require_signed_assertions = req
            .require_signed_assertions
            .unwrap_or(existing.require_signed_assertions);
        let admin_group = optional_text(req.admin_group.or(existing.admin_group));
        let is_enabled = req.is_enabled.unwrap_or(existing.is_enabled);
        let use_absolute_acs_url = req
            .use_absolute_acs_url
            .unwrap_or(existing.use_absolute_acs_url);
        let map_groups_to_groups = req
            .map_groups_to_groups
            .unwrap_or(existing.map_groups_to_groups);
        if let Some(slug) = slug.as_deref() {
            validate_saml_slug(slug)?;
        }

        let row = sqlx::query_as::<_, SamlConfigRow>(
            r#"
            UPDATE saml_configs
            SET name = $1, slug = $2, entity_id = $3, sso_url = $4, slo_url = $5,
                certificate = $6, name_id_format = $7, attribute_mapping = $8,
                sp_entity_id = $9, sign_requests = $10, require_signed_assertions = $11,
                admin_group = $12, is_enabled = $13, use_absolute_acs_url = $14,
                map_groups_to_groups = $15, updated_at = NOW()
            WHERE id = $16
            RETURNING id, name, slug, entity_id, sso_url, slo_url, certificate,
                      name_id_format, attribute_mapping, sp_entity_id,
                      sign_requests, require_signed_assertions, admin_group,
                      is_enabled, use_absolute_acs_url, map_groups_to_groups, created_at, updated_at
            "#,
        )
        .bind(&name)
        .bind(&slug)
        .bind(&entity_id)
        .bind(&sso_url)
        .bind(&slo_url)
        .bind(&certificate)
        .bind(&name_id_format)
        .bind(&attribute_mapping)
        .bind(&sp_entity_id)
        .bind(sign_requests)
        .bind(require_signed_assertions)
        .bind(&admin_group)
        .bind(is_enabled)
        .bind(use_absolute_acs_url)
        .bind(map_groups_to_groups)
        .bind(id)
        .fetch_one(pool)
        .await
        .map_err(|e| map_saml_write_error(e, &name, slug.as_deref(), "update"))?;

        Ok(Self::saml_row_to_response(row))
    }

    pub async fn delete_saml(pool: &PgPool, id: Uuid) -> Result<()> {
        let result = sqlx::query("DELETE FROM saml_configs WHERE id = $1")
            .bind(id)
            .execute(pool)
            .await
            .map_err(|e| AppError::Internal(format!("Failed to delete SAML config: {e}")))?;

        if result.rows_affected() == 0 {
            return Err(AppError::NotFound(format!("SAML config {id} not found")));
        }
        Ok(())
    }

    pub async fn toggle_saml(
        pool: &PgPool,
        id: Uuid,
        toggle: ToggleRequest,
    ) -> Result<SamlConfigResponse> {
        let row = sqlx::query_as::<_, SamlConfigRow>(
            r#"
            UPDATE saml_configs SET is_enabled = $1, updated_at = NOW()
            WHERE id = $2
            RETURNING id, name, slug, entity_id, sso_url, slo_url, certificate,
                      name_id_format, attribute_mapping, sp_entity_id,
                      sign_requests, require_signed_assertions, admin_group,
                      is_enabled, use_absolute_acs_url, map_groups_to_groups, created_at, updated_at
            "#,
        )
        .bind(toggle.enabled)
        .bind(id)
        .fetch_optional(pool)
        .await
        .map_err(|e| AppError::Internal(format!("Failed to toggle SAML config: {e}")))?
        .ok_or_else(|| AppError::NotFound(format!("SAML config {id} not found")))?;

        Ok(Self::saml_row_to_response(row))
    }

    fn saml_row_to_response(row: SamlConfigRow) -> SamlConfigResponse {
        SamlConfigResponse {
            id: row.id,
            name: row.name,
            slug: row.slug,
            entity_id: row.entity_id,
            sso_url: row.sso_url,
            slo_url: row.slo_url,
            has_certificate: !row.certificate.is_empty(),
            name_id_format: row.name_id_format,
            attribute_mapping: row.attribute_mapping,
            sp_entity_id: row.sp_entity_id,
            sign_requests: row.sign_requests,
            require_signed_assertions: row.require_signed_assertions,
            admin_group: row.admin_group,
            is_enabled: row.is_enabled,
            use_absolute_acs_url: row.use_absolute_acs_url,
            map_groups_to_groups: row.map_groups_to_groups,
            created_at: row.created_at,
            updated_at: row.updated_at,
        }
    }

    // -----------------------------------------------------------------------
    // Cross-provider: list all enabled SSO providers
    // -----------------------------------------------------------------------

    pub async fn list_enabled_providers(pool: &PgPool) -> Result<Vec<SsoProviderInfo>> {
        let mut providers: Vec<SsoProviderInfo> = Vec::new();

        // OIDC providers (only fetch id and name)
        let oidc_rows = sqlx::query_as::<_, (Uuid, String)>(
            "SELECT id, name FROM oidc_configs WHERE is_enabled = true ORDER BY name",
        )
        .fetch_all(pool)
        .await
        .map_err(|e| AppError::Internal(format!("Failed to list OIDC providers: {e}")))?;

        for (id, name) in oidc_rows {
            providers.push(SsoProviderInfo::new(id, name, "oidc"));
        }

        // LDAP providers (only fetch id and name)
        let ldap_rows = sqlx::query_as::<_, (Uuid, String)>(
            "SELECT id, name FROM ldap_configs WHERE is_enabled = true ORDER BY priority, name",
        )
        .fetch_all(pool)
        .await
        .map_err(|e| AppError::Internal(format!("Failed to list LDAP providers: {e}")))?;

        for (id, name) in ldap_rows {
            providers.push(SsoProviderInfo::new(id, name, "ldap"));
        }

        // SAML providers (only fetch id and name)
        let saml_rows = sqlx::query_as::<_, (Uuid, String)>(
            "SELECT id, name FROM saml_configs WHERE is_enabled = true ORDER BY name",
        )
        .fetch_all(pool)
        .await
        .map_err(|e| AppError::Internal(format!("Failed to list SAML providers: {e}")))?;

        for (id, name) in saml_rows {
            providers.push(SsoProviderInfo::new(id, name, "saml"));
        }

        Ok(providers)
    }

    // -----------------------------------------------------------------------
    // SSO Sessions (CSRF state for OAuth / SAML flows)
    // -----------------------------------------------------------------------

    pub async fn create_sso_session(
        pool: &PgPool,
        provider_type: &str,
        provider_id: Uuid,
    ) -> Result<SsoSession> {
        Self::create_sso_session_with_pkce(pool, provider_type, provider_id, None).await
    }

    /// Create an SSO session, optionally storing a PKCE code_verifier.
    /// The verifier is read back during the callback so it can be sent on
    /// the token-exchange request (RFC 7636).
    pub async fn create_sso_session_with_pkce(
        pool: &PgPool,
        provider_type: &str,
        provider_id: Uuid,
        pkce_code_verifier: Option<String>,
    ) -> Result<SsoSession> {
        Self::create_sso_session_with_pkce_state_prefix(
            pool,
            provider_type,
            provider_id,
            pkce_code_verifier,
            "",
        )
        .await
    }

    /// [`Self::create_sso_session_with_pkce`] with a fixed prefix on the
    /// random `state`. A command-line login (#5486) is marked this way
    /// (`sso_binding::CLI_OIDC_STATE_PREFIX`).
    pub async fn create_sso_session_with_pkce_state_prefix(
        pool: &PgPool,
        provider_type: &str,
        provider_id: Uuid,
        pkce_code_verifier: Option<String>,
        state_prefix: &str,
    ) -> Result<SsoSession> {
        let id = Uuid::new_v4();
        let state = format!("{state_prefix}{}", Uuid::new_v4());
        let nonce = Uuid::new_v4().to_string();

        let session = sqlx::query_as::<_, SsoSession>(
            r#"
            INSERT INTO sso_sessions (id, provider_type, provider_id, state, nonce, pkce_code_verifier)
            VALUES ($1, $2, $3, $4, $5, $6)
            RETURNING id, provider_type, provider_id, state, nonce, pkce_code_verifier,
                      created_at, expires_at
            "#,
        )
        .bind(id)
        .bind(provider_type)
        .bind(provider_id)
        .bind(&state)
        .bind(&nonce)
        .bind(pkce_code_verifier.as_deref())
        .fetch_one(pool)
        .await
        .map_err(|e| AppError::Internal(format!("Failed to create SSO session: {e}")))?;

        Ok(session)
    }

    /// Create an SSO session whose `state` is an explicit caller-supplied
    /// value rather than a freshly generated random one.
    ///
    /// Used by the SAML SP-initiated flow to persist the AuthnRequest
    /// `request_id` (the value the IdP echoes back as `InResponseTo`) so the
    /// ACS callback can require + single-use-consume it via
    /// [`validate_sso_session`]. Reuses the existing `sso_sessions` table
    /// (migration 037): the `state` column is UNIQUE, so a duplicate
    /// request_id is rejected, and the row carries its own 10-minute
    /// expiry. A random `nonce` is still generated for parity with the other
    /// session-creation paths.
    pub async fn create_sso_session_with_state(
        pool: &PgPool,
        provider_type: &str,
        provider_id: Uuid,
        state: &str,
    ) -> Result<SsoSession> {
        let id = Uuid::new_v4();
        let nonce = Uuid::new_v4().to_string();

        let session = sqlx::query_as::<_, SsoSession>(
            r#"
            INSERT INTO sso_sessions (id, provider_type, provider_id, state, nonce, pkce_code_verifier)
            VALUES ($1, $2, $3, $4, $5, $6)
            RETURNING id, provider_type, provider_id, state, nonce, pkce_code_verifier,
                      created_at, expires_at
            "#,
        )
        .bind(id)
        .bind(provider_type)
        .bind(provider_id)
        .bind(state)
        .bind(&nonce)
        .bind(Option::<String>::None)
        .fetch_one(pool)
        .await
        .map_err(|e| AppError::Internal(format!("Failed to create SSO session: {e}")))?;

        Ok(session)
    }

    /// Validate an SSO session state: checks existence, deletes the row, and
    /// verifies it has not expired. Returns the session if valid.
    pub async fn validate_sso_session(pool: &PgPool, state: &str) -> Result<SsoSession> {
        let session = sqlx::query_as::<_, SsoSession>(
            r#"
            DELETE FROM sso_sessions
            WHERE state = $1
            RETURNING id, provider_type, provider_id, state, nonce, pkce_code_verifier,
                      created_at, expires_at
            "#,
        )
        .bind(state)
        .fetch_optional(pool)
        .await
        .map_err(|e| AppError::Internal(format!("Failed to validate SSO session: {e}")))?
        .ok_or_else(|| AppError::Authentication("Invalid or expired SSO state".to_string()))?;

        if session.expires_at < Utc::now() {
            return Err(AppError::Authentication(
                "SSO session has expired".to_string(),
            ));
        }

        Ok(session)
    }

    /// [`Self::validate_sso_session`] for a pending request that must have
    /// been started at one provider: the row is consumed only when its
    /// `provider_type` and `provider_id` match, so a state started at another
    /// provider (another SAML configuration, or an OIDC login) is neither
    /// accepted nor used up (GHSA-rppm-2gv9-j7rr).
    pub async fn consume_sso_session_for_provider(
        executor: impl sqlx::PgExecutor<'_>,
        state: &str,
        provider_type: &str,
        provider_id: Uuid,
    ) -> Result<SsoSession> {
        let session = sqlx::query_as::<_, SsoSession>(
            r#"
            DELETE FROM sso_sessions
            WHERE state = $1 AND provider_type = $2 AND provider_id = $3
            RETURNING id, provider_type, provider_id, state, nonce, pkce_code_verifier,
                      created_at, expires_at
            "#,
        )
        .bind(state)
        .bind(provider_type)
        .bind(provider_id)
        .fetch_optional(executor)
        .await
        .map_err(|e| AppError::Internal(format!("Failed to validate SSO session: {e}")))?
        .ok_or_else(|| AppError::Authentication("Invalid or expired SSO state".to_string()))?;

        if session.expires_at < Utc::now() {
            return Err(AppError::Authentication(
                "SSO session has expired".to_string(),
            ));
        }

        Ok(session)
    }

    /// Remove expired SSO sessions: the login state of SSO flows that were
    /// started but never completed (#6657). Deletes in batches of
    /// `batch_size` rows, one short statement each, until none are left or
    /// `lost` is cancelled. Returns the rows deleted.
    pub async fn cleanup_expired_sessions(
        pool: &PgPool,
        batch_size: i64,
        lost: Option<&tokio_util::sync::CancellationToken>,
    ) -> Result<u64> {
        // A batch of zero would delete nothing and stop at once.
        let batch_size = batch_size.max(1);
        let mut deleted = 0;
        while !lost.is_some_and(|t| t.is_cancelled()) {
            let batch = sqlx::query(
                "DELETE FROM sso_sessions WHERE id = ANY (ARRAY( \
                     SELECT id FROM sso_sessions WHERE expires_at < NOW() LIMIT $1))",
            )
            .bind(batch_size)
            .execute(pool)
            .await
            .map_err(|e| AppError::Internal(format!("Failed to cleanup SSO sessions: {e}")))?
            .rows_affected();
            deleted += batch;
            if batch < batch_size as u64 {
                break;
            }
        }
        Ok(deleted)
    }

    // -----------------------------------------------------------------------
    // SSO Exchange Codes (authorization code exchange pattern)
    // -----------------------------------------------------------------------

    /// Create a short-lived, single-use exchange code that wraps the given
    /// access and refresh tokens. The frontend will POST this code back to
    /// exchange it for the real tokens over a secure channel instead of
    /// receiving raw JWTs in URL query parameters.
    pub async fn create_exchange_code(
        pool: &PgPool,
        access_token: &str,
        refresh_token: &str,
    ) -> Result<String> {
        let code = format!(
            "{}{}",
            Uuid::new_v4().to_string().replace('-', ""),
            Uuid::new_v4().to_string().replace('-', ""),
        );
        Self::store_exchange_code(pool, &code, access_token, refresh_token).await?;
        Ok(code)
    }

    /// Store `code` as a short-lived, single-use exchange code for the given
    /// tokens. The SSO callbacks mint a browser-bound code
    /// (`sso_binding::mint_exchange_code`, #5486) and store it here.
    pub async fn store_exchange_code(
        pool: &PgPool,
        code: &str,
        access_token: &str,
        refresh_token: &str,
    ) -> Result<()> {
        sqlx::query(
            r#"
            INSERT INTO sso_exchange_codes (code, access_token, refresh_token)
            VALUES ($1, $2, $3)
            "#,
        )
        .bind(code)
        .bind(access_token)
        .bind(refresh_token)
        .execute(pool)
        .await
        .map_err(|e| AppError::Internal(format!("Failed to create exchange code: {e}")))?;
        Ok(())
    }

    /// Read the tokens behind a live exchange code without consuming it: the
    /// SAML completion step (#5486) sets the session cookies from them, and
    /// the frontend still redeems the code at `/exchange`.
    pub async fn peek_exchange_code(pool: &PgPool, code: &str) -> Result<(String, String)> {
        sqlx::query_as::<_, (String, String)>(
            "SELECT access_token, refresh_token FROM sso_exchange_codes \
             WHERE code = $1 AND expires_at > NOW()",
        )
        .bind(code)
        .fetch_optional(pool)
        .await
        .map_err(|e| AppError::Internal(format!("Failed to read exchange code: {e}")))?
        .ok_or_else(|| AppError::Authentication("Invalid or expired exchange code".to_string()))
    }

    /// Consume a single-use exchange code and return the associated tokens.
    /// The code is deleted atomically so it cannot be replayed.
    pub async fn exchange_code(pool: &PgPool, code: &str) -> Result<(String, String)> {
        let row = sqlx::query_as::<_, (String, String)>(
            r#"
            DELETE FROM sso_exchange_codes
            WHERE code = $1 AND expires_at > NOW()
            RETURNING access_token, refresh_token
            "#,
        )
        .bind(code)
        .fetch_optional(pool)
        .await
        .map_err(|e| AppError::Internal(format!("Failed to exchange code: {e}")))?
        .ok_or_else(|| AppError::Authentication("Invalid or expired exchange code".to_string()))?;

        Ok(row)
    }

    /// Remove expired exchange codes: codes that were never redeemed (#6658).
    /// Deletes in batches of `batch_size` rows, oldest first, one short
    /// statement each, until none are left or `lost` is cancelled. Returns the
    /// rows deleted.
    pub async fn cleanup_expired_exchange_codes(
        pool: &PgPool,
        batch_size: i64,
        lost: Option<&tokio_util::sync::CancellationToken>,
    ) -> Result<u64> {
        // A batch of zero would delete nothing and stop at once.
        let batch_size = batch_size.max(1);
        let mut deleted = 0;
        while !lost.is_some_and(|t| t.is_cancelled()) {
            let batch = sqlx::query(
                "DELETE FROM sso_exchange_codes WHERE code = ANY (ARRAY( \
                     SELECT code FROM sso_exchange_codes WHERE expires_at < NOW() \
                     ORDER BY expires_at LIMIT $1))",
            )
            .bind(batch_size)
            .execute(pool)
            .await
            .map_err(|e| AppError::Internal(format!("Failed to cleanup exchange codes: {e}")))?
            .rows_affected();
            deleted += batch;
            if batch < batch_size as u64 {
                break;
            }
        }
        Ok(deleted)
    }

    // -----------------------------------------------------------------------
    // Download Tickets (short-lived, single-use tokens for downloads/streams)
    // -----------------------------------------------------------------------

    /// Create a short-lived download ticket for a user.
    /// Tickets expire after 30 seconds and are single-use.
    ///
    /// `repo_scope` is the repository restriction of the credential minting
    /// the ticket. It is stored with the ticket and restored when the ticket
    /// is redeemed, so a ticket never reads more than its minter could
    /// (GHSA-2mfv-xg68-gq4p). `minter` is that credential itself, which the
    /// ticket does not outlive (GHSA-232w-gqv5-g79g).
    pub async fn create_download_ticket(
        pool: &PgPool,
        user_id: Uuid,
        repo_scope: &AccessScope,
        minter: &TicketMinter,
        purpose: &str,
        resource_path: Option<&str>,
    ) -> Result<String> {
        Self::insert_download_ticket(
            pool,
            user_id,
            repo_scope,
            minter,
            purpose,
            resource_path,
            None,
        )
        .await
    }

    /// Like [`Self::create_download_ticket`] but with an explicit lifetime.
    ///
    /// The 30-second column default suits a ticket minted by the web UI and
    /// consumed by the very next click. A protocol client that is *handed* a
    /// ticketed URL inside a document and fetches it on its own schedule needs
    /// a longer window — the Terraform provider-mirror archive URLs of #3588,
    /// which Terraform resolves out of the "list available installation
    /// packages" response. Single use is unchanged; only the expiry moves.
    pub async fn create_download_ticket_with_ttl(
        pool: &PgPool,
        user_id: Uuid,
        repo_scope: &AccessScope,
        minter: &TicketMinter,
        purpose: &str,
        resource_path: Option<&str>,
        ttl_secs: i64,
    ) -> Result<String> {
        Self::insert_download_ticket(
            pool,
            user_id,
            repo_scope,
            minter,
            purpose,
            resource_path,
            Some(ttl_secs),
        )
        .await
    }

    async fn insert_download_ticket(
        pool: &PgPool,
        user_id: Uuid,
        repo_scope: &AccessScope,
        minter: &TicketMinter,
        purpose: &str,
        resource_path: Option<&str>,
        ttl_secs: Option<i64>,
    ) -> Result<String> {
        let ticket = format!(
            "{}{}",
            Uuid::new_v4().to_string().replace('-', ""),
            Uuid::new_v4().to_string().replace('-', ""),
        );

        // `NULL` for `$5` keeps the column's own 30-second default, so the
        // historical call shape is byte-for-byte unchanged. `$6` is NULL for
        // an unrestricted minter and its allowlist otherwise.
        sqlx::query(
            r#"INSERT INTO download_tickets
                   (ticket, user_id, purpose, resource_path, expires_at,
                    scope_recorded, allowed_repo_ids,
                    api_token_id, session_family_ids, credential_iat_ms)
               VALUES ($1, $2, $3, $4,
                       NOW() + make_interval(secs => COALESCE($5, 30)::double precision),
                       true, $6, $7, $8, $9)"#,
        )
        .bind(&ticket)
        .bind(user_id)
        .bind(purpose)
        .bind(resource_path)
        .bind(ttl_secs)
        .bind(repo_scope.as_allowed_repo_ids())
        .bind(minter.api_token_id)
        .bind(&minter.session_family_ids)
        .bind(minter.credential_iat_ms)
        .execute(pool)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        Ok(ticket)
    }

    /// Validate and consume a download ticket (single-use).
    ///
    /// Refuses, with the same answer as an unknown ticket, one whose minting
    /// credential no longer admits its owner ([`TicketRow::admit`]).
    pub async fn validate_download_ticket(pool: &PgPool, ticket: &str) -> Result<DownloadTicket> {
        let row: Option<TicketRow> = sqlx::query_as(
            r#"DELETE FROM download_tickets
               WHERE ticket = $1 AND expires_at > NOW()
               RETURNING user_id, purpose, resource_path, created_at, scope_recorded,
                      allowed_repo_ids, api_token_id, session_family_ids, credential_iat_ms"#,
        )
        .bind(ticket)
        .fetch_optional(pool)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;
        TicketRow::admit(row, pool).await
    }

    /// Validate a download ticket WITHOUT consuming it, for a `HEAD` that
    /// precedes the `GET` of the same URL. It refuses everything that
    /// [`Self::validate_download_ticket`] refuses.
    pub async fn peek_download_ticket(pool: &PgPool, ticket: &str) -> Result<DownloadTicket> {
        let row: Option<TicketRow> = sqlx::query_as(
            r#"SELECT user_id, purpose, resource_path, created_at, scope_recorded,
                      allowed_repo_ids, api_token_id, session_family_ids, credential_iat_ms
               FROM download_tickets
               WHERE ticket = $1 AND expires_at > NOW()"#,
        )
        .bind(ticket)
        .fetch_optional(pool)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;
        TicketRow::admit(row, pool).await
    }

    /// Clean up expired download tickets. Intended to be called periodically.
    pub async fn cleanup_expired_download_tickets(pool: &PgPool) -> Result<u64> {
        let result = sqlx::query("DELETE FROM download_tickets WHERE expires_at < NOW()")
            .execute(pool)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;
        Ok(result.rows_affected())
    }
}

// ---------------------------------------------------------------------------
// Env-managed provider reconciliation (issue #1656)
// ---------------------------------------------------------------------------

/// Outcome of reconciling an env-managed provider against the DB on boot.
#[derive(Debug, PartialEq, Eq)]
pub enum ReconcileAction {
    /// No providers exist yet: seed the env-managed provider.
    Create,
    /// A provider with the env-managed name exists: reconcile it in place.
    Update(Uuid),
    /// Providers exist but none matches the env-managed name: do nothing and
    /// warn, so a pre-existing (e.g. UI-created) provider is not duplicated.
    /// Carries the name of an existing provider for the warning message.
    Skip(String),
}

/// Decide how to reconcile the env-managed provider against existing providers.
///
/// - If a provider with `desired_name` exists, update it (env stays in control
///   of that provider). UI-created providers with other names are untouched.
/// - If no providers exist at all, create the env-managed provider.
/// - If other providers exist but none is named `desired_name`, skip creation
///   to avoid duplicating a provider an operator already configured (e.g. via
///   the admin UI). Restores the "seed only when empty" guarantee from #1486
///   while keeping #1656's reconcile-on-update for the env-managed provider.
pub fn plan_provider_reconcile(desired_name: &str, existing: &[(Uuid, String)]) -> ReconcileAction {
    if let Some((id, _)) = existing.iter().find(|(_, name)| name == desired_name) {
        return ReconcileAction::Update(*id);
    }
    match existing.first() {
        Some((_, name)) => ReconcileAction::Skip(name.clone()),
        None => ReconcileAction::Create,
    }
}

impl From<CreateOidcConfigRequest> for UpdateOidcConfigRequest {
    fn from(c: CreateOidcConfigRequest) -> Self {
        UpdateOidcConfigRequest {
            name: Some(c.name),
            issuer_url: Some(c.issuer_url),
            client_id: Some(c.client_id),
            client_secret: Some(c.client_secret),
            scopes: c.scopes,
            attribute_mapping: c.attribute_mapping,
            // Env is definitive: replace the whole mapping so a key removed
            // from the environment is cleared from the stored config. That
            // holds for `admin_group` too — it rides through as `None` when
            // OIDC_ADMIN_GROUP is unset, so the replace clears the persisted
            // value rather than carrying it over (#3420).
            attribute_mapping_replace: Some(true),
            is_enabled: c.is_enabled,
            auto_create_users: c.auto_create_users,
            pkce_enabled: c.pkce_enabled,
            map_groups_to_groups: c.map_groups_to_groups,
            admin_group: c.admin_group,
            allow_legacy_rsa_keys: c.allow_legacy_rsa_keys,
        }
    }
}

impl From<CreateLdapConfigRequest> for UpdateLdapConfigRequest {
    fn from(c: CreateLdapConfigRequest) -> Self {
        UpdateLdapConfigRequest {
            name: Some(c.name),
            server_url: Some(c.server_url),
            bind_dn: c.bind_dn,
            bind_password: c.bind_password,
            user_base_dn: Some(c.user_base_dn),
            user_filter: c.user_filter,
            group_base_dn: c.group_base_dn,
            group_filter: c.group_filter,
            email_attribute: c.email_attribute,
            display_name_attribute: c.display_name_attribute,
            username_attribute: c.username_attribute,
            groups_attribute: c.groups_attribute,
            admin_group_dn: c.admin_group_dn,
            use_starttls: c.use_starttls,
            insecure_skip_verify: c.insecure_skip_verify,
            ca_certificate: c.ca_certificate,
            is_enabled: c.is_enabled,
            priority: c.priority,
        }
    }
}

/// Environment variable holding the interval, in seconds, between passes
/// that delete expired SSO login sessions (#6657). Unset or not a number keeps
/// [`DEFAULT_SSO_SESSION_CLEANUP_INTERVAL_SECS`]; `0` turns the pass off.
pub const SSO_SESSION_CLEANUP_INTERVAL_ENV: &str = "SSO_SESSION_CLEANUP_INTERVAL_SECS";
/// The interval used when none is configured.
pub const DEFAULT_SSO_SESSION_CLEANUP_INTERVAL_SECS: u64 = 600;
/// The shortest interval accepted; a smaller non-zero value is raised to it.
pub const MIN_SSO_SESSION_CLEANUP_INTERVAL_SECS: u64 = 10;
/// Scheduler lease name; one replica runs a pass at a time.
pub const SSO_SESSION_CLEANUP_LEASE_NAME: &str = "sso_session_cleanup";
/// Lease TTL, renewed for as long as a pass runs.
pub const SSO_SESSION_CLEANUP_LEASE_TTL_SECS: f64 = 300.0;
/// Rows deleted per statement.
pub const SSO_SESSION_CLEANUP_BATCH_SIZE: i64 = 5000;

/// The pass interval an environment value configures: `None` (off) for `0`,
/// the default when unset or not a number, otherwise the value (at least
/// [`MIN_SSO_SESSION_CLEANUP_INTERVAL_SECS`]).
pub fn sso_session_cleanup_interval_from_value(value: Option<&str>) -> Option<u64> {
    match value.and_then(|v| v.trim().parse::<u64>().ok()) {
        Some(0) => None,
        Some(secs) => Some(secs.max(MIN_SSO_SESSION_CLEANUP_INTERVAL_SECS)),
        None => Some(DEFAULT_SSO_SESSION_CLEANUP_INTERVAL_SECS),
    }
}

/// The configured pass interval (`None`: the pass is off).
pub fn sso_session_cleanup_interval_from_env() -> Option<u64> {
    sso_session_cleanup_interval_from_value(
        std::env::var(SSO_SESSION_CLEANUP_INTERVAL_ENV)
            .ok()
            .as_deref(),
    )
}

/// Environment variable holding the interval, in seconds, between passes
/// that delete expired SSO exchange codes (#6658). Unset or not a number keeps
/// [`DEFAULT_SSO_EXCHANGE_CODE_CLEANUP_INTERVAL_SECS`]; `0` turns the pass off.
pub const SSO_EXCHANGE_CODE_CLEANUP_INTERVAL_ENV: &str = "SSO_EXCHANGE_CODE_CLEANUP_INTERVAL_SECS";
/// The interval used when none is configured: codes live 60 seconds, so an
/// unredeemed one is gone within about two minutes of being issued.
pub const DEFAULT_SSO_EXCHANGE_CODE_CLEANUP_INTERVAL_SECS: u64 = 60;
/// The shortest interval accepted; a smaller non-zero value is raised to it.
pub const MIN_SSO_EXCHANGE_CODE_CLEANUP_INTERVAL_SECS: u64 = 10;
/// Scheduler lease name; one replica runs a pass at a time.
pub const SSO_EXCHANGE_CODE_CLEANUP_LEASE_NAME: &str = "sso_exchange_code_cleanup";
/// Lease TTL, renewed for as long as a pass runs.
pub const SSO_EXCHANGE_CODE_CLEANUP_LEASE_TTL_SECS: f64 = 120.0;
/// Rows deleted per statement.
pub const SSO_EXCHANGE_CODE_CLEANUP_BATCH_SIZE: i64 = 5000;

/// The pass interval an environment value configures: `None` (off) for `0`,
/// the default when unset or not a number, otherwise the value (at least
/// [`MIN_SSO_EXCHANGE_CODE_CLEANUP_INTERVAL_SECS`]).
pub fn sso_exchange_code_cleanup_interval_from_value(value: Option<&str>) -> Option<u64> {
    match value.and_then(|v| v.trim().parse::<u64>().ok()) {
        Some(0) => None,
        Some(secs) => Some(secs.max(MIN_SSO_EXCHANGE_CODE_CLEANUP_INTERVAL_SECS)),
        None => Some(DEFAULT_SSO_EXCHANGE_CODE_CLEANUP_INTERVAL_SECS),
    }
}

/// The configured pass interval (`None`: the pass is off).
pub fn sso_exchange_code_cleanup_interval_from_env() -> Option<u64> {
    sso_exchange_code_cleanup_interval_from_value(
        std::env::var(SSO_EXCHANGE_CODE_CLEANUP_INTERVAL_ENV)
            .ok()
            .as_deref(),
    )
}

#[cfg(ak_test_shard = "services-1")]
#[cfg(test)]
mod tests {
    use super::*;
    #[allow(unused_imports)]
    use chrono::Utc;
    #[allow(unused_imports)]
    use serde_json::json;
    #[allow(unused_imports)]
    use uuid::Uuid;

    // -----------------------------------------------------------------------
    // validate_oidc_issuer() tests (SSRF guard at the config trust boundary)
    // -----------------------------------------------------------------------

    #[test]
    fn test_validate_oidc_issuer_rejects_metadata_and_internal() {
        // Cloud metadata, loopback, and a private-IP host must all be
        // rejected by the shared outbound-URL SSRF guard (IP literals are
        // classified without DNS, so these are deterministic).
        assert!(validate_oidc_issuer("http://169.254.169.254/latest/meta-data").is_err());
        assert!(validate_oidc_issuer("http://127.0.0.1:8080/api/v1/admin/metrics").is_err());
        assert!(validate_oidc_issuer("http://172.19.0.1:9999/oidc").is_err());
        // `localhost` is an internal service name in BLOCKED_HOSTS, so it is
        // rejected regardless of DNS resolution on the test host.
        assert!(validate_oidc_issuer("http://localhost:5432/").is_err());
    }

    #[test]
    fn test_validate_oidc_issuer_accepts_public_idp() {
        assert!(validate_oidc_issuer("https://idp.example.com").is_ok());
    }

    // -----------------------------------------------------------------------
    // encryption_key() tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_encryption_key_panics_when_unset() {
        // When neither env var is set, the function should panic with a clear
        // message rather than falling back to a hardcoded key. We can only
        // assert this when both env vars are absent; in CI (where JWT_SECRET
        // is set so DB-backed SSO tests can encrypt credentials), the test
        // skips this branch.
        if crate::config::secret_env_present("SSO_ENCRYPTION_KEY")
            || crate::config::secret_env_present("JWT_SECRET")
        {
            return;
        }
        let result = std::panic::catch_unwind(encryption_key);
        let err = result.expect_err("encryption_key must panic when both env vars are unset");
        let msg = err
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| err.downcast_ref::<&str>().copied())
            .unwrap_or("");
        assert!(
            msg.contains("Neither SSO_ENCRYPTION_KEY nor JWT_SECRET is set"),
            "unexpected panic message: {msg}"
        );
    }

    #[test]
    fn test_encryption_key_uses_jwt_secret_fallback() {
        // When JWT_SECRET is set, encryption_key() should return it as fallback
        // for SSO_ENCRYPTION_KEY. We just verify it returns a non-empty string.
        // (In CI, JWT_SECRET is typically set.)
        if crate::config::secret_env_present("JWT_SECRET")
            || crate::config::secret_env_present("SSO_ENCRYPTION_KEY")
        {
            let key = encryption_key();
            assert!(!key.is_empty());
        }
    }

    // -----------------------------------------------------------------------
    // oidc_row_to_response tests
    // -----------------------------------------------------------------------

    fn make_oidc_row(secret_encrypted: &str) -> OidcConfigRow {
        let now = Utc::now();
        OidcConfigRow {
            id: Uuid::new_v4(),
            name: "Test OIDC".to_string(),
            issuer_url: "https://issuer.example.com".to_string(),
            client_id: "client-id-123".to_string(),
            client_secret_encrypted: secret_encrypted.to_string(),
            scopes: vec!["openid".to_string(), "profile".to_string()],
            attribute_mapping: json!({"email": "email"}),
            is_enabled: true,
            auto_create_users: false,
            pkce_enabled: true,
            map_groups_to_groups: false,
            allow_legacy_rsa_keys: false,
            created_at: now,
            updated_at: now,
        }
    }

    #[test]
    fn test_oidc_row_to_response_has_secret_when_nonempty() {
        let row = make_oidc_row("encrypted_data_hex");
        let resp = AuthConfigService::oidc_row_to_response(row.clone());

        assert_eq!(resp.id, row.id);
        assert_eq!(resp.name, "Test OIDC");
        assert_eq!(resp.issuer_url, "https://issuer.example.com");
        assert_eq!(resp.client_id, "client-id-123");
        assert!(resp.has_secret);
        assert_eq!(resp.scopes, vec!["openid", "profile"]);
        assert_eq!(resp.attribute_mapping, json!({"email": "email"}));
        assert!(resp.is_enabled);
        assert!(!resp.auto_create_users);
    }

    #[test]
    fn test_oidc_row_to_response_no_secret_when_empty() {
        let row = make_oidc_row("");
        let resp = AuthConfigService::oidc_row_to_response(row);
        assert!(!resp.has_secret);
    }

    // -----------------------------------------------------------------------
    // ldap_row_to_response tests
    // -----------------------------------------------------------------------

    fn make_ldap_row(bind_password_encrypted: Option<String>) -> LdapConfigRow {
        let now = Utc::now();
        LdapConfigRow {
            id: Uuid::new_v4(),
            name: "Test LDAP".to_string(),
            server_url: "ldap://ldap.example.com:389".to_string(),
            bind_dn: Some("cn=admin,dc=example,dc=com".to_string()),
            bind_password_encrypted,
            user_base_dn: "ou=users,dc=example,dc=com".to_string(),
            user_filter: "(uid={0})".to_string(),
            group_base_dn: Some("ou=groups,dc=example,dc=com".to_string()),
            group_filter: Some("(member={0})".to_string()),
            email_attribute: "mail".to_string(),
            display_name_attribute: "cn".to_string(),
            username_attribute: "uid".to_string(),
            groups_attribute: "memberOf".to_string(),
            admin_group_dn: Some("cn=admins,ou=groups,dc=example,dc=com".to_string()),
            use_starttls: false,
            insecure_skip_verify: false,
            ca_certificate: None,
            is_enabled: true,
            priority: 0,
            created_at: now,
            updated_at: now,
        }
    }

    #[test]
    fn test_optional_text_treats_blank_as_not_set() {
        for blank in ["", " ", "\t\n"] {
            assert_eq!(optional_text(Some(blank.to_string())), None, "{blank:?}");
        }
        assert_eq!(optional_text(None), None);
        assert_eq!(
            optional_text(Some("cn=a".to_string())),
            Some("cn=a".to_string())
        );
    }

    #[test]
    fn test_ldap_row_to_response_has_password() {
        let row = make_ldap_row(Some("encrypted_password".to_string()));
        let resp = AuthConfigService::ldap_row_to_response(row.clone());

        assert_eq!(resp.id, row.id);
        assert_eq!(resp.name, "Test LDAP");
        assert!(resp.has_bind_password);
        assert_eq!(resp.bind_dn, Some("cn=admin,dc=example,dc=com".to_string()));
        assert_eq!(resp.user_base_dn, "ou=users,dc=example,dc=com");
        assert_eq!(resp.user_filter, "(uid={0})");
        assert_eq!(resp.email_attribute, "mail");
        assert_eq!(resp.display_name_attribute, "cn");
        assert_eq!(resp.username_attribute, "uid");
        assert_eq!(resp.groups_attribute, "memberOf");
        assert_eq!(resp.priority, 0);
    }

    #[test]
    fn test_ldap_row_to_response_no_password_when_none() {
        let row = make_ldap_row(None);
        let resp = AuthConfigService::ldap_row_to_response(row);
        assert!(!resp.has_bind_password);
    }

    #[test]
    fn test_ldap_row_to_response_no_password_when_empty() {
        let row = make_ldap_row(Some("".to_string()));
        let resp = AuthConfigService::ldap_row_to_response(row);
        assert!(!resp.has_bind_password);
    }

    // -----------------------------------------------------------------------
    // saml_row_to_response tests
    // -----------------------------------------------------------------------

    fn make_saml_row(certificate: &str) -> SamlConfigRow {
        let now = Utc::now();
        SamlConfigRow {
            id: Uuid::new_v4(),
            name: "Test SAML".to_string(),
            slug: None,
            entity_id: "https://idp.example.com/entity".to_string(),
            sso_url: "https://idp.example.com/sso".to_string(),
            slo_url: Some("https://idp.example.com/slo".to_string()),
            certificate: certificate.to_string(),
            name_id_format: "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress".to_string(),
            attribute_mapping: json!({"email": "email"}),
            sp_entity_id: "artifact-keeper".to_string(),
            sign_requests: false,
            require_signed_assertions: true,
            admin_group: Some("admins".to_string()),
            is_enabled: true,
            use_absolute_acs_url: false,
            map_groups_to_groups: false,
            created_at: now,
            updated_at: now,
        }
    }

    #[test]
    fn test_saml_row_to_response_has_certificate_when_nonempty() {
        let row = make_saml_row("MIIC...");
        let resp = AuthConfigService::saml_row_to_response(row.clone());

        assert_eq!(resp.id, row.id);
        assert_eq!(resp.name, "Test SAML");
        assert_eq!(resp.entity_id, "https://idp.example.com/entity");
        assert_eq!(resp.sso_url, "https://idp.example.com/sso");
        assert_eq!(
            resp.slo_url,
            Some("https://idp.example.com/slo".to_string())
        );
        assert!(resp.has_certificate);
        assert_eq!(
            resp.name_id_format,
            "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"
        );
        assert_eq!(resp.sp_entity_id, "artifact-keeper");
        assert!(!resp.sign_requests);
        assert!(resp.require_signed_assertions);
        assert_eq!(resp.admin_group, Some("admins".to_string()));
        assert!(resp.is_enabled);
    }

    #[test]
    fn test_saml_row_to_response_no_certificate_when_empty() {
        let row = make_saml_row("");
        let resp = AuthConfigService::saml_row_to_response(row);
        assert!(!resp.has_certificate);
    }

    // -----------------------------------------------------------------------
    // parse_ldap_url tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_parse_ldap_url_ldap_with_port() {
        let (host, port) = AuthConfigService::parse_ldap_url("ldap://myhost:1389").unwrap();
        assert_eq!(host, "myhost");
        assert_eq!(port, 1389);
    }

    #[test]
    fn test_parse_ldap_url_ldap_default_port() {
        let (host, port) = AuthConfigService::parse_ldap_url("ldap://myhost").unwrap();
        assert_eq!(host, "myhost");
        assert_eq!(port, 389);
    }

    #[test]
    fn test_parse_ldap_url_ldaps_with_port() {
        let (host, port) = AuthConfigService::parse_ldap_url("ldaps://secure-host:1636").unwrap();
        assert_eq!(host, "secure-host");
        assert_eq!(port, 1636);
    }

    #[test]
    fn test_parse_ldap_url_ldaps_default_port() {
        let (host, port) = AuthConfigService::parse_ldap_url("ldaps://secure-host").unwrap();
        assert_eq!(host, "secure-host");
        assert_eq!(port, 636);
    }

    #[test]
    fn test_parse_ldap_url_plain_host_port() {
        let (host, port) = AuthConfigService::parse_ldap_url("plainhost:10389").unwrap();
        assert_eq!(host, "plainhost");
        assert_eq!(port, 10389);
    }

    #[test]
    fn test_parse_ldap_url_plain_host_default_port() {
        let (host, port) = AuthConfigService::parse_ldap_url("plainhost").unwrap();
        assert_eq!(host, "plainhost");
        assert_eq!(port, 389);
    }

    #[test]
    fn test_parse_ldap_url_with_trailing_path() {
        let (host, port) =
            AuthConfigService::parse_ldap_url("ldap://myhost:389/dc=example").unwrap();
        assert_eq!(host, "myhost");
        assert_eq!(port, 389);
    }

    #[test]
    fn test_parse_ldap_url_invalid_port() {
        let result = AuthConfigService::parse_ldap_url("ldap://myhost:notaport");
        assert!(result.is_err());
    }

    // -----------------------------------------------------------------------
    // bind_result_to_test_result (#2486): the test-connection endpoint must
    // report the TRUE bind outcome, with generic credential-free messages.
    // -----------------------------------------------------------------------

    #[test]
    fn test_bind_result_mapping_success() {
        let res = AuthConfigService::bind_result_to_test_result(Ok(()), 12);
        assert!(res.success);
        assert_eq!(res.message, "Connection and LDAP bind successful");
        assert_eq!(res.response_time_ms, 12);
    }

    #[test]
    fn test_bind_result_mapping_rejected_bind_is_failure() {
        // A rejected bind (bad bind DN/password) must NOT report success —
        // this is the exact bug in #2486, where TCP reachability alone was
        // reported as "Connection Successful".
        let res = AuthConfigService::bind_result_to_test_result(
            Err(AppError::Authentication("Invalid credentials".into())),
            7,
        );
        assert!(!res.success);
        assert!(res.message.contains("bind DN"));
        assert_eq!(res.response_time_ms, 7);
    }

    #[test]
    fn test_bind_result_mapping_connection_error_is_generic() {
        // Connection-level details (raw OS/TLS errors) stay server-side.
        let res = AuthConfigService::bind_result_to_test_result(
            Err(AppError::Internal(
                "LDAP connection failed: os error 111 secret-internal-detail".into(),
            )),
            3,
        );
        assert!(!res.success);
        assert!(!res.message.contains("secret-internal-detail"));
        assert!(!res.message.contains("os error"));
        assert_eq!(res.message, "LDAP connection failed during bind");
    }

    // -----------------------------------------------------------------------
    // probe_ldap_endpoint: SSRF-vets the resolved IP before connecting and
    // returns only a generic outcome (no raw OS error / port-scan oracle).
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn test_probe_ldap_rejects_loopback_before_connect() {
        // Loopback is hard-blocked regardless of env, so this is stable even
        // if a parallel test toggles the private-IP allowlist env vars.
        let err = AuthConfigService::probe_ldap_endpoint("127.0.0.1", 9999)
            .await
            .expect_err("loopback must be rejected before any TCP connect");
        assert!(
            err.to_string().contains("private/internal network"),
            "expected a private/internal rejection, got: {err}"
        );
    }

    #[tokio::test]
    async fn test_probe_ldap_rejects_metadata_ip_before_connect() {
        let err = AuthConfigService::probe_ldap_endpoint("169.254.169.254", 80)
            .await
            .expect_err("metadata IP must be rejected before connect");
        assert!(err.to_string().contains("private/internal network"));
    }

    #[tokio::test]
    async fn test_probe_ldap_private_ip_refusal_names_allowlist_setting_4638() {
        // The connectivity test is the call that produced the message in
        // #4638. A private (relaxable) address must name the setting that
        // admits it; a metadata address must not advertise it.
        std::env::remove_var("AK_SSRF_ALLOW_PRIVATE_CIDRS");
        std::env::remove_var("UPSTREAM_PRIVATE_IP_ALLOWLIST");
        std::env::remove_var("UPSTREAM_ALLOW_PRIVATE_IPS");
        let err = AuthConfigService::probe_ldap_endpoint("10.10.10.10", 389)
            .await
            .expect_err("private IP must be rejected before connect");
        let msg = err.to_string();
        assert!(msg.contains("private/internal network"), "msg: {msg}");
        assert!(msg.contains("AK_SSRF_ALLOW_PRIVATE_CIDRS"), "msg: {msg}");

        let err = AuthConfigService::probe_ldap_endpoint("169.254.169.254", 389)
            .await
            .expect_err("metadata IP must be rejected before connect");
        assert!(!err.to_string().contains("AK_SSRF_ALLOW_PRIVATE_CIDRS"));
    }

    #[tokio::test]
    async fn test_probe_ldap_generic_message_on_resolution_failure() {
        // `.invalid` never resolves (RFC 6761), so this is deterministic and
        // offline. The failure message must be generic — no OS error echoed.
        let res = AuthConfigService::probe_ldap_endpoint("nonexistent.invalid", 389)
            .await
            .expect("resolution failure returns a generic result, not an error");
        assert!(!res.success);
        assert_eq!(res.message, "Connection failed");
        assert!(
            !res.message.contains("os error"),
            "failure message must not leak the OS error string"
        );
    }

    // -----------------------------------------------------------------------
    // Serialization / deserialization tests for request/response structs
    // -----------------------------------------------------------------------

    #[test]
    fn test_oidc_config_response_serialization() {
        let now = Utc::now();
        let resp = OidcConfigResponse {
            id: Uuid::nil(),
            name: "Test".to_string(),
            issuer_url: "https://issuer.example.com".to_string(),
            client_id: "client-123".to_string(),
            has_secret: true,
            scopes: vec!["openid".to_string()],
            attribute_mapping: json!({}),
            is_enabled: true,
            auto_create_users: false,
            pkce_enabled: true,
            map_groups_to_groups: false,
            allow_legacy_rsa_keys: false,
            created_at: now,
            updated_at: now,
        };
        let json_str = serde_json::to_string(&resp).unwrap();
        assert!(json_str.contains("\"has_secret\":true"));
        assert!(json_str.contains("\"name\":\"Test\""));
        assert!(json_str.contains("\"pkce_enabled\":true"));
    }

    #[test]
    fn test_create_oidc_config_request_deserialization() {
        let json_str = r#"{
            "name": "My OIDC",
            "issuer_url": "https://issuer.example.com",
            "client_id": "id",
            "client_secret": "secret"
        }"#;
        let req: CreateOidcConfigRequest = serde_json::from_str(json_str).unwrap();
        assert_eq!(req.name, "My OIDC");
        assert!(req.scopes.is_none());
        assert!(req.attribute_mapping.is_none());
        assert!(req.is_enabled.is_none());
        assert!(req.auto_create_users.is_none());
    }

    #[test]
    fn test_create_oidc_config_request_with_all_fields() {
        let json_str = r#"{
            "name": "My OIDC",
            "issuer_url": "https://issuer.example.com",
            "client_id": "id",
            "client_secret": "secret",
            "scopes": ["openid", "profile"],
            "attribute_mapping": {"email": "mail"},
            "is_enabled": false,
            "auto_create_users": true
        }"#;
        let req: CreateOidcConfigRequest = serde_json::from_str(json_str).unwrap();
        assert_eq!(
            req.scopes,
            Some(vec!["openid".to_string(), "profile".to_string()])
        );
        assert_eq!(req.attribute_mapping, Some(json!({"email": "mail"})));
        assert_eq!(req.is_enabled, Some(false));
        assert_eq!(req.auto_create_users, Some(true));
    }

    #[test]
    fn test_update_oidc_config_request_empty() {
        let json_str = "{}";
        let req: UpdateOidcConfigRequest = serde_json::from_str(json_str).unwrap();
        assert!(req.name.is_none());
        assert!(req.issuer_url.is_none());
        assert!(req.client_id.is_none());
        assert!(req.client_secret.is_none());
        assert!(req.scopes.is_none());
    }

    #[test]
    fn test_create_ldap_config_request_defaults() {
        let json_str = r#"{
            "name": "LDAP",
            "server_url": "ldap://host:389",
            "user_base_dn": "ou=users,dc=example"
        }"#;
        let req: CreateLdapConfigRequest = serde_json::from_str(json_str).unwrap();
        assert_eq!(req.name, "LDAP");
        assert!(req.bind_dn.is_none());
        assert!(req.bind_password.is_none());
        assert!(req.user_filter.is_none());
        assert!(req.email_attribute.is_none());
        assert!(req.display_name_attribute.is_none());
        assert!(req.username_attribute.is_none());
        assert!(req.groups_attribute.is_none());
        assert!(req.use_starttls.is_none());
        assert!(req.is_enabled.is_none());
        assert!(req.priority.is_none());
    }

    #[test]
    fn test_create_saml_config_request_deserialization() {
        let json_str = r#"{
            "name": "SAML Provider",
            "entity_id": "https://idp/entity",
            "sso_url": "https://idp/sso",
            "certificate": "MIICxxx"
        }"#;
        let req: CreateSamlConfigRequest = serde_json::from_str(json_str).unwrap();
        assert_eq!(req.name, "SAML Provider");
        assert_eq!(req.certificate, "MIICxxx");
        assert!(req.slo_url.is_none());
        assert!(req.name_id_format.is_none());
        assert!(req.sp_entity_id.is_none());
        assert!(req.sign_requests.is_none());
        assert!(req.require_signed_assertions.is_none());
    }

    #[test]
    fn test_toggle_request_deserialization() {
        let json_str = r#"{"enabled": true}"#;
        let req: ToggleRequest = serde_json::from_str(json_str).unwrap();
        assert!(req.enabled);

        let json_str = r#"{"enabled": false}"#;
        let req: ToggleRequest = serde_json::from_str(json_str).unwrap();
        assert!(!req.enabled);
    }

    #[test]
    fn test_sso_provider_info_new_oidc() {
        let id = Uuid::nil();
        let info = SsoProviderInfo::new(id, "Keycloak".to_string(), "oidc");
        assert_eq!(info.provider_type, "oidc");
        assert_eq!(info.name, "Keycloak");
        assert_eq!(info.id, id);
        assert_eq!(
            info.login_url,
            "/api/v1/auth/sso/oidc/00000000-0000-0000-0000-000000000000/login"
        );
    }

    #[test]
    fn test_sso_provider_info_new_ldap() {
        let id = Uuid::nil();
        let info = SsoProviderInfo::new(id, "AD".to_string(), "ldap");
        assert_eq!(info.provider_type, "ldap");
        assert_eq!(
            info.login_url,
            "/api/v1/auth/sso/ldap/00000000-0000-0000-0000-000000000000/login"
        );
    }

    #[test]
    fn test_sso_provider_info_new_saml() {
        let id = Uuid::nil();
        let info = SsoProviderInfo::new(id, "Okta".to_string(), "saml");
        assert_eq!(info.provider_type, "saml");
        assert_eq!(
            info.login_url,
            "/api/v1/auth/sso/saml/00000000-0000-0000-0000-000000000000/login"
        );
    }

    #[test]
    fn test_sso_provider_info_serialization() {
        let info = SsoProviderInfo::new(Uuid::nil(), "My SSO".to_string(), "oidc");
        let json_str = serde_json::to_string(&info).unwrap();
        assert!(json_str.contains("\"provider_type\":\"oidc\""));
        assert!(json_str.contains("\"login_url\":\"/api/v1/auth/sso/oidc/"));
    }

    #[test]
    fn test_ldap_test_result_serialization() {
        let result = LdapTestResult {
            success: true,
            message: "Connected successfully".to_string(),
            response_time_ms: 42,
        };
        let json_str = serde_json::to_string(&result).unwrap();
        assert!(json_str.contains("\"success\":true"));
        assert!(json_str.contains("\"response_time_ms\":42"));
    }

    #[test]
    fn test_ldap_config_response_serialization() {
        let now = Utc::now();
        let resp = LdapConfigResponse {
            id: Uuid::nil(),
            name: "LDAP".to_string(),
            server_url: "ldap://host:389".to_string(),
            bind_dn: Some("cn=admin".to_string()),
            has_bind_password: true,
            user_base_dn: "ou=users".to_string(),
            user_filter: "(uid={0})".to_string(),
            group_base_dn: None,
            group_filter: None,
            email_attribute: "mail".to_string(),
            display_name_attribute: "cn".to_string(),
            username_attribute: "uid".to_string(),
            groups_attribute: "memberOf".to_string(),
            admin_group_dn: None,
            use_starttls: false,
            insecure_skip_verify: false,
            has_ca_certificate: false,
            is_enabled: true,
            priority: 0,
            created_at: now,
            updated_at: now,
        };
        let json_str = serde_json::to_string(&resp).unwrap();
        assert!(json_str.contains("\"has_bind_password\":true"));
        assert!(json_str.contains("\"use_starttls\":false"));
        assert!(json_str.contains("\"insecure_skip_verify\":false"));
        assert!(json_str.contains("\"has_ca_certificate\":false"));
    }

    #[test]
    fn test_saml_config_response_serialization() {
        let now = Utc::now();
        let resp = SamlConfigResponse {
            id: Uuid::nil(),
            name: "SAML".to_string(),
            slug: None,
            entity_id: "entity".to_string(),
            sso_url: "https://sso".to_string(),
            slo_url: None,
            has_certificate: true,
            name_id_format: "email".to_string(),
            attribute_mapping: json!({}),
            sp_entity_id: "sp".to_string(),
            sign_requests: false,
            require_signed_assertions: true,
            admin_group: None,
            is_enabled: true,
            use_absolute_acs_url: false,
            map_groups_to_groups: false,
            created_at: now,
            updated_at: now,
        };
        let json_str = serde_json::to_string(&resp).unwrap();
        assert!(json_str.contains("\"has_certificate\":true"));
        assert!(json_str.contains("\"sign_requests\":false"));
        assert!(json_str.contains("\"require_signed_assertions\":true"));
    }

    #[test]
    fn test_update_ldap_config_request_all_none() {
        let json_str = "{}";
        let req: UpdateLdapConfigRequest = serde_json::from_str(json_str).unwrap();
        assert!(req.name.is_none());
        assert!(req.server_url.is_none());
        assert!(req.bind_dn.is_none());
        assert!(req.bind_password.is_none());
        assert!(req.user_base_dn.is_none());
        assert!(req.user_filter.is_none());
        assert!(req.group_base_dn.is_none());
        assert!(req.group_filter.is_none());
        assert!(req.email_attribute.is_none());
        assert!(req.display_name_attribute.is_none());
        assert!(req.username_attribute.is_none());
        assert!(req.groups_attribute.is_none());
        assert!(req.admin_group_dn.is_none());
        assert!(req.use_starttls.is_none());
        assert!(req.is_enabled.is_none());
        assert!(req.priority.is_none());
    }

    #[test]
    fn test_update_saml_config_request_all_none() {
        let json_str = "{}";
        let req: UpdateSamlConfigRequest = serde_json::from_str(json_str).unwrap();
        assert!(req.name.is_none());
        assert!(req.entity_id.is_none());
        assert!(req.sso_url.is_none());
        assert!(req.slo_url.is_none());
        assert!(req.certificate.is_none());
        assert!(req.name_id_format.is_none());
        assert!(req.attribute_mapping.is_none());
        assert!(req.sp_entity_id.is_none());
        assert!(req.sign_requests.is_none());
        assert!(req.require_signed_assertions.is_none());
        assert!(req.admin_group.is_none());
        assert!(req.is_enabled.is_none());
    }

    #[test]
    fn test_ldap_config_row_debug_redacts_password() {
        let row = LdapConfigRow {
            id: uuid::Uuid::nil(),
            name: "test-ldap".to_string(),
            server_url: "ldap://example.com".to_string(),
            bind_dn: Some("cn=admin".to_string()),
            bind_password_encrypted: Some("super-secret-encrypted".to_string()),
            user_base_dn: "dc=example,dc=com".to_string(),
            user_filter: "(uid={0})".to_string(),
            group_base_dn: None,
            group_filter: None,
            email_attribute: "mail".to_string(),
            display_name_attribute: "cn".to_string(),
            username_attribute: "uid".to_string(),
            groups_attribute: "memberOf".to_string(),
            admin_group_dn: None,
            use_starttls: false,
            insecure_skip_verify: false,
            ca_certificate: None,
            is_enabled: true,
            priority: 0,
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
        };
        let debug = format!("{:?}", row);
        assert!(debug.contains("test-ldap"));
        assert!(!debug.contains("super-secret-encrypted"));
        assert!(debug.contains("[REDACTED]"));
    }

    #[test]
    fn test_saml_config_row_debug_redacts_certificate() {
        let row = SamlConfigRow {
            id: uuid::Uuid::nil(),
            name: "test-saml".to_string(),
            slug: None,
            entity_id: "https://idp.example.com".to_string(),
            sso_url: "https://idp.example.com/sso".to_string(),
            slo_url: None,
            certificate: "-----BEGIN CERTIFICATE-----\nMIIBxTCCAW...".to_string(),
            name_id_format: "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress".to_string(),
            attribute_mapping: serde_json::json!({}),
            sp_entity_id: "https://sp.example.com".to_string(),
            sign_requests: false,
            require_signed_assertions: true,
            admin_group: None,
            is_enabled: true,
            use_absolute_acs_url: false,
            map_groups_to_groups: false,
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
        };
        let debug = format!("{:?}", row);
        assert!(debug.contains("test-saml"));
        assert!(!debug.contains("BEGIN CERTIFICATE"));
        assert!(debug.contains("[REDACTED]"));
    }

    // -----------------------------------------------------------------------
    // PKCE S256 (issue #1091)
    // -----------------------------------------------------------------------

    #[test]
    fn test_pkce_verifier_length_and_charset() {
        let v = generate_pkce_verifier();
        // 48 bytes base64url-no-pad => 64 characters
        assert_eq!(v.len(), 64);
        assert!(v
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'));
    }

    #[test]
    fn test_pkce_verifier_is_random() {
        let a = generate_pkce_verifier();
        let b = generate_pkce_verifier();
        assert_ne!(a, b, "two verifiers should not collide");
    }

    #[test]
    fn test_pkce_challenge_s256_known_vector() {
        // RFC 7636 Appendix B test vector.
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = pkce_challenge_s256(verifier);
        assert_eq!(challenge, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
    }

    #[test]
    fn test_pkce_challenge_s256_deterministic() {
        let verifier = generate_pkce_verifier();
        let c1 = pkce_challenge_s256(&verifier);
        let c2 = pkce_challenge_s256(&verifier);
        assert_eq!(c1, c2);
    }

    // -----------------------------------------------------------------------
    // attribute_mapping merge semantics (issue #1191)
    // -----------------------------------------------------------------------

    #[test]
    fn test_merge_preserves_keys_not_in_patch() {
        let base = serde_json::json!({
            "redirect_uri": "https://ak.example.com/cb",
            "username_claim": "preferred_username"
        });
        let patch = serde_json::json!({
            "username_claim": "email"
        });
        let out = merge_attribute_mapping(&base, &patch);
        // redirect_uri must survive.
        assert_eq!(out["redirect_uri"], "https://ak.example.com/cb");
        assert_eq!(out["username_claim"], "email");
    }

    #[test]
    fn test_merge_null_value_removes_key() {
        let base = serde_json::json!({
            "redirect_uri": "https://ak.example.com/cb",
            "admin_group": "platform-admins"
        });
        let patch = serde_json::json!({ "admin_group": null });
        let out = merge_attribute_mapping(&base, &patch);
        assert_eq!(out["redirect_uri"], "https://ak.example.com/cb");
        assert!(out.get("admin_group").is_none());
    }

    #[test]
    fn test_merge_adds_new_keys() {
        let base = serde_json::json!({"a": 1});
        let patch = serde_json::json!({"b": 2});
        let out = merge_attribute_mapping(&base, &patch);
        assert_eq!(out["a"], 1);
        assert_eq!(out["b"], 2);
    }

    #[test]
    fn test_merge_empty_patch_is_noop() {
        let base = serde_json::json!({"a": 1, "b": 2});
        let patch = serde_json::json!({});
        let out = merge_attribute_mapping(&base, &patch);
        assert_eq!(out, base);
    }

    #[test]
    fn test_merge_non_object_patch_replaces() {
        let base = serde_json::json!({"a": 1});
        let patch = serde_json::json!("scalar");
        let out = merge_attribute_mapping(&base, &patch);
        assert_eq!(out, serde_json::json!("scalar"));
    }

    // -----------------------------------------------------------------------
    // Env-managed provider reconciliation (issue #1656)
    // -----------------------------------------------------------------------

    #[test]
    fn test_plan_reconcile_create_when_absent() {
        let existing: Vec<(Uuid, String)> = vec![];
        assert_eq!(
            plan_provider_reconcile("default", &existing),
            ReconcileAction::Create
        );
    }

    #[test]
    fn test_plan_reconcile_update_when_name_matches() {
        let id = Uuid::new_v4();
        let existing = vec![(id, "default".to_string())];
        assert_eq!(
            plan_provider_reconcile("default", &existing),
            ReconcileAction::Update(id)
        );
    }

    #[test]
    fn test_plan_reconcile_skip_when_only_other_named_providers() {
        // A provider exists (e.g. created via the admin UI) but none is named
        // `default`: bootstrap must skip rather than create a duplicate (#1887).
        let other = Uuid::new_v4();
        let existing = vec![(other, "Corporate SSO".to_string())];
        assert_eq!(
            plan_provider_reconcile("default", &existing),
            ReconcileAction::Skip("Corporate SSO".to_string())
        );
    }

    #[test]
    fn test_plan_reconcile_update_when_name_matches_among_others() {
        // The env-managed provider is still reconciled even when other
        // providers coexist.
        let other = Uuid::new_v4();
        let target = Uuid::new_v4();
        let existing = vec![
            (other, "Corporate SSO".to_string()),
            (target, "default".to_string()),
        ];
        assert_eq!(
            plan_provider_reconcile("default", &existing),
            ReconcileAction::Update(target)
        );
    }

    #[test]
    fn test_oidc_create_to_update_carries_secret_and_replaces_mapping() {
        let c = CreateOidcConfigRequest {
            name: "default".into(),
            issuer_url: "https://idp".into(),
            client_id: "c".into(),
            client_secret: "s".into(),
            scopes: None,
            attribute_mapping: None,
            is_enabled: None,
            auto_create_users: None,
            pkce_enabled: None,
            map_groups_to_groups: None,
            admin_group: Some("ArtifactKeeperAdmins".into()),
            allow_legacy_rsa_keys: None,
        };
        let u: UpdateOidcConfigRequest = c.into();
        assert_eq!(u.issuer_url, Some("https://idp".to_string()));
        assert_eq!(u.client_id, Some("c".to_string()));
        assert_eq!(u.client_secret, Some("s".to_string()));
        assert_eq!(u.attribute_mapping_replace, Some(true));
        assert_eq!(u.admin_group, Some("ArtifactKeeperAdmins".to_string()));
    }

    /// #3420: the env bootstrap's `Create -> Update` conversion must not
    /// invent an admin group. An absent `OIDC_ADMIN_GROUP` arrives here as
    /// `None`, and `None` alongside `attribute_mapping_replace: Some(true)`
    /// is what makes the reconcile clear a persisted group instead of
    /// carrying the last known value forward forever.
    #[test]
    fn test_oidc_create_to_update_absent_admin_group_stays_none() {
        let c = CreateOidcConfigRequest {
            name: "default".into(),
            issuer_url: "https://idp".into(),
            client_id: "c".into(),
            client_secret: "s".into(),
            scopes: None,
            attribute_mapping: Some(serde_json::json!({"groups_claim": "roles"})),
            is_enabled: None,
            auto_create_users: None,
            pkce_enabled: None,
            map_groups_to_groups: None,
            admin_group: None,
            allow_legacy_rsa_keys: None,
        };
        let u: UpdateOidcConfigRequest = c.into();
        assert_eq!(u.admin_group, None);
        assert_eq!(u.attribute_mapping_replace, Some(true));
        assert!(!u.attribute_mapping.unwrap()["groups_claim"].is_null());
    }

    #[test]
    fn test_ldap_create_to_update_maps_required_fields() {
        let c = CreateLdapConfigRequest {
            name: "default".into(),
            server_url: "ldap://host:389".into(),
            bind_dn: Some("cn=admin".into()),
            bind_password: Some("pw".into()),
            user_base_dn: "ou=users".into(),
            user_filter: None,
            group_base_dn: None,
            group_filter: None,
            email_attribute: None,
            display_name_attribute: None,
            username_attribute: None,
            groups_attribute: None,
            admin_group_dn: None,
            use_starttls: Some(true),
            insecure_skip_verify: Some(true),
            ca_certificate: Some("-----BEGIN CERTIFICATE-----".to_string()),
            is_enabled: Some(true),
            priority: Some(0),
        };
        let u: UpdateLdapConfigRequest = c.into();
        assert_eq!(u.name, Some("default".to_string()));
        assert_eq!(u.server_url, Some("ldap://host:389".to_string()));
        assert_eq!(u.user_base_dn, Some("ou=users".to_string()));
        assert_eq!(u.bind_dn, Some("cn=admin".to_string()));
        assert_eq!(u.use_starttls, Some(true));
        assert_eq!(u.insecure_skip_verify, Some(true));
        assert_eq!(
            u.ca_certificate.as_deref(),
            Some("-----BEGIN CERTIFICATE-----")
        );
    }

    // =======================================================================
    // DB-backed tests for OIDC config CRUD + SSO session lifecycle.
    //
    // These opt into a real Postgres via test_db_helpers::try_pool(): when
    // DATABASE_URL is unset they no-op so `cargo test --lib` stays usable
    // without a database. The coverage CI job provisions Postgres and runs
    // migrations, so these tests execute there and instrument the SQL paths
    // touched by the OIDC enhancements bundle (PKCE columns, map_groups_to_
    // groups column, attribute_mapping merge wiring, PKCE-stashing SSO
    // session, etc.).
    // =======================================================================

    // -----------------------------------------------------------------------
    // SAML slug validation (migration 218, #2583)
    // -----------------------------------------------------------------------

    #[test]
    fn test_validate_saml_slug_accepts_url_safe_forms() {
        for slug in ["okta", "okta-prod", "okta_prod", "idp2", "0", "a"] {
            assert!(
                validate_saml_slug(slug).is_ok(),
                "{slug} must be accepted as a slug"
            );
        }
        assert!(validate_saml_slug(&"a".repeat(SAML_SLUG_MAX_LEN)).is_ok());
    }

    /// Every rejected form here is one the database CHECK would reject too;
    /// validating in Rust is what turns a driver 500 into a 400 that names the
    /// rule. Uppercase matters most: the route lookup is an exact match, so an
    /// accepted `Okta` would be a slug whose own login URL never resolves.
    #[test]
    fn test_validate_saml_slug_rejects_non_canonical_and_unsafe_forms() {
        for slug in [
            "",
            "Okta",      // uppercase has no single spelling under exact match
            "okta prod", // space
            "okta/prod", // path separator
            "okta.prod", // not in the CHECK character class
            "-okta",     // must start alphanumeric
            "_okta",
            "okta%2f",
            "ökta",
        ] {
            assert!(
                validate_saml_slug(slug).is_err(),
                "{slug:?} must be rejected as a slug"
            );
        }
        assert!(validate_saml_slug(&"a".repeat(SAML_SLUG_MAX_LEN + 1)).is_err());
    }

    /// A slug that parses as a UUID would be permanently shadowed: the route
    /// resolver tries `Uuid::parse_str` first so existing URLs keep resolving
    /// unchanged, and would look the segment up as an id and 404.
    #[test]
    fn test_validate_saml_slug_rejects_a_uuid_shaped_slug() {
        let err = validate_saml_slug("550e8400-e29b-41d4-a716-446655440000")
            .expect_err("a UUID-shaped slug must be refused");
        assert!(
            matches!(err, AppError::Validation(_)),
            "a UUID-shaped slug is a 400, got {err:?}"
        );
    }

    /// Only a duplicate `name` / `slug` becomes a 409; every other database
    /// failure keeps the generic mapping so an unrelated error is never
    /// mislabelled as a collision. (The 409 halves are pinned against a real
    /// Postgres in `mod db` below, where the constraint names are real.)
    #[test]
    fn test_map_saml_write_error_passes_through_non_unique_errors() {
        let err = map_saml_write_error(sqlx::Error::RowNotFound, "okta", None, "create");
        assert!(
            matches!(err, AppError::Internal(_)),
            "a non-unique-violation must keep the generic mapping, got {err:?}"
        );
    }

    mod db {
        use super::*;
        use crate::api::handlers::test_db_helpers as db_helpers;

        /// Build a CreateOidcConfigRequest with a unique name so parallel
        /// tests do not collide on `oidc_configs.name`'s UNIQUE constraint.
        ///
        /// The per-call random component matters beyond parallelism: a test
        /// that fails before its `cleanup_oidc` leaves the row behind, and a
        /// fixed name then makes *every subsequent run* fail on the unique
        /// violation instead of on the original assertion. `suffix` stays as a
        /// human-readable tag for whoever is reading the table.
        fn make_create_req(suffix: &str) -> CreateOidcConfigRequest {
            let suffix = format!("{suffix}-{}", Uuid::new_v4());
            CreateOidcConfigRequest {
                name: format!("acs-test-{suffix}"),
                issuer_url: "https://issuer.test.local".to_string(),
                client_id: format!("client-{suffix}"),
                client_secret: format!("secret-{suffix}"),
                scopes: Some(vec!["openid".to_string(), "email".to_string()]),
                attribute_mapping: Some(json!({"username_claim": "preferred_username"})),
                is_enabled: Some(true),
                auto_create_users: Some(true),
                pkce_enabled: None,
                map_groups_to_groups: None,
                admin_group: None,
                allow_legacy_rsa_keys: None,
            }
        }

        /// Skip the test cleanly if no encryption key env var is configured.
        /// We deliberately do NOT set env vars from a test because doing so
        /// leaks into other tests in the same process (e.g. the
        /// `test_encryption_key_panics_when_unset` invariant). The coverage
        /// CI job sets JWT_SECRET, so these tests run there.
        fn encryption_key_available() -> bool {
            crate::config::secret_env_present("SSO_ENCRYPTION_KEY")
                || crate::config::secret_env_present("JWT_SECRET")
        }

        async fn cleanup_oidc(pool: &PgPool, id: Uuid) {
            let _ = sqlx::query("DELETE FROM oidc_configs WHERE id = $1")
                .bind(id)
                .execute(pool)
                .await;
        }

        #[tokio::test]
        async fn test_create_oidc_applies_pkce_defaults() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            if !encryption_key_available() {
                return;
            }
            let req = make_create_req("pkce-default");
            let resp = AuthConfigService::create_oidc(&pool, req)
                .await
                .expect("create_oidc");
            // pkce_enabled defaults to true; map_groups_to_groups to false.
            assert!(resp.pkce_enabled);
            assert!(!resp.map_groups_to_groups);
            assert!(resp.has_secret);
            assert!(resp.is_enabled);
            assert!(resp.auto_create_users);
            cleanup_oidc(&pool, resp.id).await;
        }

        #[tokio::test]
        async fn test_create_oidc_honors_explicit_pkce_false() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            if !encryption_key_available() {
                return;
            }
            let mut req = make_create_req("pkce-off");
            req.pkce_enabled = Some(false);
            req.map_groups_to_groups = Some(true);
            let resp = AuthConfigService::create_oidc(&pool, req)
                .await
                .expect("create_oidc");
            assert!(!resp.pkce_enabled);
            assert!(resp.map_groups_to_groups);
            cleanup_oidc(&pool, resp.id).await;
        }

        #[tokio::test]
        async fn test_get_oidc_round_trips_new_columns() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            if !encryption_key_available() {
                return;
            }
            let mut req = make_create_req("get-roundtrip");
            req.pkce_enabled = Some(true);
            req.map_groups_to_groups = Some(true);
            let created = AuthConfigService::create_oidc(&pool, req)
                .await
                .expect("create_oidc");
            let fetched = AuthConfigService::get_oidc(&pool, created.id)
                .await
                .expect("get_oidc");
            assert_eq!(fetched.id, created.id);
            assert!(fetched.pkce_enabled);
            assert!(fetched.map_groups_to_groups);
            assert_eq!(fetched.scopes, vec!["openid", "email"]);
            cleanup_oidc(&pool, created.id).await;
        }

        #[tokio::test]
        async fn test_get_oidc_decrypted_decodes_secret() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            if !encryption_key_available() {
                return;
            }
            let req = make_create_req("decrypt");
            let secret = req.client_secret.clone();
            let created = AuthConfigService::create_oidc(&pool, req)
                .await
                .expect("create_oidc");
            let (row, plaintext) = AuthConfigService::get_oidc_decrypted(&pool, created.id)
                .await
                .expect("get_oidc_decrypted");
            assert_eq!(plaintext, secret);
            assert!(row.pkce_enabled); // default true
            assert!(!row.map_groups_to_groups); // default false
            cleanup_oidc(&pool, created.id).await;
        }

        #[tokio::test]
        async fn test_list_oidc_includes_new_columns() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            if !encryption_key_available() {
                return;
            }
            let req = make_create_req("list");
            let created = AuthConfigService::create_oidc(&pool, req)
                .await
                .expect("create_oidc");
            let configs = AuthConfigService::list_oidc(&pool)
                .await
                .expect("list_oidc");
            let found = configs.iter().find(|c| c.id == created.id).expect("found");
            assert!(found.pkce_enabled);
            assert!(!found.map_groups_to_groups);
            cleanup_oidc(&pool, created.id).await;
        }

        #[tokio::test]
        async fn test_update_oidc_merges_attribute_mapping_by_default() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            if !encryption_key_available() {
                return;
            }
            // Seed with two attribute keys.
            let mut req = make_create_req("merge");
            req.attribute_mapping = Some(json!({
                "username_claim": "preferred_username",
                "redirect_uri": "https://ak.example.com/cb",
            }));
            let created = AuthConfigService::create_oidc(&pool, req)
                .await
                .expect("create_oidc");

            // Patch only username_claim. The other key must survive.
            let update = UpdateOidcConfigRequest {
                name: None,
                issuer_url: None,
                client_id: None,
                client_secret: None,
                scopes: None,
                attribute_mapping: Some(json!({"username_claim": "email"})),
                attribute_mapping_replace: None,
                is_enabled: None,
                auto_create_users: None,
                pkce_enabled: None,
                map_groups_to_groups: None,
                admin_group: None,
                allow_legacy_rsa_keys: None,
            };
            let updated = AuthConfigService::update_oidc(&pool, created.id, update)
                .await
                .expect("update_oidc");
            assert_eq!(updated.attribute_mapping["username_claim"], "email");
            // redirect_uri must be preserved by the merge.
            assert_eq!(
                updated.attribute_mapping["redirect_uri"],
                "https://ak.example.com/cb"
            );
            cleanup_oidc(&pool, created.id).await;
        }

        #[tokio::test]
        async fn test_update_oidc_replace_drops_unlisted_keys() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            if !encryption_key_available() {
                return;
            }
            let mut req = make_create_req("replace");
            req.attribute_mapping = Some(json!({
                "username_claim": "preferred_username",
                "redirect_uri": "https://ak.example.com/cb",
            }));
            let created = AuthConfigService::create_oidc(&pool, req)
                .await
                .expect("create_oidc");

            // Opt into legacy wholesale-replace behavior.
            let update = UpdateOidcConfigRequest {
                name: None,
                issuer_url: None,
                client_id: None,
                client_secret: None,
                scopes: None,
                attribute_mapping: Some(json!({"username_claim": "email"})),
                attribute_mapping_replace: Some(true),
                is_enabled: None,
                auto_create_users: None,
                pkce_enabled: None,
                map_groups_to_groups: None,
                admin_group: None,
                allow_legacy_rsa_keys: None,
            };
            let updated = AuthConfigService::update_oidc(&pool, created.id, update)
                .await
                .expect("update_oidc");
            assert_eq!(updated.attribute_mapping["username_claim"], "email");
            // redirect_uri must be GONE because we asked for replace semantics.
            assert!(updated.attribute_mapping.get("redirect_uri").is_none());
            cleanup_oidc(&pool, created.id).await;
        }

        #[tokio::test]
        async fn test_create_oidc_persists_admin_group_in_mapping() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            if !encryption_key_available() {
                return;
            }
            let mut req = make_create_req("admin-group-create");
            req.admin_group = Some("ArtifactKeeperAdmins".to_string());
            let resp = AuthConfigService::create_oidc(&pool, req)
                .await
                .expect("create_oidc");
            assert_eq!(
                resp.attribute_mapping["admin_group"],
                "ArtifactKeeperAdmins"
            );
            cleanup_oidc(&pool, resp.id).await;
        }

        #[tokio::test]
        async fn test_update_oidc_admin_group_wins_over_replaced_mapping() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            if !encryption_key_available() {
                return;
            }
            let mut req = make_create_req("admin-group-update");
            req.admin_group = Some("artifact-keeper-admins".to_string());
            let created = AuthConfigService::create_oidc(&pool, req)
                .await
                .expect("create_oidc");
            assert_eq!(
                created.attribute_mapping["admin_group"],
                "artifact-keeper-admins"
            );

            // The env reconcile shape (#3420): admin_group must land in the
            // wholesale-replaced mapping.
            let update = UpdateOidcConfigRequest {
                name: None,
                issuer_url: None,
                client_id: None,
                client_secret: None,
                scopes: None,
                attribute_mapping: Some(json!({})),
                attribute_mapping_replace: Some(true),
                is_enabled: None,
                auto_create_users: None,
                pkce_enabled: None,
                map_groups_to_groups: None,
                admin_group: Some("ArtifactKeeperAdmins".to_string()),
                allow_legacy_rsa_keys: None,
            };
            let updated = AuthConfigService::update_oidc(&pool, created.id, update)
                .await
                .expect("update_oidc");
            assert_eq!(
                updated.attribute_mapping["admin_group"],
                "ArtifactKeeperAdmins"
            );
            cleanup_oidc(&pool, created.id).await;
        }

        /// #3420 revocation semantic: `OIDC_ADMIN_GROUP` is env-definitive.
        /// The per-boot reconcile sends exactly this shape when the variable
        /// is unset — a wholesale mapping replace carrying no `admin_group`
        /// and `admin_group: None` — and it must CLEAR the persisted group,
        /// because unsetting the variable and redeploying is how an operator
        /// revokes group-based admin. A carry-over here would leave the last
        /// known group elevating members forever.
        #[tokio::test]
        async fn test_update_oidc_env_reconcile_shape_clears_admin_group() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            if !encryption_key_available() {
                return;
            }
            let mut req = make_create_req("admin-group-clear");
            req.admin_group = Some("artifact-keeper-admins".to_string());
            let created = AuthConfigService::create_oidc(&pool, req)
                .await
                .expect("create_oidc");
            assert_eq!(
                created.attribute_mapping["admin_group"],
                "artifact-keeper-admins"
            );

            let update = UpdateOidcConfigRequest {
                name: None,
                issuer_url: None,
                client_id: None,
                client_secret: None,
                scopes: None,
                attribute_mapping: Some(json!({})),
                attribute_mapping_replace: Some(true),
                is_enabled: None,
                auto_create_users: None,
                pkce_enabled: None,
                map_groups_to_groups: None,
                admin_group: None,
                allow_legacy_rsa_keys: None,
            };
            let updated = AuthConfigService::update_oidc(&pool, created.id, update)
                .await
                .expect("update_oidc");
            assert_eq!(
                updated.attribute_mapping.get("admin_group"),
                None,
                "an env reconcile with OIDC_ADMIN_GROUP unset must clear the persisted \
                 admin group, not carry it over"
            );

            // And the row on disk agrees, not just the response DTO.
            let reread = AuthConfigService::get_oidc(&pool, created.id)
                .await
                .expect("get_oidc");
            assert_eq!(reread.attribute_mapping.get("admin_group"), None);

            cleanup_oidc(&pool, created.id).await;
        }

        #[tokio::test]
        async fn test_update_oidc_flips_pkce_and_group_mapping() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            if !encryption_key_available() {
                return;
            }
            let req = make_create_req("flip");
            let created = AuthConfigService::create_oidc(&pool, req)
                .await
                .expect("create_oidc");
            assert!(created.pkce_enabled);
            assert!(!created.map_groups_to_groups);

            let update = UpdateOidcConfigRequest {
                name: None,
                issuer_url: None,
                client_id: None,
                client_secret: None,
                scopes: None,
                attribute_mapping: None,
                attribute_mapping_replace: None,
                is_enabled: None,
                auto_create_users: None,
                pkce_enabled: Some(false),
                map_groups_to_groups: Some(true),
                admin_group: None,
                allow_legacy_rsa_keys: None,
            };
            let updated = AuthConfigService::update_oidc(&pool, created.id, update)
                .await
                .expect("update_oidc");
            assert!(!updated.pkce_enabled);
            assert!(updated.map_groups_to_groups);
            cleanup_oidc(&pool, created.id).await;
        }

        #[tokio::test]
        async fn test_update_oidc_preserves_secret_when_not_provided() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            if !encryption_key_available() {
                return;
            }
            let req = make_create_req("preserve-secret");
            let original_secret = req.client_secret.clone();
            let created = AuthConfigService::create_oidc(&pool, req)
                .await
                .expect("create_oidc");
            let update = UpdateOidcConfigRequest {
                name: Some("renamed".to_string()),
                issuer_url: None,
                client_id: None,
                client_secret: None,
                scopes: None,
                attribute_mapping: None,
                attribute_mapping_replace: None,
                is_enabled: None,
                auto_create_users: None,
                pkce_enabled: None,
                map_groups_to_groups: None,
                admin_group: None,
                allow_legacy_rsa_keys: None,
            };
            let updated = AuthConfigService::update_oidc(&pool, created.id, update)
                .await
                .expect("update_oidc");
            assert_eq!(updated.name, "renamed");
            assert!(updated.has_secret);
            // Verify decryption still yields the original.
            let (_row, plaintext) = AuthConfigService::get_oidc_decrypted(&pool, created.id)
                .await
                .expect("get_oidc_decrypted");
            assert_eq!(plaintext, original_secret);
            cleanup_oidc(&pool, created.id).await;
        }

        #[tokio::test]
        async fn test_toggle_oidc_returns_new_column_state() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            if !encryption_key_available() {
                return;
            }
            let req = make_create_req("toggle");
            let created = AuthConfigService::create_oidc(&pool, req)
                .await
                .expect("create_oidc");
            let toggled =
                AuthConfigService::toggle_oidc(&pool, created.id, ToggleRequest { enabled: false })
                    .await
                    .expect("toggle_oidc");
            assert!(!toggled.is_enabled);
            // New columns survive the toggle.
            assert!(toggled.pkce_enabled);
            assert!(!toggled.map_groups_to_groups);
            cleanup_oidc(&pool, created.id).await;
        }

        // -------------------------------------------------------------------
        // Env-seeded provider lifecycle (#2819): a provider bootstrapped from
        // OIDC_* env vars must be auto-disabled once the env vars are gone,
        // while admin-owned providers are never touched.
        // -------------------------------------------------------------------

        async fn env_seeded_of(pool: &PgPool, id: Uuid) -> bool {
            sqlx::query_scalar("SELECT env_seeded FROM oidc_configs WHERE id = $1")
                .bind(id)
                .fetch_one(pool)
                .await
                .expect("read env_seeded")
        }

        async fn is_enabled_of(pool: &PgPool, id: Uuid) -> bool {
            sqlx::query_scalar("SELECT is_enabled FROM oidc_configs WHERE id = $1")
                .bind(id)
                .fetch_one(pool)
                .await
                .expect("read is_enabled")
        }

        #[tokio::test]
        async fn test_disable_env_seeded_oidc_disables_only_marked_rows() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            if !encryption_key_available() {
                return;
            }
            // disable_env_seeded_oidc is a whole-table sweep; serialize
            // against other suites that seed env-marked providers.
            let _guard = db_helpers::sso_provider_serial_lock().await;

            let seeded = AuthConfigService::create_oidc(&pool, make_create_req("env-seeded"))
                .await
                .expect("create env-seeded provider");
            AuthConfigService::mark_oidc_env_seeded(&pool, seeded.id)
                .await
                .expect("mark env_seeded");
            let admin_owned = AuthConfigService::create_oidc(&pool, make_create_req("admin-owned"))
                .await
                .expect("create admin-owned provider");

            let disabled_names = AuthConfigService::disable_env_seeded_oidc(&pool)
                .await
                .expect("disable_env_seeded_oidc");

            assert!(
                disabled_names.contains(&seeded.name),
                "env-seeded provider must be reported as disabled, got {disabled_names:?}"
            );
            assert!(
                !disabled_names.contains(&admin_owned.name),
                "admin-owned provider must not be touched, got {disabled_names:?}"
            );
            assert!(
                !is_enabled_of(&pool, seeded.id).await,
                "env-seeded provider must be disabled once the env vars are gone"
            );
            assert!(
                is_enabled_of(&pool, admin_owned.id).await,
                "admin-owned provider must stay enabled"
            );

            // A second sweep is a no-op: the row is already disabled.
            let second = AuthConfigService::disable_env_seeded_oidc(&pool)
                .await
                .expect("second sweep");
            assert!(
                !second.contains(&seeded.name),
                "already-disabled provider must not be re-reported"
            );

            cleanup_oidc(&pool, seeded.id).await;
            cleanup_oidc(&pool, admin_owned.id).await;
        }

        #[tokio::test]
        async fn test_update_oidc_takes_ownership_from_env() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            if !encryption_key_available() {
                return;
            }
            let created = AuthConfigService::create_oidc(&pool, make_create_req("env-owned-upd"))
                .await
                .expect("create_oidc");
            AuthConfigService::mark_oidc_env_seeded(&pool, created.id)
                .await
                .expect("mark env_seeded");
            assert!(env_seeded_of(&pool, created.id).await);

            // An admin-API update clears the marker: the row is now
            // admin-owned and must survive env-var removal.
            let update = UpdateOidcConfigRequest {
                issuer_url: Some("https://issuer2.test.local".to_string()),
                name: None,
                client_id: None,
                client_secret: None,
                scopes: None,
                attribute_mapping: None,
                attribute_mapping_replace: None,
                is_enabled: None,
                auto_create_users: None,
                pkce_enabled: None,
                map_groups_to_groups: None,
                admin_group: None,
                allow_legacy_rsa_keys: None,
            };
            AuthConfigService::update_oidc(&pool, created.id, update)
                .await
                .expect("update_oidc");
            assert!(
                !env_seeded_of(&pool, created.id).await,
                "an admin update must clear env_seeded"
            );
            cleanup_oidc(&pool, created.id).await;
        }

        #[tokio::test]
        async fn test_toggle_oidc_takes_ownership_from_env() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            if !encryption_key_available() {
                return;
            }
            let created = AuthConfigService::create_oidc(&pool, make_create_req("env-owned-tgl"))
                .await
                .expect("create_oidc");
            AuthConfigService::mark_oidc_env_seeded(&pool, created.id)
                .await
                .expect("mark env_seeded");

            // An explicit admin toggle (e.g. re-enabling after the sweep
            // disabled it) takes ownership so later boots leave it alone.
            AuthConfigService::toggle_oidc(&pool, created.id, ToggleRequest { enabled: true })
                .await
                .expect("toggle_oidc");
            assert!(
                !env_seeded_of(&pool, created.id).await,
                "an admin toggle must clear env_seeded"
            );
            cleanup_oidc(&pool, created.id).await;
        }

        // -------------------------------------------------------------------
        // SSO session: PKCE verifier round-trip (issue #1091).
        // -------------------------------------------------------------------

        #[tokio::test]
        async fn test_create_sso_session_with_pkce_persists_verifier() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let verifier = generate_pkce_verifier();
            let session = AuthConfigService::create_sso_session_with_pkce(
                &pool,
                "oidc",
                Uuid::new_v4(),
                Some(verifier.clone()),
            )
            .await
            .expect("create_sso_session_with_pkce");
            assert_eq!(
                session.pkce_code_verifier.as_deref(),
                Some(verifier.as_str())
            );

            // validate_sso_session deletes + returns; verifier must round-trip.
            let validated = AuthConfigService::validate_sso_session(&pool, &session.state)
                .await
                .expect("validate_sso_session");
            assert_eq!(validated.id, session.id);
            assert_eq!(
                validated.pkce_code_verifier.as_deref(),
                Some(verifier.as_str())
            );
        }

        #[tokio::test]
        async fn test_create_sso_session_legacy_path_has_no_verifier() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            // Legacy create_sso_session forwards None as the verifier.
            let session = AuthConfigService::create_sso_session(&pool, "oidc", Uuid::new_v4())
                .await
                .expect("create_sso_session");
            assert!(session.pkce_code_verifier.is_none());

            let validated = AuthConfigService::validate_sso_session(&pool, &session.state)
                .await
                .expect("validate_sso_session");
            assert!(validated.pkce_code_verifier.is_none());
        }

        /// Regression for cross-provider state replay: validate_sso_session
        /// must return the session that owns the state, so the handler can
        /// reject mismatched URL-path provider ids. We assert here that the
        /// returned provider_id is exactly the one we minted the session
        /// with, never one we picked at the call site.
        #[tokio::test]
        async fn test_validate_sso_session_returns_minted_provider_id() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let provider_a = Uuid::new_v4();
            let session = AuthConfigService::create_sso_session(&pool, "oidc", provider_a)
                .await
                .expect("create_sso_session");
            let validated = AuthConfigService::validate_sso_session(&pool, &session.state)
                .await
                .expect("validate_sso_session");
            assert_eq!(
                validated.provider_id, provider_a,
                "session must report the provider_id it was minted with so callback handlers can compare it against the URL path"
            );
        }

        // -------------------------------------------------------------------
        // SAML use_absolute_acs_url column (migration 139). These pin every
        // SQL path that touches the new column — defaults on create, explicit
        // create, get / get_decrypted SELECT, update preserve-existing,
        // update explicit flip, list, toggle.
        // -------------------------------------------------------------------

        /// Build a CreateSamlConfigRequest with a unique name suffix so
        /// parallel DB tests do not collide on the UNIQUE constraint. The
        /// helper is intentionally minimal (no certificate cryptography);
        /// the SQL paths only care that the columns round-trip.
        fn make_saml_create_req(suffix: &str) -> CreateSamlConfigRequest {
            CreateSamlConfigRequest {
                name: format!("saml-acs-test-{suffix}"),
                slug: None,
                entity_id: format!("https://idp.example.com/{suffix}"),
                sso_url: "https://idp.example.com/sso".to_string(),
                slo_url: None,
                certificate: format!(
                    "-----BEGIN CERTIFICATE-----\nfake-{suffix}\n-----END CERTIFICATE-----"
                ),
                name_id_format: None,
                attribute_mapping: None,
                sp_entity_id: None,
                sign_requests: None,
                require_signed_assertions: None,
                admin_group: None,
                is_enabled: Some(true),
                use_absolute_acs_url: None,
                map_groups_to_groups: None,
            }
        }

        /// A CreateSamlConfigRequest for a slug test. Disabled, because these
        /// only exercise the write path and `list_enabled_providers` is a
        /// whole-database question other DB tests assert on
        /// (`tdh::sso_provider_serial_lock`); a disabled row is invisible to
        /// it, so no serialization is needed here.
        fn make_saml_slug_req(suffix: &str) -> CreateSamlConfigRequest {
            let mut req = make_saml_create_req(suffix);
            req.is_enabled = Some(false);
            req
        }

        /// An UpdateSamlConfigRequest that changes nothing. Every field is
        /// `None`, so the caller sets only what its assertion is about.
        fn make_saml_update_req() -> UpdateSamlConfigRequest {
            UpdateSamlConfigRequest {
                name: None,
                slug: None,
                entity_id: None,
                sso_url: None,
                slo_url: None,
                certificate: None,
                name_id_format: None,
                attribute_mapping: None,
                sp_entity_id: None,
                sign_requests: None,
                require_signed_assertions: None,
                admin_group: None,
                is_enabled: None,
                use_absolute_acs_url: None,
                map_groups_to_groups: None,
            }
        }

        async fn cleanup_saml(pool: &PgPool, id: Uuid) {
            let _ = sqlx::query("DELETE FROM saml_configs WHERE id = $1")
                .bind(id)
                .execute(pool)
                .await;
        }

        #[tokio::test]
        async fn test_create_saml_defaults_use_absolute_acs_url_to_false() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let req = make_saml_create_req("default");
            let resp = AuthConfigService::create_saml(&pool, req)
                .await
                .expect("create_saml");
            assert!(
                !resp.use_absolute_acs_url,
                "omitted use_absolute_acs_url must default to false (migration 139 invariant)"
            );
            cleanup_saml(&pool, resp.id).await;
        }

        #[tokio::test]
        async fn test_create_saml_honors_explicit_use_absolute_acs_url_true() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let mut req = make_saml_create_req("explicit-true");
            req.use_absolute_acs_url = Some(true);
            let resp = AuthConfigService::create_saml(&pool, req)
                .await
                .expect("create_saml");
            assert!(resp.use_absolute_acs_url);
            cleanup_saml(&pool, resp.id).await;
        }

        #[tokio::test]
        async fn test_get_saml_round_trips_use_absolute_acs_url() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let mut req = make_saml_create_req("get-roundtrip");
            req.use_absolute_acs_url = Some(true);
            let created = AuthConfigService::create_saml(&pool, req)
                .await
                .expect("create_saml");
            let fetched = AuthConfigService::get_saml(&pool, created.id)
                .await
                .expect("get_saml");
            assert_eq!(fetched.id, created.id);
            assert!(fetched.use_absolute_acs_url);
            cleanup_saml(&pool, created.id).await;
        }

        #[tokio::test]
        async fn test_get_saml_decrypted_returns_use_absolute_acs_url() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let mut req = make_saml_create_req("get-decrypted");
            req.use_absolute_acs_url = Some(true);
            let created = AuthConfigService::create_saml(&pool, req)
                .await
                .expect("create_saml");
            let row = AuthConfigService::get_saml_decrypted(&pool, created.id)
                .await
                .expect("get_saml_decrypted");
            assert!(row.use_absolute_acs_url);
            cleanup_saml(&pool, created.id).await;
        }

        #[tokio::test]
        async fn test_update_saml_preserves_use_absolute_acs_url_when_not_in_request() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let mut req = make_saml_create_req("update-preserve");
            req.use_absolute_acs_url = Some(true);
            let created = AuthConfigService::create_saml(&pool, req)
                .await
                .expect("create_saml");
            // Update a different field; the flag must survive.
            let update = UpdateSamlConfigRequest {
                name: Some(format!("renamed-{}", created.id)),
                ..make_saml_update_req()
            };
            let updated = AuthConfigService::update_saml(&pool, created.id, update)
                .await
                .expect("update_saml");
            assert!(
                updated.use_absolute_acs_url,
                "use_absolute_acs_url must survive an update that does not mention it"
            );
            cleanup_saml(&pool, created.id).await;
        }

        #[tokio::test]
        async fn test_update_saml_flips_use_absolute_acs_url() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let mut req = make_saml_create_req("update-flip");
            req.use_absolute_acs_url = Some(true);
            let created = AuthConfigService::create_saml(&pool, req)
                .await
                .expect("create_saml");
            let update = UpdateSamlConfigRequest {
                use_absolute_acs_url: Some(false),
                ..make_saml_update_req()
            };
            let updated = AuthConfigService::update_saml(&pool, created.id, update)
                .await
                .expect("update_saml");
            assert!(!updated.use_absolute_acs_url);
            cleanup_saml(&pool, created.id).await;
        }

        #[tokio::test]
        async fn test_list_saml_includes_use_absolute_acs_url() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let mut req = make_saml_create_req("list-flag-on");
            req.use_absolute_acs_url = Some(true);
            let created = AuthConfigService::create_saml(&pool, req)
                .await
                .expect("create_saml");
            let listed = AuthConfigService::list_saml(&pool)
                .await
                .expect("list_saml");
            let found = listed
                .iter()
                .find(|r| r.id == created.id)
                .expect("created row must appear in list_saml");
            assert!(found.use_absolute_acs_url);
            cleanup_saml(&pool, created.id).await;
        }

        #[tokio::test]
        async fn test_toggle_saml_preserves_use_absolute_acs_url() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let mut req = make_saml_create_req("toggle-preserve");
            req.use_absolute_acs_url = Some(true);
            let created = AuthConfigService::create_saml(&pool, req)
                .await
                .expect("create_saml");
            let toggled =
                AuthConfigService::toggle_saml(&pool, created.id, ToggleRequest { enabled: false })
                    .await
                    .expect("toggle_saml");
            assert!(!toggled.is_enabled);
            assert!(
                toggled.use_absolute_acs_url,
                "toggle must not zero out the new column (the RETURNING field list pins this)"
            );
            cleanup_saml(&pool, created.id).await;
        }

        // -------------------------------------------------------------------
        // SAML map_groups_to_groups column (migration 157, #2333). Same SQL
        // touchpoints as the use_absolute_acs_url suite above: defaults on
        // create, explicit create, get round-trip, get_decrypted, update
        // preserve-existing, update flip, list.
        // -------------------------------------------------------------------

        #[tokio::test]
        async fn test_create_saml_defaults_map_groups_to_groups_to_false() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let req = make_saml_create_req("mg-default");
            let resp = AuthConfigService::create_saml(&pool, req)
                .await
                .expect("create_saml");
            assert!(
                !resp.map_groups_to_groups,
                "omitted map_groups_to_groups must default to false (migration 157 invariant)"
            );
            cleanup_saml(&pool, resp.id).await;
        }

        #[tokio::test]
        async fn test_saml_map_groups_to_groups_round_trips_create_get_decrypted_list() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let mut req = make_saml_create_req("mg-roundtrip");
            req.map_groups_to_groups = Some(true);
            let created = AuthConfigService::create_saml(&pool, req)
                .await
                .expect("create_saml");
            assert!(created.map_groups_to_groups);

            let fetched = AuthConfigService::get_saml(&pool, created.id)
                .await
                .expect("get_saml");
            assert!(fetched.map_groups_to_groups);

            // get_saml_decrypted is what saml_acs reads the flag from.
            let row = AuthConfigService::get_saml_decrypted(&pool, created.id)
                .await
                .expect("get_saml_decrypted");
            assert!(row.map_groups_to_groups);

            let listed = AuthConfigService::list_saml(&pool)
                .await
                .expect("list_saml");
            let found = listed
                .iter()
                .find(|r| r.id == created.id)
                .expect("created row must appear in list_saml");
            assert!(found.map_groups_to_groups);

            cleanup_saml(&pool, created.id).await;
        }

        #[tokio::test]
        async fn test_update_saml_preserves_and_flips_map_groups_to_groups() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let mut req = make_saml_create_req("mg-update");
            req.map_groups_to_groups = Some(true);
            let created = AuthConfigService::create_saml(&pool, req)
                .await
                .expect("create_saml");

            // An update that does not mention the flag must preserve it.
            let update = UpdateSamlConfigRequest {
                name: Some(format!("mg-renamed-{}", created.id)),
                ..make_saml_update_req()
            };
            let updated = AuthConfigService::update_saml(&pool, created.id, update)
                .await
                .expect("update_saml");
            assert!(
                updated.map_groups_to_groups,
                "map_groups_to_groups must survive an update that does not mention it"
            );

            // An explicit update must flip it.
            let flip = UpdateSamlConfigRequest {
                map_groups_to_groups: Some(false),
                ..make_saml_update_req()
            };
            let flipped = AuthConfigService::update_saml(&pool, created.id, flip)
                .await
                .expect("update_saml flip");
            assert!(!flipped.map_groups_to_groups);

            cleanup_saml(&pool, created.id).await;
        }

        async fn cleanup_ldap(pool: &PgPool, id: Uuid) {
            let _ = sqlx::query("DELETE FROM ldap_configs WHERE id = $1")
                .bind(id)
                .execute(pool)
                .await;
        }

        fn make_create_ldap_req(suffix: &str) -> CreateLdapConfigRequest {
            CreateLdapConfigRequest {
                name: format!("ldap-tls-test-{suffix}"),
                server_url: "ldaps://ad.test.local:636".to_string(),
                bind_dn: Some("cn=svc,dc=test,dc=local".to_string()),
                bind_password: Some("secret".to_string()),
                user_base_dn: "ou=users,dc=test,dc=local".to_string(),
                user_filter: None,
                group_base_dn: None,
                group_filter: None,
                email_attribute: None,
                display_name_attribute: None,
                username_attribute: None,
                groups_attribute: None,
                admin_group_dn: None,
                use_starttls: None,
                insecure_skip_verify: None,
                ca_certificate: None,
                is_enabled: Some(true),
                priority: Some(0),
            }
        }

        /// #2782: the per-provider TLS trust columns must round-trip through
        /// create/get and be independently updatable (skip-verify toggle and
        /// inline CA), including clearing the CA with an empty string.
        #[tokio::test]
        async fn test_ldap_tls_options_round_trip_and_update() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            if !encryption_key_available() {
                return;
            }

            // Defaults: secure-by-default (skip-verify off, no CA).
            let created = AuthConfigService::create_ldap(&pool, make_create_ldap_req("defaults"))
                .await
                .expect("create_ldap");
            assert!(!created.insecure_skip_verify);
            assert!(!created.has_ca_certificate);

            // Opt in to both skip-verify and an inline CA.
            let pem = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n";
            let enabled = AuthConfigService::update_ldap(
                &pool,
                created.id,
                UpdateLdapConfigRequest {
                    name: None,
                    server_url: None,
                    bind_dn: None,
                    bind_password: None,
                    user_base_dn: None,
                    user_filter: None,
                    group_base_dn: None,
                    group_filter: None,
                    email_attribute: None,
                    display_name_attribute: None,
                    username_attribute: None,
                    groups_attribute: None,
                    admin_group_dn: None,
                    use_starttls: None,
                    insecure_skip_verify: Some(true),
                    ca_certificate: Some(pem.to_string()),
                    is_enabled: None,
                    priority: None,
                },
            )
            .await
            .expect("update_ldap enable");
            assert!(enabled.insecure_skip_verify);
            assert!(enabled.has_ca_certificate);

            // The stored PEM survives a fresh read; the decrypted getter also
            // exposes it for the login/test-connection paths.
            let (row, _pw) = AuthConfigService::get_ldap_decrypted(&pool, created.id)
                .await
                .expect("get_ldap_decrypted");
            assert!(row.insecure_skip_verify);
            assert_eq!(row.ca_certificate.as_deref(), Some(pem));

            // Clearing the CA (empty string) drops it; omitting skip-verify
            // leaves it unchanged.
            let cleared = AuthConfigService::update_ldap(
                &pool,
                created.id,
                UpdateLdapConfigRequest {
                    name: None,
                    server_url: None,
                    bind_dn: None,
                    bind_password: None,
                    user_base_dn: None,
                    user_filter: None,
                    group_base_dn: None,
                    group_filter: None,
                    email_attribute: None,
                    display_name_attribute: None,
                    username_attribute: None,
                    groups_attribute: None,
                    admin_group_dn: None,
                    use_starttls: None,
                    insecure_skip_verify: None,
                    ca_certificate: Some(String::new()),
                    is_enabled: None,
                    priority: None,
                },
            )
            .await
            .expect("update_ldap clear ca");
            assert!(cleared.insecure_skip_verify);
            assert!(!cleared.has_ca_certificate);

            cleanup_ldap(&pool, created.id).await;
        }

        /// An omitted nullable field keeps its value, blank text clears it, and
        /// the bind password goes with its bind DN.
        #[tokio::test]
        async fn test_update_ldap_clears_optional_fields_with_empty_text() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            if !encryption_key_available() {
                return;
            }
            let mut req = make_create_ldap_req(&format!("clear-{}", Uuid::new_v4()));
            req.group_base_dn = Some("ou=groups,dc=test,dc=local".to_string());
            req.group_filter = Some("(member={0})".to_string());
            req.admin_group_dn = Some("cn=admins,dc=test,dc=local".to_string());
            let id = AuthConfigService::create_ldap(&pool, req)
                .await
                .expect("create_ldap")
                .id;

            let kept = AuthConfigService::update_ldap(
                &pool,
                id,
                serde_json::from_value(json!({ "priority": 3 })).unwrap(),
            )
            .await
            .expect("update_ldap keep");
            let cleared = AuthConfigService::update_ldap(
                &pool,
                id,
                serde_json::from_value(json!({
                    "bind_dn": "",
                    "group_base_dn": " ",
                    "group_filter": "",
                    "admin_group_dn": "",
                }))
                .unwrap(),
            )
            .await
            .expect("update_ldap clear");
            cleanup_ldap(&pool, id).await;

            assert!(kept.bind_dn.is_some() && kept.has_bind_password);
            assert!(kept.group_base_dn.is_some() && kept.group_filter.is_some());
            assert!(kept.admin_group_dn.is_some());
            assert_eq!(cleared.bind_dn, None);
            assert!(!cleared.has_bind_password);
            assert_eq!(cleared.group_base_dn, None);
            assert_eq!(cleared.group_filter, None);
            assert_eq!(cleared.admin_group_dn, None);
        }

        #[tokio::test]
        async fn test_create_ldap_stores_empty_optional_fields_as_null() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            if !encryption_key_available() {
                return;
            }
            let mut req = make_create_ldap_req(&format!("blank-{}", Uuid::new_v4()));
            req.bind_dn = Some(String::new());
            req.group_base_dn = Some(String::new());
            req.group_filter = Some(String::new());
            req.admin_group_dn = Some(String::new());
            let created = AuthConfigService::create_ldap(&pool, req)
                .await
                .expect("create_ldap");
            cleanup_ldap(&pool, created.id).await;

            assert_eq!(created.bind_dn, None);
            assert_eq!(created.group_base_dn, None);
            assert_eq!(created.group_filter, None);
            assert_eq!(created.admin_group_dn, None);
        }

        #[tokio::test]
        async fn test_update_saml_clears_optional_fields_with_empty_text() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let mut req = make_saml_create_req(&format!("clear-{}", Uuid::new_v4()));
            req.slo_url = Some("https://idp.example.com/slo".to_string());
            req.admin_group = Some("admins".to_string());
            let id = AuthConfigService::create_saml(&pool, req)
                .await
                .expect("create_saml")
                .id;

            let kept = AuthConfigService::update_saml(&pool, id, make_saml_update_req())
                .await
                .expect("update_saml keep");
            let cleared = AuthConfigService::update_saml(
                &pool,
                id,
                UpdateSamlConfigRequest {
                    slo_url: Some(String::new()),
                    admin_group: Some(String::new()),
                    ..make_saml_update_req()
                },
            )
            .await
            .expect("update_saml clear");
            cleanup_saml(&pool, id).await;

            assert!(kept.slo_url.is_some() && kept.admin_group.is_some());
            assert_eq!(cleared.slo_url, None);
            assert_eq!(cleared.admin_group, None);
        }

        #[tokio::test]
        async fn test_update_oidc_removes_admin_group_with_empty_text() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            if !encryption_key_available() {
                return;
            }
            let mut req = make_create_req("clear-admin-group");
            req.admin_group = Some("admins".to_string());
            let created = AuthConfigService::create_oidc(&pool, req)
                .await
                .expect("create_oidc");
            let cleared = AuthConfigService::update_oidc(
                &pool,
                created.id,
                serde_json::from_value(json!({ "admin_group": "" })).unwrap(),
            )
            .await
            .expect("update_oidc");
            cleanup_oidc(&pool, created.id).await;

            assert_eq!(created.attribute_mapping["admin_group"], "admins");
            assert!(cleared.attribute_mapping.get("admin_group").is_none());
            assert_eq!(
                cleared.attribute_mapping["username_claim"],
                "preferred_username"
            );
        }

        // -------------------------------------------------------------------
        // SAML slug (migration 218, #2583). These pin the write side of the
        // second address a configuration can carry: it round-trips, it is
        // unique, and a collision on it — or on `name`, which has been UNIQUE
        // since migration 012 but reported the collision as a 500 — is a 409.
        // -------------------------------------------------------------------

        /// A slug round-trips through create / get / list, and a configuration
        /// created without one has `None` (the column is never backfilled).
        #[tokio::test]
        async fn test_saml_slug_round_trips_and_defaults_to_none() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let bare = AuthConfigService::create_saml(&pool, make_saml_slug_req("slug-none"))
                .await
                .expect("create_saml");
            assert_eq!(
                bare.slug, None,
                "a configuration created without a slug must have none"
            );

            let suffix = Uuid::new_v4().as_simple().to_string();
            let slug = format!("slug-rt-{suffix}");
            let mut req = make_saml_slug_req(&format!("slug-rt-{suffix}"));
            req.slug = Some(slug.clone());
            let created = AuthConfigService::create_saml(&pool, req)
                .await
                .expect("create_saml with slug");
            assert_eq!(created.slug.as_deref(), Some(slug.as_str()));

            let fetched = AuthConfigService::get_saml(&pool, created.id)
                .await
                .expect("get_saml");
            assert_eq!(fetched.slug.as_deref(), Some(slug.as_str()));

            let decrypted = AuthConfigService::get_saml_decrypted_by_slug(&pool, &slug)
                .await
                .expect("get_saml_decrypted_by_slug");
            assert_eq!(
                decrypted.id, created.id,
                "a slug lookup must resolve to the configuration that owns it"
            );

            cleanup_saml(&pool, bare.id).await;
            cleanup_saml(&pool, created.id).await;
        }

        /// Two configurations cannot share a slug. The duplicate is a 409
        /// naming the slug, not the 500 every `saml_configs` write error used
        /// to produce — this is the single most likely operator error once the
        /// slug is an identifier typed by hand.
        #[tokio::test]
        async fn test_create_saml_duplicate_slug_is_a_conflict() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let slug = format!("slug-dup-{}", Uuid::new_v4().as_simple());
            let mut first = make_saml_slug_req(&format!("dup-a-{slug}"));
            first.slug = Some(slug.clone());
            let created = AuthConfigService::create_saml(&pool, first)
                .await
                .expect("create_saml");

            let mut second = make_saml_slug_req(&format!("dup-b-{slug}"));
            second.slug = Some(slug.clone());
            let err = AuthConfigService::create_saml(&pool, second)
                .await
                .expect_err("a duplicate slug must be refused");
            assert!(
                matches!(err, AppError::Conflict(ref m) if m.contains(&slug)),
                "a duplicate slug must be a 409 naming the slug, got {err:?}"
            );

            // The same collision through an update is the same 409.
            let mut third = make_saml_slug_req(&format!("dup-c-{slug}"));
            third.slug = None;
            let other = AuthConfigService::create_saml(&pool, third)
                .await
                .expect("create_saml without slug");
            let mut update = make_saml_update_req();
            update.slug = Some(slug.clone());
            let err = AuthConfigService::update_saml(&pool, other.id, update)
                .await
                .expect_err("an update onto a taken slug must be refused");
            assert!(
                matches!(err, AppError::Conflict(_)),
                "an update onto a taken slug must be a 409, got {err:?}"
            );

            cleanup_saml(&pool, created.id).await;
            cleanup_saml(&pool, other.id).await;
        }

        /// `name` has been UNIQUE since migration 012, but `create_saml` mapped
        /// every driver error to `AppError::Internal`, so a duplicate name was
        /// a 500 with no actionable message (#2583 audit).
        #[tokio::test]
        async fn test_create_saml_duplicate_name_is_a_conflict_not_a_500() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let suffix = Uuid::new_v4().as_simple().to_string();
            let created = AuthConfigService::create_saml(&pool, make_saml_slug_req(&suffix))
                .await
                .expect("create_saml");
            let err = AuthConfigService::create_saml(&pool, make_saml_slug_req(&suffix))
                .await
                .expect_err("a duplicate name must be refused");
            assert!(
                matches!(err, AppError::Conflict(ref m) if m.contains(&suffix)),
                "a duplicate name must be a 409 naming the name, got {err:?}"
            );
            cleanup_saml(&pool, created.id).await;
        }

        /// An invalid slug is refused before it reaches the database, so the
        /// operator gets a 400 naming the rule rather than a CHECK violation
        /// surfacing as a 500.
        #[tokio::test]
        async fn test_create_saml_invalid_slug_is_rejected() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let mut req = make_saml_slug_req(&format!("bad-{}", Uuid::new_v4().as_simple()));
            req.slug = Some("Okta Prod/".to_string());
            let err = AuthConfigService::create_saml(&pool, req)
                .await
                .expect_err("an invalid slug must be refused");
            assert!(
                matches!(err, AppError::Validation(_)),
                "an invalid slug must be a 400, got {err:?}"
            );
        }

        /// An update that does not mention the slug preserves it, so an ACS URL
        /// an IdP is already configured with cannot be dropped by an unrelated
        /// edit.
        #[tokio::test]
        async fn test_update_saml_preserves_slug_when_not_in_request() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let slug = format!("slug-keep-{}", Uuid::new_v4().as_simple());
            let mut req = make_saml_slug_req(&slug);
            req.slug = Some(slug.clone());
            let created = AuthConfigService::create_saml(&pool, req)
                .await
                .expect("create_saml");

            let mut update = make_saml_update_req();
            update.is_enabled = Some(false);
            let updated = AuthConfigService::update_saml(&pool, created.id, update)
                .await
                .expect("update_saml");
            assert_eq!(
                updated.slug.as_deref(),
                Some(slug.as_str()),
                "the slug must survive an update that does not mention it"
            );

            cleanup_saml(&pool, created.id).await;
        }
    }

    // -----------------------------------------------------------------------
    // Expired SSO session cleanup (#6657)
    // -----------------------------------------------------------------------

    #[test]
    fn sso_session_cleanup_interval_default_off_switch_and_floor() {
        assert_eq!(sso_session_cleanup_interval_from_value(None), Some(600));
        assert_eq!(
            sso_session_cleanup_interval_from_value(Some("x")),
            Some(600)
        );
        assert_eq!(sso_session_cleanup_interval_from_value(Some(" 0 ")), None);
        assert_eq!(sso_session_cleanup_interval_from_value(Some("1")), Some(10));
        assert_eq!(
            sso_session_cleanup_interval_from_value(Some("120")),
            Some(120)
        );
    }

    /// Expired sessions are deleted in batches, live ones are kept, and a
    /// fired lease-loss token stops the pass before it deletes.
    #[tokio::test]
    async fn cleanup_expired_sessions_deletes_only_expired_sessions_in_batches() {
        let Some(pool) = crate::api::handlers::test_db_helpers::try_pool().await else {
            return;
        };
        let prefix = format!("cleanup-{}-", Uuid::new_v4().simple());
        for (n, offset_secs) in [(0, -60.0), (1, -120.0), (2, -180.0), (3, 600.0)] {
            sqlx::query(
                "INSERT INTO sso_sessions (provider_type, provider_id, state, expires_at) \
                 VALUES ('oidc', gen_random_uuid(), $1, NOW() + make_interval(secs => $2))",
            )
            .bind(format!("{prefix}{n}"))
            .bind(offset_secs)
            .execute(&pool)
            .await
            .expect("seed session");
        }
        let left = || async {
            let mut states: Vec<String> =
                sqlx::query_scalar("SELECT state FROM sso_sessions WHERE state LIKE $1")
                    .bind(format!("{prefix}%"))
                    .fetch_all(&pool)
                    .await
                    .expect("read sessions");
            states.sort();
            states
        };

        let lost = tokio_util::sync::CancellationToken::new();
        lost.cancel();
        let none = AuthConfigService::cleanup_expired_sessions(&pool, 2, Some(&lost))
            .await
            .expect("interrupted pass");
        assert_eq!(none, 0, "a lost lease deletes nothing");
        assert_eq!(left().await.len(), 4);

        let deleted = AuthConfigService::cleanup_expired_sessions(&pool, 2, None)
            .await
            .expect("pass");
        assert!(
            deleted >= 3,
            "the three expired sessions go, in two batches"
        );
        assert_eq!(
            left().await,
            vec![format!("{prefix}3")],
            "the live session stays"
        );

        let _ = sqlx::query("DELETE FROM sso_sessions WHERE state LIKE $1")
            .bind(format!("{prefix}%"))
            .execute(&pool)
            .await;
    }

    // -----------------------------------------------------------------------
    // Expired SSO exchange code cleanup (#6658)
    // -----------------------------------------------------------------------

    #[test]
    fn sso_exchange_code_cleanup_interval_default_off_switch_and_floor() {
        assert_eq!(
            sso_exchange_code_cleanup_interval_from_value(None),
            Some(60)
        );
        assert_eq!(
            sso_exchange_code_cleanup_interval_from_value(Some("x")),
            Some(60)
        );
        assert_eq!(
            sso_exchange_code_cleanup_interval_from_value(Some(" 0 ")),
            None
        );
        assert_eq!(
            sso_exchange_code_cleanup_interval_from_value(Some("1")),
            Some(10)
        );
        assert_eq!(
            sso_exchange_code_cleanup_interval_from_value(Some("30")),
            Some(30)
        );
    }

    /// Expired codes are deleted in batches, live ones are kept, and a fired
    /// lease-loss token stops the pass before it deletes.
    #[tokio::test]
    async fn cleanup_expired_exchange_codes_deletes_only_expired_codes_in_batches() {
        let Some(pool) = crate::api::handlers::test_db_helpers::try_pool().await else {
            return;
        };
        let prefix = format!("cleanup{}", Uuid::new_v4().simple());
        for (n, offset_secs) in [(0, -60.0), (1, -120.0), (2, -180.0), (3, 600.0)] {
            sqlx::query(
                "INSERT INTO sso_exchange_codes (code, access_token, refresh_token, expires_at) \
                 VALUES ($1, 'a', 'r', NOW() + make_interval(secs => $2))",
            )
            .bind(format!("{prefix}{n}"))
            .bind(offset_secs)
            .execute(&pool)
            .await
            .expect("seed exchange code");
        }
        let left = || async {
            let mut codes: Vec<String> =
                sqlx::query_scalar("SELECT code FROM sso_exchange_codes WHERE code LIKE $1")
                    .bind(format!("{prefix}%"))
                    .fetch_all(&pool)
                    .await
                    .expect("read codes");
            codes.sort();
            codes
        };

        let lost = tokio_util::sync::CancellationToken::new();
        lost.cancel();
        let none = AuthConfigService::cleanup_expired_exchange_codes(&pool, 2, Some(&lost))
            .await
            .expect("interrupted pass");
        assert_eq!(none, 0, "a lost lease deletes nothing");
        assert_eq!(left().await.len(), 4);

        // One row per batch: the pass must loop until every expired code is gone.
        let deleted = AuthConfigService::cleanup_expired_exchange_codes(&pool, 1, None)
            .await
            .expect("pass");
        assert!(deleted >= 3, "the three expired codes go, one batch each");
        AuthConfigService::cleanup_expired_exchange_codes(&pool, 0, None)
            .await
            .expect("a zero batch size is raised to one");
        assert_eq!(
            left().await,
            vec![format!("{prefix}3")],
            "the live code stays"
        );

        let _ = sqlx::query("DELETE FROM sso_exchange_codes WHERE code LIKE $1")
            .bind(format!("{prefix}%"))
            .execute(&pool)
            .await;
    }
}
