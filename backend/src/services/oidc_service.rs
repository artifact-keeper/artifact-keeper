//! OIDC (OpenID Connect) authentication service.
//!
//! Provides authentication via OpenID Connect providers like Keycloak,
//! Azure AD, Okta, Auth0, Google, etc.

use std::collections::HashMap;
use std::sync::Arc;

use reqwest::Client;
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use uuid::Uuid;

use crate::config::Config;
use crate::error::{AppError, Result};
use crate::models::user::{AuthProvider, User};
use crate::services::federated_email::OIDC_NO_EMAIL_DOMAIN;
use crate::services::http_client::{read_json_capped, MAX_OIDC_RESPONSE_BYTES};

/// Resolve the address to store in `users.email` for a federated (OIDC) user.
///
/// The `email` claim is optional in OIDC — it is released only when the `email`
/// scope is granted *and* the IdP chooses to disclose it. `users.email` is
/// `UNIQUE NOT NULL` (`backend/migrations/001_users.sql:8`), so defaulting a
/// missing claim to a shared sentinel such as `""` lets only the *first*
/// claim-less user provision; every later one dies on `users_email_key`
/// (issue #3119).
///
/// When the claim is absent — or present but blank, which some IdPs send for
/// machine identities — derive a per-subject synthetic address instead, keyed
/// off the OIDC subject: the stable per-user identifier this service already
/// provisions `external_id` against.
///
/// The derivation itself lives in `services::federated_email` because the SAML
/// path needs the identical guarantees; see that module for why each of them
/// matters. This wrapper only pins the OIDC domain, so the addresses it returns
/// are byte-identical to the ones #3161 shipped.
pub(crate) fn resolve_federated_email(claim: Option<&str>, sub: &str) -> String {
    crate::services::federated_email::resolve_federated_email(claim, sub, OIDC_NO_EMAIL_DOMAIN)
}

/// OIDC provider configuration
#[derive(Debug, Clone)]
pub struct OidcConfig {
    /// OIDC issuer URL (e.g., https://accounts.google.com)
    pub issuer: String,
    /// Client ID
    pub client_id: String,
    /// Client secret
    pub client_secret: String,
    /// Redirect URI for callback
    pub redirect_uri: String,
    /// Scopes to request (default: openid profile email)
    pub scopes: Vec<String>,
    /// Claim containing username
    pub username_claim: String,
    /// Claim containing email
    pub email_claim: String,
    /// Claim containing display name
    pub display_name_claim: String,
    /// Claim containing groups
    pub groups_claim: String,
    /// Group name for admin role
    pub admin_group: Option<String>,
    /// Default role for all OIDC users (OIDC_DEFAULT_ROLE, defaults to "user").
    pub default_role: String,
}

impl OidcConfig {
    /// Create OIDC config from application config
    pub fn from_config(config: &Config) -> Option<Self> {
        let issuer = config.oidc_issuer.clone()?;
        let client_id = config.oidc_client_id.clone()?;
        let client_secret = config.oidc_client_secret.clone()?;

        Some(Self {
            issuer,
            client_id,
            client_secret,
            redirect_uri: std::env::var("OIDC_REDIRECT_URI")
                .unwrap_or_else(|_| "http://localhost:8080/auth/oidc/callback".to_string()),
            scopes: std::env::var("OIDC_SCOPES")
                .map(|s| s.split(' ').map(|s| s.to_string()).collect())
                .unwrap_or_else(|_| vec!["openid".into(), "profile".into(), "email".into()]),
            username_claim: std::env::var("OIDC_USERNAME_CLAIM")
                .unwrap_or_else(|_| "preferred_username".to_string()),
            email_claim: std::env::var("OIDC_EMAIL_CLAIM").unwrap_or_else(|_| "email".to_string()),
            display_name_claim: std::env::var("OIDC_DISPLAY_NAME_CLAIM")
                .unwrap_or_else(|_| "name".to_string()),
            groups_claim: std::env::var("OIDC_GROUPS_CLAIM")
                .unwrap_or_else(|_| "groups".to_string()),
            admin_group: std::env::var("OIDC_ADMIN_GROUP").ok(),
            default_role: std::env::var("OIDC_DEFAULT_ROLE").unwrap_or_else(|_| "user".to_string()),
        })
    }
}

/// OIDC discovery document (well-known configuration)
#[derive(Debug, Clone, Deserialize)]
pub struct OidcDiscovery {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub userinfo_endpoint: Option<String>,
    pub jwks_uri: String,
    pub scopes_supported: Option<Vec<String>>,
    pub response_types_supported: Vec<String>,
    pub grant_types_supported: Option<Vec<String>>,
    pub id_token_signing_alg_values_supported: Option<Vec<String>>,
}

/// Token response from OIDC provider
#[derive(Debug, Clone, Deserialize)]
pub struct TokenResponse {
    pub access_token: String,
    pub token_type: String,
    pub expires_in: Option<u64>,
    pub refresh_token: Option<String>,
    pub id_token: Option<String>,
    pub scope: Option<String>,
}

/// User information from OIDC provider
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OidcUserInfo {
    /// Subject identifier (unique user ID from provider)
    pub sub: String,
    /// Username (preferred_username claim)
    pub username: String,
    /// Email address
    pub email: String,
    /// Whether email is verified
    pub email_verified: Option<bool>,
    /// Display name
    pub display_name: Option<String>,
    /// Group memberships
    pub groups: Vec<String>,
    /// Raw claims from ID token
    #[serde(flatten)]
    pub extra_claims: HashMap<String, serde_json::Value>,
}

/// ID Token claims (JWT payload)
#[derive(Debug, Clone, Deserialize)]
pub struct IdTokenClaims {
    /// Issuer
    pub iss: String,
    /// Subject (user ID)
    pub sub: String,
    /// Audience (client ID)
    pub aud: OidcAudience,
    /// Expiration time
    pub exp: i64,
    /// Issued at
    pub iat: i64,
    /// Auth time (optional)
    pub auth_time: Option<i64>,
    /// Nonce (optional)
    pub nonce: Option<String>,
    /// Additional claims
    #[serde(flatten)]
    pub extra: HashMap<String, serde_json::Value>,
}

/// OIDC audience can be a string or array
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum OidcAudience {
    Single(String),
    Multiple(Vec<String>),
}

impl OidcAudience {
    pub fn contains(&self, client_id: &str) -> bool {
        match self {
            OidcAudience::Single(aud) => aud == client_id,
            OidcAudience::Multiple(auds) => auds.iter().any(|a| a == client_id),
        }
    }
}

/// Authorization URL parameters
#[derive(Debug, Clone, Serialize)]
pub struct AuthorizationParams {
    pub authorization_url: String,
    pub state: String,
    pub nonce: String,
}

/// OIDC authentication service
pub struct OidcService {
    db: PgPool,
    config: OidcConfig,
    http_client: Client,
    discovery: Option<OidcDiscovery>,
}

impl OidcService {
    /// Create a new OIDC service
    pub fn new(db: PgPool, app_config: Arc<Config>) -> Result<Self> {
        let config = OidcConfig::from_config(&app_config)
            .ok_or_else(|| AppError::Config("OIDC configuration not set".into()))?;

        Ok(Self {
            db,
            config,
            // SSO trust class: connect-time SSRF check honors
            // SSO_ALLOW_PRIVATE_IPS / AK_SSRF_ALLOW_PRIVATE_CIDRS (issue #2380).
            http_client: crate::services::http_client::sso_client(),
            discovery: None,
        })
    }

    /// Create OIDC service from explicit config
    pub fn with_config(db: PgPool, config: OidcConfig) -> Self {
        Self {
            db,
            config,
            // SSO trust class: connect-time SSRF check honors
            // SSO_ALLOW_PRIVATE_IPS / AK_SSRF_ALLOW_PRIVATE_CIDRS (issue #2380).
            http_client: crate::services::http_client::sso_client(),
            discovery: None,
        }
    }

    /// Fetch OIDC discovery document
    pub async fn discover(&mut self) -> Result<&OidcDiscovery> {
        if self.discovery.is_none() {
            let discovery_url = format!(
                "{}/.well-known/openid-configuration",
                self.config.issuer.trim_end_matches('/')
            );

            let response = self
                .http_client
                .get(&discovery_url)
                .send()
                .await
                .map_err(|e| {
                    AppError::Internal(format!("Failed to fetch OIDC discovery: {}", e))
                })?;

            if !response.status().is_success() {
                return Err(AppError::Internal(format!(
                    "OIDC discovery failed with status: {}",
                    response.status()
                )));
            }

            let discovery: OidcDiscovery = read_json_capped(response, MAX_OIDC_RESPONSE_BYTES)
                .await
                .map_err(|e| {
                    AppError::Internal(format!("Failed to parse OIDC discovery: {}", e))
                })?;

            self.discovery = Some(discovery);
        }

        Ok(self.discovery.as_ref().unwrap())
    }

    /// Generate authorization URL for login redirect
    pub async fn get_authorization_url(&mut self) -> Result<AuthorizationParams> {
        let discovery = self.discover().await?.clone();

        // Generate random state and nonce for CSRF protection
        let state = Uuid::new_v4().to_string();
        let nonce = Uuid::new_v4().to_string();

        let scopes = self.config.scopes.join(" ");

        let params = [
            ("response_type", "code"),
            ("client_id", &self.config.client_id),
            ("redirect_uri", &self.config.redirect_uri),
            ("scope", &scopes),
            ("state", &state),
            ("nonce", &nonce),
        ];

        let authorization_url = format!(
            "{}?{}",
            discovery.authorization_endpoint,
            serde_urlencoded::to_string(params)
                .map_err(|e| AppError::Internal(format!("Failed to encode params: {}", e)))?
        );

        Ok(AuthorizationParams {
            authorization_url,
            state,
            nonce,
        })
    }

    /// Exchange authorization code for tokens
    pub async fn authenticate(&mut self, code: &str) -> Result<OidcUserInfo> {
        let discovery = self.discover().await?.clone();

        // Exchange code for tokens
        let token_response = self.exchange_code(code, &discovery.token_endpoint).await?;

        // Extract user info from ID token or userinfo endpoint
        let user_info = if let Some(id_token) = &token_response.id_token {
            self.extract_user_from_id_token(id_token)?
        } else if let Some(userinfo_endpoint) = &discovery.userinfo_endpoint {
            self.fetch_userinfo(&token_response.access_token, userinfo_endpoint)
                .await?
        } else {
            return Err(AppError::Authentication(
                "No ID token or userinfo endpoint available".into(),
            ));
        };

        tracing::info!(
            sub = %user_info.sub,
            username = %user_info.username,
            "OIDC authentication successful"
        );

        Ok(user_info)
    }

    /// Exchange authorization code for tokens
    async fn exchange_code(&self, code: &str, token_endpoint: &str) -> Result<TokenResponse> {
        let params = [
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", &self.config.redirect_uri),
            ("client_id", &self.config.client_id),
            ("client_secret", &self.config.client_secret),
        ];

        let response = crate::services::http_client::credentialed_sso_client()
            .post(token_endpoint)
            .form(&params)
            .send()
            .await
            .map_err(|e| AppError::Authentication(format!("Token exchange failed: {}", e)))?;

        if !response.status().is_success() {
            let error_text = response.text().await.unwrap_or_default();
            return Err(AppError::Authentication(format!(
                "Token exchange failed: {}",
                error_text
            )));
        }

        read_json_capped(response, MAX_OIDC_RESPONSE_BYTES)
            .await
            .map_err(|e| AppError::Authentication(format!("Failed to parse token response: {}", e)))
    }

    /// Extract user information from ID token
    fn extract_user_from_id_token(&self, id_token: &str) -> Result<OidcUserInfo> {
        // Decode JWT without verification (validation should use JWKS in production)
        // The token format is: header.payload.signature
        let parts: Vec<&str> = id_token.split('.').collect();
        if parts.len() != 3 {
            return Err(AppError::Authentication("Invalid ID token format".into()));
        }

        // Decode the payload (middle part)
        let payload = parts[1];

        // Add padding if needed for base64 decoding
        let padding = match payload.len() % 4 {
            2 => "==",
            3 => "=",
            _ => "",
        };
        let padded = format!("{}{}", payload, padding);

        // Use URL-safe base64 decoding
        let decoded = base64_decode_url_safe(&padded)
            .map_err(|e| AppError::Authentication(format!("Failed to decode ID token: {}", e)))?;

        let claims: IdTokenClaims = serde_json::from_slice(&decoded).map_err(|e| {
            AppError::Authentication(format!("Failed to parse ID token claims: {}", e))
        })?;

        // Validate issuer
        if claims.iss != self.config.issuer {
            return Err(AppError::Authentication(format!(
                "Invalid issuer: expected {}, got {}",
                self.config.issuer, claims.iss
            )));
        }

        // Validate audience
        if !claims.aud.contains(&self.config.client_id) {
            return Err(AppError::Authentication("Invalid audience".into()));
        }

        // Validate expiration
        let now = chrono::Utc::now().timestamp();
        if claims.exp < now {
            return Err(AppError::Authentication("ID token expired".into()));
        }

        // Extract user info from claims
        let username = claims
            .extra
            .get(&self.config.username_claim)
            .and_then(|v| v.as_str())
            .unwrap_or(&claims.sub)
            .to_string();

        let email = resolve_federated_email(
            claims
                .extra
                .get(&self.config.email_claim)
                .and_then(|v| v.as_str()),
            &claims.sub,
        );

        let display_name = claims
            .extra
            .get(&self.config.display_name_claim)
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());

        let groups = claims
            .extra
            .get(&self.config.groups_claim)
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();

        let email_verified = claims.extra.get("email_verified").and_then(|v| v.as_bool());

        Ok(OidcUserInfo {
            sub: claims.sub,
            username,
            email,
            email_verified,
            display_name,
            groups,
            extra_claims: claims.extra,
        })
    }

    /// Fetch user info from userinfo endpoint
    async fn fetch_userinfo(
        &self,
        access_token: &str,
        userinfo_endpoint: &str,
    ) -> Result<OidcUserInfo> {
        let response = self
            .http_client
            .get(userinfo_endpoint)
            .bearer_auth(access_token)
            .send()
            .await
            .map_err(|e| AppError::Authentication(format!("Userinfo request failed: {}", e)))?;

        if !response.status().is_success() {
            return Err(AppError::Authentication("Userinfo request failed".into()));
        }

        let claims: HashMap<String, serde_json::Value> =
            read_json_capped(response, MAX_OIDC_RESPONSE_BYTES)
                .await
                .map_err(|e| {
                    AppError::Authentication(format!("Failed to parse userinfo: {}", e))
                })?;

        let sub = claims
            .get("sub")
            .and_then(|v| v.as_str())
            .ok_or_else(|| AppError::Authentication("Missing sub claim".into()))?
            .to_string();

        let username = claims
            .get(&self.config.username_claim)
            .and_then(|v| v.as_str())
            .unwrap_or(&sub)
            .to_string();

        let email = resolve_federated_email(
            claims
                .get(&self.config.email_claim)
                .and_then(|v| v.as_str()),
            &sub,
        );

        let display_name = claims
            .get(&self.config.display_name_claim)
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());

        let groups = claims
            .get(&self.config.groups_claim)
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();

        let email_verified = claims.get("email_verified").and_then(|v| v.as_bool());

        Ok(OidcUserInfo {
            sub,
            username,
            email,
            email_verified,
            display_name,
            groups,
            extra_claims: claims,
        })
    }

    /// Get or create a user from OIDC information
    pub async fn get_or_create_user(&self, oidc_user: &OidcUserInfo) -> Result<User> {
        // #3204 (OIDC arm): `sub` is the account key — it is stored in
        // `users.external_id` and looked up by below. OIDC Core 1.0 §2
        // REQUIRES a non-empty `sub`, but nothing upstream enforces that a
        // misbehaving IdP sent one: an empty `sub` deserializes fine and
        // both the ID-token and userinfo extraction paths pass it through.
        // Two users resolving to `external_id = ''` would then silently
        // merge into one account, exactly like the SAML empty-NameID
        // collapse. Reject before the key can reach the lookup.
        if oidc_user.sub.trim().is_empty() {
            return Err(AppError::Authentication(
                "refusing to resolve an OIDC user with an empty 'sub' claim: the \
                 subject is the account key (users.external_id), and an empty key \
                 would collapse distinct federated identities into a single account"
                    .into(),
            ));
        }

        // Check if user already exists by external_id (sub)
        let existing_user = sqlx::query_as!(
            User,
            r#"
            SELECT
                id, username, email, password_hash, display_name,
                auth_provider as "auth_provider: AuthProvider",
                external_id, is_admin, is_active, is_service_account, must_change_password,
                totp_secret, totp_enabled, totp_backup_codes, totp_verified_at,
                failed_login_attempts, locked_until, last_failed_login_at,
                password_changed_at, last_login_at, created_at, updated_at
            FROM users
            WHERE external_id = $1 AND auth_provider = 'oidc'
            "#,
            oidc_user.sub
        )
        .fetch_optional(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        if let Some(mut user) = existing_user {
            // Update user info from OIDC
            let is_admin = self.is_admin_from_groups(&oidc_user.groups);

            sqlx::query!(
                r#"
                UPDATE users
                SET email = $1, display_name = $2, is_admin = $3,
                    last_login_at = NOW(), updated_at = NOW()
                WHERE id = $4
                  AND (
                    email IS DISTINCT FROM $1
                    OR display_name IS DISTINCT FROM $2
                    OR is_admin IS DISTINCT FROM $3
                    OR last_login_at IS NULL
                    OR last_login_at < NOW() - INTERVAL '5 minutes'
                  )
                "#,
                oidc_user.email,
                oidc_user.display_name,
                is_admin,
                user.id
            )
            .execute(&self.db)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

            user.email = oidc_user.email.clone();
            user.display_name = oidc_user.display_name.clone();
            user.is_admin = is_admin;

            return Ok(user);
        }

        // Create new user from OIDC
        let user_id = Uuid::new_v4();
        let is_admin = self.is_admin_from_groups(&oidc_user.groups);

        // Generate unique username if conflict exists
        let username = self.generate_unique_username(&oidc_user.username).await?;

        let user = sqlx::query_as!(
            User,
            r#"
            INSERT INTO users (id, username, email, display_name, auth_provider, external_id, is_admin, is_active, is_service_account)
            VALUES ($1, $2, $3, $4, 'oidc', $5, $6, true, false)
            RETURNING
                id, username, email, password_hash, display_name,
                auth_provider as "auth_provider: AuthProvider",
                external_id, is_admin, is_active, is_service_account, must_change_password,
                totp_secret, totp_enabled, totp_backup_codes, totp_verified_at,
                failed_login_attempts, locked_until, last_failed_login_at,
                password_changed_at, last_login_at, created_at, updated_at
            "#,
            user_id,
            username,
            oidc_user.email,
            oidc_user.display_name,
            oidc_user.sub,
            is_admin
        )
        .fetch_one(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        tracing::info!(
            user_id = %user.id,
            username = %user.username,
            sub = %oidc_user.sub,
            "Created new user from OIDC"
        );

        Ok(user)
    }

    /// Generate unique username if conflict exists
    async fn generate_unique_username(&self, base_username: &str) -> Result<String> {
        let mut username = base_username.to_string();
        let mut suffix = 1;

        loop {
            let exists = sqlx::query_scalar!(
                "SELECT EXISTS(SELECT 1 FROM users WHERE username = $1)",
                username
            )
            .fetch_one(&self.db)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?
            .unwrap_or(false);

            if !exists {
                return Ok(username);
            }

            username = format!("{}_{}", base_username, suffix);
            suffix += 1;

            if suffix > 100 {
                return Err(AppError::Internal(
                    "Failed to generate unique username".into(),
                ));
            }
        }
    }

    fn is_admin_from_groups(&self, groups: &[String]) -> bool {
        if let Some(admin_group) = &self.config.admin_group {
            if groups
                .iter()
                .any(|g| g.to_lowercase() == admin_group.to_lowercase())
            {
                return true;
            }
        }

        if let Ok(mappings) = std::env::var("OIDC_GROUP_ROLE_MAP") {
            for mapping in mappings.split(';') {
                if let Some((group, role)) = mapping.split_once(':') {
                    if role.trim().to_lowercase() == "admin"
                        && groups
                            .iter()
                            .any(|g| g.to_lowercase() == group.trim().to_lowercase())
                    {
                        return true;
                    }
                }
            }
        }

        self.config.default_role.to_lowercase() == "admin"
    }

    /// Extract group memberships for role mapping
    pub fn extract_groups(&self, oidc_user: &OidcUserInfo) -> Vec<String> {
        oidc_user.groups.clone()
    }

    pub fn map_groups_to_roles(&self, groups: &[String]) -> Vec<String> {
        let mut roles = vec![self.config.default_role.clone()];

        if self.is_admin_from_groups(groups) {
            roles.push("admin".to_string());
        }

        if let Ok(mappings) = std::env::var("OIDC_GROUP_ROLE_MAP") {
            for mapping in mappings.split(';') {
                if let Some((group, role)) = mapping.split_once(':') {
                    if groups
                        .iter()
                        .any(|g| g.to_lowercase() == group.trim().to_lowercase())
                    {
                        roles.push(role.trim().to_string());
                    }
                }
            }
        }

        roles.sort();
        roles.dedup();
        roles
    }

    /// Check if OIDC is configured
    pub fn is_configured(&self) -> bool {
        !self.config.issuer.is_empty()
            && !self.config.client_id.is_empty()
            && !self.config.client_secret.is_empty()
    }

    /// Get the OIDC issuer URL
    pub fn issuer(&self) -> &str {
        &self.config.issuer
    }

    /// Get the client ID
    pub fn client_id(&self) -> &str {
        &self.config.client_id
    }
}

/// URL-safe base64 decode
fn base64_decode_url_safe(input: &str) -> std::result::Result<Vec<u8>, String> {
    // Convert URL-safe base64 to standard base64
    let standard = input.replace('-', "+").replace('_', "/");

    // Simple base64 decode implementation
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    let mut output = Vec::new();
    let mut buffer: u32 = 0;
    let mut bits_collected = 0;

    for byte in standard.bytes() {
        if byte == b'=' {
            break;
        }

        let value = ALPHABET
            .iter()
            .position(|&c| c == byte)
            .ok_or_else(|| format!("Invalid base64 character: {}", byte as char))?;

        buffer = (buffer << 6) | (value as u32);
        bits_collected += 6;

        if bits_collected >= 8 {
            bits_collected -= 8;
            output.push(((buffer >> bits_collected) & 0xFF) as u8);
        }
    }

    Ok(output)
}

#[cfg(ak_test_shard = "services-1")]
#[cfg(test)]
mod tests {
    use super::*;

    fn test_oidc_config() -> OidcConfig {
        OidcConfig {
            issuer: "https://issuer.example.com".into(),
            client_id: "client".into(),
            client_secret: "secret".into(),
            redirect_uri: "https://app.example.com/callback".into(),
            scopes: vec!["openid".into()],
            username_claim: "preferred_username".into(),
            email_claim: "email".into(),
            display_name_claim: "name".into(),
            groups_claim: "groups".into(),
            admin_group: Some("ak-admins".into()),
            default_role: "user".into(),
        }
    }

    // Profile sync (#2107): within the 5-minute throttle window a CHANGED
    // is_admin (privilege sync) must still be written, while an unchanged
    // profile must be throttled. DB-backed; no-ops without DATABASE_URL.
    #[tokio::test]
    async fn test_sso_profile_sync_throttles_but_still_writes_privilege_change() {
        let Some(pool) = crate::api::handlers::test_db_helpers::try_pool().await else {
            return;
        };
        let svc = OidcService::with_config(pool.clone(), test_oidc_config());

        let id = Uuid::new_v4();
        let ext = format!("oidc-ext-{id}");
        let email = format!("{id}@example.com");
        // Seed an existing OIDC user, non-admin, last_login well inside the
        // throttle window.
        sqlx::query!(
            "INSERT INTO users (id, username, email, display_name, auth_provider, external_id, \
                 is_active, is_admin, last_login_at) \
             VALUES ($1, $2, $3, 'Old Name', 'oidc', $4, true, false, NOW())",
            id,
            format!("user_{id}"),
            email,
            ext
        )
        .execute(&pool)
        .await
        .unwrap();

        let t0: Option<chrono::DateTime<chrono::Utc>> =
            sqlx::query_scalar!("SELECT last_login_at FROM users WHERE id = $1", id)
                .fetch_one(&pool)
                .await
                .unwrap();

        // Unchanged profile inside the window -> throttled (no write).
        let unchanged = OidcUserInfo {
            sub: ext.clone(),
            username: format!("user_{id}"),
            email: email.clone(),
            email_verified: Some(true),
            display_name: Some("Old Name".into()),
            groups: vec![],
            extra_claims: std::collections::HashMap::new(),
        };
        svc.get_or_create_user(&unchanged).await.unwrap();
        let after_unchanged = sqlx::query!(
            "SELECT is_admin, last_login_at FROM users WHERE id = $1",
            id
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(!after_unchanged.is_admin);
        assert_eq!(
            after_unchanged.last_login_at, t0,
            "unchanged profile within window must not advance last_login_at"
        );

        // is_admin flips false -> true inside the window -> MUST write.
        let promoted = OidcUserInfo {
            groups: vec!["ak-admins".into()],
            ..unchanged.clone()
        };
        svc.get_or_create_user(&promoted).await.unwrap();
        let after_promote = sqlx::query!(
            "SELECT is_admin, last_login_at FROM users WHERE id = $1",
            id
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(
            after_promote.is_admin,
            "privilege change must be written even within throttle window"
        );

        sqlx::query!("DELETE FROM users WHERE id = $1", id)
            .execute(&pool)
            .await
            .unwrap();
    }

    #[test]
    fn test_base64_decode_url_safe() {
        // Test basic decoding
        let input = "SGVsbG8gV29ybGQ"; // "Hello World" without padding
        let decoded = base64_decode_url_safe(&format!("{}=", input)).unwrap();
        assert_eq!(String::from_utf8(decoded).unwrap(), "Hello World");
    }

    #[test]
    fn test_oidc_audience_contains() {
        let single = OidcAudience::Single("client-123".into());
        assert!(single.contains("client-123"));
        assert!(!single.contains("other-client"));

        let multiple = OidcAudience::Multiple(vec!["client-123".into(), "client-456".into()]);
        assert!(multiple.contains("client-123"));
        assert!(multiple.contains("client-456"));
        assert!(!multiple.contains("other-client"));
    }

    #[test]
    fn test_oidc_config_from_env() {
        let config = Config {
            scan_worker_enabled: true,
            scan_queue_enabled: false,
            scan_worker_concurrency: None,
            scan_worker_trivy_adapter_url: None,
            scan_rescan_max_per_day: 0,
            database_url: "postgres://localhost/test".into(),
            bind_address: "0.0.0.0:8080".into(),
            log_level: "info".into(),
            storage_backend: "filesystem".into(),
            environment: "development".into(),
            storage_path: "/tmp/artifacts".into(),
            s3_bucket: None,
            backup_s3_bucket: None,
            gcs_bucket: None,
            s3_region: None,
            s3_endpoint: None,
            jwt_secret: "test-secret".into(),
            signature_expiry_seconds: 604_800,
            signing_key_rotation_overlap_secs: 1_209_600,
            signing_auto_migrate_legacy_keys: false,
            jwt_expiration_secs: 86400,
            jwt_access_token_expiry_minutes: 30,
            jwt_refresh_token_expiry_days: 7,
            oidc_issuer: Some("https://accounts.google.com".into()),
            oidc_client_id: Some("client-123".into()),
            oidc_client_secret: Some("secret-456".into()),
            ldap_url: None,
            ldap_base_dn: None,
            trivy_url: None,
            trivy_adapter_url: None,
            incus_scanner_enabled: true,
            trivy_ignore_embedded_pom_declarations: false,
            openscap_url: None,
            openscap_profile: "xccdf_org.ssgproject.content_profile_standard".into(),
            opensearch_url: None,
            opensearch_username: None,
            opensearch_password: None,
            opensearch_allow_invalid_certs: false,
            opensearch_index_prefix: String::new(),
            scan_workspace_path: "/scan-workspace".into(),
            demo_mode: false,
            guest_access_enabled: true,
            guest_access_env_pinned: false,
            expose_detailed_health: false,
            readyz_require_search: false,
            setup_password_hint: None,
            grpc_reflection_enabled: false,
            swagger_enabled: false,
            plugins_enabled: true,
            terraform_default_repo: None,
            terraform_module_codeload_url: crate::config::DEFAULT_TERRAFORM_MODULE_CODELOAD_URL
                .into(),
            plugins_require_signed: true,
            plugins_require_signed_manifest: false,
            plugins_trusted_pubkey: None,
            conda_attestation_require_verified: true,
            conda_attestation_issuers: Vec::new(),
            conda_attestation_identities: Vec::new(),
            conda_attestation_public_keys: Vec::new(),
            peer_instance_name: "test".into(),
            peer_public_endpoint: "http://localhost:8080".into(),
            peer_api_key: "test-key".into(),
            dependency_track_url: None,
            dependency_track_enabled: false,
            otel_exporter_otlp_endpoint: None,
            otel_service_name: "test".into(),
            gc_trash_retention_days: 0,
            gc_schedule: "0 0 * * * *".into(),
            storage_stats_schedule: "0 0 */4 * * *".into(),
            blob_gc_enabled: false,
            maven_flat_gc_enabled: false,
            blob_gc_sweep_grace_secs: 3600,
            blob_gc_min_age_secs: crate::services::storage_gc_service::MIN_BLOB_AGE_SECS,
            lifecycle_check_interval_secs: 60,
            stuck_scan_threshold_secs: 1800,
            stuck_scan_check_interval_secs: 600,
            stuck_scan_reap_limit: 1000,
            max_upload_size_bytes: 10_737_418_240,
            quotas: Default::default(),
            allow_local_admin_login: false,
            sso_disable_admin_break_glass: false,
            oidc_silent_sso_enabled: true,
            device_auth: Default::default(),
            proxy_upstream: Default::default(),
            totp_policy: None,
            api_token_expiry_policy: None,
            metrics_port: None,
            grpc_bind_ip: crate::config::DEFAULT_LISTENER_BIND_IP,
            metrics_bind_ip: crate::config::DEFAULT_LISTENER_BIND_IP,
            database_max_connections: 20,
            database_min_connections: 5,
            database_acquire_timeout_secs: 30,
            database_request_acquire_wait_ms: None,
            database_probe_connections: 1,
            database_request_concurrency: None,
            database_request_credentialed_reserve_percent: 25,
            database_request_client_share_percent: 25,
            database_idle_timeout_secs: 600,
            database_max_lifetime_secs: 1800,
            database_tcp_keepalives: true,
            auth_max_concurrency: crate::services::auth_service::TEST_AUTH_MAX_CONCURRENCY,
            global_max_concurrency: 512,
            global_request_timeout_secs: 120,
            proxy_scan_queue_wait_secs: 60,
            http_header_read_timeout_secs: 10,
            http_keep_alive_timeout_secs: 75,
            http_listen_backlog: 0,
            upload_progress_window_secs: 60,
            upload_min_progress_bytes: 16 * 1024,
            upload_max_in_flight_per_principal: 64,
            rate_limit_enabled: true,
            rate_limit_auth_per_window: 120,
            rate_limit_sso_per_window: 120,
            rate_limit_api_per_window: 5000,
            rate_limit_registry_per_window: 100000,
            rate_limit_registry_per_ip_per_window: 50000,
            rate_limit_search_per_window: 300,
            rate_limit_presign_per_window: 30,

            rate_limit_login_global_per_window: 8192,
            rate_limit_login_per_window: 10,
            rate_limit_login_window_secs: 900,
            rate_limit_login_failed_per_ip_per_window: 30,
            rate_limit_login_failed_per_ip_window_secs: 300,
            rate_limit_password_change_per_window: 5,
            rate_limit_password_change_window_secs: 900,
            rate_limit_window_secs: 60,
            rate_limit_exempt_usernames: Vec::new(),
            rate_limit_exempt_service_accounts: false,
            rate_limit_trusted_cidrs: Vec::new(),
            rate_limit_trusted_proxy_cidrs: Vec::new(),
            xff_trusted_for_authz: false,
            account_lockout_threshold: 5,
            account_lockout_duration_minutes: 30,
            quarantine_enabled: false,
            quarantine_duration_minutes: 60,
            password_history_count: 0,
            password_expiry_days: 0,
            password_expiry_warning_days: vec![1, 7, 14],
            password_expiry_check_interval_secs: 3600,
            password_min_length: 8,
            password_max_length: 128,
            password_require_uppercase: false,
            password_require_lowercase: false,
            password_require_digit: false,
            password_require_special: false,
            password_min_strength: 0,
            presigned_downloads_enabled: false,
            presigned_download_expiry_secs: 300,
            download_verify_checksums: true,
            oci_presign_repair_check_interval_secs: 24 * 60 * 60,
            storage_scrub_interval_secs: 0,
            storage_scrub_max_objects: 500,
            storage_scrub_max_bytes: 2 << 30,
            proxy_singleflight_advisory_locks_enabled: false,
            proxy_singleflight_lock_poll_interval_ms: 200,
            proxy_singleflight_lock_wait_timeout_secs: 65,
            proxy_stale_if_error_grace_secs:
                crate::services::cache_classifier::STALE_IF_ERROR_GRACE_SECS,
            audit_upstream_fetches: Default::default(),
            oci_virtual_negative_cache_ttl_ms:
                crate::config::DEFAULT_OCI_VIRTUAL_NEGATIVE_CACHE_TTL_MS,
            npm_virtual_negative_cache_ttl_ms:
                crate::config::DEFAULT_NPM_VIRTUAL_NEGATIVE_CACHE_TTL_MS,
            oci_virtual_negative_cache_max_entries:
                crate::config::DEFAULT_OCI_VIRTUAL_NEGATIVE_CACHE_MAX_ENTRIES,
            npm_virtual_negative_cache_max_entries:
                crate::config::DEFAULT_NPM_VIRTUAL_NEGATIVE_CACHE_MAX_ENTRIES,
            smtp_host: None,
            smtp_port: 587,
            smtp_username: None,
            smtp_password: None,
            smtp_from_address: "noreply@artifact-keeper.local".to_string(),
            smtp_tls_mode: "starttls".to_string(),
            smtp_tls_ca_cert: None,
            smtp_tls_ca_cert_source: None,
            smtp_tls_skip_verify: false,
            npm_packument_cache_enabled: true,
            npm_packument_cache_fresh_ttl_secs: 300,
            npm_packument_cache_stale_max_secs: 86_400,
            npm_packument_cache_redis_url: None,
            npm_attestation_negative_cache_enabled: true,
            npm_attestation_negative_cache_ttl_secs: 86_400,
            npm_upstream_feed_enabled: false,
            upstream_jobs_paused: false,
            npm_upstream_feed_url: crate::services::upstream_feed::NPM_REPLICATION_FEED_DEFAULT_URL
                .into(),
            scan_token_ttl_seconds: 300,
        };

        let oidc_config = OidcConfig::from_config(&config);
        assert!(oidc_config.is_some());
        let oidc_config = oidc_config.unwrap();
        assert_eq!(oidc_config.issuer, "https://accounts.google.com");
        assert_eq!(oidc_config.client_id, "client-123");
    }

    fn make_test_config() -> Config {
        Config {
            scan_worker_enabled: true,
            scan_queue_enabled: false,
            scan_worker_concurrency: None,
            scan_worker_trivy_adapter_url: None,
            scan_rescan_max_per_day: 0,
            database_url: "postgres://localhost/test".into(),
            bind_address: "0.0.0.0:8080".into(),
            log_level: "info".into(),
            storage_backend: "filesystem".into(),
            environment: "development".into(),
            storage_path: "/tmp/artifacts".into(),
            s3_bucket: None,
            backup_s3_bucket: None,
            gcs_bucket: None,
            s3_region: None,
            s3_endpoint: None,
            jwt_secret: "test-secret".into(),
            signature_expiry_seconds: 604_800,
            signing_key_rotation_overlap_secs: 1_209_600,
            signing_auto_migrate_legacy_keys: false,
            jwt_expiration_secs: 86400,
            jwt_access_token_expiry_minutes: 30,
            jwt_refresh_token_expiry_days: 7,
            oidc_issuer: None,
            oidc_client_id: None,
            oidc_client_secret: None,
            ldap_url: None,
            ldap_base_dn: None,
            trivy_url: None,
            trivy_adapter_url: None,
            incus_scanner_enabled: true,
            trivy_ignore_embedded_pom_declarations: false,
            openscap_url: None,
            openscap_profile: "xccdf_org.ssgproject.content_profile_standard".into(),
            opensearch_url: None,
            opensearch_username: None,
            opensearch_password: None,
            opensearch_allow_invalid_certs: false,
            opensearch_index_prefix: String::new(),
            scan_workspace_path: "/scan-workspace".into(),
            demo_mode: false,
            guest_access_enabled: true,
            guest_access_env_pinned: false,
            expose_detailed_health: false,
            readyz_require_search: false,
            setup_password_hint: None,
            grpc_reflection_enabled: false,
            swagger_enabled: false,
            plugins_enabled: true,
            terraform_default_repo: None,
            terraform_module_codeload_url: crate::config::DEFAULT_TERRAFORM_MODULE_CODELOAD_URL
                .into(),
            plugins_require_signed: true,
            plugins_require_signed_manifest: false,
            plugins_trusted_pubkey: None,
            conda_attestation_require_verified: true,
            conda_attestation_issuers: Vec::new(),
            conda_attestation_identities: Vec::new(),
            conda_attestation_public_keys: Vec::new(),
            peer_instance_name: "test".into(),
            peer_public_endpoint: "http://localhost:8080".into(),
            peer_api_key: "test-key".into(),
            dependency_track_url: None,
            dependency_track_enabled: false,
            otel_exporter_otlp_endpoint: None,
            otel_service_name: "test".into(),
            gc_trash_retention_days: 0,
            gc_schedule: "0 0 * * * *".into(),
            storage_stats_schedule: "0 0 */4 * * *".into(),
            blob_gc_enabled: false,
            maven_flat_gc_enabled: false,
            blob_gc_sweep_grace_secs: 3600,
            blob_gc_min_age_secs: crate::services::storage_gc_service::MIN_BLOB_AGE_SECS,
            lifecycle_check_interval_secs: 60,
            stuck_scan_threshold_secs: 1800,
            stuck_scan_check_interval_secs: 600,
            stuck_scan_reap_limit: 1000,
            max_upload_size_bytes: 10_737_418_240,
            quotas: Default::default(),
            allow_local_admin_login: false,
            sso_disable_admin_break_glass: false,
            oidc_silent_sso_enabled: true,
            device_auth: Default::default(),
            proxy_upstream: Default::default(),
            totp_policy: None,
            api_token_expiry_policy: None,
            metrics_port: None,
            grpc_bind_ip: crate::config::DEFAULT_LISTENER_BIND_IP,
            metrics_bind_ip: crate::config::DEFAULT_LISTENER_BIND_IP,
            database_max_connections: 20,
            database_min_connections: 5,
            database_acquire_timeout_secs: 30,
            database_request_acquire_wait_ms: None,
            database_probe_connections: 1,
            database_request_concurrency: None,
            database_request_credentialed_reserve_percent: 25,
            database_request_client_share_percent: 25,
            database_idle_timeout_secs: 600,
            database_max_lifetime_secs: 1800,
            database_tcp_keepalives: true,
            auth_max_concurrency: crate::services::auth_service::TEST_AUTH_MAX_CONCURRENCY,
            global_max_concurrency: 512,
            global_request_timeout_secs: 120,
            proxy_scan_queue_wait_secs: 60,
            http_header_read_timeout_secs: 10,
            http_keep_alive_timeout_secs: 75,
            http_listen_backlog: 0,
            upload_progress_window_secs: 60,
            upload_min_progress_bytes: 16 * 1024,
            upload_max_in_flight_per_principal: 64,
            rate_limit_enabled: true,
            rate_limit_auth_per_window: 120,
            rate_limit_sso_per_window: 120,
            rate_limit_api_per_window: 5000,
            rate_limit_registry_per_window: 100000,
            rate_limit_registry_per_ip_per_window: 50000,
            rate_limit_search_per_window: 300,
            rate_limit_presign_per_window: 30,

            rate_limit_login_global_per_window: 8192,
            rate_limit_login_per_window: 10,
            rate_limit_login_window_secs: 900,
            rate_limit_login_failed_per_ip_per_window: 30,
            rate_limit_login_failed_per_ip_window_secs: 300,
            rate_limit_password_change_per_window: 5,
            rate_limit_password_change_window_secs: 900,
            rate_limit_window_secs: 60,
            rate_limit_exempt_usernames: Vec::new(),
            rate_limit_exempt_service_accounts: false,
            rate_limit_trusted_cidrs: Vec::new(),
            rate_limit_trusted_proxy_cidrs: Vec::new(),
            xff_trusted_for_authz: false,
            account_lockout_threshold: 5,
            account_lockout_duration_minutes: 30,
            quarantine_enabled: false,
            quarantine_duration_minutes: 60,
            password_history_count: 0,
            password_expiry_days: 0,
            password_expiry_warning_days: vec![1, 7, 14],
            password_expiry_check_interval_secs: 3600,
            password_min_length: 8,
            password_max_length: 128,
            password_require_uppercase: false,
            password_require_lowercase: false,
            password_require_digit: false,
            password_require_special: false,
            password_min_strength: 0,
            presigned_downloads_enabled: false,
            presigned_download_expiry_secs: 300,
            download_verify_checksums: true,
            oci_presign_repair_check_interval_secs: 24 * 60 * 60,
            storage_scrub_interval_secs: 0,
            storage_scrub_max_objects: 500,
            storage_scrub_max_bytes: 2 << 30,
            proxy_singleflight_advisory_locks_enabled: false,
            proxy_singleflight_lock_poll_interval_ms: 200,
            proxy_singleflight_lock_wait_timeout_secs: 65,
            proxy_stale_if_error_grace_secs:
                crate::services::cache_classifier::STALE_IF_ERROR_GRACE_SECS,
            audit_upstream_fetches: Default::default(),
            oci_virtual_negative_cache_ttl_ms:
                crate::config::DEFAULT_OCI_VIRTUAL_NEGATIVE_CACHE_TTL_MS,
            npm_virtual_negative_cache_ttl_ms:
                crate::config::DEFAULT_NPM_VIRTUAL_NEGATIVE_CACHE_TTL_MS,
            oci_virtual_negative_cache_max_entries:
                crate::config::DEFAULT_OCI_VIRTUAL_NEGATIVE_CACHE_MAX_ENTRIES,
            npm_virtual_negative_cache_max_entries:
                crate::config::DEFAULT_NPM_VIRTUAL_NEGATIVE_CACHE_MAX_ENTRIES,
            smtp_host: None,
            smtp_port: 587,
            smtp_username: None,
            smtp_password: None,
            smtp_from_address: "noreply@artifact-keeper.local".to_string(),
            smtp_tls_mode: "starttls".to_string(),
            smtp_tls_ca_cert: None,
            smtp_tls_ca_cert_source: None,
            smtp_tls_skip_verify: false,
            npm_packument_cache_enabled: true,
            npm_packument_cache_fresh_ttl_secs: 300,
            npm_packument_cache_stale_max_secs: 86_400,
            npm_packument_cache_redis_url: None,
            npm_attestation_negative_cache_enabled: true,
            npm_attestation_negative_cache_ttl_secs: 86_400,
            npm_upstream_feed_enabled: false,
            upstream_jobs_paused: false,
            npm_upstream_feed_url: crate::services::upstream_feed::NPM_REPLICATION_FEED_DEFAULT_URL
                .into(),
            scan_token_ttl_seconds: 300,
        }
    }

    #[test]
    fn test_oidc_config_from_env_missing_issuer() {
        let config = make_test_config();
        let oidc_config = OidcConfig::from_config(&config);
        assert!(oidc_config.is_none());
    }

    #[test]
    fn test_oidc_config_from_env_missing_client_id() {
        let mut config = make_test_config();
        config.oidc_issuer = Some("https://example.com".into());
        // missing client_id
        let oidc_config = OidcConfig::from_config(&config);
        assert!(oidc_config.is_none());
    }

    #[test]
    fn test_oidc_config_from_env_missing_client_secret() {
        let mut config = make_test_config();
        config.oidc_issuer = Some("https://example.com".into());
        config.oidc_client_id = Some("client-123".into());
        // missing client_secret
        let oidc_config = OidcConfig::from_config(&config);
        assert!(oidc_config.is_none());
    }

    #[test]
    fn test_oidc_audience_single_match() {
        let aud = OidcAudience::Single("my-client".to_string());
        assert!(aud.contains("my-client"));
        assert!(!aud.contains("other-client"));
    }

    #[test]
    fn test_oidc_audience_multiple_match() {
        let aud = OidcAudience::Multiple(vec![
            "client-a".to_string(),
            "client-b".to_string(),
            "client-c".to_string(),
        ]);
        assert!(aud.contains("client-a"));
        assert!(aud.contains("client-b"));
        assert!(aud.contains("client-c"));
        assert!(!aud.contains("client-d"));
    }

    #[test]
    fn test_oidc_audience_empty_multiple() {
        let aud = OidcAudience::Multiple(vec![]);
        assert!(!aud.contains("any-client"));
    }

    #[test]
    fn test_base64_decode_url_safe_hello() {
        let result = base64_decode_url_safe("SGVsbG8=").unwrap();
        assert_eq!(String::from_utf8(result).unwrap(), "Hello");
    }

    #[test]
    fn test_base64_decode_url_safe_url_chars() {
        // URL-safe base64 uses - instead of + and _ instead of /
        // "Hello+World/" in standard base64 might use + and /
        // Test that URL-safe decoding works
        let standard_input = "SGVsbG8gV29ybGQ="; // "Hello World"
        let result = base64_decode_url_safe(standard_input).unwrap();
        assert_eq!(String::from_utf8(result).unwrap(), "Hello World");
    }

    #[test]
    fn test_base64_decode_url_safe_no_padding() {
        // "ab" in base64 without padding
        let result = base64_decode_url_safe("YWI");
        assert!(result.is_ok());
    }

    #[test]
    fn test_base64_decode_invalid_char() {
        let result = base64_decode_url_safe("!!!invalid!!!");
        assert!(result.is_err());
    }

    #[test]
    fn test_oidc_user_info_serialization() {
        let user_info = OidcUserInfo {
            sub: "user-123".to_string(),
            username: "testuser".to_string(),
            email: "test@example.com".to_string(),
            email_verified: Some(true),
            display_name: Some("Test User".to_string()),
            groups: vec!["developers".to_string(), "admins".to_string()],
            extra_claims: HashMap::new(),
        };
        let json = serde_json::to_string(&user_info).unwrap();
        let deserialized: OidcUserInfo = serde_json::from_str(&json).unwrap();
        assert_eq!(deserialized.sub, "user-123");
        assert_eq!(deserialized.username, "testuser");
        assert_eq!(deserialized.email, "test@example.com");
        assert_eq!(deserialized.groups.len(), 2);
    }

    #[test]
    fn test_oidc_discovery_deserialization() {
        let json = serde_json::json!({
            "issuer": "https://accounts.google.com",
            "authorization_endpoint": "https://accounts.google.com/o/oauth2/v2/auth",
            "token_endpoint": "https://oauth2.googleapis.com/token",
            "userinfo_endpoint": "https://openidconnect.googleapis.com/v1/userinfo",
            "jwks_uri": "https://www.googleapis.com/oauth2/v3/certs",
            "response_types_supported": ["code", "token"],
            "scopes_supported": ["openid", "profile", "email"]
        });
        let discovery: OidcDiscovery = serde_json::from_value(json).unwrap();
        assert_eq!(discovery.issuer, "https://accounts.google.com");
        assert!(discovery.userinfo_endpoint.is_some());
        assert_eq!(discovery.response_types_supported.len(), 2);
    }

    #[test]
    fn test_token_response_deserialization() {
        let json = serde_json::json!({
            "access_token": "access-abc",
            "token_type": "Bearer",
            "expires_in": 3600,
            "refresh_token": "refresh-xyz",
            "id_token": "ey.jwt.token",
            "scope": "openid profile email"
        });
        let response: TokenResponse = serde_json::from_value(json).unwrap();
        assert_eq!(response.access_token, "access-abc");
        assert_eq!(response.token_type, "Bearer");
        assert_eq!(response.expires_in, Some(3600));
        assert_eq!(response.refresh_token, Some("refresh-xyz".to_string()));
    }

    #[test]
    fn test_token_response_minimal() {
        let json = serde_json::json!({
            "access_token": "token",
            "token_type": "Bearer"
        });
        let response: TokenResponse = serde_json::from_value(json).unwrap();
        assert!(response.expires_in.is_none());
        assert!(response.refresh_token.is_none());
        assert!(response.id_token.is_none());
    }

    #[test]
    fn test_authorization_params_construction() {
        let params = AuthorizationParams {
            authorization_url: "https://example.com/auth?client_id=abc".to_string(),
            state: "random-state".to_string(),
            nonce: "random-nonce".to_string(),
        };
        assert!(params.authorization_url.contains("client_id=abc"));
        assert!(!params.state.is_empty());
        assert!(!params.nonce.is_empty());
    }

    #[test]
    fn test_id_token_claims_deserialization() {
        let json = serde_json::json!({
            "iss": "https://accounts.google.com",
            "sub": "1234567890",
            "aud": "client-123",
            "exp": 9999999999_i64,
            "iat": 1000000000,
            "preferred_username": "testuser",
            "email": "test@example.com",
            "name": "Test User",
            "groups": ["admins", "developers"]
        });
        let claims: IdTokenClaims = serde_json::from_value(json).unwrap();
        assert_eq!(claims.iss, "https://accounts.google.com");
        assert_eq!(claims.sub, "1234567890");
        assert!(claims.aud.contains("client-123"));
        assert_eq!(
            claims
                .extra
                .get("preferred_username")
                .and_then(|v| v.as_str()),
            Some("testuser")
        );
    }

    #[test]
    fn test_id_token_claims_with_array_audience() {
        let json = serde_json::json!({
            "iss": "https://issuer.com",
            "sub": "user-1",
            "aud": ["client-a", "client-b"],
            "exp": 9999999999_i64,
            "iat": 1000000000
        });
        let claims: IdTokenClaims = serde_json::from_value(json).unwrap();
        assert!(claims.aud.contains("client-a"));
        assert!(claims.aud.contains("client-b"));
        assert!(!claims.aud.contains("client-c"));
    }

    // ------------------------------------------------------------------
    // #3119: a missing `email` claim must not collapse to a shared sentinel.
    //
    // `users.email` is UNIQUE NOT NULL (migrations/001_users.sql:8), so when
    // every claim-less federated user is stored with the same value, only the
    // first can provision; the next one dies on `users_email_key`.
    // ------------------------------------------------------------------

    /// An `OidcService` that never reaches a database. `connect_lazy` defers the
    /// connection, and the claim-extraction paths under test issue no queries.
    fn offline_service() -> OidcService {
        let pool = sqlx::PgPool::connect_lazy("postgres://fake:fake@localhost/fake")
            .expect("connect_lazy");
        OidcService::with_config(pool, test_oidc_config())
    }

    /// A currently-valid claim set for `test_oidc_config`, packed into an
    /// unsigned ID token — `extract_user_from_id_token` decodes without
    /// verifying the signature.
    fn id_token_for(sub: &str, username: &str, email: Option<&str>) -> String {
        use base64::Engine as _;
        let mut claims = serde_json::json!({
            "iss": "https://issuer.example.com",
            "aud": ["client"],
            "exp": chrono::Utc::now().timestamp() + 3600,
            "iat": chrono::Utc::now().timestamp(),
            "sub": sub,
            "preferred_username": username,
        });
        if let Some(email) = email {
            claims["email"] = serde_json::Value::String(email.to_string());
        }
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(&claims).expect("claims serialize"));
        format!("header.{}.signature", payload)
    }

    fn user_from_token(sub: &str, username: &str, email: Option<&str>) -> OidcUserInfo {
        offline_service()
            .extract_user_from_id_token(&id_token_for(sub, username, email))
            .expect("valid ID token")
    }

    #[tokio::test]
    async fn missing_email_claim_gives_each_subject_a_distinct_address() {
        let alice = user_from_token("sub-alice-001", "alice", None);
        let bob = user_from_token("sub-bob-002", "bob", None);

        assert!(
            !alice.email.trim().is_empty(),
            "a missing email claim must not yield a blank address: every \
             claim-less user would then share one value and collide on \
             users_email_key (#3119)"
        );
        assert_ne!(
            alice.email, bob.email,
            "two subjects with no email claim must not share a stored address"
        );
    }

    // Positive control: the fix must not disturb providers that DO send email.
    #[tokio::test]
    async fn provider_supplied_email_is_stored_verbatim() {
        let user = user_from_token("sub-carol-003", "carol", Some("carol@example.com"));
        assert_eq!(user.email, "carol@example.com");
    }

    #[tokio::test]
    async fn blank_email_claim_is_treated_as_missing() {
        // Some IdPs release the claim with an empty or whitespace value rather
        // than omitting it. That collides exactly the same way.
        let blank = user_from_token("sub-dave-004", "dave", Some("   "));
        let absent = user_from_token("sub-erin-005", "erin", None);
        assert!(!blank.email.trim().is_empty());
        assert_ne!(blank.email, absent.email);
    }

    /// The derivation must key on `sub`, not on the username.
    ///
    /// In every other test here sub and username co-vary, so substituting
    /// `synthetic_email_for_subject(&username, ..)` at both call sites leaves the
    /// whole module green -- while reintroducing the collision for two
    /// subjects that share a `preferred_username`. That is worse than the
    /// original bug: `preferred_username` is self-settable at many IdPs, so it
    /// turns an availability defect into a targeted one.
    #[tokio::test]
    async fn derivation_keys_on_sub_not_username() {
        let one = user_from_token("sub-unique-101", "shared_name", None);
        let two = user_from_token("sub-unique-102", "shared_name", None);
        assert_ne!(
            one.email, two.email,
            "two subjects sharing a preferred_username must still get \
             distinct addresses"
        );

        // And the converse: the same subject keeps one address even if the
        // IdP changes the display name between logins.
        let before = user_from_token("sub-stable-103", "old_name", None).email;
        let after = user_from_token("sub-stable-103", "new_name", None).email;
        assert_eq!(
            before, after,
            "a renamed user must not be handed a new synthetic address"
        );
    }

    /// The userinfo branch must return a provider-supplied address verbatim.
    ///
    /// `fetch_userinfo` is taken whenever the token response carries no
    /// `id_token`, and nothing pinned its email handling -- so passing `None`
    /// at that call site, which replaces every real address with a synthetic
    /// one, left all nine tests green.
    #[tokio::test]
    async fn userinfo_supplied_email_is_stored_verbatim() {
        assert_eq!(
            resolve_federated_email(Some("grace@example.com"), "sub-grace-007"),
            "grace@example.com"
        );
        // A blank claim on that path still falls back, and the fallback is the
        // sub-derived address rather than anything username-shaped.
        assert_eq!(
            resolve_federated_email(Some("  "), "sub-grace-007"),
            resolve_federated_email(None, "sub-grace-007")
        );
    }

    #[tokio::test]
    async fn synthetic_address_is_stable_across_logins() {
        // Re-login writes `email` back to the row; an unstable value would
        // rewrite the user on every single login.
        let first = user_from_token("sub-frank-006", "frank", None).email;
        let second = user_from_token("sub-frank-006", "frank", None).email;
        assert!(!first.trim().is_empty());
        assert_eq!(first, second);
    }

    #[tokio::test]
    async fn synthetic_address_fits_the_column_and_is_non_routable() {
        // Subjects are opaque: they can be long, non-ASCII, and full of
        // characters that are invalid in an address local-part.
        let hostile = format!("{}@evil.example/ ünïcode", "x".repeat(400));
        let email = user_from_token(&hostile, "hostile", None).email;

        assert!(
            email.len() <= 255,
            "must fit users.email VARCHAR(255), got {} chars: {}",
            email.len(),
            email
        );
        assert_eq!(email.matches('@').count(), 1, "exactly one @: {}", email);
        assert!(
            email.ends_with("@no-email.oidc.invalid"),
            "must land in a reserved, never-resolving domain: {}",
            email
        );
    }

    #[tokio::test]
    async fn distinct_subjects_that_sanitize_alike_still_differ() {
        // Sanitizing the subject is lossy; the digest is what keeps distinct
        // subjects mapped to distinct addresses.
        assert_ne!(
            user_from_token("a b", "u1", None).email,
            user_from_token("a/b", "u2", None).email
        );
    }

    /// The client secret and the authorization code stay on the token
    /// endpoint's origin, also on a 307, which repeats the form body.
    #[tokio::test]
    async fn token_exchange_does_not_follow_a_redirect_to_another_origin() {
        use crate::api::handlers::test_db_helpers as tdh;

        let (idp, _allowlisted) = tdh::non_loopback_mock_server().await;
        let _no_proxy = tdh::pin_no_proxy(&idp);
        let other = tdh::mount_redirects(&idp, 307, "/moved", "/renamed", "/token").await;
        for server in [&idp, &other] {
            wiremock::Mock::given(wiremock::matchers::path("/token"))
                .respond_with(wiremock::ResponseTemplate::new(200).set_body_json(
                    serde_json::json!({"access_token": "at", "token_type": "Bearer"}),
                ))
                .mount(server)
                .await;
        }
        let svc = offline_service();
        let moved = svc
            .exchange_code("auth-code", &format!("{}/moved", idp.uri()))
            .await;
        let renamed = svc
            .exchange_code("auth-code", &format!("{}/renamed", idp.uri()))
            .await;

        let at_other = other.received_requests().await.unwrap_or_default();
        assert!(at_other.is_empty(), "the form was repeated: {at_other:?}");
        assert!(moved.is_err());
        assert!(renamed.is_ok(), "control: a redirect on the same origin");
    }

    // The other defaulting site: claims read from the userinfo endpoint rather
    // than the ID token. Both sources must agree for a given subject.
    #[tokio::test]
    async fn userinfo_without_email_claim_matches_the_id_token_address() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_json(
                serde_json::json!({"sub": "sub-grace-007", "preferred_username": "grace"}),
            ))
            .mount(&server)
            .await;

        let user = offline_service()
            .fetch_userinfo("access-token", &format!("{}/userinfo", server.uri()))
            .await
            .expect("userinfo request");

        assert!(
            !user.email.trim().is_empty(),
            "userinfo with no email claim must not yield a blank address (#3119)"
        );
        assert_eq!(
            user.email,
            user_from_token("sub-grace-007", "grace", None).email,
            "both claim sources must derive the same address for one subject"
        );
    }

    // End-to-end shape from #3119, against a real database: provision two
    // federated users whose IdP released no email claim. Before the fix the
    // second INSERT failed with
    //   duplicate key value violates unique constraint "users_email_key"
    // DB-backed; no-ops without DATABASE_URL.
    #[tokio::test]
    async fn two_oidc_users_without_email_claim_both_provision() {
        let Some(pool) = crate::api::handlers::test_db_helpers::try_pool().await else {
            return;
        };
        let svc = OidcService::with_config(pool.clone(), test_oidc_config());
        let run = Uuid::new_v4();

        let mut created = Vec::new();
        for who in ["alice", "bob"] {
            let info = user_from_token(
                &format!("{}-{}", who, run),
                &format!("{}_{}", who, run),
                None,
            );
            let user = svc
                .get_or_create_user(&info)
                .await
                .unwrap_or_else(|e| panic!("provisioning {} with no email claim: {}", who, e));
            created.push(user);
        }

        assert!(!created[0].email.is_empty());
        assert_ne!(
            created[0].email, created[1].email,
            "stored addresses must differ or the second user could never exist"
        );

        for user in &created {
            sqlx::query!("DELETE FROM users WHERE id = $1", user.id)
                .execute(&pool)
                .await
                .unwrap();
        }
    }

    // Existing-bad-data path. A deployment that already stranded one user with
    // an empty email keeps that row; this asserts the row is repaired on that
    // user's next login (the profile-sync UPDATE writes because the address
    // now differs), so no data migration is needed.
    #[tokio::test]
    async fn stranded_empty_email_row_is_repaired_on_next_login() {
        let Some(pool) = crate::api::handlers::test_db_helpers::try_pool().await else {
            return;
        };
        let svc = OidcService::with_config(pool.clone(), test_oidc_config());
        let id = Uuid::new_v4();
        let sub = format!("stranded-{}", id);

        // Only one empty-email row can exist at a time — that is the bug. Clear
        // any left behind by an EARLIER RUN OF THIS TEST before seeding.
        //
        // Scoped to this test's own `stranded_` username prefix on purpose.
        // An unscoped `WHERE email = '' AND auth_provider = 'oidc'` also
        // matches the real stranded user this fix exists to rescue, and 11 of
        // the foreign keys to `users(id)` are ON DELETE CASCADE -- so against
        // the local Postgres loop this repo documents, it would silently take
        // that user's dependent rows with it.
        sqlx::query!(
            "DELETE FROM users WHERE email = '' AND auth_provider = 'oidc' \
             AND username LIKE 'stranded\\_%'"
        )
        .execute(&pool)
        .await
        .unwrap();

        sqlx::query!(
            "INSERT INTO users (id, username, email, auth_provider, external_id, \
                 is_active, is_admin, last_login_at) \
             VALUES ($1, $2, '', 'oidc', $3, true, false, NOW())",
            id,
            format!("stranded_{}", id),
            sub
        )
        .execute(&pool)
        .await
        .unwrap();

        let info = user_from_token(&sub, &format!("stranded_{}", id), None);
        svc.get_or_create_user(&info).await.unwrap();

        let stored: String = sqlx::query_scalar!("SELECT email FROM users WHERE id = $1", id)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert!(
            !stored.is_empty(),
            "an already-stranded empty email must be repaired on next login, \
             even inside the 5-minute profile-sync throttle window"
        );

        sqlx::query!("DELETE FROM users WHERE id = $1", id)
            .execute(&pool)
            .await
            .unwrap();
    }

    /// #3204 (OIDC arm): `sub` is the account key (`users.external_id`), and
    /// OIDC Core 1.0 §2 requires it to be non-empty — but nothing upstream
    /// enforces that. The extraction path deliberately passes an empty `sub`
    /// through (asserted below as a fixture guard), so `get_or_create_user`
    /// must refuse it before the `WHERE external_id = $1` lookup can collapse
    /// two such users into one account. DB-backed; no-ops without DATABASE_URL.
    #[tokio::test]
    async fn empty_sub_never_reaches_the_external_id_lookup() {
        let Some(pool) = crate::api::handlers::test_db_helpers::try_pool().await else {
            return;
        };
        let svc = OidcService::with_config(pool.clone(), test_oidc_config());
        let run = Uuid::new_v4().simple().to_string();

        // Fixture guard: the real ID-token extraction path yields an empty
        // sub rather than rejecting it — which is exactly why the lookup
        // layer must be the one to refuse the key.
        let mut evil = user_from_token("", &format!("sub3204_{run}_evil"), None);
        assert_eq!(evil.sub, "", "fixture guard: extraction passed '' through");
        // The email placeholder derives from the sub; make it unique so this
        // test cannot trip over users_email_key instead of the guard.
        evil.email = format!("sub3204_{run}_evil@no-email.oidc.invalid");

        let result = svc.get_or_create_user(&evil).await;

        // Cleanup before asserting, in case the guard is absent and the row
        // was created (scoped to this run's username prefix).
        sqlx::query!(
            "DELETE FROM users WHERE auth_provider = 'oidc' AND username LIKE $1",
            format!("sub3204\\_{}\\_%", run)
        )
        .execute(&pool)
        .await
        .unwrap();

        assert!(
            result.is_err(),
            "an empty OIDC 'sub' must never be used as external_id: the first \
             such login provisions the '' row every later empty-sub login \
             resolves to (identity collapse)"
        );

        // Positive control: two distinct subs provision two distinct accounts.
        let alice = svc
            .get_or_create_user(&user_from_token(
                &format!("sub-{run}-alice"),
                &format!("sub3204_{run}_alice"),
                None,
            ))
            .await
            .expect("a real sub must still provision");
        let bob = svc
            .get_or_create_user(&user_from_token(
                &format!("sub-{run}-bob"),
                &format!("sub3204_{run}_bob"),
                None,
            ))
            .await
            .expect("a second, distinct sub must still provision");
        let collapsed = alice.id == bob.id;

        for id in [alice.id, bob.id] {
            let _ = sqlx::query!("DELETE FROM users WHERE id = $1", id)
                .execute(&pool)
                .await;
        }

        assert!(
            !collapsed,
            "distinct subs must resolve to distinct accounts"
        );
    }
}
